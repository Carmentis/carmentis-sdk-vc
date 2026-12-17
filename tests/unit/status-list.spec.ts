import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import {afterEach, beforeEach, describe, expect, it, type MockInstance, vi} from "vitest";
import {
    AllowListTrustPolicy,
    createSigner,
    DefaultKeyResolver,
    type FetchFunction,
    HttpStatusListFetcher,
    Jws,
    SdJwtVcCredential,
    SdJwtVcIssuer,
    type SdJwtVcIssueOptions,
    type Signer,
    StatusList,
    type StatusListBits,
    type StatusListFetcher,
    VcErrorCode,
    VcSdk,
    VerificationFailureReason,
    X5cResolutionMethod,
} from "../../src";
import {DAY, reasons, webCryptoEd25519, webCryptoP256} from "./helpers";

x509.cryptoProvider.set(crypto);

const STATUS_URI = "https://issuer.example/credentials/status/1";
/** Statuses of the published list: index 0 valid, 1 revoked, 2 suspended, 3 application specific. */
const STATUSES = [0x00, 0x01, 0x02, 0x03];
const nonce = "nonce-123";
const audience = "https://verifier.example";

type Claims = { name: string };

/** A signer publishing under another identifier (e.g. an HTTPS issuer), without `kid`. */
function withIdentifier(signer: Signer, identifier: string): Signer {
    return {
        getAlgorithm: () => signer.getAlgorithm(),
        getIdentifier: async () => identifier,
        getKeyId: async () => undefined,
        getPublicJwk: () => signer.getPublicJwk(),
        getVerifier: () => signer.getVerifier(),
        sign: (data) => signer.sign(data),
    };
}

interface ListOptions {
    statuses?: number[];
    bits?: StatusListBits;
    header?: Record<string, unknown>;
    payload?: Record<string, unknown>;
}

async function statusListToken(signer: Signer, options: ListOptions = {}): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return Jws.sign(
        {typ: "statuslist+jwt", ...options.header},
        {
            sub: STATUS_URI,
            iat: now,
            exp: now + 3600,
            ttl: 43200,
            status_list: await StatusList.create(options.statuses ?? STATUSES, options.bits ?? 2).encode(),
            ...options.payload,
        },
        signer,
    );
}

/** A fetcher serving a fixed token, recording its calls. */
function fixedFetcher(token: string | (() => Promise<string>)) {
    const fetch = vi.fn(async (_uri: string) => typeof token === "string" ? token : token());
    return {fetcher: {fetch} satisfies StatusListFetcher, fetch};
}

/** A `fetch` function answering with the given response. */
function fakeFetch(body: string, init: ResponseInit) {
    return vi.fn<FetchFunction>(async () => new Response(body, init));
}

async function selfSignedCertificate(keys: CryptoKeyPair, name: string): Promise<string> {
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: "01",
        name: `CN=${name}`,
        notBefore: new Date(Date.now() - DAY),
        notAfter: new Date(Date.now() + 365 * DAY),
        signingAlgorithm: {name: "ECDSA", hash: "SHA-256"},
        keys,
    });
    return cert.toString("base64");
}

describe("Token Status List", () => {
    let issuer: Signer;
    let holder: Signer;
    let globalFetch: MockInstance<typeof fetch>;

    async function issue(idx: number | undefined, overrides: Partial<SdJwtVcIssueOptions<Claims>> = {}) {
        return new SdJwtVcIssuer(issuer).issue<Claims>({
            vct: "https://example.com/aptitude",
            claims: {name: "John"},
            holder,
            validUntil: new Date(Date.now() + 365 * DAY),
            ...(idx !== undefined && {status: {uri: STATUS_URI, idx}}),
            ...overrides,
        });
    }

    beforeEach(async () => {
        issuer = await webCryptoP256();
        holder = await webCryptoEd25519();
        // the global fetch must never be used when a fetcher is injected
        globalFetch = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("global fetch called"));
    });

    afterEach(() => {
        expect(globalFetch).not.toHaveBeenCalled();
        vi.restoreAllMocks();
    });

    describe("status values", () => {
        it.each([
            [0, []],
            [1, [VerificationFailureReason.REVOKED]],
            [2, [VerificationFailureReason.SUSPENDED]],
            [3, [VerificationFailureReason.UNKNOWN]],
        ])("index %i → %j", async (idx, expected) => {
            const {fetcher, fetch} = fixedFetcher(await statusListToken(issuer));
            const sdk = new VcSdk({statusListFetcher: fetcher});
            const result = await sdk.verifyCredential(await issue(idx));

            expect(reasons(result)).toEqual(expected);
            expect(result.valid).toBe(expected.length === 0);
            expect(fetch).toHaveBeenCalledExactlyOnceWith(STATUS_URI);
        });

        it.each([1, 4, 8] as StatusListBits[])("reads lists of %i bits", async (bits) => {
            const {fetcher} = fixedFetcher(await statusListToken(issuer, {bits, statuses: [0, 1]}));
            const sdk = new VcSdk({statusListFetcher: fetcher});
            expect((await sdk.verifyCredential(await issue(0))).valid).toBe(true);
            expect(reasons(await sdk.verifyCredential(await issue(1)))).toEqual([VerificationFailureReason.REVOKED]);
        });

        it("a credential without status is not checked", async () => {
            const {fetcher, fetch} = fixedFetcher(await statusListToken(issuer));
            const result = await new VcSdk({statusListFetcher: fetcher}).verifyCredential(await issue(undefined));
            expect(result.valid).toBe(true);
            expect(fetch).not.toHaveBeenCalled();
        });

        it("exposes the status reference of the credential", async () => {
            expect((await issue(2)).getStatusReference()).toEqual({uri: STATUS_URI, idx: 2});
            expect((await issue(undefined)).getStatusReference()).toBeUndefined();
        });
    });

    describe("unavailable status", () => {
        it("unreachable list: STATUS_UNAVAILABLE, the other checks are still reported", async () => {
            const {fetcher} = fixedFetcher(() => Promise.reject(new Error("network down")));
            const sdk = new VcSdk({statusListFetcher: fetcher, trust: new AllowListTrustPolicy(["did:example:other"])});
            const credential = await issue(0, {validUntil: new Date(Date.now() - DAY)});
            const result = await sdk.verifyCredential(credential);

            expect(result.valid).toBe(false);
            expect(reasons(result)).toEqual(expect.arrayContaining([
                VerificationFailureReason.EXPIRED,
                VerificationFailureReason.STATUS_UNAVAILABLE,
                VerificationFailureReason.UNTRUSTED_ISSUER,
            ]));
            expect(result.errors.find((e) => e.reason === VerificationFailureReason.STATUS_UNAVAILABLE)?.message)
                .toContain("network down");
        });

        it("wrong content type (fetch function given to the SDK)", async () => {
            const fetch = fakeFetch(await statusListToken(issuer), {headers: {"content-type": "application/json"}});
            const result = await new VcSdk({statusListFetcher: fetch}).verifyCredential(await issue(0));

            expect(reasons(result)).toEqual([VerificationFailureReason.STATUS_UNAVAILABLE]);
            expect(result.errors[0].message).toContain("application/json");
            const [uri, init] = fetch.mock.calls[0];
            expect(uri).toBe(STATUS_URI);
            expect(new Headers(init?.headers).get("accept")).toBe("application/statuslist+jwt");
        });

        it("HTTP error", async () => {
            const fetch = fakeFetch("not found", {status: 404, headers: {"content-type": "text/plain"}});
            const result = await new VcSdk({statusListFetcher: fetch}).verifyCredential(await issue(0));
            expect(reasons(result)).toEqual([VerificationFailureReason.STATUS_UNAVAILABLE]);
            expect(result.errors[0].message).toContain("404");
        });

        it("bad signature", async () => {
            const {fetcher} = fixedFetcher(await statusListToken(await webCryptoP256()));
            const result = await new VcSdk({statusListFetcher: fetcher}).verifyCredential(await issue(0));
            expect(reasons(result)).toEqual([VerificationFailureReason.STATUS_UNAVAILABLE]);
            expect(result.errors[0].message).toContain("signature");
        });

        it("sub is not the URI of the credential", async () => {
            const token = await statusListToken(issuer, {payload: {sub: "https://issuer.example/credentials/status/2"}});
            const result = await new VcSdk({statusListFetcher: fixedFetcher(token).fetcher}).verifyCredential(await issue(0));
            expect(reasons(result)).toEqual([VerificationFailureReason.STATUS_UNAVAILABLE]);
        });

        it("expired list, with the clock tolerance", async () => {
            const now = Math.floor(Date.now() / 1000);
            const sdk = (exp: number) => new VcSdk({
                statusListFetcher: {fetch: () => statusListToken(issuer, {payload: {exp}})},
            });
            const credential = await issue(0);
            expect(reasons(await sdk(now - 3600).verifyCredential(credential)))
                .toEqual([VerificationFailureReason.STATUS_UNAVAILABLE]);
            expect((await sdk(now - 30).verifyCredential(credential)).valid).toBe(true);
        });

        it.each([
            ["wrong typ", {header: {typ: "JWT"}}],
            ["index out of the list", {statuses: [0]}],
        ])("%s", async (_, options: ListOptions) => {
            const {fetcher} = fixedFetcher(await statusListToken(issuer, options));
            const result = await new VcSdk({statusListFetcher: fetcher}).verifyCredential(await issue(100));
            expect(reasons(result)).toEqual([VerificationFailureReason.STATUS_UNAVAILABLE]);
        });

        it("not a JWT", async () => {
            const result = await new VcSdk({statusListFetcher: fixedFetcher("<html>").fetcher})
                .verifyCredential(await issue(0));
            expect(reasons(result)).toEqual([VerificationFailureReason.STATUS_UNAVAILABLE]);
        });

        it("forbidden algorithm", async () => {
            const [header, payload] = (await statusListToken(issuer)).split(".");
            const decoded = JSON.parse(Buffer.from(header, "base64url").toString());
            const none = `${Buffer.from(JSON.stringify({...decoded, alg: "none"})).toString("base64url")}.${payload}.`;
            const result = await new VcSdk({statusListFetcher: fixedFetcher(none).fetcher}).verifyCredential(await issue(0));
            expect(reasons(result)).toEqual([VerificationFailureReason.STATUS_UNAVAILABLE]);
        });
    });

    describe("status list key", () => {
        it("found from the kid of the list, through the key resolver", async () => {
            // the list is signed by another key than the credential, identified by its did:jwk
            const statusIssuer = await webCryptoP256();
            const token = await statusListToken(statusIssuer, {
                header: {kid: await statusIssuer.getKeyId()},
                payload: {iss: await statusIssuer.getIdentifier()},
            });
            const result = await new VcSdk({statusListFetcher: fixedFetcher(token).fetcher}).verifyCredential(await issue(1));
            expect(reasons(result)).toEqual([VerificationFailureReason.REVOKED]);
        });
    });

    describe("x5c", () => {
        const ISSUER_URL = "https://issuer.example";
        let certificate: string;
        let x5cIssuer: Signer;

        beforeEach(async () => {
            const keys = await crypto.subtle.generateKey(
                {name: "ECDSA", namedCurve: "P-256"}, false, ["sign", "verify"],
            ) as CryptoKeyPair;
            certificate = await selfSignedCertificate(keys, "Issuer");
            x5cIssuer = withIdentifier(await createSigner(keys), ISSUER_URL);
        });

        async function issueX5c(idx: number) {
            return new SdJwtVcIssuer(x5cIssuer).issue<Claims>({
                vct: "https://example.com/aptitude",
                claims: {name: "John"},
                holder,
                status: {uri: STATUS_URI, idx},
                x5c: [certificate],
            });
        }

        it("list and credential signed with x5c: valid without a StaticKeyResolutionMethod", async () => {
            const credential = await issueX5c(0);
            expect(credential.getHeader().x5c).toEqual([certificate]);
            expect(credential.getHeader().kid).toBeUndefined();

            // like IN Groupe: x5c only, no kid nor iss
            const token = await statusListToken(x5cIssuer, {header: {x5c: [certificate]}});
            const sdk = new VcSdk({
                keyResolver: new DefaultKeyResolver([new X5cResolutionMethod()]),
                statusListFetcher: fixedFetcher(token).fetcher,
            });
            expect(await sdk.verifyCredential(credential)).toEqual({valid: true, errors: []});
            expect(reasons(await sdk.verifyCredential(await issueX5c(1)))).toEqual([VerificationFailureReason.REVOKED]);
        });

        it("the x5c chain validator anchors both the credential and the list", async () => {
            const token = await statusListToken(x5cIssuer, {header: {x5c: [certificate]}});
            const validate = vi.fn((chain: string[]) => chain[0] === certificate);
            const sdk = new VcSdk({x5cChainValidator: validate, statusListFetcher: fixedFetcher(token).fetcher});

            expect((await sdk.verifyCredential(await issueX5c(0))).valid).toBe(true);
            expect(validate).toHaveBeenCalledWith([certificate], expect.objectContaining({identifier: ISSUER_URL}));
        });

        it("a rejected chain: the credential key and the list key are not trusted", async () => {
            const token = await statusListToken(x5cIssuer, {header: {x5c: [certificate]}});
            const sdk = new VcSdk({x5cChainValidator: () => false, statusListFetcher: fixedFetcher(token).fetcher});
            expect(reasons(await sdk.verifyCredential(await issueX5c(0)))).toEqual([
                VerificationFailureReason.UNRESOLVABLE_KEY,
                VerificationFailureReason.STATUS_UNAVAILABLE,
            ]);
        });

        it("x5c credentials are not trusted by default", async () => {
            const token = await statusListToken(x5cIssuer, {header: {x5c: [certificate]}});
            const result = await new VcSdk({statusListFetcher: fixedFetcher(token).fetcher})
                .verifyCredential(await issueX5c(0));
            expect(reasons(result)).toContain(VerificationFailureReason.UNRESOLVABLE_KEY);
        });

        it("the list x5c takes precedence over the credential issuer key", async () => {
            // credential signed by a did:jwk, list signed with a certificate of another key
            const token = await statusListToken(x5cIssuer, {header: {x5c: [certificate]}});
            const result = await new VcSdk({statusListFetcher: fixedFetcher(token).fetcher}).verifyCredential(await issue(2));
            expect(reasons(result)).toEqual([VerificationFailureReason.SUSPENDED]);
        });

        it("the leaf certificate must match the signing key", async () => {
            const other = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, false, ["sign", "verify"]);
            const token = await statusListToken(x5cIssuer, {header: {x5c: [await selfSignedCertificate(other, "Other")]}});
            const result = await new VcSdk({statusListFetcher: fixedFetcher(token).fetcher}).verifyCredential(await issue(0));
            expect(reasons(result)).toEqual([VerificationFailureReason.STATUS_UNAVAILABLE]);
        });
    });

    describe("checkStatus", () => {
        it("false in the SDK options or for a call: no fetch", async () => {
            const {fetcher, fetch} = fixedFetcher(await statusListToken(issuer));
            const revoked = await issue(1);

            expect((await new VcSdk({statusListFetcher: fetcher, checkStatus: false}).verifyCredential(revoked)).valid)
                .toBe(true);
            const sdk = new VcSdk({statusListFetcher: fetcher});
            expect((await sdk.verifyCredential(revoked, {checkStatus: false})).valid).toBe(true);
            expect(fetch).not.toHaveBeenCalled();
            expect((await sdk.verifyCredential(revoked)).valid).toBe(false);
        });

        it("the fetcher can be overridden for a call", async () => {
            const sdkFetcher = fixedFetcher(await statusListToken(issuer));
            const callFetcher = fixedFetcher(await statusListToken(issuer, {statuses: [1]}));
            const result = await new VcSdk({statusListFetcher: sdkFetcher.fetcher})
                .verifyCredential(await issue(0), {statusListFetcher: callFetcher.fetcher});
            expect(reasons(result)).toEqual([VerificationFailureReason.REVOKED]);
            expect(sdkFetcher.fetch).not.toHaveBeenCalled();
        });
    });

    describe("presentations", () => {
        it("verifyPresentation checks the status", async () => {
            const {fetcher, fetch} = fixedFetcher(await statusListToken(issuer));
            const sdk = new VcSdk({statusListFetcher: fetcher});
            const present = async (idx: number) =>
                (await sdk.present(await issue(idx), {holder, nonce, audience})).serialize();

            expect((await sdk.verifyPresentation(await present(0), {nonce, audience})).valid).toBe(true);
            expect(reasons(await sdk.verifyPresentation(await present(1), {nonce, audience})))
                .toEqual([VerificationFailureReason.REVOKED]);
            expect(reasons(await sdk.verifyPresentation(await present(2), {nonce, audience: "https://other.example"})))
                .toEqual([VerificationFailureReason.INVALID_AUDIENCE, VerificationFailureReason.SUSPENDED]);
            fetch.mockClear();
            expect((await sdk.verifyPresentation(await present(1), {nonce, audience, checkStatus: false})).valid).toBe(true);
            expect(fetch).not.toHaveBeenCalled();
        });

        it("verifyVpToken checks the status", async () => {
            const {fetcher, fetch} = fixedFetcher(await statusListToken(issuer));
            const sdk = new VcSdk({statusListFetcher: fetcher});
            const query = {
                credentials: [{
                    id: "aptitude",
                    format: "dc+sd-jwt",
                    meta: {vct_values: ["https://example.com/aptitude"]},
                    claims: [{path: ["name"]}],
                }],
            };
            const vpToken = (await sdk.createVpToken(query, [await issue(1)], {holder, nonce, audience})).toVpToken();

            const result = await sdk.verifyVpToken(vpToken, {query, nonce, audience});
            expect(reasons(result)).toEqual([VerificationFailureReason.REVOKED]);
            fetch.mockClear();
            expect((await sdk.verifyVpToken(vpToken, {query, nonce, audience, checkStatus: false})).valid).toBe(true);
            expect(fetch).not.toHaveBeenCalled();
        });
    });
});

describe("HttpStatusListFetcher", () => {
    it("returns the token, requesting application/statuslist+jwt", async () => {
        const fetch = fakeFetch(" header.payload.signature\n", {
            headers: {"content-type": "application/statuslist+jwt; charset=utf-8"},
        });
        expect(await new HttpStatusListFetcher(fetch).fetch(STATUS_URI)).toBe("header.payload.signature");
        expect(new Headers(fetch.mock.calls[0][1]?.headers).get("accept")).toBe("application/statuslist+jwt");
    });

    it("times out", async () => {
        const fetch = vi.fn<FetchFunction>((_, init) => new Promise((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        }));
        await expect(new HttpStatusListFetcher(fetch, {timeoutMs: 10}).fetch(STATUS_URI))
            .rejects.toMatchObject({code: VcErrorCode.STATUS_UNAVAILABLE, message: expect.stringContaining("timeout")});
    });

    it("refuses non HTTP URIs", async () => {
        const fetch = fakeFetch("", {});
        await expect(new HttpStatusListFetcher(fetch).fetch("file:///etc/passwd"))
            .rejects.toMatchObject({code: VcErrorCode.STATUS_UNAVAILABLE});
        expect(fetch).not.toHaveBeenCalled();
    });

    it("uses the global fetch by default", async () => {
        const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
            new Response("a.b.c", {headers: {"content-type": "application/statuslist+jwt"}}),
        );
        expect(await new HttpStatusListFetcher().fetch(STATUS_URI)).toBe("a.b.c");
        expect(spy).toHaveBeenCalledOnce();
        spy.mockRestore();
    });
});

describe("StatusList", () => {
    // examples of the IETF Token Status List draft
    it("decodes the examples of the specification", async () => {
        const oneBit = await StatusList.decode({bits: 1, lst: "eNrbuRgAAhcBXQ"});
        expect(Array.from({length: 16}, (_, i) => oneBit.getStatus(i)).join("")).toBe("1001110111000101");
        const twoBits = await StatusList.decode({bits: 2, lst: "eNo76fITAAPfAgc"});
        expect(Array.from({length: 12}, (_, i) => twoBits.getStatus(i)).join("")).toBe("120301011233");
    });

    it.each([1, 2, 4, 8] as StatusListBits[])("round trips %i bits statuses", async (bits) => {
        const statuses = Array.from({length: 50}, (_, i) => i % (1 << bits));
        const list = await StatusList.decode(await StatusList.create(statuses, bits).encode());
        expect(list.getBits()).toBe(bits);
        expect(statuses.map((_, i) => list.getStatus(i))).toEqual(statuses);
    });

    it("rejects invalid lists", async () => {
        await expect(StatusList.decode({bits: 3, lst: "eNrbuRgAAhcBXQ"})).rejects.toMatchObject({code: VcErrorCode.MALFORMED});
        await expect(StatusList.decode({bits: 1, lst: "bm90IHpsaWI"})).rejects.toMatchObject({code: VcErrorCode.MALFORMED});
        expect(() => StatusList.create([4], 2)).toThrow();
    });

    it("parses the status reference leniently on the credential", async () => {
        const issuer = await webCryptoP256();
        const credential = await new SdJwtVcIssuer(issuer).issue({vct: "x", claims: {}, status: {uri: STATUS_URI, idx: 7}});
        const parsed = await SdJwtVcCredential.parse(credential.serialize());
        expect(parsed.getStatusReference()).toEqual({uri: STATUS_URI, idx: 7});
    });
});
