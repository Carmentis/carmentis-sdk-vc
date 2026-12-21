import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import {afterEach, describe, expect, it, vi} from "vitest";
import {
    certificateChainMatchesKey,
    DefaultKeyResolver,
    encodeDidJwk,
    type FetchFunction,
    Jws,
    JwtVcIssuerMetadataResolutionMethod,
    jwtVcIssuerMetadataUrl,
    pemChainToX5c,
    SdJwtVcIssuer,
    type Signer,
    StatusList,
    StatusListTokenIssuer,
    StatusListTokenVerifier,
    supportedJoseAlgorithms,
    TokenStatus,
    VcErrorCode,
    VcSdk,
    X509Certificate,
    X5cResolutionMethod,
    x5cToPem,
} from "../../src";
import {
    carmentisEd25519,
    carmentisJwk,
    carmentisMlDsa65,
    carmentisSecp256k1,
    DAY,
    JWK_ALGORITHMS,
    reasons,
    webCryptoEd25519,
    webCryptoP256,
} from "./helpers";

x509.cryptoProvider.set(crypto);

const ISSUER = "https://issuer.example/oid4vci/tenant";
const STATUS_URI = `${ISSUER}/status/1`;

/** Every kind of signing key, as listed in the helpers. */
const ISSUER_KEYS: [string, () => Promise<Signer>][] = [
    ["Carmentis secp256k1", carmentisSecp256k1],
    ["Carmentis Ed25519", carmentisEd25519],
    ["Carmentis ML-DSA-65", carmentisMlDsa65],
    ...JWK_ALGORITHMS.map((alg): [string, () => Promise<Signer>] => [`JWK ${alg}`, () => carmentisJwk(alg)]),
    ["JWK SLH-DSA-SHA2-128f", () => carmentisJwk("SLH-DSA-SHA2-128f" as never)],
    ["WebCrypto P-256", webCryptoP256],
];

async function selfSigned(signer: Signer): Promise<X509Certificate> {
    return X509Certificate.createSelfSigned({
        signer,
        subject: {commonName: "Issuer", organization: "Example", country: "FR"},
        subjectAltNames: {dns: ["issuer.example"], uri: [ISSUER]},
        notBefore: new Date(Date.now() - DAY),
        notAfter: new Date(Date.now() + 365 * DAY),
    });
}

describe("supportedJoseAlgorithms", () => {
    it("lists the classical and post-quantum algorithms", () => {
        const algorithms = supportedJoseAlgorithms();
        for (const alg of ["ES256", "ES256K", "EdDSA", "Ed25519", "Ed448", "RS256", "PS512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-256f"]) {
            expect(algorithms).toContain(alg);
        }
        expect(algorithms).not.toContain("none");
        expect(algorithms.some((alg) => alg.startsWith("HS"))).toBe(false);
    });
});

describe("X509Certificate", () => {
    it.each(ISSUER_KEYS)("self-signs and parses a certificate for a %s key", async (_name, signerOf) => {
        const signer = await signerOf();
        const certificate = await selfSigned(signer);

        expect(certificate.getSubject()).toBe("C=FR, O=Example, CN=Issuer");
        expect(certificate.isSelfIssued()).toBe(true);
        expect(certificate.getSubjectAltNames()).toEqual({dns: ["issuer.example"], uri: [ISSUER]});
        expect(certificate.isValidAt()).toBe(true);
        expect(await certificate.certifies(await signer.getPublicJwk())).toBe(true);
        expect(await certificate.verifySignature()).toBe(true);
        expect(await certificate.getSha256Fingerprint()).toMatch(/^[0-9A-F]{64}$/);

        // DER, x5c and PEM round trips
        expect(X509Certificate.parse(certificate.toX5c()).toX5c()).toBe(certificate.toX5c());
        expect(X509Certificate.parse(certificate.toPem()).toX5c()).toBe(certificate.toX5c());
        expect(await certificateChainMatchesKey(certificate.toPem(), await signer.getPublicJwk())).toBe(true);
    });

    it("produces certificates other X.509 stacks accept (P-256, Ed25519)", async () => {
        for (const signer of [await webCryptoP256(), await carmentisEd25519()]) {
            const certificate = await selfSigned(signer);
            const parsed = new x509.X509Certificate(certificate.toPem());
            expect(await parsed.verify({signatureOnly: true})).toBe(true);
            expect(parsed.subject).toContain("CN=Issuer");
        }
    });

    it("reads certificates produced by other stacks", async () => {
        const keys = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-384"}, true, ["sign", "verify"]);
        const cert = await x509.X509CertificateGenerator.createSelfSigned({
            serialNumber: "0a1b",
            name: "CN=Other",
            notBefore: new Date(Date.now() - DAY),
            notAfter: new Date(Date.now() + DAY),
            signingAlgorithm: {name: "ECDSA", hash: "SHA-384"},
            keys,
        });
        const certificate = X509Certificate.parse(cert.toString("pem"));
        expect(certificate.getSubject()).toBe("CN=Other");
        expect(certificate.getSerialNumber()).toBe("0a1b");
        expect(certificate.getPublicJwk()).toMatchObject({kty: "EC", crv: "P-384"});
        expect(await certificate.verifySignature()).toBe(true);
    });

    it("does not certify another key", async () => {
        const certificate = await selfSigned(await carmentisSecp256k1());
        const other = await carmentisSecp256k1();
        expect(await certificate.certifies(await other.getPublicJwk())).toBe(false);
        expect(await certificateChainMatchesKey([certificate.toX5c()], await other.getPublicJwk())).toBe(false);
        expect(await certificate.verifySignature(await other.getPublicJwk())).toBe(false);
    });

    it("checks the signatures along a chain", async () => {
        const leaf = await selfSigned(await webCryptoP256());
        const unrelated = await selfSigned(await webCryptoP256());
        expect(await certificateChainMatchesKey([leaf.toX5c(), unrelated.toX5c()], leaf.getPublicJwk())).toBe(false);
    });

    it("splits PEM bundles", async () => {
        const a = await selfSigned(await webCryptoP256());
        const b = await selfSigned(await carmentisEd25519());
        const pem = x5cToPem([a.toX5c(), b.toX5c()]);
        expect(pemChainToX5c(`some text\n${pem}`)).toEqual([a.toX5c(), b.toX5c()]);
        expect(() => pemChainToX5c("nothing")).toThrow(expect.objectContaining({code: VcErrorCode.MALFORMED}));
        expect(() => X509Certificate.parse("AAAA")).toThrow(expect.objectContaining({code: VcErrorCode.MALFORMED}));
    });

    it("refuses invalid validity periods and subjects", async () => {
        const signer = await webCryptoP256();
        await expect(X509Certificate.createSelfSigned({
            signer, subject: {commonName: "x"}, notBefore: new Date(), notAfter: new Date(Date.now() - DAY),
        })).rejects.toMatchObject({code: VcErrorCode.INVALID_ARGUMENT});
        await expect(X509Certificate.createSelfSigned({
            signer, subject: {commonName: "x", country: "France"},
        })).rejects.toMatchObject({code: VcErrorCode.INVALID_ARGUMENT});
    });
});

describe("SD-JWT VC with an HTTPS issuer", () => {
    it.each(ISSUER_KEYS)("issues with x5c and verifies through X5cResolutionMethod (%s)", async (_name, signerOf) => {
        const signer = await signerOf();
        const certificate = await selfSigned(signer);
        const holderJwk = await (await carmentisMlDsa65()).getPublicJwk();

        const credential = await new SdJwtVcIssuer(signer).issue({
            vct: "https://issuer.example/vct/identity",
            claims: {given_name: "Ada"},
            issuer: ISSUER,
            x5c: [certificate.toX5c()],
            holder: {jwk: holderJwk},
            subject: encodeDidJwk(holderJwk),
            validUntil: new Date(Date.now() + DAY),
        });

        expect(credential.getIssuer()).toBe(ISSUER);
        const {header, payload} = Jws.decode(credential.serialize().split("~")[0]);
        expect(header.kid).toBeUndefined();
        expect(header.x5c).toEqual([certificate.toX5c()]);
        expect(payload.sub).toBe(encodeDidJwk(holderJwk));
        expect(payload.cnf).toEqual({jwk: holderJwk});

        const sdk = new VcSdk({
            keyResolver: new DefaultKeyResolver([new X5cResolutionMethod(() => true)]),
            checkStatus: false,
        });
        const result = await sdk.verifyCredential(credential);
        expect(reasons(result)).toEqual([]);
    });

    it("keeps the did:jwk issuer and kid by default", async () => {
        const signer = await webCryptoEd25519();
        const credential = await new SdJwtVcIssuer(signer).issue({vct: "x", claims: {a: 1}});
        expect(credential.getIssuer()).toBe(await signer.getIdentifier());
        expect(Jws.decode(credential.serialize().split("~")[0]).header.kid).toBe(await signer.getKeyId());
    });

    it("refuses an empty issuer", async () => {
        await expect(new SdJwtVcIssuer(await webCryptoP256()).issue({vct: "x", claims: {}, issuer: ""}))
            .rejects.toMatchObject({code: VcErrorCode.INVALID_ARGUMENT});
    });
});

describe("JwtVcIssuerMetadataResolutionMethod", () => {
    afterEach(() => vi.restoreAllMocks());

    async function setup(publish: (jwk: Record<string, unknown>) => unknown) {
        const signer = await carmentisJwk("ES256K");
        const jwk = {...await signer.getPublicJwk(), kid: "key-1"};
        const fetch = vi.fn<FetchFunction>(async (url) => {
            if (url === jwtVcIssuerMetadataUrl(ISSUER)) return Response.json(publish(jwk));
            if (url === "https://issuer.example/jwks.json") return Response.json({keys: [jwk]});
            return new Response("not found", {status: 404});
        });
        const credential = await new SdJwtVcIssuer(signer).issue({vct: "x", claims: {a: 1}, issuer: ISSUER, kid: "key-1"});
        const sdk = new VcSdk({
            keyResolver: new DefaultKeyResolver([new JwtVcIssuerMetadataResolutionMethod(fetch)]),
            checkStatus: false,
        });
        return {credential, sdk, fetch};
    }

    it("builds the well-known URL", () => {
        expect(jwtVcIssuerMetadataUrl("https://h.example/a/b/")).toBe("https://h.example/.well-known/jwt-vc-issuer/a/b");
        expect(jwtVcIssuerMetadataUrl("https://h.example")).toBe("https://h.example/.well-known/jwt-vc-issuer");
    });

    it("resolves inline jwks", async () => {
        const {credential, sdk} = await setup((jwk) => ({issuer: ISSUER, jwks: {keys: [jwk]}}));
        expect(reasons(await sdk.verifyCredential(credential))).toEqual([]);
    });

    it("resolves jwks_uri", async () => {
        const {credential, sdk, fetch} = await setup(() => ({issuer: ISSUER, jwks_uri: "https://issuer.example/jwks.json"}));
        expect(reasons(await sdk.verifyCredential(credential))).toEqual([]);
        expect(fetch).toHaveBeenCalledTimes(2);
    });

    it("refuses metadata of another issuer", async () => {
        const {credential, sdk} = await setup((jwk) => ({issuer: "https://evil.example", jwks: {keys: [jwk]}}));
        expect((await sdk.verifyCredential(credential)).valid).toBe(false);
    });

    it("refuses http issuers unless allowed", () => {
        expect(new JwtVcIssuerMetadataResolutionMethod().isSupporting("http://localhost:3000/x")).toBe(false);
        expect(new JwtVcIssuerMetadataResolutionMethod({allowHttp: true}).isSupporting("http://localhost:3000/x")).toBe(true);
        expect(new JwtVcIssuerMetadataResolutionMethod().isSupporting(ISSUER, {header: {alg: "ES256", x5c: ["AAAA"]}})).toBe(false);
    });
});

describe("Status list issuance", () => {
    it("sets, persists and restores statuses", async () => {
        const list = StatusList.empty(1000, 2);
        expect(list.getSize()).toBe(1000);
        list.setStatus(3, TokenStatus.INVALID);
        list.setStatus(4, TokenStatus.SUSPENDED);
        list.setStatus(4, TokenStatus.VALID);
        list.setStatus(999, TokenStatus.SUSPENDED);

        const restored = StatusList.fromBytes(list.toBytes(), 2);
        expect([0, 3, 4, 999].map((i) => restored.getStatus(i))).toEqual([0, 1, 0, 2]);

        const decoded = await StatusList.decode(await restored.encode());
        expect(decoded.getStatus(3)).toBe(TokenStatus.INVALID);
        expect(decoded.getStatus(999)).toBe(TokenStatus.SUSPENDED);

        expect(() => list.setStatus(1000, 1)).toThrow(expect.objectContaining({code: VcErrorCode.INVALID_ARGUMENT}));
        expect(() => list.setStatus(0, 4)).toThrow(expect.objectContaining({code: VcErrorCode.INVALID_ARGUMENT}));
        expect(() => StatusList.empty(0)).toThrow(expect.objectContaining({code: VcErrorCode.INVALID_ARGUMENT}));
    });

    it("issues tokens verified by StatusListTokenVerifier, with x5c", async () => {
        const signer = await carmentisMlDsa65();
        const certificate = await selfSigned(signer);
        const list = StatusList.empty(16, 2);
        list.setStatus(7, TokenStatus.SUSPENDED);
        const token = await new StatusListTokenIssuer(signer).issue({
            list,
            uri: STATUS_URI,
            issuer: ISSUER,
            x5c: [certificate.toX5c()],
            expiresAt: new Date(Date.now() + DAY),
            ttlSeconds: 300,
        });
        const {header, payload} = Jws.decode(token);
        expect(header).toMatchObject({typ: "statuslist+jwt", alg: "ML-DSA-65", x5c: [certificate.toX5c()]});
        expect(header.kid).toBeUndefined();
        expect(payload).toMatchObject({sub: STATUS_URI, iss: ISSUER, ttl: 300});

        const verified = await new StatusListTokenVerifier(new X5cResolutionMethod(() => true)).verify(token, {
            uri: STATUS_URI,
            issuer: ISSUER,
            keyResolver: new DefaultKeyResolver(),
            now: new Date(),
            clockToleranceSeconds: 0,
        });
        expect(verified.getStatus(7)).toBe(TokenStatus.SUSPENDED);
        expect(verified.getStatus(6)).toBe(TokenStatus.VALID);
    });

    it("end to end: a revoked credential issued by an HTTPS issuer", async () => {
        const signer = await carmentisSecp256k1();
        const certificate = await selfSigned(signer);
        const list = StatusList.empty(64, 2);
        const credential = await new SdJwtVcIssuer(signer).issue({
            vct: "x", claims: {a: 1}, issuer: ISSUER, x5c: [certificate.toX5c()], status: {uri: STATUS_URI, idx: 12},
        });
        list.setStatus(12, TokenStatus.INVALID);
        const token = await new StatusListTokenIssuer(signer).issue({list, uri: STATUS_URI, x5c: [certificate.toX5c()]});
        const sdk = new VcSdk({
            keyResolver: new DefaultKeyResolver([new X5cResolutionMethod(() => true)]),
            x5cChainValidator: () => true,
            statusListFetcher: {fetch: async () => token},
        });
        expect(reasons(await sdk.verifyCredential(credential))).toEqual(["revoked"]);
    });

    it("validates its options", async () => {
        const issuer = new StatusListTokenIssuer(await webCryptoP256());
        const list = StatusList.empty(8);
        await expect(issuer.issue({list, uri: ""})).rejects.toMatchObject({code: VcErrorCode.INVALID_ARGUMENT});
        await expect(issuer.issue({list, uri: STATUS_URI, ttlSeconds: 0})).rejects.toMatchObject({code: VcErrorCode.INVALID_ARGUMENT});
        await expect(issuer.issue({list, uri: STATUS_URI, expiresAt: new Date(0)}))
            .rejects.toMatchObject({code: VcErrorCode.INVALID_ARGUMENT});
    });
});
