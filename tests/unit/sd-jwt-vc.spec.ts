import {describe, expect, it} from "vitest";
import {
    AllowListTrustPolicy,
    Jws,
    SdJwtVcCredential,
    SdJwtVcIssuer,
    type SdJwtVcIssueOptions,
    SdJwtVcPresentation,
    type Signer,
    VcErrorCode,
    VcSdk,
    VerificationFailureReason,
} from "../../src";
import {
    carmentisEd25519,
    carmentisMlDsa65,
    carmentisSecp256k1,
    DAY,
    impersonate,
    reasons,
    webCryptoEd25519,
    webCryptoP256,
} from "./helpers";

type Person = { firstName: string; lastName: string; email: string; address: { city: string; zip: string } };

const claims: Person = {
    firstName: "John",
    lastName: "Doe",
    email: "john.doe@example.com",
    address: {city: "Paris", zip: "75001"},
};
const nonce = "nonce-123";
const audience = "https://verifier.example";
const sdk = new VcSdk();

async function issue(issuer: Signer, holder: Signer, overrides: Partial<SdJwtVcIssueOptions<Person>> = {}) {
    return new SdJwtVcIssuer(issuer).issue<Person>({
        vct: "https://example.com/person",
        claims,
        holder,
        validUntil: new Date(Date.now() + 365 * DAY),
        ...overrides,
    });
}

const COMBINATIONS: [string, () => Promise<Signer>, () => Promise<Signer>][] = [
    ["Carmentis secp256k1 issuer / WebCrypto Ed25519 holder", carmentisSecp256k1, webCryptoEd25519],
    ["WebCrypto P-256 issuer / Carmentis secp256k1 holder", webCryptoP256, carmentisSecp256k1],
    ["Carmentis ML-DSA-65 issuer / Carmentis Ed25519 holder", carmentisMlDsa65, carmentisEd25519],
];

describe("SD-JWT VC", () => {
    it.each(COMBINATIONS)("%s: issue, present and verify", async (_, makeIssuer, makeHolder) => {
        const issuer = await makeIssuer();
        const holder = await makeHolder();
        const credential = await issue(issuer, holder);

        expect(credential.getFormat()).toBe("dc+sd-jwt");
        expect(credential.getIssuer()).toBe(await issuer.getIdentifier());
        expect(credential.getSubject()).toBe(await holder.getIdentifier());
        expect(credential.getClaims()).toEqual(claims);
        expect(credential.getHolderBinding()).toEqual({jwk: await holder.getPublicJwk()});
        expect((await sdk.verifyCredential(credential)).valid).toBe(true);

        const presentation = await sdk.present(credential, {
            holder, nonce, audience, disclose: [["lastName"], ["address", "city"]],
        });
        const presented = presentation.getCredentials()[0];
        expect(presented.getClaims()).toEqual({lastName: "Doe", address: {city: "Paris"}});
        expect(presentation.getNonce()).toBe(nonce);
        expect(presentation.getAudience()).toEqual([audience]);

        const result = await sdk.verifyPresentation(presentation.serialize(), {nonce, audience});
        expect(result).toEqual({valid: true, errors: []});
    });

    it("writes NumericDate timestamps in seconds", async () => {
        const validUntil = new Date(Date.now() + DAY);
        const credential = await issue(await carmentisSecp256k1(), await webCryptoEd25519(), {validUntil});
        const payload = credential.getPayload();
        expect(payload.iat).toBe(Math.floor(credential.getIssuedAt()!.getTime() / 1000));
        expect(Math.abs(payload.iat! - Date.now() / 1000)).toBeLessThan(5);
        expect(payload.exp).toBe(Math.floor(validUntil.getTime() / 1000));
        expect(Jws.decode(credential.serialize().split("~")[0]).header.typ).toBe("dc+sd-jwt");
    });

    it("blinds every claim by default, nested ones included, and discloses them all when nothing is selected", async () => {
        const holder = await webCryptoEd25519();
        const credential = await issue(await carmentisSecp256k1(), holder);
        const signedPayload = Jws.decode(credential.serialize().split("~")[0]).payload;
        expect(signedPayload).not.toHaveProperty("email");
        expect(signedPayload).not.toHaveProperty("address");
        expect(credential.getDisclosureCount()).toBe(6);

        const presentation = await sdk.present(credential, {holder, nonce, audience});
        expect(presentation.getCredentials()[0].getClaims()).toEqual(claims);
    });

    it("rejects a presentation answering another nonce or audience", async () => {
        const holder = await webCryptoEd25519();
        const credential = await issue(await carmentisSecp256k1(), holder);
        const presentation = await sdk.present(credential, {holder, nonce, audience});

        const wrongNonce = await sdk.verifyPresentation(presentation, {nonce: "other", audience});
        expect(reasons(wrongNonce)).toEqual([VerificationFailureReason.INVALID_NONCE]);
        const wrongAudience = await sdk.verifyPresentation(presentation, {nonce, audience: "https://evil.example"});
        expect(reasons(wrongAudience)).toEqual([VerificationFailureReason.INVALID_AUDIENCE]);
    });

    it("prevents presenting a credential bound to another holder", async () => {
        const victim = await webCryptoEd25519();
        const attacker = await webCryptoEd25519();
        const credential = await issue(await carmentisSecp256k1(), victim);

        await expect(sdk.present(credential, {holder: attacker, nonce, audience}))
            .rejects.toMatchObject({code: VcErrorCode.HOLDER_KEY_MISMATCH});

        // an attacker bypassing the check: the key binding JWT is signed with its key
        const forged = await sdk.present(credential, {holder: impersonate(victim, attacker), nonce, audience});
        const result = await sdk.verifyPresentation(forged, {nonce, audience});
        expect(result.valid).toBe(false);
        expect(reasons(result)).toContain(VerificationFailureReason.INVALID_HOLDER_BINDING);
    });

    it("rejects a presentation without key binding", async () => {
        const holder = await webCryptoEd25519();
        const credential = await issue(await carmentisSecp256k1(), holder);
        const result = await sdk.verifyPresentation(await SdJwtVcPresentation.parse(credential.serialize()), {nonce, audience});
        expect(reasons(result)).toContain(VerificationFailureReason.INVALID_HOLDER_BINDING);
    });

    it("refuses to present a credential not bound to a holder key", async () => {
        const credential = await new SdJwtVcIssuer(await carmentisSecp256k1()).issue({vct: "x", claims: {a: 1}});
        await expect(sdk.present(credential, {holder: await webCryptoEd25519(), nonce, audience}))
            .rejects.toMatchObject({code: VcErrorCode.HOLDER_KEY_MISMATCH});
    });

    it("rejects expired and not yet valid credentials", async () => {
        const issuer = await carmentisSecp256k1();
        const holder = await webCryptoEd25519();
        const expired = await issue(issuer, holder, {issuedAt: new Date(Date.now() - 3 * DAY), validUntil: new Date(Date.now() - DAY)});
        expect(reasons(await sdk.verifyCredential(expired))).toContain(VerificationFailureReason.EXPIRED);

        const future = await issue(issuer, holder, {validFrom: new Date(Date.now() + DAY)});
        expect(reasons(await sdk.verifyCredential(future))).toContain(VerificationFailureReason.NOT_YET_VALID);
        // checked at a date of its validity period, it is valid
        expect((await sdk.verifyCredential(future, {now: new Date(Date.now() + 2 * DAY)})).valid).toBe(true);
    });

    it("rejects tampered credentials", async () => {
        const credential = await issue(await carmentisSecp256k1(), await webCryptoEd25519());
        const [jwt, ...disclosures] = credential.serialize().split("~");
        const [header, , signature] = jwt.split(".");
        const forgedPayload = Buffer.from(JSON.stringify({
            ...Jws.decode(jwt).payload, vct: "https://example.com/admin",
        })).toString("base64url");
        const forged = [`${header}.${forgedPayload}.${signature}`, ...disclosures].join("~");
        expect(reasons(await sdk.verifyCredential(forged))).toContain(VerificationFailureReason.INVALID_SIGNATURE);
    });

    it("checks the issuer against the trust policy", async () => {
        const issuer = await carmentisSecp256k1();
        const credential = await issue(issuer, await webCryptoEd25519());
        const trusted = new AllowListTrustPolicy([await issuer.getIdentifier()]);
        expect((await sdk.verifyCredential(credential, {trust: trusted})).valid).toBe(true);
        const untrusted = new AllowListTrustPolicy(["did:example:other"]);
        expect(reasons(await sdk.verifyCredential(credential, {trust: untrusted})))
            .toEqual([VerificationFailureReason.UNTRUSTED_ISSUER]);
    });

    it("parses a credential and exposes its metadata", async () => {
        const credential = await issue(await webCryptoP256(), await carmentisSecp256k1());
        const parsed = await sdk.parseCredential(credential.serialize());
        expect(parsed).toBeInstanceOf(SdJwtVcCredential);
        expect(parsed.getTypes()).toEqual(["https://example.com/person"]);
        expect(parsed.isSelectivelyDisclosable()).toBe(true);
    });
});
