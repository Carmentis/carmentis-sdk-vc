import {describe, expect, it} from "vitest";
import {
    CredentialFormat,
    Jws,
    JwtVcCredential,
    JwtVcIssuer,
    type JwtVcFormat,
    JwtVcPresentation,
    type Signer,
    VcErrorCode,
    VcSdk,
    VerificationFailureReason,
} from "../../src";
import {carmentisMlDsa65, carmentisSecp256k1, DAY, impersonate, reasons, webCryptoEd25519, webCryptoP256} from "./helpers";

type Degree = { degree: { type: string; name: string } };

const claims: Degree = {degree: {type: "BachelorDegree", name: "Bachelor of Science"}};
const nonce = "nonce-456";
const audience = "https://verifier.example";
const sdk = new VcSdk();

const FORMATS: JwtVcFormat[] = [CredentialFormat.JWT_VC_JSON, CredentialFormat.VC_JWT];

async function issue(format: JwtVcFormat, issuer: Signer, holder: Signer, validUntil = new Date(Date.now() + DAY)) {
    return new JwtVcIssuer(issuer, {format}).issue<Degree>({
        type: "UniversityDegreeCredential",
        claims,
        holder,
        validUntil,
    });
}

describe.each(FORMATS)("W3C JWT credentials (%s)", (format) => {
    it.each([
        ["Carmentis secp256k1 issuer / WebCrypto P-256 holder", carmentisSecp256k1, webCryptoP256],
        ["WebCrypto Ed25519 issuer / Carmentis ML-DSA-65 holder", webCryptoEd25519, carmentisMlDsa65],
    ])("%s: issue, present and verify", async (_, makeIssuer, makeHolder) => {
        const issuer = await makeIssuer();
        const holder = await makeHolder();
        const credential = await issue(format, issuer, holder);

        expect(credential.getFormat()).toBe(format);
        expect(credential.getIssuer()).toBe(await issuer.getIdentifier());
        expect(credential.getSubject()).toBe(await holder.getIdentifier());
        expect(credential.getTypes()).toEqual(["VerifiableCredential", "UniversityDegreeCredential"]);
        expect(credential.getClaims()).toEqual(claims);
        expect((await sdk.verifyCredential(credential.serialize())).valid).toBe(true);

        const presentation = await sdk.present(credential, {holder, nonce, audience});
        expect(presentation.getFormat()).toBe(format);
        expect(presentation.getHolder()).toBe(await holder.getIdentifier());
        expect(presentation.getCredentials()[0].getClaims()).toEqual(claims);

        const parsed = await sdk.parsePresentation(presentation.serialize());
        expect(parsed).toBeInstanceOf(JwtVcPresentation);
        expect(await sdk.verifyPresentation(parsed, {nonce, audience})).toEqual({valid: true, errors: []});
    });

    it("rejects a presentation answering another nonce or audience", async () => {
        const holder = await webCryptoP256();
        const credential = await issue(format, await carmentisSecp256k1(), holder);
        const presentation = await sdk.present(credential, {holder, nonce, audience});
        expect(reasons(await sdk.verifyPresentation(presentation, {nonce: "replayed", audience})))
            .toEqual([VerificationFailureReason.INVALID_NONCE]);
        expect(reasons(await sdk.verifyPresentation(presentation, {nonce, audience: "https://evil.example"})))
            .toEqual([VerificationFailureReason.INVALID_AUDIENCE]);
    });

    it("prevents presenting a credential of another holder", async () => {
        const victim = await webCryptoP256();
        const attacker = await webCryptoP256();
        const credential = await issue(format, await carmentisSecp256k1(), victim);

        await expect(sdk.present(credential, {holder: attacker, nonce, audience}))
            .rejects.toMatchObject({code: VcErrorCode.HOLDER_KEY_MISMATCH});

        const forged = await sdk.present(credential, {holder: impersonate(victim, attacker), nonce, audience});
        expect(reasons(await sdk.verifyPresentation(forged, {nonce, audience})))
            .toContain(VerificationFailureReason.INVALID_SIGNATURE);
    });

    it("rejects expired credentials, in a presentation too", async () => {
        const holder = await webCryptoP256();
        const credential = await issue(format, await carmentisSecp256k1(), holder, new Date(Date.now() - DAY));
        expect(reasons(await sdk.verifyCredential(credential))).toEqual([VerificationFailureReason.EXPIRED]);
        const presentation = await sdk.present(credential, {holder, nonce, audience});
        expect(reasons(await sdk.verifyPresentation(presentation, {nonce, audience})))
            .toEqual([VerificationFailureReason.EXPIRED]);
    });

    it("rejects presentations that are too old when a maximum age is set", async () => {
        const holder = await webCryptoP256();
        const credential = await issue(format, await carmentisSecp256k1(), holder);
        const presentation = await sdk.present(credential, {
            holder, nonce, audience, issuedAt: new Date(Date.now() - 10 * 60 * 1000),
        });
        expect((await sdk.verifyPresentation(presentation, {nonce, audience})).valid).toBe(true);
        expect(reasons(await sdk.verifyPresentation(presentation, {nonce, audience, maxAgeSeconds: 300})))
            .toEqual([VerificationFailureReason.EXPIRED]);
    });
});

describe("W3C JWT credentials encoding", () => {
    it("encodes jwt_vc_json as a VCDM 1.1 JWT with a vc claim", async () => {
        const issuer = await carmentisSecp256k1();
        const holder = await webCryptoP256();
        const credential = await issue(CredentialFormat.JWT_VC_JSON, issuer, holder);
        const {header, payload} = Jws.decode(credential.serialize());
        expect(header).toMatchObject({typ: "JWT", alg: "ES256K"});
        expect(payload).toMatchObject({iss: await issuer.getIdentifier(), sub: await holder.getIdentifier()});
        expect(typeof payload.nbf).toBe("number");
        expect((payload.vc as Record<string, unknown>)["@context"]).toEqual(["https://www.w3.org/2018/credentials/v1"]);
    });

    it("encodes vc+jwt as a VCDM 2.0 VC-JOSE credential, presented in an enveloped credential", async () => {
        const holder = await webCryptoP256();
        const credential = await issue(CredentialFormat.VC_JWT, await carmentisSecp256k1(), holder);
        const {header, payload} = Jws.decode(credential.serialize());
        expect(header).toMatchObject({typ: "vc+jwt"});
        expect(payload["@context"]).toEqual(["https://www.w3.org/ns/credentials/v2"]);
        expect(typeof payload.validFrom).toBe("string");

        const presentation = await sdk.present(credential, {holder, nonce, audience});
        const vp = Jws.decode(presentation.serialize());
        expect(vp.header.typ).toBe("vp+jwt");
        expect(vp.payload.verifiableCredential).toEqual([expect.objectContaining({
            type: "EnvelopedVerifiableCredential",
            id: `data:application/vc+jwt,${credential.serialize()}`,
        })]);
    });

    it("detects the format of a raw credential", async () => {
        const issuer = await carmentisSecp256k1();
        const holder = await webCryptoP256();
        for (const format of FORMATS) {
            const credential = await issue(format, issuer, holder);
            const parsed = await sdk.parseCredential(credential.serialize());
            expect(parsed).toBeInstanceOf(JwtVcCredential);
            expect(parsed.getFormat()).toBe(format);
        }
    });
});
