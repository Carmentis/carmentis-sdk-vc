import {
    CryptoEncoderFactory,
    JwkPrivateSignatureKey,
    JwkPublicSignatureKey,
    MLDSA65PrivateSignatureKey,
} from "@cmts-dev/carmentis-sdk-core";
import {compactVerify, importJWK} from "jose";
import {describe, expect, it} from "vitest";
import {
    CredentialFormat,
    createSignatureVerifier,
    createSigner,
    DefaultKeyResolver,
    Jws,
    JwtVcIssuer,
    SdJwtVcIssuer,
    VcErrorCode,
    VcSdk,
} from "../../src";
import {carmentisJwk, webCryptoP256} from "./helpers";

const payload = {hello: "world"};
const nonce = "nonce-jwk";
const audience = "https://verifier.example";
const sdk = new VcSdk();

describe("Carmentis JWK keys", () => {
    it("is used as a Carmentis key, not mistaken for a Signer", async () => {
        const key = await JwkPrivateSignatureKey.gen("ES256");
        const signer = await createSigner(key);
        expect(signer.getAlgorithm()).toBe("ES256");
        // the identity is the one the Carmentis encoder gives: a did:jwk
        const expected = await CryptoEncoderFactory.defaultStringSignatureEncoder().encodePublicKey(await key.getPublicKey());
        expect(await signer.getIdentifier()).toBe(expected);
        expect(expected).toMatch(/^did:jwk:/);
        expect(await signer.getKeyId()).toBe(`${expected}#0`);
    });

    it.each(["ES256", "ES384", "Ed25519", "RS256", "PS256"] as const)(
        "%s: produces JWS verifiable by jose", async (alg) => {
            const key = await JwkPrivateSignatureKey.gen(alg);
            const jws = await Jws.sign({}, payload, await createSigner(key));
            const publicJwk = (await key.getPublicKey()).getPublicJwk();
            await expect(compactVerify(jws, await importJWK(publicJwk, alg))).resolves.toBeDefined();
        },
    );

    it("accepts a JwkPublicSignatureKey as verification key, for signatures of any library", async () => {
        const webCrypto = await webCryptoP256();
        const decoded = Jws.decode(await Jws.sign({}, payload, webCrypto));
        const publicKey = await JwkPublicSignatureKey.fromJwk(await webCrypto.getPublicJwk());
        expect(await Jws.verify(decoded, await createSignatureVerifier(publicKey))).toBe(true);
    });

    it("accepts the EdDSA and Ed25519 algorithm names for Ed25519 keys", async () => {
        const verifier = await (await carmentisJwk("Ed25519")).getVerifier();
        expect(verifier.isSupportingAlgorithm("Ed25519")).toBe(true);
        expect(verifier.isSupportingAlgorithm("EdDSA")).toBe(true);
        expect(verifier.isSupportingAlgorithm("ES256")).toBe(false);
    });

    it("works with JWKs carrying extra members (kid, use, key_ops)", async () => {
        const generated = await JwkPrivateSignatureKey.gen("ES256K");
        const key = await JwkPrivateSignatureKey.fromJwk({
            ...generated.getPrivateJwk(), kid: "key-1", use: "sig", key_ops: ["sign"],
        });
        const signer = await createSigner(key);
        const decoded = Jws.decode(await Jws.sign({}, payload, signer));
        const resolved = await new DefaultKeyResolver().resolve(await signer.getIdentifier());
        expect(await Jws.verify(decoded, resolved)).toBe(true);
        expect(await signer.getPublicJwk()).not.toHaveProperty("kid");
    });

    it("verifies native Carmentis ML-DSA-65 signatures with a JOSE ML-DSA-65 key", async () => {
        const native = await createSigner(await MLDSA65PrivateSignatureKey.gen());
        const decoded = Jws.decode(await Jws.sign({}, payload, native));
        const jose = await JwkPublicSignatureKey.fromJwk(await native.getPublicJwk());
        expect(await jose.verify(new TextEncoder().encode(decoded.signingInput), decoded.signature)).toBe(true);
    });
});

describe("Workflow with Carmentis JWK keys", () => {
    it.each([
        ["ES256 issuer / Ed25519 holder", "ES256", "Ed25519"],
        ["ML-DSA-65 issuer / ES256K holder", "ML-DSA-65", "ES256K"],
        ["RS256 issuer / ML-DSA-44 holder", "RS256", "ML-DSA-44"],
    ] as const)("SD-JWT VC, %s", async (_, issuerAlg, holderAlg) => {
        const issuerKey = await JwkPrivateSignatureKey.gen(issuerAlg);
        const holderKey = await JwkPrivateSignatureKey.gen(holderAlg);
        // the issuer only knows the holder public key, as after an OID4VCI proof
        const credential = await new SdJwtVcIssuer(await createSigner(issuerKey)).issue({
            vct: "https://example.com/person",
            claims: {firstName: "John", lastName: "Doe"},
            holder: await holderKey.getPublicKey(),
        });
        expect(credential.getSubject()).toMatch(/^did:jwk:/);

        // the holder hands its raw Carmentis key over
        const presentation = await sdk.present(credential, {holder: holderKey, nonce, audience, disclose: [["lastName"]]});
        expect(presentation.getCredentials()[0].getClaims()).toEqual({lastName: "Doe"});
        expect(await sdk.verifyPresentation(presentation.serialize(), {nonce, audience})).toEqual({valid: true, errors: []});
    });

    it.each([CredentialFormat.JWT_VC_JSON, CredentialFormat.VC_JWT])("W3C %s", async (format) => {
        const issuerKey = await JwkPrivateSignatureKey.gen("ES256K");
        const holderKey = await JwkPrivateSignatureKey.gen("Ed448");
        const credential = await new JwtVcIssuer(await createSigner(issuerKey), {format}).issue({
            claims: {degree: "BSc"},
            holder: await holderKey.getPublicKey(),
        });
        const presentation = await sdk.present(credential, {holder: holderKey, nonce, audience});
        expect(await sdk.verifyPresentation(presentation.serialize(), {nonce, audience})).toEqual({valid: true, errors: []});
    });

    it("answers and verifies a DCQL query", async () => {
        const holderKey = await JwkPrivateSignatureKey.gen("ES256");
        const credential = await new SdJwtVcIssuer(await carmentisJwk("Ed25519")).issue({
            vct: "https://example.com/identity", claims: {isOver18: true, name: "John"},
            holder: await holderKey.getPublicKey(),
        });
        const query = {
            credentials: [{
                id: "id", format: "dc+sd-jwt",
                meta: {vct_values: ["https://example.com/identity"]},
                claims: [{path: ["isOver18"], values: [true]}],
            }],
        };
        const vpToken = (await sdk.createVpToken(query, [credential], {holder: holderKey, nonce, audience})).toVpToken();
        const result = await sdk.verifyVpToken(vpToken, {query, nonce, audience});
        expect(result.valid).toBe(true);
        expect(result.claims.id).toEqual([{isOver18: true}]);
    });

    it("refuses another JWK key as holder", async () => {
        const holderKey = await JwkPrivateSignatureKey.gen("ES256");
        const otherKey = await JwkPrivateSignatureKey.gen("ES256");
        const credential = await new SdJwtVcIssuer(await carmentisJwk("ES256")).issue({
            vct: "x", claims: {a: 1}, holder: await holderKey.getPublicKey(),
        });
        await expect(sdk.present(credential, {holder: otherKey, nonce, audience}))
            .rejects.toMatchObject({code: VcErrorCode.HOLDER_KEY_MISMATCH});
    });
});
