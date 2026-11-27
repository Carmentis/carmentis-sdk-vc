import {Secp256k1PrivateSignatureKey} from "@cmts-dev/carmentis-sdk-core";
import {describe, expect, it} from "vitest";
import {
    CredentialFormat,
    DefaultKeyResolver,
    JwtVcIssuer,
    SdJwtVcIssuer,
    StaticKeyResolutionMethod,
    VcSdk,
    VerificationFailureReason,
    createSigner,
} from "../../src";
import {reasons, webCryptoP256} from "./helpers";

describe("VcSdk", () => {
    const sdk = new VcSdk();

    it("runs the whole workflow with raw Carmentis keys", async () => {
        const issuerKey = Secp256k1PrivateSignatureKey.gen();
        const holderKey = Secp256k1PrivateSignatureKey.gen();
        const holder = await createSigner(holderKey);

        const credential = await new SdJwtVcIssuer(await createSigner(issuerKey)).issue({
            vct: "https://example.com/membership", claims: {member: true, level: "gold"}, holder,
        });
        // the holder key is given as is: the SDK builds the signer
        const presentation = await sdk.present(credential, {
            holder: holderKey, nonce: "n", audience: "a", disclose: [["member"]],
        });
        const result = await sdk.verifyPresentation(presentation.serialize(), {nonce: "n", audience: "a"});
        expect(result.valid).toBe(true);
        expect(presentation.getCredentials()[0].getClaims()).toEqual({member: true});
    });

    it("detects the format of credentials and presentations", async () => {
        const issuer = await webCryptoP256();
        const holder = await webCryptoP256();
        const sdJwt = await new SdJwtVcIssuer(issuer).issue({vct: "x", claims: {a: 1}, holder});
        const jwtVc = await new JwtVcIssuer(issuer).issue({claims: {a: 1}, holder});
        const vcJwt = await new JwtVcIssuer(issuer, {format: CredentialFormat.VC_JWT}).issue({claims: {a: 1}, holder});

        expect((await sdk.parseCredential(sdJwt.serialize())).getFormat()).toBe(CredentialFormat.SD_JWT_VC);
        expect((await sdk.parseCredential(jwtVc.serialize())).getFormat()).toBe(CredentialFormat.JWT_VC_JSON);
        expect((await sdk.parseCredential(vcJwt.serialize())).getFormat()).toBe(CredentialFormat.VC_JWT);

        for (const credential of [sdJwt, jwtVc, vcJwt]) {
            const presentation = await sdk.present(credential, {holder, nonce: "n", audience: "a"});
            const parsed = await sdk.parsePresentation(presentation.serialize());
            expect(parsed.getFormat()).toBe(credential.getFormat());
        }
    });

    it("reports unusable inputs as verification failures", async () => {
        expect(reasons(await sdk.verifyCredential("not a credential")))
            .toEqual([VerificationFailureReason.UNSUPPORTED_FORMAT]);
        expect(reasons(await sdk.verifyPresentation("a.b.c", {nonce: "n", audience: "a"})))
            .toEqual([VerificationFailureReason.UNSUPPORTED_FORMAT]);
    });

    it("reports issuers whose key cannot be resolved", async () => {
        const issuer = await webCryptoP256();
        const credential = await new JwtVcIssuer(issuer).issue({claims: {a: 1}, subject: "did:example:holder"});
        const jwt = credential.serialize();
        // same credential, issuer identified by an URL the default resolver does not know
        const strict = new VcSdk({keyResolver: new DefaultKeyResolver()});
        expect((await strict.verifyCredential(jwt)).valid).toBe(true);

        const urlIssuer = {
            ...issuer,
            getAlgorithm: () => issuer.getAlgorithm(),
            getIdentifier: async () => "https://issuer.example",
            getKeyId: async () => undefined,
            getPublicJwk: () => issuer.getPublicJwk(),
            getVerifier: () => issuer.getVerifier(),
            sign: (data: Uint8Array) => issuer.sign(data),
        };
        const urlCredential = await new JwtVcIssuer(urlIssuer).issue({claims: {a: 1}, subject: "did:example:holder"});
        expect(reasons(await sdk.verifyCredential(urlCredential)))
            .toEqual([VerificationFailureReason.UNRESOLVABLE_KEY]);

        const withKey = new VcSdk({
            keyResolver: new DefaultKeyResolver([
                new StaticKeyResolutionMethod({"https://issuer.example": await issuer.getPublicJwk()}),
            ]),
        });
        expect((await withKey.verifyCredential(urlCredential)).valid).toBe(true);
    });
});
