import {secp256k1} from "@noble/curves/secp256k1.js";
import {compactVerify, importJWK} from "jose";
import {describe, expect, it} from "vitest";
import {base64url} from "jose";
import {
    createSignatureVerifier,
    DefaultKeyResolver,
    decodeDidJwk,
    importJwkKeyPair,
    createSigner,
    Jws,
    VcError,
} from "../../src";
import {carmentisEd25519, carmentisMlDsa65, carmentisSecp256k1, KEY_TYPES, webCryptoP256} from "./helpers";

const payload = {hello: "world"};

describe("Signers", () => {
    it.each(KEY_TYPES)("%s: signs JWS verifiable by its own verifier and by the resolver", async (_, makeSigner) => {
        const signer = await makeSigner();
        const jws = await Jws.sign({typ: "JWT"}, payload, signer);
        const decoded = Jws.decode(jws);
        expect(decoded.header.alg).toBe(signer.getAlgorithm());
        expect(await Jws.verify(decoded, await signer.getVerifier())).toBe(true);

        const resolved = await new DefaultKeyResolver().resolve(await signer.getIdentifier());
        expect(await Jws.verify(decoded, resolved)).toBe(true);

        // the JWK published for holder binding verifies the same signatures
        const fromJwk = await createSignatureVerifier(await signer.getPublicJwk());
        expect(await Jws.verify(decoded, fromJwk)).toBe(true);
    });

    it("uses Carmentis identities for Carmentis secp256k1 and ML-DSA keys", async () => {
        expect(await (await carmentisSecp256k1()).getIdentifier()).toMatch(/^sig:secp256k1:pk:/);
        expect(await (await carmentisMlDsa65()).getIdentifier()).toMatch(/^sig:mldsa65:pk:/);
        expect((await carmentisMlDsa65()).getAlgorithm()).toBe("ML-DSA-65");
    });

    it("produces standard ES256K signatures with Carmentis secp256k1 keys", async () => {
        const signer = await carmentisSecp256k1();
        const decoded = Jws.decode(await Jws.sign({}, payload, signer));
        expect(decoded.header.alg).toBe("ES256K");
        const jwk = await signer.getPublicJwk();
        const publicKey = new Uint8Array([0x04, ...base64url.decode(jwk.x!), ...base64url.decode(jwk.y!)]);
        // independent verification: noble, SHA-256 prehash, compact r||s
        expect(secp256k1.verify(decoded.signature, new TextEncoder().encode(decoded.signingInput), publicKey)).toBe(true);
    });

    it("produces standard EdDSA signatures with Carmentis Ed25519 keys", async () => {
        const signer = await carmentisEd25519();
        const jws = await Jws.sign({}, payload, signer);
        const key = await importJWK(await signer.getPublicJwk(), "EdDSA");
        await expect(compactVerify(jws, key)).resolves.toBeDefined();
    });

    it("signs with a non-extractable WebCrypto key, verifiable by jose", async () => {
        const signer = await webCryptoP256();
        expect(signer.getAlgorithm()).toBe("ES256");
        expect(await signer.getIdentifier()).toMatch(/^did:jwk:/);
        const jws = await Jws.sign({}, payload, signer);
        const key = await importJWK(decodeDidJwk(await signer.getIdentifier()), "ES256");
        await expect(compactVerify(jws, key)).resolves.toBeDefined();
    });

    it("imports a private JWK as a WebCrypto signer", async () => {
        const pair = await crypto.subtle.generateKey({name: "Ed25519"}, true, ["sign", "verify"]) as CryptoKeyPair;
        const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
        const signer = await createSigner(await importJwkKeyPair(privateJwk));
        expect(signer.getAlgorithm()).toBe("EdDSA");
        const decoded = Jws.decode(await Jws.sign({}, payload, signer));
        expect(await Jws.verify(decoded, await createSignatureVerifier(pair.publicKey))).toBe(true);
    });

    it("rejects algorithm confusion, alg none and tampered payloads", async () => {
        const signer = await webCryptoP256();
        const verifier = await signer.getVerifier();
        const decoded = Jws.decode(await Jws.sign({}, payload, signer));
        expect(await Jws.verify({...decoded, header: {...decoded.header, alg: "ES384"}}, verifier)).toBe(false);
        expect(await Jws.verify({...decoded, header: {...decoded.header, alg: "none"}}, verifier)).toBe(false);
        expect(await Jws.verify({...decoded, signingInput: decoded.signingInput + "x"}, verifier)).toBe(false);
        const other = await (await carmentisSecp256k1()).getVerifier();
        expect(await Jws.verify(decoded, other)).toBe(false);
    });

    it("refuses unknown identifiers and keys", async () => {
        await expect(new DefaultKeyResolver().resolve("did:web:example.com")).rejects.toBeInstanceOf(VcError);
        await expect(createSigner({} as never)).rejects.toBeInstanceOf(VcError);
    });
});
