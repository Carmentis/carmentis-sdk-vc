import {
    Ed25519PrivateSignatureKey,
    JwkPrivateSignatureKey,
    MLDSA65PrivateSignatureKey,
    Secp256k1PrivateSignatureKey,
} from "@cmts-dev/carmentis-sdk-core";
import {createSigner, type Signer, type VerificationResult} from "../../src";

export async function carmentisSecp256k1(): Promise<Signer> {
    return createSigner(Secp256k1PrivateSignatureKey.gen());
}

export async function carmentisEd25519(): Promise<Signer> {
    return createSigner(Ed25519PrivateSignatureKey.gen());
}

export async function carmentisMlDsa65(): Promise<Signer> {
    return createSigner(await MLDSA65PrivateSignatureKey.gen());
}

/** WebCrypto Ed25519 key pair, private key non-extractable. */
export async function webCryptoEd25519(): Promise<Signer> {
    const pair = await crypto.subtle.generateKey({name: "Ed25519"}, false, ["sign", "verify"]) as CryptoKeyPair;
    return createSigner(pair);
}

/** WebCrypto P-256 key pair, private key non-extractable. */
export async function webCryptoP256(): Promise<Signer> {
    const pair = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, false, ["sign", "verify"]);
    return createSigner(pair);
}

/** Carmentis JWK key (`JwkPrivateSignatureKey`) of the given JOSE algorithm. */
export async function carmentisJwk(alg: Parameters<typeof JwkPrivateSignatureKey.gen>[0]): Promise<Signer> {
    return createSigner(await JwkPrivateSignatureKey.gen(alg));
}

/** JOSE algorithms of the Carmentis JWK keys. */
export const JWK_ALGORITHMS = [
    "ES256", "ES384", "ES512", "ES256K", "Ed25519", "Ed448",
    "RS256", "PS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
] as const;

export const KEY_TYPES: [string, () => Promise<Signer>][] = [
    ["Carmentis secp256k1", carmentisSecp256k1],
    ["Carmentis Ed25519", carmentisEd25519],
    ["Carmentis ML-DSA-65", carmentisMlDsa65],
    ...JWK_ALGORITHMS.map((alg): [string, () => Promise<Signer>] => [`Carmentis JWK ${alg}`, () => carmentisJwk(alg)]),
    ["WebCrypto Ed25519", webCryptoEd25519],
    ["WebCrypto P-256", webCryptoP256],
];

/**
 * A signer claiming the identity and public key of `victim` while
 * signing with the key of `attacker`: what an attacker trying to
 * present a stolen credential would build.
 */
export function impersonate(victim: Signer, attacker: Signer): Signer {
    return {
        getAlgorithm: () => victim.getAlgorithm(),
        getIdentifier: () => victim.getIdentifier(),
        getKeyId: () => victim.getKeyId(),
        getPublicJwk: () => victim.getPublicJwk(),
        getVerifier: () => victim.getVerifier(),
        sign: (data) => attacker.sign(data),
    };
}

export function reasons(result: VerificationResult): string[] {
    return result.errors.map((e) => e.reason);
}

export const DAY = 24 * 60 * 60 * 1000;
