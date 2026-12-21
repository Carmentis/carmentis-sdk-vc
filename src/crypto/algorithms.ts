import {resolveJwkSignatureAlgorithmByName, SLH_DSA_PARAMETERS} from "@cmts-dev/carmentis-sdk-core";

/** JOSE algorithm identifiers supported by the SDK. */
export const JoseAlgorithm = {
    ES256K: "ES256K",
    ES256: "ES256",
    ES384: "ES384",
    ES512: "ES512",
    EDDSA: "EdDSA",
    /** Fully specified EdDSA identifier (RFC 9864), accepted on verification. */
    ED25519: "Ed25519",
    /** Fully specified EdDSA identifier for Ed448 keys (RFC 9864). */
    ED448: "Ed448",
    RS256: "RS256",
    RS384: "RS384",
    RS512: "RS512",
    PS256: "PS256",
    PS384: "PS384",
    PS512: "PS512",
    /** ML-DSA (RFC 9836 / FIPS 204), post-quantum. */
    ML_DSA_44: "ML-DSA-44",
    ML_DSA_65: "ML-DSA-65",
    ML_DSA_87: "ML-DSA-87",
} as const;

export type JoseAlgorithm = (typeof JoseAlgorithm)[keyof typeof JoseAlgorithm];

/** Algorithms accepted for an Ed25519 key. */
export const ED25519_ALGORITHMS: readonly string[] = [JoseAlgorithm.EDDSA, JoseAlgorithm.ED25519];

/** Algorithms that must never be accepted. */
export function isForbiddenAlgorithm(algorithm: string): boolean {
    return algorithm.toLowerCase() === "none" || algorithm.startsWith("HS");
}

let supported: readonly string[] | undefined;

/**
 * Every JOSE signature algorithm the SDK can sign and verify with:
 * the elliptic curves (including secp256k1), EdDSA, RSA and the
 * post-quantum ML-DSA and SLH-DSA (every FIPS 205 parameter set).
 *
 * Meant for metadata advertising the accepted algorithms, e.g.
 * `proof_signing_alg_values_supported` of an OpenID4VCI issuer.
 * `EdDSA` is listed with `Ed25519`, as wallets use both.
 */
export function supportedJoseAlgorithms(): readonly string[] {
    if (!supported) {
        const candidates = [
            JoseAlgorithm.ES256, JoseAlgorithm.ES384, JoseAlgorithm.ES512, JoseAlgorithm.ES256K,
            JoseAlgorithm.EDDSA, JoseAlgorithm.ED25519, JoseAlgorithm.ED448,
            JoseAlgorithm.RS256, JoseAlgorithm.RS384, JoseAlgorithm.RS512,
            JoseAlgorithm.PS256, JoseAlgorithm.PS384, JoseAlgorithm.PS512,
            JoseAlgorithm.ML_DSA_44, JoseAlgorithm.ML_DSA_65, JoseAlgorithm.ML_DSA_87,
            ...Object.keys(SLH_DSA_PARAMETERS),
        ];
        supported = Object.freeze(candidates.filter((alg) => {
            if (alg === JoseAlgorithm.EDDSA) return true;
            try {
                resolveJwkSignatureAlgorithmByName(alg as Parameters<typeof resolveJwkSignatureAlgorithmByName>[0]);
                return true;
            } catch {
                return false;
            }
        }));
    }
    return supported;
}
