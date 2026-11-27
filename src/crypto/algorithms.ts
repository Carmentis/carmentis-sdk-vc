/** JOSE algorithm identifiers supported by the SDK. */
export const JoseAlgorithm = {
    ES256K: "ES256K",
    ES256: "ES256",
    ES384: "ES384",
    ES512: "ES512",
    EDDSA: "EdDSA",
    /** Fully specified EdDSA identifier (RFC 9864), accepted on verification. */
    ED25519: "Ed25519",
    RS256: "RS256",
    RS384: "RS384",
    RS512: "RS512",
    PS256: "PS256",
    PS384: "PS384",
    PS512: "PS512",
    /** ML-DSA-65 (draft-ietf-cose-dilithium), post-quantum. */
    ML_DSA_65: "ML-DSA-65",
} as const;

export type JoseAlgorithm = (typeof JoseAlgorithm)[keyof typeof JoseAlgorithm];

/** Algorithms accepted for an Ed25519 key. */
export const ED25519_ALGORITHMS: readonly string[] = [JoseAlgorithm.EDDSA, JoseAlgorithm.ED25519];

/** Algorithms that must never be accepted. */
export function isForbiddenAlgorithm(algorithm: string): boolean {
    return algorithm.toLowerCase() === "none" || algorithm.startsWith("HS");
}
