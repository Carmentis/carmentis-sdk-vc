/**
 * Hash algorithm used to digest disclosures into the `_sd` arrays,
 * carried by the `_sd_alg` claim at the root of the issuer-signed
 * payload.
 *
 * A verifier must reject any credential whose `_sd_alg` it does not
 * recognise, so the set is closed rather than open-ended.
 */
export enum SdJwtDigestAlgorithm {
    SHA_256 = "sha-256",
}
