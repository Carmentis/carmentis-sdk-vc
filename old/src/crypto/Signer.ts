/**
 * Generic interface for signing and verifying signatures.
 * Implementations can use JWK, HSM, KMS, or other key management systems.
 */
export interface ISigner {
  /**
   * Sign data and return the signature.
   * @param data The data to sign
   * @returns The signature bytes
   */
  sign(data: Uint8Array): Promise<Uint8Array>;

  /**
   * Verify a signature over data.
   * @param data The original data
   * @param signature The signature to verify
   * @returns True if the signature is valid, false otherwise
   */
  verify(data: Uint8Array, signature: Uint8Array): Promise<boolean>;

  /**
   * Get the key ID (kid) if available.
   * @returns The key ID or undefined if not set
   */
  getKeyId(): string | undefined;

  /**
   * Get the algorithm used by this signer.
   * @returns The algorithm identifier (e.g., "ES256", "EdDSA")
   */
  getAlgorithm(): string;
}

/**
 * Generic interface for verifying signatures with a public key.
 * Used when verifying credentials signed by another party.
 */
export interface IVerifier {
  /**
   * Verify a signature over data using a public key.
   * @param data The original data
   * @param signature The signature to verify
   * @param publicKey The public key (JWK format)
   * @returns True if the signature is valid, false otherwise
   */
  verify(
    data: Uint8Array,
    signature: Uint8Array,
    publicKey: Record<string, unknown>
  ): Promise<boolean>;

  /**
   * Get the algorithm this verifier handles.
   * @returns The algorithm identifier (e.g., "ES256", "EdDSA")
   */
  getAlgorithm(): string;
}
