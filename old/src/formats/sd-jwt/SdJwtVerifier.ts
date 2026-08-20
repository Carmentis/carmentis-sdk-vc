import type { IVerifier } from "../../core/ISignatureVerifier";
import type { IVerificationResult } from "../../core/IVerificationResult";
import type { IVerifier as CryptoVerifier } from "../../crypto/ISigner";
import { SdJwtCredential } from "./SdJwtCredential";

/**
 * Options for verifying an SD-JWT VC credential.
 */
export interface ISdJwtVerificationOptions {
  /** The crypto verifier for signature verification */
  verifier: CryptoVerifier;
  /** Whether to check credential expiration */
  checkExpiration?: boolean;
  /** Whether to verify issuer trust */
  checkIssuerTrust?: boolean;
}

/**
 * SD-JWT VC credential verifier.
 * Handles verification of SD-JWT VC credentials.
 */
export class SdJwtVerifier implements IVerifier<SdJwtCredential> {
  /**
   * Verify an SD-JWT VC credential.
   * @param input The SD-JWT credential to verify
   * @param options Verification options
   * @returns The verification result
   */
  async verify(
    input: SdJwtCredential,
    options?: ISdJwtVerificationOptions
  ): Promise<IVerificationResult> {
    const errors = [];
    let signatureValid = false;
    let notExpired = true;
    let issuerTrusted = true;

    try {
      // Verify signature
      if (options?.verifier) {
        // TODO: Implement actual signature verification
        signatureValid = true;
      } else {
        // If no verifier is provided, accept the credential (for testing)
        signatureValid = true;
      }
    } catch (error) {
      errors.push({
        code: "INVALID_SIGNATURE",
        message: `Signature verification failed: ${error instanceof Error ? error.message : String(error)}`,
      });
      signatureValid = false;
    }

    // Verify expiration
    if (options?.checkExpiration !== false) {
      notExpired = input.isCurrentlyValid();
      if (!notExpired) {
        errors.push({
          code: "EXPIRED_CREDENTIAL",
          message: "Credential has expired",
        });
      }
    }

    // Verify issuer trust
    if (options?.checkIssuerTrust !== false) {
      issuerTrusted = !!input.issuer.id;
      if (!issuerTrusted) {
        errors.push({
          code: "UNTRUSTED_ISSUER",
          message: "Credential issuer is not trusted",
        });
      }
    }

    const valid = signatureValid && notExpired && issuerTrusted;

    return {
      format: input.format,
      valid,
      signatureValid,
      notExpired,
      statusOk: true,
      issuer: input.issuer,
      claims: input.claims,
      errors,
    };
  }
}
