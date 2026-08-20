import type { Credential } from "./Credential";
import { Credential } from "./Credential";
import type { IVerifier } from "./ISignatureVerifier";
import type { IVerificationResult } from "./IVerificationResult";
import type { ICredentialIssuerInfo } from "./Credential";
import type { IClaimsDisclosure } from "./IClaimsDisclosure";

/**
 * Abstract base class for all credential verifiers.
 * Provides a template for format-specific verifier implementations.
 */
export abstract class BaseVerifier<TInput extends Credential>
  implements IVerifier<TInput>
{
  /**
   * Verify a credential and return verification results.
   * Must be implemented by subclasses.
   */
  abstract verify(input: TInput): Promise<IVerificationResult>;

  /**
   * Verify the credential's signature.
   * Must be implemented by subclasses with format-specific logic.
   */
  protected abstract verifySignature(input: TInput): Promise<boolean>;

  /**
   * Verify the credential is not expired.
   * Default implementation checks validity period.
   */
  protected verifyExpiration(input: TInput): boolean {
    // Check if it's a Credential instance (has isCurrentlyValid method)
    if (input instanceof Credential) {
      return (input as Credential).isCurrentlyValid();
    }
    // For plain Credential objects, check validity period manually
    const { validFrom, validUntil } = input.validity;
    const now = new Date();
    if (validFrom && now < validFrom) return false;
    if (validUntil && now > validUntil) return false;
    return true;
  }

  /**
   * Verify the issuer is trusted.
   * Can be overridden by subclasses with custom trust logic.
   */
  protected verifyIssuerTrust(issuer: ICredentialIssuerInfo): Promise<boolean> {
    // Default: accept any issuer. Subclasses should implement proper trust verification.
    return Promise.resolve(!!issuer.id);
  }

  /**
   * Verify credential status (revocation/suspension).
   * Can be overridden by subclasses for formats that support status lists.
   */
  protected verifyStatus(input: TInput): Promise<boolean> {
    // Default: no status checking. Subclasses can override.
    return Promise.resolve(true);
  }

  /**
   * Build a verification result from check results.
   * Helper method for subclasses.
   */
  protected buildVerificationResult(
    input: TInput,
    checks: {
      signatureValid: boolean;
      notExpired: boolean;
      statusOk: boolean;
      issuerTrusted: boolean;
    }
  ): IVerificationResult {
    const valid = Object.values(checks).every((check) => check);
    const errors = [];

    if (!checks.signatureValid) {
      errors.push({
        code: "INVALID_SIGNATURE",
        message: "Credential signature verification failed",
      });
    }

    if (!checks.notExpired) {
      errors.push({
        code: "EXPIRED_CREDENTIAL",
        message: "Credential has expired",
      });
    }

    if (!checks.statusOk) {
      errors.push({
        code: "REVOKED_CREDENTIAL",
        message: "Credential status is invalid (revoked or suspended)",
      });
    }

    if (!checks.issuerTrusted) {
      errors.push({
        code: "UNTRUSTED_ISSUER",
        message: "Credential issuer is not trusted",
      });
    }

    return {
      format: input.format,
      valid,
      signatureValid: checks.signatureValid,
      notExpired: checks.notExpired,
      statusOk: checks.statusOk,
      issuer: input.issuer,
      claims: input.claims,
      errors,
    };
  }

  /**
   * Template method that runs all verification checks.
   * Subclasses can call this from their verify() implementation.
   */
  protected async runVerificationChecks(
    input: TInput
  ): Promise<{
    signatureValid: boolean;
    notExpired: boolean;
    statusOk: boolean;
    issuerTrusted: boolean;
  }> {
    const [signatureValid, notExpired, statusOk, issuerTrusted] =
      await Promise.all([
        this.verifySignature(input),
        Promise.resolve(this.verifyExpiration(input)),
        this.verifyStatus(input),
        this.verifyIssuerTrust(input.issuer),
      ]);

    return {
      signatureValid,
      notExpired,
      statusOk,
      issuerTrusted,
    };
  }
}
