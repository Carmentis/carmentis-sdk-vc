import type { Credential } from "./Credential";
import type { Issuer } from "./Issuer";

/**
 * Abstract base class for all credential issuers.
 * Provides a template for format-specific issuer implementations.
 */
export abstract class BaseIssuer<
  TClaims,
  TIssueOptions,
  TIssuedCredential extends Credential
> implements IIssuer<TClaims, TIssueOptions, TIssuedCredential>
{
  /**
   * Issue a credential with the given claims and options.
   * Must be implemented by subclasses.
   */
  abstract issue(
    claims: TClaims,
    options: TIssueOptions
  ): Promise<TIssuedCredential>;

  /**
   * Validate claims before issuance.
   * Can be overridden by subclasses for format-specific validation.
   */
  protected validateClaims(claims: TClaims): void {
    if (!claims) {
      throw new Error("Claims are required");
    }
  }

  /**
   * Validate options before issuance.
   * Can be overridden by subclasses for format-specific option validation.
   */
  protected validateOptions(options: TIssueOptions): void {
    if (!options) {
      throw new Error("Issue options are required");
    }
  }

  /**
   * Template method that validates inputs before issuing.
   * Subclasses should call this at the start of their issue() implementation.
   */
  protected ensureValidInputs(claims: TClaims, options: TIssueOptions): void {
    this.validateClaims(claims);
    this.validateOptions(options);
  }
}
