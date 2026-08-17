import type { Credential } from "./Credential";
import type { IPresentation } from "./IPresentation";
import type { Holder } from "./Holder";

/**
 * Abstract base class for credential holders.
 * Provides a template for format-specific holder/presenter implementations.
 */
export abstract class BaseHolder<
  TCredential extends Credential,
  TPresenterOptions,
  TPresentation extends IPresentation
> implements IHolder<TCredential, TPresenterOptions, TPresentation>
{
  /**
   * Present a credential with the given options (e.g., selective disclosure).
   * Must be implemented by subclasses.
   */
  abstract present(
    credential: TCredential,
    options: TPresenterOptions
  ): Promise<TPresentation>;

  /**
   * Validate the credential before presentation.
   * Can be overridden by subclasses for format-specific validation.
   */
  protected validateCredential(credential: TCredential): void {
    if (!credential) {
      throw new Error("Credential is required");
    }
  }

  /**
   * Validate presentation options.
   * Can be overridden by subclasses for format-specific option validation.
   */
  protected validateOptions(options: TPresenterOptions): void {
    if (!options) {
      throw new Error("IPresentation options are required");
    }
  }

  /**
   * Template method that validates inputs before presentation.
   * Subclasses should call this at the start of their present() implementation.
   */
  protected ensureValidInputs(
    credential: TCredential,
    options: TPresenterOptions
  ): void {
    this.validateCredential(credential);
    this.validateOptions(options);
  }

  /**
   * Check if a credential can be presented with holder binding.
   * Can be overridden by subclasses (e.g., for key binding in SD-JWT, device auth in mDoc).
   */
  protected canAddHolderBinding(credential: TCredential): boolean {
    // Default: no holder binding support. Subclasses can override.
    return false;
  }
}
