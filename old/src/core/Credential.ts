import type { CredentialFormat } from "./CredentialFormat";
import type { IClaimsDisclosure } from "./IClaimsDisclosure";

export interface ICredentialIssuerInfo {
  readonly id: string;
  readonly name?: string;
}

export interface ICredentialValidity {
  readonly issuedAt?: Date;
  readonly validFrom?: Date;
  readonly validUntil?: Date;
  isCurrentlyValid(at?: Date): boolean;
}

/**
 * Abstract base class providing common functionality for all credential implementations.
 * Subclasses should implement format-specific logic while inheriting shared behavior.
 */
export abstract class Credential {
  abstract readonly format: CredentialFormat;
  abstract readonly issuer: ICredentialIssuerInfo;
  abstract readonly subjectId?: string;
  abstract readonly validity: ICredentialValidity;
  abstract readonly claims: IClaimsDisclosure;
  abstract readonly raw: string | Uint8Array;

  /**
   * Check if the credential is currently valid.
   * Can be overridden by subclasses for format-specific validation.
   */
  isCurrentlyValid(at: Date = new Date()): boolean {
    const validity = this.validity;
    if (validity.validFrom && at < validity.validFrom) {
      return false;
    }
    if (validity.validUntil && at > validity.validUntil) {
      return false;
    }
    return true;
  }

  /**
   * Get the credential claims as a flat object.
   */
  getClaimsObject(): Record<string, unknown> {
    return this.claims.toObject();
  }

  /**
   * Check if a specific claim exists and is disclosed.
   */
  hasDisclosedClaim(path: string[]): boolean {
    return this.claims.disclosed.some(
      (claim) =>
        claim.path.length === path.length &&
        claim.path.every((seg, i) => seg === path[i])
    );
  }

  /**
   * Get a specific disclosed claim by its path.
   */
  getDisclosedClaim(path: string[]): unknown | undefined {
    const claim = this.claims.disclosed.find(
      (claim) =>
        claim.path.length === path.length &&
        claim.path.every((seg, i) => seg === path[i])
    );
    return claim?.value;
  }

  /**
   * Check if a specific claim is undisclosed (selectively disclosed but not revealed).
   */
  isUndisclosed(path: string[]): boolean {
    return this.claims.undisclosedPaths.some(
      (undisclosedPath) =>
        undisclosedPath.length === path.length &&
        undisclosedPath.every((seg, i) => seg === path[i])
    );
  }
}
