import { IFormatScopedIdentity } from "./IFormatScopedIdentity";

/**
 * Identity of an issuer capable of being verified against (was `IVerifier`,
 * renamed to avoid colliding with `ICredentialVerifier` which verifies a
 * whole credential rather than a single signature).
 */
export interface IIssuerVerifier<TIssuerIdentity = unknown>
  extends IFormatScopedIdentity<TIssuerIdentity> {}
