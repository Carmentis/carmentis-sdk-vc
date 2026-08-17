import { CredentialFormat } from "./CredentialFormat";

/**
 * Common shape for anything that carries an identity scoped to a set
 * of supported credential formats. Base for both signer and verifier
 * roles so the two don't duplicate the same three members independently.
 */
export interface IFormatScopedIdentity<TIdentity = unknown> {
  getSupportedCredentialFormats(): CredentialFormat[];
  getIdentity(): TIdentity;
}
