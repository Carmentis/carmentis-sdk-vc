import { CredentialFormat } from "./CredentialFormat";
import { IIssuerVerifier } from "./IIssuerVerifier";

/**
 * Checks the trust of the issuer
 */
export interface IIssuerTrustVerifier<TIssuerIdentity = unknown> {
  getSupportedCredentialFormats(): CredentialFormat[];
  isTrusted(
    issuerVerifier: IIssuerVerifier<TIssuerIdentity>
  ): Promise<boolean>;
}
