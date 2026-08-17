import { CredentialFormat } from "./CredentialFormat";
import { ICredential } from "./ICredential";

/**
 * Resolves revocation/suspension status for a credential (e.g. IETF
 * Token Status List). Kept separate from `ICredentialVerifier` since
 * status resolution typically needs network access and its own caching
 * policy — a concrete `ICredentialVerifier` implementation can compose
 * one internally rather than the interface mandating a fixed shape for it.
 */
export interface IStatusListResolver {
  getSupportedCredentialFormats(): CredentialFormat[];
  isRevoked(credential: ICredential): Promise<boolean>;
}
