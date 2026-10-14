import { CredentialFormat } from "./CredentialFormat";
import { ICredential } from "./ICredential";
import { VerificationResult } from "./VerificationResult";
import {IPresentation} from "./IPresentation";
import {ICryptoCredentialVerifier, ICryptoPresentationVerifier} from "./ISigner";

/**
 * Checks the validity of a credential, which includes:
 * - Issuer's signature
 * - Issuing/validity expiration time.
 * - Revocation status, when a status resolver is composed in.
 *
 * Returns a discriminated result rather than a boolean so callers
 * (and tests) can distinguish *why* verification failed.
 */
export interface ICredentialVerifier<TCredential extends ICredential, TOptions = unknown> {
  verifyCredential(
      credential: TCredential,
      options?: TOptions
  ): Promise<VerificationResult>;

}
