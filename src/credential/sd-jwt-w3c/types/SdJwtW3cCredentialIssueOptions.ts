import { ICredentialIssuerOptions } from "../../../core/ICredentialIssuer";

export interface SdJwtW3cCredentialIssueOptions extends ICredentialIssuerOptions {

  credentialId?: string;
  type?: string | string[];
  context?: string | (string | Record<string, unknown>)[];
  credentialStatus?: {
    "id": string,
    "type": string,
    "statusPurpose": string,
    "statusListIndex": string,
    "statusListCredential": string,
  }

  /**
   * Claim paths written into `credentialSubject` in the clear. Every
   * other claim is blinded, so forgetting to list a claim errs towards
   * privacy rather than towards disclosure.
   */
  alwaysDisclosedPaths?: string[];

  /**
   * Number of decoy digests added to each `_sd` array, hiding how many
   * claims were actually blinded. Defaults to 0 — decoys cost payload
   * size, so the issuer opts in.
   */
  decoyDigests?: number;
}
