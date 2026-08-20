import {ICredentialIssuerOptions} from "../../../core/ICredentialIssuer";

export interface JwtW3cCredentialIssueOptions extends ICredentialIssuerOptions {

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
}
