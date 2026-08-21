import {ICredentialIssuerOptions} from "../../../ICredentialIssuer";

export interface JoseW3cCredentialIssueOptions extends ICredentialIssuerOptions {
  id?: string,
  type?: string | string[];
  context?: string[];
  credentialStatus?: {
    "id": string,
    "type": string,
    "statusPurpose": string,
    "statusListIndex": string,
    "statusListCredential": string,
  }
}
