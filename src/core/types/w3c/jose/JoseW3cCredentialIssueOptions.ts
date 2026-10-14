import {ICredentialIssuerOptions} from "../../../ICredentialIssuer";
import {W3cVerifiableCredential} from "../W3cVerifiableCredential";
import {JoseW3cCredential} from "../../../../credential/jose-w3c/JoseW3cCredential";
import {IIdentity} from "../../../ISigner";
import {IW3cCredentialSigner} from "../W3cJoseCrypto";

export interface JoseW3cCredentialIssueOptions<
    TClaims extends Record<string, any> = Record<string, any>
> extends ICredentialIssuerOptions<TClaims> {
  issuer: IIdentity & IW3cCredentialSigner, //ICryptoCredentialSigner<W3cVerifiableCredential, JoseW3cCredential>,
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
