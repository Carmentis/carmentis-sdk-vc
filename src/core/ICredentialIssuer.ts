import { Claim } from "./Claim";
import { ICredential } from "./ICredential";
import {ICryptoCredentialSigner} from "./ISigner";

export interface ICredentialIssuerOptions {
  issuanceDate?: Date;
  expirationDate?: Date;
  credentialSubjectId?: string;
}

export interface ICredentialIssuer<
    TPayload,
    TCredential extends ICredential,
    TCredentialIssueOptions extends ICredentialIssuerOptions = ICredentialIssuerOptions
> {
  issue(
      signer: ICryptoCredentialSigner<TPayload, TCredential>,
      claims: Claim[],
      options: TCredentialIssueOptions
  ): Promise<ICredential>;
}
