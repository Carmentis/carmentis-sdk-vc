import { Claim } from "./Claim";
import { ICredential } from "./ICredential";
import {ICryptoCredentialSigner} from "./ISigner";

export interface ICredentialIssuerOptions<TClaims extends Record<string, unknown> = Record<string, unknown>> {
  issuanceDate?: Date;
  expirationDate?: Date;
  credentialSubjectId: string;
  claims: TClaims
}

export interface ICredentialIssuer<
    TCredentialIssueOptions extends ICredentialIssuerOptions = ICredentialIssuerOptions
> {
  issueCredential(
      options: TCredentialIssueOptions
  ): Promise<ICredential>;
}
