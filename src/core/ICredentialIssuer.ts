import { Claim } from "./Claim";
import { ICredential } from "./ICredential";
import {ICryptoSigner} from "./ISigner";
import {JwtW3cCredentialPayload} from "../credential/jwt-w3c/JwtW3cCredentialPayload";
import {JwtW3cCredential} from "../credential/jwt-w3c/JwtW3cCredential";

export interface ICredentialIssuer< TPayload, TCredential extends ICredential, TCredentialIssueOptions = any> {
  issue(
      signer: ICryptoSigner<TPayload, TCredential>,
    claims: Claim[],
    options: TCredentialIssueOptions
  ): Promise<ICredential>;
}
