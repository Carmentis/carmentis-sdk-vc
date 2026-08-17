import { Claim } from "./Claim";
import { ICredential } from "./ICredential";
import { ISigner } from "./ISigner";

export interface IIssuer<
  TCredentialIssueOptions = unknown,
  TSigner extends ISigner<unknown, unknown> = ISigner
> {
  issue(
    signer: TSigner,
    claims: Claim[],
    options: TCredentialIssueOptions
  ): Promise<ICredential>;
}
