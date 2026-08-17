import type { Credential } from "./Credential";

export interface IIssuer<TClaims, TIssueOptions, TIssuedCredential extends Credential> {
  issue(claims: TClaims, options: TIssueOptions): Promise<TIssuedCredential>;
}
