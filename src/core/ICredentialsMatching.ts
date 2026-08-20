import { DcqlQuery } from "dcql";
import { ICredential } from "./ICredential";

/**
 * Performs a matching query on a set of credentials.
 */
export interface ICredentialsMatching<
  TCredentialMatchingOptions = any
> {
  match(
    query: DcqlQuery,
    credentials: ICredential[],
    options?: TCredentialMatchingOptions
  ): Promise<ICredential[]>;
}
