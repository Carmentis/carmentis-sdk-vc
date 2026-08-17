import { DcqlQuery } from "dcql";
import { ICredential } from "./ICredential";

/**
 * Performs a matching query on a set of credentials.
 */
export interface ICredentialsMatching<
  TQuery = DcqlQuery,
  TCredentialMatchingOptions = unknown
> {
  match(
    query: TQuery,
    credentials: ICredential[],
    options?: TCredentialMatchingOptions
  ): Promise<ICredential[]>;
}
