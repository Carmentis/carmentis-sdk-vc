import { ICredential } from "./ICredential";
import {DcqlQuery} from "dcql";
import {IPresentation} from "./IPresentation";

/**
 * Performs a matching query on a set of credentials.
 */
export interface IPresentationsMatching<
    TQuery = DcqlQuery,
    TPresentationsMatchingOptions = unknown
> {

    /**
     * Returns true if the query matches the given presentations.
     * @param query
     * @param presentations
     * @param options
     */
    isMatching(
        query: TQuery,
        presentations: IPresentation[],
        options?: TPresentationsMatchingOptions
    ): Promise<boolean>;
}
