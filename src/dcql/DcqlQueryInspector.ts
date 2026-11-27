import {DcqlQuery} from "dcql";
import {claimPathToString, DcqlClaimPath} from "./DcqlClaimPaths";

/** A claim a verifier asks for in a credential query. */
export interface RequestedField {
    /** Identifier of the claim in the query, when the query gave one. */
    id?: string;
    path: DcqlClaimPath;
    /** Display form of `path` (`address/city`). */
    pathString: string;
    /** When set, the claim must hold one of these values. */
    values?: (string | number | boolean)[];
}

/** A credential query (one "request") of a DCQL query. */
export interface RequestedCredential {
    id: string;
    format: string;
    meta: Record<string, unknown> | undefined;
    multiple: boolean;
    requireCryptographicHolderBinding: boolean;
    /** Every claim the query mentions, whichever claim set ends up used. */
    fields: RequestedField[];
    /**
     * Alternative combinations of claims (by claim `id`) the verifier
     * accepts, in order of preference. Undefined: all `fields` are needed.
     */
    claimSets: string[][] | undefined;
    /**
     * Why the verifier asks for it: `purpose` of the credential sets
     * that mention this query, in the order of the query. Empty when the
     * verifier gave none (DCQL has no purpose at any other level).
     */
    purposes: unknown[];
}

export interface RequestedCredentialSet {
    options: string[][];
    required: boolean;
    purpose: unknown | undefined;
}

export interface DcqlRequestSummary {
    credentials: RequestedCredential[];
    credentialSets: RequestedCredentialSet[];
    getCredential(queryId: string): RequestedCredential | undefined;
}

/** The members of a credential query the inspector reads, common to every format. */
interface CredentialQueryView {
    id: string;
    format: string;
    multiple?: boolean;
    require_cryptographic_holder_binding?: boolean;
    claims?: {
        id?: string,
        path?: DcqlClaimPath,
        /** Legacy mdoc claims, without `path`. */
        namespace?: string,
        claim_name?: string,
        values?: (string | number | boolean)[],
    }[];
    claim_sets?: string[][];
    meta?: Record<string, unknown>;
}

/**
 * Reads a DCQL query: which credentials are requested, which fields
 * of them, and the reason given by the verifier.
 */
export class DcqlQueryInspector {
    /** Parses and validates a query given as JSON (object or string). */
    static parse(input: unknown): DcqlQuery {
        const json = typeof input === 'string' ? JSON.parse(input) : input;
        const parsed = DcqlQuery.parse(json as DcqlQuery.Input);
        DcqlQuery.validate(parsed);
        return parsed;
    }

    static inspect(dcql: DcqlQuery): DcqlRequestSummary {
        const credentialSets: RequestedCredentialSet[] = (dcql.credential_sets ?? []).map(set => ({
            options: set.options as string[][],
            required: set.required ?? true,
            purpose: set.purpose,
        }));

        const credentials: RequestedCredential[] = dcql.credentials.map(credentialQuery => {
            // the members below are common to every format, but not to the union type
            const query = credentialQuery as unknown as CredentialQueryView;
            const purposes: unknown[] = [];
            for (const set of credentialSets) {
                if (set.purpose === undefined) continue;
                if (set.options.some(option => option.includes(query.id))) {
                    purposes.push(set.purpose);
                }
            }
            const claims = query.claims ?? [];
            return {
                id: query.id,
                format: query.format,
                meta: query.meta,
                multiple: query.multiple ?? false,
                requireCryptographicHolderBinding: query.require_cryptographic_holder_binding ?? true,
                fields: claims.map(claim => {
                    const path = claim.path ?? [claim.namespace ?? "", claim.claim_name ?? ""];
                    return {
                        ...(claim.id !== undefined && {id: claim.id}),
                        path,
                        pathString: claimPathToString(path),
                        ...(claim.values !== undefined && {values: claim.values}),
                    };
                }),
                claimSets: query.claim_sets,
                purposes,
            };
        });

        return {
            credentials,
            credentialSets,
            getCredential: id => credentials.find(c => c.id === id),
        };
    }
}
