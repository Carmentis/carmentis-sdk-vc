import {DcqlQuery, DcqlQueryResult} from "dcql";
import {IDcqlCredential} from "./IDcqlMatching";
import {ICredential} from "../core/ICredential";
import {CredentialFormat} from "../core/CredentialFormat";
import {DcqlClaimPath} from "./DcqlClaimPaths";
import {DcqlQueryInspector, DcqlRequestSummary, RequestedCredential} from "./DcqlQueryInspector";
import {DcqlPresentationOptions, DcqlPresentations, DcqlPresenter} from "./DcqlPresenter";
import {IPresentation} from "../core/IPresentation";

/**
 * A credential of the wallet able to answer a credential query,
 * together with the claims the query asks for.
 */
export class DcqlQueryMatchingCredentials {
    constructor(
        readonly queryId: string,
        /** Position of the credential in the array given to `matchQuery`. */
        readonly credentialIndex: number,
        readonly credential: ICredential,
        /** DCQL format of the query (`dc+sd-jwt`, `jwt_vc_json`, ...). */
        readonly dcqlFormat: string,
        /** Paths of the claims to disclose for this query. */
        readonly claimPaths: DcqlClaimPath[],
        /** Index of the `claim_sets` entry that matched, if any. */
        readonly claimSetIndex: number | undefined,
        private readonly claims: unknown[],
    ) {
    }

    getFormat(): CredentialFormat {
        return this.credential.getFormat();
    }

    /** Values of the requested claims, as matched by DCQL. */
    getRequiredClaims(): unknown[] {
        return this.claims;
    }

    /**
     * `exact` when the presentation will only reveal the requested
     * claims, `all` when the format cannot hide the others (the whole
     * credential is given to the verifier).
     */
    get discloses(): 'exact' | 'all' {
        return this.credential.isSupportingSelectiveDisclosure() ? 'exact' : 'all';
    }

    get isSelectivelyDisclosable(): boolean {
        return this.credential.isSupportingSelectiveDisclosure();
    }
}

/** Alias kept for readability of the public API. */
export type DcqlCandidate = DcqlQueryMatchingCredentials;

export interface DcqlMatchFailure {
    credentialIndex: number;
    reasons: ('format_or_meta' | 'claims' | 'trusted_authorities')[];
}

export class DcqlNotSatisfiableError extends Error {
    constructor(
        readonly missingQueryIds: string[],
        readonly failures: Record<string, DcqlMatchFailure[]>,
    ) {
        super(
            missingQueryIds.length > 0
                ? `The DCQL query cannot be satisfied: no credential for ${missingQueryIds.join(', ')}`
                : 'The DCQL query cannot be satisfied'
        );
        this.name = 'DcqlNotSatisfiableError';
    }
}

export class DcqlQueryMatchingResults {
    private readonly summary: DcqlRequestSummary;

    constructor(
        private readonly dcql: DcqlQuery,
        private readonly credentials: ICredential[],
        private readonly matchingResult: DcqlQueryResult
    ) {
        this.summary = DcqlQueryInspector.inspect(dcql);
    }

    getDcqlQuery(): DcqlQuery {
        return this.dcql;
    }

    /** Requested credentials / fields / purposes of the query. */
    getRequestSummary(): DcqlRequestSummary {
        return this.summary;
    }

    canBeSatisfied(): boolean {
        return this.matchingResult.can_be_satisfied
    }

    /**
     * Ids of the credential queries to answer: those of the first
     * satisfiable option of every credential set, or every query when
     * the verifier defined no credential set. Optional sets are
     * included when they can be satisfied.
     */
    getSelectedQueryIds(): string[] {
        const sets = this.matchingResult.credential_sets;
        const ids = new Set<string>();
        if (!sets) {
            this.summary.credentials.forEach(c => ids.add(c.id));
            return [...ids];
        }
        for (const set of sets) {
            const option = set.matching_options?.[0];
            if (option) option.forEach(id => ids.add(id));
        }
        return [...ids];
    }

    /** Credentials able to answer the query, in wallet order. */
    getCandidates(queryId: string): DcqlCandidate[] {
        const match = this.matchingResult.credential_matches[queryId];
        const valid = match?.valid_credentials;
        if (!valid) return [];

        const query = this.summary.getCredential(queryId);
        return valid.map(validCredential => {
            const claims = validCredential.claims;
            const claimSet = claims.valid_claim_sets?.[0];
            const claimIndexes: number[] =
                claimSet?.valid_claim_indexes ??
                claims.valid_claims?.map(claim => claim.claim_index) ??
                [];
            const validClaims = claims.valid_claims ?? [];
            return new DcqlQueryMatchingCredentials(
                queryId,
                validCredential.input_credential_index,
                this.credentials[validCredential.input_credential_index],
                validCredential.meta.output.credential_format,
                claimIndexes.map(i => query?.fields[i]?.path).filter((p): p is DcqlClaimPath => p !== undefined),
                claimSet?.claim_set_index,
                validClaims.filter(c => claimIndexes.includes(c.claim_index)).map(c => c.output),
            );
        });
    }

    /** Why wallet credentials were rejected for the query. */
    getFailures(queryId: string): DcqlMatchFailure[] {
        const failed = this.matchingResult.credential_matches[queryId]?.failed_credentials ?? [];
        return failed.map(f => {
            const reasons: DcqlMatchFailure['reasons'] = [];
            if (!f.meta.success) reasons.push('format_or_meta');
            if (!f.claims.success) reasons.push('claims');
            if (!f.trusted_authorities.success) reasons.push('trusted_authorities');
            return {credentialIndex: f.input_credential_index, reasons};
        });
    }

    /** The requested query (id, fields, purposes) for a candidate. */
    getRequestedCredential(queryId: string): RequestedCredential | undefined {
        return this.summary.getCredential(queryId);
    }

    /** Candidates of every query to answer. */
    satisfiedCredentials(): Map<string, DcqlQueryMatchingCredentials[]> {
        const res = new Map<string, DcqlQueryMatchingCredentials[]>();
        for (const id of this.getSelectedQueryIds()) {
            const candidates = this.getCandidates(id);
            if (candidates.length > 0) res.set(id, candidates);
        }
        return res;
    }

    /**
     * Builds the presentation(s) answering one credential query: the
     * selected candidate (the first one by default), or every
     * candidate when the query allows `multiple`.
     */
    async createPresentation(
        queryId: string,
        options: DcqlPresentationOptions,
    ): Promise<IPresentation<any>[]> {
        const candidates = this.getCandidates(queryId);
        if (candidates.length === 0) {
            throw new DcqlNotSatisfiableError([queryId], {[queryId]: this.getFailures(queryId)});
        }
        const chosen = this.chooseCandidates(queryId, candidates, options);
        const presenter = options.presenter ?? DcqlPresenter.default();
        return Promise.all(chosen.map(candidate => presenter.present(candidate, options)));
    }

    /**
     * Builds the presentations answering every credential query to
     * answer (see `getSelectedQueryIds`). Throws
     * `DcqlNotSatisfiableError` if the wallet cannot answer them.
     */
    async createPresentations(options: DcqlPresentationOptions): Promise<DcqlPresentations> {
        if (!this.canBeSatisfied()) {
            const ids = this.summary.credentials.map(c => c.id);
            throw new DcqlNotSatisfiableError(
                ids.filter(id => this.getCandidates(id).length === 0),
                Object.fromEntries(ids.map(id => [id, this.getFailures(id)])),
            );
        }
        const byQuery = new Map<string, IPresentation<any>[]>();
        for (const id of this.getSelectedQueryIds()) {
            if (this.getCandidates(id).length === 0) continue; // optional and unmatched
            byQuery.set(id, await this.createPresentation(id, options));
        }
        return new DcqlPresentations(byQuery);
    }

    private chooseCandidates(
        queryId: string,
        candidates: DcqlCandidate[],
        options: DcqlPresentationOptions,
    ): DcqlCandidate[] {
        const multiple = this.summary.getCredential(queryId)?.multiple ?? false;
        const selection = options.selection?.[queryId];
        if (selection === undefined) {
            return multiple ? candidates : [candidates[0]];
        }
        const wanted = Array.isArray(selection) ? selection : [selection];
        if (!multiple && wanted.length > 1) {
            throw new Error(`Query '${queryId}' accepts a single credential, ${wanted.length} selected`);
        }
        return wanted.map(w => {
            const found = typeof w === 'number'
                ? candidates[w]
                : candidates.find(c => c.credential === w);
            if (!found) throw new Error(`Selected credential is not a candidate of query '${queryId}'`);
            return found;
        });
    }
}

export class DcqlQueryMatcher {
    static async matchQuery(dcql: DcqlQuery, credentials: (ICredential & IDcqlCredential)[]) {
        DcqlQuery.validate(dcql);
        const formattedCredentials = await Promise.all(
            credentials.map(
                (credential) => credential.getDcqlCredential()
            )
        );
        const result = DcqlQuery.query(dcql, formattedCredentials)
        return new DcqlQueryMatchingResults(dcql, credentials, result)
    }
}
