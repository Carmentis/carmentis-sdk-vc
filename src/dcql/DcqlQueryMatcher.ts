import {DcqlQuery, type DcqlQueryResult} from "dcql";
import type {Credential} from "../core/Credential";
import type {CredentialFormat} from "../core/CredentialFormat";
import {VcError, VcErrorCode} from "../core/errors";
import type {Presentation} from "../core/Presentation";
import type {Signer} from "../crypto/Signer";
import {CredentialFormatRegistry} from "../formats/CredentialFormatRegistry";
import type {DcqlClaimPath} from "./DcqlClaimPaths";
import {DcqlQueryInspector, type DcqlRequestSummary, type RequestedCredential} from "./DcqlQueryInspector";

/**
 * A credential of the wallet able to answer a credential query,
 * together with the claims the query asks for.
 */
export class DcqlCandidate {
    constructor(
        private readonly queryId: string,
        /** Position of the credential in the array given to `match`. */
        private readonly credentialIndex: number,
        private readonly credential: Credential,
        /** Paths of the claims to disclose for this query. */
        private readonly claimPaths: DcqlClaimPath[],
        /** Index of the `claim_sets` entry that matched, if any. */
        private readonly claimSetIndex: number | undefined,
    ) {
    }

    getQueryId(): string {
        return this.queryId;
    }

    getCredentialIndex(): number {
        return this.credentialIndex;
    }

    getCredential(): Credential {
        return this.credential;
    }

    getFormat(): CredentialFormat {
        return this.credential.getFormat();
    }

    getClaimPaths(): DcqlClaimPath[] {
        return this.claimPaths.map((path) => [...path]);
    }

    getClaimSetIndex(): number | undefined {
        return this.claimSetIndex;
    }

    /**
     * `exact` when the presentation only reveals the requested claims,
     * `all` when the format cannot hide the others: the whole credential
     * is given to the verifier, which the wallet should tell the user.
     */
    getDisclosure(): "exact" | "all" {
        return this.credential.isSelectivelyDisclosable() ? "exact" : "all";
    }
}

export interface DcqlMatchFailure {
    credentialIndex: number;
    reasons: ("format_or_meta" | "claims" | "trusted_authorities")[];
}

export class DcqlNotSatisfiableError extends VcError {
    constructor(
        readonly missingQueryIds: string[],
        readonly failures: Record<string, DcqlMatchFailure[]>,
    ) {
        super(
            VcErrorCode.DCQL_NOT_SATISFIABLE,
            missingQueryIds.length > 0
                ? `The DCQL query cannot be satisfied: no credential for ${missingQueryIds.join(", ")}`
                : "The DCQL query cannot be satisfied",
        );
        this.name = "DcqlNotSatisfiableError";
    }
}

export interface DcqlPresentationOptions {
    /** Key of the holder, the one the credentials are bound to. */
    holder: Signer;
    nonce: string;
    /** Identifier of the verifier (OID4VP `client_id`). */
    audience: string;
    issuedAt?: Date;
    /**
     * Credential to present per query when several match: its index
     * among `getCandidates(queryId)`, the credential itself, or a list
     * of them when the query accepts `multiple`. The first candidate by
     * default (every candidate for a `multiple` query).
     */
    selection?: Record<string, number | Credential | (number | Credential)[]>;
}

/** Presentations answering a DCQL query, by credential query id. */
export class DcqlPresentations {
    constructor(private readonly byQuery: Map<string, Presentation[]>) {
    }

    getQueryIds(): string[] {
        return [...this.byQuery.keys()];
    }

    get(queryId: string): Presentation[] {
        return [...(this.byQuery.get(queryId) ?? [])];
    }

    entries(): [string, Presentation[]][] {
        return [...this.byQuery.entries()].map(([id, presentations]) => [id, [...presentations]]);
    }

    /** The `vp_token` of an OpenID4VP response. */
    toVpToken(): Record<string, string[]> {
        return Object.fromEntries(
            this.entries().map(([id, presentations]) => [id, presentations.map((p) => p.serialize())]),
        );
    }
}

/** Result of matching a DCQL query against the credentials of a wallet. */
export class DcqlMatchResult {
    private readonly summary: DcqlRequestSummary;

    constructor(
        private readonly query: DcqlQuery,
        private readonly credentials: Credential[],
        private readonly result: DcqlQueryResult,
        private readonly registry: CredentialFormatRegistry,
    ) {
        this.summary = DcqlQueryInspector.inspect(query);
    }

    getQuery(): DcqlQuery {
        return this.query;
    }

    /** Requested credentials, claims and purposes, e.g. to display the request. */
    getRequestSummary(): DcqlRequestSummary {
        return this.summary;
    }

    getRequestedCredential(queryId: string): RequestedCredential | undefined {
        return this.summary.getCredential(queryId);
    }

    canBeSatisfied(): boolean {
        return this.result.can_be_satisfied;
    }

    /**
     * Ids of the credential queries to answer: those of the first
     * satisfiable option of every credential set, or every query when
     * the verifier defined no credential set. Optional sets are
     * included when they can be satisfied.
     */
    getSelectedQueryIds(): string[] {
        const sets = this.result.credential_sets;
        if (!sets) return this.summary.credentials.map((c) => c.id);
        const ids = new Set<string>();
        for (const set of sets) {
            set.matching_options?.[0]?.forEach((id) => ids.add(id));
        }
        return [...ids];
    }

    /** Credentials able to answer the query, in wallet order. */
    getCandidates(queryId: string): DcqlCandidate[] {
        const valid = this.result.credential_matches[queryId]?.valid_credentials;
        if (!valid) return [];
        const query = this.summary.getCredential(queryId);
        return valid.map((validCredential) => {
            const claims = validCredential.claims;
            const claimSet = claims.valid_claim_sets?.[0];
            const claimIndexes: number[] =
                claimSet?.valid_claim_indexes ??
                claims.valid_claims?.map((claim) => claim.claim_index) ??
                [];
            const paths = claimIndexes
                .map((i) => query?.fields[i]?.path)
                .filter((path): path is DcqlClaimPath => path !== undefined);
            return new DcqlCandidate(
                queryId,
                validCredential.input_credential_index,
                this.credentials[validCredential.input_credential_index],
                paths,
                claimSet?.claim_set_index,
            );
        });
    }

    /** Why the credentials of the wallet were rejected for the query. */
    getFailures(queryId: string): DcqlMatchFailure[] {
        const failed = this.result.credential_matches[queryId]?.failed_credentials ?? [];
        return failed.map((f) => {
            const reasons: DcqlMatchFailure["reasons"] = [];
            if (!f.meta.success) reasons.push("format_or_meta");
            if (!f.claims.success) reasons.push("claims");
            if (!f.trusted_authorities.success) reasons.push("trusted_authorities");
            return {credentialIndex: f.input_credential_index, reasons};
        });
    }

    /** Candidates of every query to answer. */
    getSatisfiedQueries(): Map<string, DcqlCandidate[]> {
        const result = new Map<string, DcqlCandidate[]>();
        for (const id of this.getSelectedQueryIds()) {
            const candidates = this.getCandidates(id);
            if (candidates.length > 0) result.set(id, candidates);
        }
        return result;
    }

    /**
     * Builds the presentation(s) answering one credential query,
     * disclosing only the requested claims.
     */
    async createPresentation(queryId: string, options: DcqlPresentationOptions): Promise<Presentation[]> {
        const candidates = this.getCandidates(queryId);
        if (candidates.length === 0) {
            throw new DcqlNotSatisfiableError([queryId], {[queryId]: this.getFailures(queryId)});
        }
        const chosen = this.chooseCandidates(queryId, candidates, options);
        return Promise.all(chosen.map((candidate) => {
            const credential = candidate.getCredential();
            return this.registry.getHandler(credential.getFormat()).present(credential, {
                holder: options.holder,
                nonce: options.nonce,
                audience: options.audience,
                issuedAt: options.issuedAt,
                disclose: candidate.getClaimPaths(),
            });
        }));
    }

    /**
     * Builds the presentations answering the query (see
     * `getSelectedQueryIds`). Throws `DcqlNotSatisfiableError` if the
     * wallet cannot answer it.
     */
    async createPresentations(options: DcqlPresentationOptions): Promise<DcqlPresentations> {
        if (!this.canBeSatisfied()) {
            const ids = this.summary.credentials.map((c) => c.id);
            throw new DcqlNotSatisfiableError(
                ids.filter((id) => this.getCandidates(id).length === 0),
                Object.fromEntries(ids.map((id) => [id, this.getFailures(id)])),
            );
        }
        const byQuery = new Map<string, Presentation[]>();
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
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, `Query '${queryId}' accepts a single credential, ${wanted.length} selected`);
        }
        return wanted.map((w) => {
            const found = typeof w === "number"
                ? candidates[w]
                : candidates.find((c) => c.getCredential() === w);
            if (!found) {
                throw new VcError(VcErrorCode.INVALID_ARGUMENT, `The selected credential is not a candidate of query '${queryId}'`);
            }
            return found;
        });
    }
}

/** Matches DCQL queries against the credentials of a wallet. */
export class DcqlQueryMatcher {
    constructor(private readonly registry: CredentialFormatRegistry = CredentialFormatRegistry.default()) {
    }

    /**
     * @param query the DCQL query, parsed or as JSON (object or string)
     * @param credentials the credentials of the wallet
     */
    match(query: DcqlQuery | unknown, credentials: Credential[]): DcqlMatchResult {
        const dcql = DcqlQueryInspector.parse(query);
        const result = DcqlQuery.query(dcql, credentials.map((credential) => credential.toDcqlCredential()));
        return new DcqlMatchResult(dcql, credentials, result, this.registry);
    }
}
