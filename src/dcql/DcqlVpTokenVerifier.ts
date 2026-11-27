import {DcqlPresentation, DcqlPresentationResult, type DcqlQuery} from "dcql";
import type {Presentation} from "../core/Presentation";
import {VerificationErrors, VerificationFailureReason, type VerificationResult} from "../core/VerificationResult";
import type {PresentationVerificationContext} from "../formats/CredentialFormatHandler";
import type {CredentialFormatRegistry} from "../formats/CredentialFormatRegistry";
import {DcqlQueryInspector} from "./DcqlQueryInspector";

type DcqlPresentationInput = Parameters<typeof DcqlPresentationResult.fromDcqlPresentation>[0];
type DcqlCredentialPresentation = Extract<DcqlPresentationInput[string], { credential_format: string }>;

/** Outcome of the verification of a `vp_token` against a DCQL query. */
export interface VpTokenVerificationResult extends VerificationResult {
    /** Verified presentations, by credential query id. */
    presentations: Record<string, Presentation[]>;
    /**
     * Claims received, by credential query id: one entry per presented
     * credential. Only meaningful when `valid` is true.
     */
    claims: Record<string, Record<string, unknown>[]>;
}

/**
 * Verifier side of OpenID4VP: checks that a `vp_token` answers a DCQL
 * query. Every presentation is verified (issuer signature, holder
 * binding, nonce, audience, validity, trust) and the disclosed claims
 * must satisfy the query, credential sets included.
 */
export class DcqlVpTokenVerifier {
    constructor(private readonly registry: CredentialFormatRegistry) {
    }

    async verify(
        vpToken: string | Record<string, unknown>,
        query: DcqlQuery | unknown,
        context: PresentationVerificationContext,
    ): Promise<VpTokenVerificationResult> {
        const errors = new VerificationErrors();
        const presentations: Record<string, Presentation[]> = {};
        const claims: Record<string, Record<string, unknown>[]> = {};
        const failed = (reason: VerificationFailureReason, message: string): VpTokenVerificationResult => {
            errors.add(reason, message);
            return {...errors.toResult(), presentations, claims};
        };

        let dcql: DcqlQuery;
        let token: Record<string, (string | Record<string, unknown>)[]>;
        try {
            dcql = DcqlQueryInspector.parse(query);
            const parsed = DcqlPresentation.parse(vpToken as DcqlPresentation.Input);
            token = Object.fromEntries(
                Object.entries(parsed).map(([id, value]) => [id, Array.isArray(value) ? value : [value]]),
            ) as typeof token;
        } catch (error) {
            return failed(VerificationFailureReason.MALFORMED, `Invalid vp_token or DCQL query: ${(error as Error).message}`);
        }

        const dcqlPresentations: Record<string, DcqlCredentialPresentation[]> = {};
        for (const [queryId, entries] of Object.entries(token)) {
            const credentialQuery = dcql.credentials.find((c) => c.id === queryId);
            if (!credentialQuery) {
                errors.add(VerificationFailureReason.QUERY_NOT_SATISFIED, `The vp_token answers an unknown query: ${queryId}`);
                continue;
            }
            if (!credentialQuery.multiple && entries.length > 1) {
                errors.add(VerificationFailureReason.QUERY_NOT_SATISFIED, `Query ${queryId} accepts a single presentation`);
            }
            presentations[queryId] = [];
            claims[queryId] = [];
            dcqlPresentations[queryId] = [];
            for (const entry of entries) {
                if (typeof entry !== "string") {
                    errors.add(VerificationFailureReason.UNSUPPORTED_FORMAT, `Query ${queryId}: unsupported presentation encoding`);
                    continue;
                }
                try {
                    const handler = this.registry.getHandlerForDcqlFormat(credentialQuery.format);
                    const presentation = await handler.parsePresentation(entry);
                    const result = await handler.verifyPresentation(presentation, context);
                    for (const error of result.errors) {
                        errors.add(error.reason, `Query ${queryId}: ${error.message}`);
                    }
                    presentations[queryId].push(presentation);
                    for (const credential of presentation.getCredentials()) {
                        claims[queryId].push(credential.getClaims());
                        dcqlPresentations[queryId].push({
                            ...credential.toDcqlCredential(),
                            cryptographic_holder_binding: result.valid,
                        } as DcqlCredentialPresentation);
                    }
                } catch (error) {
                    errors.add(VerificationFailureReason.MALFORMED, `Query ${queryId}: ${(error as Error).message}`);
                }
            }
        }

        if (errors.isEmpty()) {
            const outcome = DcqlPresentationResult.fromDcqlPresentation(
                dcqlPresentations as DcqlPresentationInput,
                {dcqlQuery: dcql},
            );
            if (!outcome.can_be_satisfied) {
                const unanswered = dcql.credentials
                    .map((c) => c.id)
                    .filter((id) => !outcome.credential_matches[id]?.success);
                errors.add(
                    VerificationFailureReason.QUERY_NOT_SATISFIED,
                    `The presentations do not satisfy the DCQL query${unanswered.length ? ` (${unanswered.join(", ")})` : ""}`,
                );
            }
        }
        return {...errors.toResult(), presentations, claims};
    }
}
