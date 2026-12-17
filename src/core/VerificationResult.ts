/** Why a credential or a presentation did not pass verification. */
export enum VerificationFailureReason {
    MALFORMED = "malformed",
    UNSUPPORTED_FORMAT = "unsupported_format",
    UNSUPPORTED_ALGORITHM = "unsupported_algorithm",
    UNRESOLVABLE_KEY = "unresolvable_key",
    INVALID_SIGNATURE = "invalid_signature",
    EXPIRED = "expired",
    NOT_YET_VALID = "not_yet_valid",
    UNTRUSTED_ISSUER = "untrusted_issuer",
    /** The status list marks the credential as invalid (status `0x01`). */
    REVOKED = "revoked",
    /** The status list marks the credential as suspended (status `0x02`). */
    SUSPENDED = "suspended",
    /**
     * The status of the credential could not be established: status list
     * unreachable, malformed, badly signed, not about this credential or
     * expired. Distinct from `REVOKED` / `SUSPENDED`, so that a caller may
     * decide to block revoked credentials only.
     */
    STATUS_UNAVAILABLE = "status_unavailable",
    INVALID_HOLDER_BINDING = "invalid_holder_binding",
    INVALID_NONCE = "invalid_nonce",
    INVALID_AUDIENCE = "invalid_audience",
    QUERY_NOT_SATISFIED = "query_not_satisfied",
    UNKNOWN = "unknown",
}

export interface VerificationError {
    reason: VerificationFailureReason;
    /** Human readable detail, for logs: not meant to be parsed. */
    message: string;
}

/**
 * Outcome of a verification. Every check is run, so `errors` lists all
 * the problems found rather than only the first one.
 */
export interface VerificationResult {
    valid: boolean;
    errors: VerificationError[];
}

/** Accumulates verification errors and builds the final result. */
export class VerificationErrors {
    private readonly errors: VerificationError[] = [];

    add(reason: VerificationFailureReason, message: string): void {
        this.errors.push({reason, message});
    }

    addAll(errors: VerificationError[]): void {
        this.errors.push(...errors);
    }

    isEmpty(): boolean {
        return this.errors.length === 0;
    }

    toResult(): VerificationResult {
        return {valid: this.errors.length === 0, errors: [...this.errors]};
    }

    static failure(reason: VerificationFailureReason, message: string): VerificationResult {
        return {valid: false, errors: [{reason, message}]};
    }
}
