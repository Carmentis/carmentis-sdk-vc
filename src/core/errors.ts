/**
 * Error codes of the exceptions thrown by the SDK.
 *
 * Exceptions are reserved to programming errors and unusable inputs
 * (malformed token, unsupported key...). A credential or presentation
 * that is well-formed but does not pass verification is NOT reported by
 * an exception: the verifiers return a `VerificationResult` instead.
 */
export enum VcErrorCode {
    MALFORMED = "malformed",
    UNSUPPORTED_FORMAT = "unsupported_format",
    UNSUPPORTED_ALGORITHM = "unsupported_algorithm",
    UNSUPPORTED_KEY = "unsupported_key",
    UNRESOLVABLE_KEY = "unresolvable_key",
    INVALID_ARGUMENT = "invalid_argument",
    HOLDER_KEY_MISMATCH = "holder_key_mismatch",
    DCQL_NOT_SATISFIABLE = "dcql_not_satisfiable",
    /** A status list cannot be fetched or is not acceptable. */
    STATUS_UNAVAILABLE = "status_unavailable",
}

export class VcError extends Error {
    constructor(
        readonly code: VcErrorCode,
        message: string,
        options?: { cause?: unknown },
    ) {
        super(message, options);
        this.name = "VcError";
    }
}
