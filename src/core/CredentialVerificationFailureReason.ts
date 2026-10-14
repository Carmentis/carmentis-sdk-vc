export enum CredentialVerificationFailureReason {
    EXPIRED = "expired",
    NOT_YET_VALID = "not_yet_valid",
    INVALID_SIGNATURE = "invalid_signature",
    INVALID_HOLDER_BINDING = "invalid_holder_binding",
    UNTRUSTED_ISSUER = "untrusted_issuer",
    UNSUPPORTED_FORMAT = "unsupported_format",
    REVOKED = "revoked",
    MALFORMED = "malformed",
    UNKNOWN = "unknown",
}
