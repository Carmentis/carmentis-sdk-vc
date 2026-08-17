export type CredentialVerificationFailureReason =
  | "expired"
  | "not_yet_valid"
  | "invalid_signature"
  | "untrusted_issuer"
  | "unsupported_format"
  | "revoked"
  | "malformed";
