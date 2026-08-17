import { CredentialVerificationFailureReason } from "./CredentialVerificationFailureReason";

export type VerificationResult =
  | { valid: true }
  | {
      valid: false;
      reason: CredentialVerificationFailureReason;
      detail?: string;
    };
