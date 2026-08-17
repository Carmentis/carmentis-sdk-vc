export abstract class VcError extends Error {
  abstract readonly code: string;

  constructor(message: string, readonly cause?: unknown) {
    super(message);
    this.name = new.target.name;
  }
}

export class UnsupportedFormatError extends VcError {
  readonly code = "UNSUPPORTED_FORMAT" as const;
}

export class FormatDetectionError extends VcError {
  readonly code = "FORMAT_DETECTION_FAILED" as const;
}

export class IssuanceError extends VcError {
  readonly code = "ISSUANCE_FAILED" as const;
}

export class CredentialVerificationError extends VcError {
  readonly code = "VERIFICATION_FAILED" as const;
}
