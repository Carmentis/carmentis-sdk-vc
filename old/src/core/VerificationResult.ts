import type { CredentialFormat } from "./CredentialFormat";
import type { ICredentialIssuerInfo } from "./Credential";
import type { IClaimsDisclosure } from "./IClaimsDisclosure";

export interface IVerificationIssue {
  readonly code: string;
  readonly message: string;
  readonly details?: unknown;
}

export interface IVerificationResult {
  readonly format: CredentialFormat;
  readonly valid: boolean;
  readonly signatureValid: boolean;
  readonly notExpired: boolean;
  readonly statusOk: boolean;
  readonly issuer: ICredentialIssuerInfo;
  readonly claims: IClaimsDisclosure;
  readonly errors: readonly IVerificationIssue[];
}
