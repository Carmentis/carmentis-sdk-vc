import type { CredentialFormat } from "./CredentialFormat";
import type { Credential } from "./Credential";

export interface IPresentation {
  readonly format: CredentialFormat;
  readonly credentials: readonly Credential[];
  readonly holderBound: boolean;
  readonly raw: string | Uint8Array;
}
