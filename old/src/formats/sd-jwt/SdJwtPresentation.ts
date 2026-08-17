import type { IPresentation } from "../../core/IPresentation";
import type { Credential } from "../../core/Credential";
import type { CredentialFormat } from "../../core/CredentialFormat";
import { SdJwtCredential } from "./SdJwtCredential";

/**
 * SD-JWT VC presentation.
 * Represents a presented SD-JWT credential with selective disclosure applied.
 */
export class SdJwtPresentation implements IPresentation {
  private readonly _format: CredentialFormat;
  private readonly _credentials: readonly Credential[];
  private readonly _holderBound: boolean;
  private readonly _raw: string;

  get format(): CredentialFormat {
    return this._format;
  }

  get credentials(): readonly Credential[] {
    return this._credentials;
  }

  get holderBound(): boolean {
    return this._holderBound;
  }

  get raw(): string {
    return this._raw;
  }

  constructor(
    format: CredentialFormat,
    raw: string,
    credential: SdJwtCredential,
    holderBound: boolean
  ) {
    this._format = format;
    this._raw = raw;
    this._credentials = [credential];
    this._holderBound = holderBound;
  }
}
