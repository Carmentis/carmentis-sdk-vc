import type { Holder } from "../../core/Holder";
import { SdJwtCredential } from "./SdJwtCredential";
import { SdJwtPresentation } from "./SdJwtPresentation";

/**
 * Options for presenting an SD-JWT VC credential.
 */
export interface ISdJwtPresentationOptions {
  /** Claims to disclose (paths matching the credential's claims) */
  discloseClaims?: string[];
  /** Whether to bind to a holder (KB-JWT) */
  holderBinding?: boolean;
}

/**
 * SD-JWT VC credential holder.
 * Handles presentation of SD-JWT credentials with selective disclosure.
 */
export class SdJwtHolder
  implements IHolder<SdJwtCredential, ISdJwtPresentationOptions, SdJwtPresentation>
{
  /**
   * Present an SD-JWT credential with optional selective disclosure.
   * @param credential The SD-JWT credential to present
   * @param options IPresentation options
   * @returns The presentation
   */
  async present(
    credential: SdJwtCredential,
    options?: ISdJwtPresentationOptions
  ): Promise<SdJwtPresentation> {
    // TODO: Implement selective disclosure filtering
    // For now, present all claims

    return new SdJwtPresentation(
      credential.format,
      credential.raw,
      credential,
      options?.holderBinding ?? false
    );
  }
}
