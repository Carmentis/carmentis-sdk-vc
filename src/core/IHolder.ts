import { CredentialFormat } from "./CredentialFormat";
import { ICredential } from "./ICredential";
import { IPresentation } from "./IPresentation";
import { IPresentationRequest } from "./IPresentationRequest";
import { ISigner } from "./ISigner";

/**
 * Builds a presentation for a single credential, holder-signing/binding
 * it as required by the credential's format.
 */
export interface IHolder<
  TCredentialPresentationOptions = unknown,
  TSigner extends ISigner = ISigner
> {
  getSupportedCredentialFormats(): CredentialFormat[];

  /**
   * Presents a credential.
   * @param signer The holder of the credential.
   * @param credential The credential to present.
   * @param request The presentation request.
   * @param options
   */
  present(
    signer: TSigner,
    credential: ICredential,
    request: IPresentationRequest,
    options?: TCredentialPresentationOptions
  ): Promise<IPresentation>;
}
