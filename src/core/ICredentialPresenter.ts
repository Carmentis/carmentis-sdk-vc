import {CredentialFormat} from "./CredentialFormat";
import {ICredential} from "./ICredential";
import {IPresentationRequest} from "./IPresentationRequest";
import {IPresentation} from "./IPresentation";
import {ICryptoPresentationSigner} from "./ISigner";

/**
 * Issues presentations for a credential.
 */
export interface ICredentialPresenter<
    TCredential extends ICredential,
    TPresentationPayload,
    TPresentation extends IPresentation,
    TCredentialPresenterOptions extends IPresentationRequest = IPresentationRequest
> {

    /**
     * Presents a credential.
     * @param signer The holder of the credential.
     * @param credential The credential to present.
     * @param options
     */
    issuePresentation(
        signer: ICryptoPresentationSigner<TPresentationPayload, TPresentation>,
        credential: TCredential,
        options : TCredentialPresenterOptions
    ): Promise<TPresentation>;
}
