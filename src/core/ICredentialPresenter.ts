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
    TPresentation extends IPresentation<any>,
    TCredentialPresenterOptions extends IPresentationRequest = IPresentationRequest
> {

    /**
     * Presents a credential.
     * @param signer The holder of the credential.
     * @param credential The credential to present.
     * @param options
     */
    issuePresentation(
        credential: TCredential,
        options : TCredentialPresenterOptions
    ): Promise<TPresentation>;
}
