import {W3cVerifiableCredential} from "./W3cVerifiableCredential";
import {
    JoseW3cCredentialVerifierOptions,
    JoseW3cPresentationVerifierOptions
} from "../../../credential/jose-w3c/JoseW3cVerifier";
import {JoseW3cCredential} from "../../../credential/jose-w3c/JoseW3cCredential";
import {JoseW3cPresentationOptions} from "../../../credential/jose-w3c/JoseW3cPresenter";
import {JoseW3cPresentation} from "../../../credential/jose-w3c/JoseW3cPresentation";
import {ICredential} from "../../ICredential";
import {IPresentation} from "../../IPresentation";
import {W3cVerifiablePresentation} from "./W3cVerifiablePresentation";

export interface IW3cCredentialSigner {
    signCredential(
        payload: W3cVerifiableCredential,
        options: JoseW3cCredentialVerifierOptions
    ): Promise<JoseW3cCredential>
}


export interface IW3cPresentationSigner {
    signPresentation(
        payload: W3cVerifiablePresentation,
        options?: JoseW3cPresentationOptions
    ): Promise<JoseW3cPresentation>
}

export interface IW3cCredentialVerifier {
    verifyCredentialIssuerSignature(credential: JoseW3cCredential, options?: JoseW3cCredentialVerifierOptions): Promise<boolean>
}


export interface IW3cPresentationVerifier {
    verifyPresentationHolderBinding(presentation: JoseW3cPresentation): Promise<boolean>
    verifyPresentationIssuerEmission(presentation: JoseW3cPresentation): Promise<boolean>
}



