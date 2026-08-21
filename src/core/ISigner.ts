import {ICredential} from "./ICredential";
import {IPresentation} from "./IPresentation";

export interface ICryptoCredentialSigner<TCredentialIn, TCredential> {
    getIdentity(): Promise<string>
    signCredential(payload: TCredentialIn): Promise<TCredential>
}


export interface ICryptoPresentationSigner<TPresentationIn, TPresentation extends IPresentation> {
    getIdentity(): Promise<string>
    signPresentation(payload: TPresentationIn): Promise<TPresentation>
}

export interface ICryptoCredentialVerifier<TCredential extends ICredential> {
    getIdentity(): Promise<string>
    verifyCredentialIssuerEmission(credential: TCredential): Promise<boolean>
}

export interface ICryptoPresentationVerifier<TPresentation extends IPresentation> {
    getIdentity(): Promise<string>
    verifyPresentationHolderBinding(presentation: TPresentation): Promise<boolean>
    verifyPresentationIssuerEmission(presentation: TPresentation): Promise<boolean>
}


