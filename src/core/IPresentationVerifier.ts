import {IPresentation} from "./IPresentation";
import {VerificationResult} from "./VerificationResult";

export interface IssuerTrustVerificationStrategy {
    isVerifierTrusted(issuerIdentity: string): Promise<boolean>;
}

export interface IPresentationVerifierOptions {
    nonce: string,
    now?: string,
    checkStatus?: boolean,
    issuerTrustVerificationStrategy?: IssuerTrustVerificationStrategy,
}

export interface IPresentationVerifier<TPresentation extends IPresentation<any>, TOptions = unknown> {
    verifyPresentation(
        presentation: TPresentation,
        options?:  TOptions,
    ): Promise<VerificationResult>;
}