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

export interface IPresentationVerifier {
    verifyPresentation(
        presentation: IPresentation,
        options: IssuerTrustVerificationStrategy,
    ): Promise<VerificationResult>;
}