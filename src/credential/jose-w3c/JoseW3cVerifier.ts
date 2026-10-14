import { JoseW3cCredential } from "./JoseW3cCredential";
import {ICredentialVerifier} from "../../core/ICredentialVerifier";
import {ICredential} from "../../core/ICredential";
import {VerificationResult} from "../../core/VerificationResult";
import {JoseW3cPresentation} from "./JoseW3cPresentation";
import {CredentialVerificationFailureReason} from "../../core/CredentialVerificationFailureReason";
import {IPresentationVerifier} from "../../core/IPresentationVerifier";
import {IW3cCredentialVerifier, IW3cPresentationVerifier} from "../../core/types/w3c/W3cJoseCrypto";

export type JoseW3cPresentationVerifierOptions = {
  holder: IW3cPresentationVerifier,
  issuer: IW3cPresentationVerifier,
}

export type JoseW3cCredentialVerifierOptions = {
  issuer: IW3cCredentialVerifier,
}
export class JoseW3cVerifier
    implements
        ICredentialVerifier<JoseW3cCredential, JoseW3cCredentialVerifierOptions>,
        IPresentationVerifier<JoseW3cPresentation,JoseW3cPresentationVerifierOptions>
{
  async verifyPresentation(
      presentation: JoseW3cPresentation,
      options: JoseW3cPresentationVerifierOptions
  ): Promise<VerificationResult> {
    if (presentation.getFormat() !== "jwt_vc_json") {
      return { valid: false, reasons: [CredentialVerificationFailureReason.UNSUPPORTED_FORMAT] };
    }

    const { holder, issuer } = options;
    const now = new Date();

    const issuedAt = presentation.getPresentationIssuedAt();
    const validUntil = presentation.getCredentialValidUntil();

    if (validUntil && now > validUntil) {
      return { valid: false, reasons: [CredentialVerificationFailureReason.EXPIRED] };
    }

    if (issuedAt && now < issuedAt) {
      return { valid: false, reasons: [CredentialVerificationFailureReason.NOT_YET_VALID] };
    }

    const holderVerification = await holder.verifyPresentationHolderBinding(presentation);
    if (!holderVerification) return { valid: false, reasons: [CredentialVerificationFailureReason.INVALID_HOLDER_BINDING] };

    const issuerVerification = await issuer.verifyPresentationIssuerEmission(presentation);
    if (!issuerVerification) return { valid: false, reasons: [CredentialVerificationFailureReason.INVALID_SIGNATURE] };


    return { valid: true };
  }

  async verifyCredential(
      credential: JoseW3cCredential,
      options: JoseW3cCredentialVerifierOptions
  ): Promise<VerificationResult> {
    if (credential.getFormat() !== "jwt_vc_json") {
      return { valid: false, reasons: [CredentialVerificationFailureReason.UNSUPPORTED_FORMAT] };
    }




    const verifier = options.issuer
    const cred = credential as JoseW3cCredential;
    const now = new Date();

    const issuedAt = cred.getValidFrom();
    const validUntil = cred.getValidUntil();

    if (validUntil && now > validUntil) {
      return { valid: false, reasons: [CredentialVerificationFailureReason.EXPIRED] };
    }

    if (issuedAt && now < issuedAt) {
      return { valid: false, reasons: [CredentialVerificationFailureReason.NOT_YET_VALID] };
    }

    const verified = await verifier.verifyCredentialIssuerSignature(cred);
    if (!verified) return { valid: false, reasons: [CredentialVerificationFailureReason.INVALID_SIGNATURE] };

    return { valid: true };
  }
}
