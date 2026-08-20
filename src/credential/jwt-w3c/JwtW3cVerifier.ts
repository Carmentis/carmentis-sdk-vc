import { JwtW3cCredential } from "./JwtW3cCredential";
import {ICredentialVerifier} from "../../core/ICredentialVerifier";
import {ICredential} from "../../core/ICredential";
import {VerificationResult} from "../../core/VerificationResult";
import {JwtW3cPresentation} from "./JwtW3cPresentation";
import {ICryptoCredentialVerifier, ICryptoPresentationVerifier} from "../../core/ISigner";
import {CredentialVerificationFailureReason} from "../../core/CredentialVerificationFailureReason";

export class JwtW3cVerifier implements ICredentialVerifier<JwtW3cCredential, JwtW3cPresentation> {
  async verifyPresentation(
      holderVerifier: ICryptoPresentationVerifier<JwtW3cPresentation>,
      issuerVerifier: ICryptoPresentationVerifier<JwtW3cPresentation>,
      presentation: JwtW3cPresentation
  ): Promise<VerificationResult> {
    if (presentation.getFormat() !== "jwt_vc_json") {
      return { valid: false, reason: CredentialVerificationFailureReason.UNSUPPORTED_FORMAT };
    }

    const now = new Date();

    const issuedAt = presentation.getPresentationIssuedAt();
    const validUntil = presentation.getCredentialValidUntil();

    if (validUntil && now > validUntil) {
      return { valid: false, reason: CredentialVerificationFailureReason.EXPIRED };
    }

    if (issuedAt && now < issuedAt) {
      return { valid: false, reason: CredentialVerificationFailureReason.NOT_YET_VALID };
    }

    const holderVerification = await holderVerifier.verifyPresentationHolderBinding(presentation);
    if (!holderVerification) return { valid: false, reason: CredentialVerificationFailureReason.INVALID_HOLDER_BINDING };

    const issuerVerification = await issuerVerifier.verifyPresentationIssuerEmission(presentation);
    if (!issuerVerification) return { valid: false, reason: CredentialVerificationFailureReason.INVALID_SIGNATURE };


    return { valid: true };
  }

  async verifyCredential(
      verifier: ICryptoCredentialVerifier<JwtW3cCredential>,
      credential: ICredential
  ): Promise<VerificationResult> {
    if (credential.getFormat() !== "jwt_vc_json") {
      return { valid: false, reason: CredentialVerificationFailureReason.UNSUPPORTED_FORMAT };
    }



    const cred = credential as JwtW3cCredential;
    const now = new Date();

    const issuedAt = cred.getIssuedAt();
    const validUntil = cred.getValidUntil();

    if (validUntil && now > validUntil) {
      return { valid: false, reason: CredentialVerificationFailureReason.EXPIRED };
    }

    if (issuedAt && now < issuedAt) {
      return { valid: false, reason: CredentialVerificationFailureReason.NOT_YET_VALID };
    }

    const verified = await verifier.verifyCredentialIssuerEmission(cred);
    if (!verified) return { valid: false, reason: CredentialVerificationFailureReason.INVALID_SIGNATURE };

    return { valid: true };
  }
}
