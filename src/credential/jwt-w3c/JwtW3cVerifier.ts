import { JwtW3cCredential } from "./JwtW3cCredential";
import {ICredentialVerifier} from "../../core/ICredentialVerifier";
import {ICredential} from "../../core/ICredential";
import {VerificationResult} from "../../core/VerificationResult";

export class JwtW3cVerifier implements ICredentialVerifier {
  getSupportedCredentialFormats() {
    return ["jwt_vc_json"];
  }

  async verify(credential: ICredential): Promise<VerificationResult> {
    if (credential.getFormat() !== "jwt_vc_json") {
      return { valid: false, reason: "unsupported_format" };
    }

    const cred = credential as JwtW3cCredential;
    const now = new Date();

    const issuedAt = cred.getIssuedAt();
    const validUntil = cred.getValidUntil();

    if (validUntil && now > validUntil) {
      return { valid: false, reason: "expired" };
    }

    if (issuedAt && now < issuedAt) {
      return { valid: false, reason: "not_yet_valid" };
    }

    return { valid: true };
  }
}
