import type {IIssuer} from "../../core/Issuer";
import type { ISigner } from "../../crypto/ISigner";
import { SdJwtCredential, type ISdJwtVcPayload } from "./SdJwtCredential";
import type { ICredentialIssuerInfo, ICredentialValidity } from "../../core/Credential";

/**
 * Options for issuing an SD-JWT VC credential.
 */
export interface ISdJwtIssuanceOptions {
  /** The private key or signer to sign the credential */
  signer: ISigner;
  /** Issuer information */
  issuer: ICredentialIssuerInfo;
  /** Credential validity period */
  validity: ICredentialValidity;
  /** Optional subject ID */
  subjectId?: string;
}

/**
 * SD-JWT VC credential issuer.
 * Handles creation and signing of SD-JWT VC credentials.
 */
export class SdJwtIssuer
  implements IIssuer<Record<string, unknown>, ISdJwtIssuanceOptions, SdJwtCredential>
{
  /**
   * Issue an SD-JWT VC credential.
   * @param claims The claims to include in the credential
   * @param options Issuance options including signer and issuer information
   * @returns The issued SD-JWT credential
   */
  async issue(
    claims: Record<string, unknown>,
    options: ISdJwtIssuanceOptions
  ): Promise<SdJwtCredential> {
    // Build JWT payload
    const now = Math.floor(Date.now() / 1000);
    const payload: ISdJwtVcPayload = {
      iss: options.issuer.id,
      vct: "https://credentials.example.com/id",
      iat: now,
      ...claims,
    };

    if (options.subjectId) {
      payload.sub = options.subjectId;
    }

    if (options.validity.validUntil) {
      payload.exp = Math.floor(options.validity.validUntil.getTime() / 1000);
    }

    // Encode payload as base64url
    const payloadStr = JSON.stringify(payload);
    const payloadB64 = Buffer.from(payloadStr, "utf8").toString("base64url");

    // Create JWT structure (header.payload.signature)
    const headerStr = JSON.stringify({
      alg: options.signer.getAlgorithm(),
      typ: "vc+sd-jose-w3c",
      kid: options.signer.getKeyId(),
    });
    const headerB64 = Buffer.from(headerStr, "utf8").toString("base64url");

    // Sign the JWT
    const signatureData = Buffer.from(`${headerB64}.${payloadB64}`, "utf8");
    const signatureBytes = await options.signer.sign(signatureData);
    const signatureB64 = Buffer.from(signatureBytes).toString("base64url");

    // Create the compact JWT
    const compact = `${headerB64}.${payloadB64}.${signatureB64}`;

    // Return the credential
    return SdJwtCredential.fromCompact(compact);
  }
}
