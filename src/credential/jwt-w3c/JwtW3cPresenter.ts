import { JwtW3cCredential } from "./JwtW3cCredential";
import { JwtW3cPresentation } from "./JwtW3cPresentation";
import { JwtW3cPresentationPayload } from "./types/JwtW3cPresentationPayload";
import { W3cVerifiablePresentation } from "./types/W3cVerifiablePresentation";
import {ICredential} from "../../core/ICredential";
import {IPresentationRequest} from "../../core/IPresentationRequest";
import {ICredentialPresenter} from "../../core/ICredentialPresenter";
import {ICryptoPresentationSigner} from "../../core/ISigner";
import * as crypto from "node:crypto";

export interface JwtW3cPresentationOptions extends IPresentationRequest {
  presentationId?: string;
  type?: string | string[];
  context?: string | (string | Record<string, unknown>)[];
  jti?: string;
}
export class JwtW3cPresenter implements ICredentialPresenter<JwtW3cCredential, JwtW3cPresentationPayload, JwtW3cPresentation, JwtW3cPresentationOptions> {
  async issuePresentation(
    signer: ICryptoPresentationSigner<JwtW3cPresentationPayload, JwtW3cPresentation>,
    credential: ICredential,
    options: JwtW3cPresentationOptions
  ): Promise<JwtW3cPresentation> {
    if (credential.getFormat() !== "jwt_vc_json") {
      throw new Error("Credential format not supported");
    }

    const cred = credential as JwtW3cCredential;
    const vp: W3cVerifiablePresentation = {
      "@context": options?.context || [
        "https://www.w3.org/2018/credentials/v1",
      ],
      type: options?.type || "VerifiablePresentation",
      verifiableCredential: [cred.serialize()],
      ...(options?.presentationId && { id: options.presentationId }),
    };

    const issuer = await signer.getIdentity();
    const now = Math.floor(Date.now() / 1000);
    const jti = options.jti || `urn:uuid:${crypto.randomUUID()}`;
    const payload: JwtW3cPresentationPayload = {
      iss: issuer,
      aud: options.audience,
      vp,
      iat: now,
      jti,
      nonce: options.nonce,
    };

    return signer.signPresentation(payload)
  }
}
