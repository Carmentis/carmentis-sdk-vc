import { JoseW3cCredential } from "./JoseW3cCredential";
import { JoseW3cPresentation } from "./JoseW3cPresentation";
import {W3cEnvelopedVerifiableCredential, W3cVerifiablePresentation} from "../../core/types/w3c/W3cVerifiablePresentation";
import {ICredential} from "../../core/ICredential";
import {IPresentationRequest} from "../../core/IPresentationRequest";
import {ICredentialPresenter} from "../../core/ICredentialPresenter";
import {ICryptoPresentationSigner} from "../../core/ISigner";
import * as crypto from "node:crypto";
import {EnvelopedJoseCredential} from "./jwt-w3c/EnvelopedJoseCredential";

export interface JoseW3cPresentationOptions extends IPresentationRequest {
  presentationId?: string;
  context?: string | string[]
}
export class JwtW3cPresenter implements ICredentialPresenter<JoseW3cCredential, W3cVerifiablePresentation, JoseW3cPresentation, JoseW3cPresentationOptions> {
  async issuePresentation(
    signer: ICryptoPresentationSigner<W3cVerifiablePresentation, JoseW3cPresentation>,
    credential: ICredential,
    options: JoseW3cPresentationOptions
  ): Promise<JoseW3cPresentation> {
    if (credential.getFormat() !== "jwt_vc_json") {
      throw new Error("Credential format not supported");
    }

    const holder = await signer.getIdentity();
    const id = `urn:uuid:${crypto.randomUUID()}`;
    const cred = credential as JoseW3cCredential;


    const now = Math.floor(Date.now() / 1000);
    /*
    const payload: JwtW3cPresentationPayload = {
      iss: issuer,
      aud: options.audience,
      vp,
      iat: now,
      jti,
      nonce: options.nonce,
    };

     */

    const envelopedVerifiableCredential: W3cEnvelopedVerifiableCredential = {
      "@context": "https://www.w3.org/ns/credentials/v2",
      type: ["EnvelopedVerifiableCredential"],
      id: EnvelopedJoseCredential.encodeJwtCredentialToUri(cred),
    };

    const nonce = options.nonce;
    return signer.signPresentation({
      "@context": options?.context || [
        "https://www.w3.org/2018/credentials/v1",
      ],
      id,
      ...(holder && { holder }),
      type: "VerifiablePresentation",
      verifiableCredential: [envelopedVerifiableCredential],
      ...(options?.presentationId && { id: options.presentationId }),
      proof: {
        type: "JwtProof2020",
        ...(nonce && { challenge: nonce })
      }
    })
  }
}
