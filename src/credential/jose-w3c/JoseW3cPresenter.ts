import { JoseW3cCredential } from "./JoseW3cCredential";
import { JoseW3cPresentation } from "./JoseW3cPresentation";
import {W3cEnvelopedVerifiableCredential, W3cVerifiablePresentation} from "../../core/types/w3c/W3cVerifiablePresentation";
import {ICredential} from "../../core/ICredential";
import {IPresentationRequest} from "../../core/IPresentationRequest";
import {ICredentialPresenter} from "../../core/ICredentialPresenter";
import {EnvelopedJoseCredential} from "./EnvelopedJoseCredential";
import {IIdentity} from "../../core/ISigner";
import {IW3cPresentationSigner} from "../../core/types/w3c/W3cJoseCrypto";

export interface JoseW3cPresentationOptions extends IPresentationRequest {
  holder: IIdentity & IW3cPresentationSigner,
  presentationId?: string;
  context?: string | string[]
}
export class JoseW3cPresenter
    implements
        ICredentialPresenter<JoseW3cCredential, JoseW3cPresentation, JoseW3cPresentationOptions> {
  async issuePresentation(
    credential: ICredential,
    options: JoseW3cPresentationOptions
  ): Promise<JoseW3cPresentation> {
    if (credential.getFormat() !== "jwt_vc_json") {
      throw new Error("Credential format not supported");
    }
    const signer = options.holder
    const holder = await signer.getIdentity();
    const id = `urn:uuid:${globalThis.crypto.randomUUID()}`;
    const cred = credential as JoseW3cCredential;


    const now = Math.floor(Date.now() / 1000);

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
