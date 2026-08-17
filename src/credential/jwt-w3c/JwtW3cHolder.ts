import { JwtW3cCredential } from "./JwtW3cCredential";
import { JwtW3cPresentation } from "./JwtW3cPresentation";
import { JwtW3cPresentationOptions } from "./JwtW3cPresentationOptions";
import { JwtW3cPresentationPayload } from "./JwtW3cPresentationPayload";
import { W3cVerifiablePresentation } from "./W3cVerifiablePresentation";
import {IHolder} from "../../core/IHolder";
import {ISigner} from "../../core/ISigner";
import {ICredential} from "../../core/ICredential";
import {IPresentationRequest} from "../../core/IPresentationRequest";
import {IPresentation} from "../../core/IPresentation";

export class JwtW3cHolder implements IHolder<JwtW3cPresentationOptions> {
  getSupportedCredentialFormats() {
    return ["jwt_vc_json"];
  }

  async present(
    signer: ISigner,
    credential: ICredential,
    request: IPresentationRequest,
    options?: JwtW3cPresentationOptions
  ): Promise<IPresentation> {
    if (credential.getFormat() !== "jwt_vc_json") {
      throw new Error("Credential format not supported");
    }

    const cred = credential as JwtW3cCredential;

    const disclosedClaims = credential.getClaims();
    const filteredClaims = disclosedClaims.filter((claim) =>
      request.disclosedClaims.some(
        (filter) =>
          !filter.path || claim.path.startsWith(filter.path)
      )
    );

    const vp: W3cVerifiablePresentation = {
      "@context": options?.context || [
        "https://www.w3.org/2018/credentials/v1",
      ],
      type: options?.type || "VerifiablePresentation",
      verifiableCredential: [cred.serialize()],
      ...(options?.holder && { holder: options.holder }),
      ...(options?.presentationId && { id: options.presentationId }),
    };

    const now = Math.floor(Date.now() / 1000);
    const payload: JwtW3cPresentationPayload = {
      iss: options?.holder || request.audience,
      aud: request.audience,
      vp,
      iat: now,
      nonce: request.nonce,
    };

    const header = Buffer.from(
      JSON.stringify({ alg: "EdDSA", typ: "JWT" })
    ).toString("base64url");

    const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const signingInput = `${header}.${body}`;

    const signature = await signer.sign(
      Buffer.from(signingInput, "utf-8")
    );
    const signatureB64 =
      signature instanceof Uint8Array
        ? Buffer.from(signature).toString("base64url")
        : (signature as any).toString("base64url");

    const jwt = `${signingInput}.${signatureB64}`;
    return new JwtW3cPresentation(jwt, payload, filteredClaims);
  }
}
