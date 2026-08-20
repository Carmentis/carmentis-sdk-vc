
import { JwtW3cCredential } from "./JwtW3cCredential";
import { JwtW3cIssueOptions } from "./JwtW3cIssueOptions";
import { JwtW3cCredentialPayload } from "./JwtW3cCredentialPayload";
import { W3cVerifiableCredential } from "./W3cVerifiableCredential";
import {ICredentialIssuer} from "../../core/ICredentialIssuer";
import {Claim} from "../../core/Claim";
import {ICredential} from "../../core/ICredential";
import {SignJWT} from "jose";
import {JwtW3cPresentationPayload} from "./JwtW3cPresentationPayload";
import {JwtW3cPresentation} from "./JwtW3cPresentation";
import {ICryptoCredentialSigner} from "../../core/ISigner";

export class JwtW3cIssuer implements ICredentialIssuer<JwtW3cCredentialPayload, JwtW3cCredential, JwtW3cIssueOptions> {


  async issue(
      signer: ICryptoCredentialSigner<JwtW3cCredentialPayload, JwtW3cCredential>,
      claims: Claim[],
      options: JwtW3cIssueOptions
  ): Promise<ICredential> {

    const credentialSubject: Record<string, unknown> = {};
    for (const claim of claims) {
      this.setClaimAtPath(credentialSubject, claim.path, claim.claim);
    }

    const issuer = await signer.getIdentity();
    const vc: W3cVerifiableCredential = {
      "@context": options.context || [
        "https://www.w3.org/2018/credentials/v1",
      ],
      type: options.type || "VerifiableCredential",
      issuer: issuer,
      issuanceDate: options.issuanceDate?.toISOString(),
      expirationDate: options.expirationDate?.toISOString(),
      credentialSubject: {
        ...credentialSubject,
        ...(options.credentialSubjectId && { id: options.credentialSubjectId }),
      },
      ...(options.credentialId && { id: options.credentialId }),
      ...(options.credentialStatus && { credentialStatus: options.credentialStatus }),
    };

    const now = Math.floor(Date.now() / 1000);
    const payload: JwtW3cCredentialPayload = {
      iss: issuer,
      vc,
      iat: now,
      ...(options.issuanceDate && {
        iat: Math.floor(options.issuanceDate.getTime() / 1000),
      }),
      ...(options.expirationDate && {
        exp: Math.floor(options.expirationDate.getTime() / 1000),
      }),
      ...(options.credentialSubjectId && {
        sub: options.credentialSubjectId,
      }),
    };

    return await signer.signCredential(payload)
    /*
    const header = Buffer.from(
      JSON.stringify({ alg: "EdDSA", typ: "JWT" })
    ).toString("base64url");

    const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const signingInput = `${header}.${body}`;

    const signature = await signer.sign(
      signingInput
    );
    const signatureB64 = signature.toString("base64url");

    const jwt = `${signingInput}.${signatureB64}`;
    return JwtW3cCredential.fromCompactJwt(jwt);

     */
  }

  private setClaimAtPath(
    obj: Record<string, unknown>,
    path: string,
    value: unknown
  ): void {
    const parts = path.split("/").filter((p) => p);
    let current: any = obj;

    for (let i = 0; i < parts.length - 1; i++) {
      const part = parts[i];
      if (!(part in current)) {
        current[part] = {};
      }
      current = current[part];
    }

    current[parts[parts.length - 1]] = value;
  }
}
