
import { JwtW3cCredential } from "./JwtW3cCredential";
import { JwtW3cIssueOptions } from "./JwtW3cIssueOptions";
import { JwtW3cPayload } from "./JwtW3cPayload";
import { W3cVerifiableCredential } from "./W3cVerifiableCredential";
import {IIssuer} from "../../core/IIssuer";
import {ISigner} from "../../core/ISigner";
import {Claim} from "../../core/Claim";
import {ICredential} from "../../core/ICredential";

export class JwtW3cIssuer implements IIssuer<JwtW3cIssueOptions> {
  getSupportedCredentialFormats() {
    return ["jwt_vc_json"] as const;
  }

  async issue(
    signer: ISigner,
    claims: Claim[],
    options: JwtW3cIssueOptions
  ): Promise<ICredential> {
    if (!signer.getSupportedCredentialFormats().includes("jwt_vc_json")) {
      throw new Error("Signer does not support jwt_vc_json format");
    }

    const credentialSubject: Record<string, unknown> = {};
    for (const claim of claims) {
      this.setClaimAtPath(credentialSubject, claim.path, claim.claim);
    }

    const vc: W3cVerifiableCredential = {
      "@context": options.context || [
        "https://www.w3.org/2018/credentials/v1",
      ],
      type: options.type || "VerifiableCredential",
      issuer: options.issuer,
      issuanceDate: options.issuanceDate?.toISOString(),
      expirationDate: options.expirationDate?.toISOString(),
      credentialSubject: {
        ...credentialSubject,
        ...(options.credentialSubjectId && { id: options.credentialSubjectId }),
      },
      ...(options.credentialId && { id: options.credentialId }),
    };

    const now = Math.floor(Date.now() / 1000);
    const payload: JwtW3cPayload = {
      iss: options.issuer,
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
    return JwtW3cCredential.fromCompactJwt(jwt);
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
