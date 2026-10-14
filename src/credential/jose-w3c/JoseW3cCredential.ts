

import {W3cCredentialSubject, W3cVerifiableCredential} from "../../core/types/w3c/W3cVerifiableCredential";
import {ICredential} from "../../core/ICredential";
import {AbstractW3cCredential} from "../AbstractW3cCredential";
import {IDcqlCredential} from "../../dcql/IDcqlMatching";
import {DcqlCredential} from "dcql";
import {base64url} from "jose";

export class JoseW3cCredential<
    TClaims extends W3cCredentialSubject = W3cCredentialSubject
>
    extends
        AbstractW3cCredential<TClaims>
    implements
        ICredential,
        IDcqlCredential
{


  static fromCompactJwt(jwt: string): JoseW3cCredential {
    const parts = jwt.split(".");
    if (parts.length !== 3) {
      throw new Error("Invalid JWT format: expected 3 parts");
    }

    const payload = JoseW3cCredential.decodePayload(parts[1]);
    return new JoseW3cCredential(jwt, payload);
  }


  private readonly raw: string;

  private constructor(raw: string, payload: W3cVerifiableCredential) {
    super(payload);
    this.raw = raw;
  }


  async getDcqlCredential(): Promise<DcqlCredential> {
    const type = this.verifiableCredential.type;
    return {
      credential_format: 'jwt_vc_json',
      cryptographic_holder_binding: true,
      claims: this.verifiableCredential as any,
      type: typeof type === "string" ? [type] : type,
    }
  }

  getFormat(): string {
    return "jwt_vc_json";
  }


  async getClaims() {
    return this.verifiableCredential as TClaims;
  }

  isSecured(): boolean {
    return true;
  }

  isSupportingSelectiveDisclosure(): boolean {
    return false;
  }

  serialize(): string {
    return this.raw;
  }

  private static decodePayload(encoded: string): W3cVerifiableCredential {
    const json = new TextDecoder().decode(base64url.decode(encoded));
    return JSON.parse(json);
  }
}
