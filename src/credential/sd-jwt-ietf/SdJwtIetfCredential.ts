import { base64url } from "jose";
import { ICredential } from "../../core/ICredential";
import { CredentialFormat } from "../../core/CredentialFormat";
import {
  W3cVerifiableCredential,
} from "../../core/types/w3c/W3cVerifiableCredential";
import {
  SD_JWT_SEPARATOR,
} from "./SdJwtDisclosures";
import {AbstractW3cCredential} from "../AbstractW3cCredential";
import {decodeSdJwt, SDJwtInstance} from "@sd-jwt/core";
import {digest} from "@sd-jwt/crypto-browser";
import * as v from 'valibot'
import {Jwt, JwtSchema} from "../../core/types/w3c/jose/Jwt";
import {IDcqlCredential} from "../../dcql/IDcqlMatching";
import {DcqlCredential} from "dcql";

/** Key holding the digests of the blinded members of an object. */
const SD_KEY = "_sd";

/**
 * A W3C verifiable credential carried in an SD-JWT: the issuer-signed
 * JWT holds the `vc` claim with its blinded members replaced by
 * digests, and the disclosures that reveal them are appended to the
 * compact serialization.
 *
 * Holding a disclosure is what discloses a claim, so `getClaims()`
 * reports the payload's visible members *plus* whatever the attached
 * disclosures reveal. Digests with no matching disclosure — claims the
 * holder withheld — are reported separately by
 * `getUndisclosedDigests()`.
 */
export class SdJwtIetfCredential<TClaims = Jwt> implements IDcqlCredential, ICredential<TClaims> {
  private readonly raw: string;
  private readonly payload: Jwt

  private constructor(
    raw: string,
  ) {
    this.payload = v.parse(
        JwtSchema,
        SdJwtIetfCredential.decodePayload(raw.split(".")[1])
    );
    this.raw = raw;
  }

  async getDcqlCredential(): Promise<DcqlCredential> {
    const claims = await this.getClaims();
    // DCQL models `vct` as a single string: when the issuer provided a
    // list of types, the first (most specific) one is used.
    const vct = this.payload.vct;
    const cred: DcqlCredential =  {
      cryptographic_holder_binding: true,
      credential_format: 'dc+sd-jwt',
      claims: claims as any,
      vct: (Array.isArray(vct) ? vct[0] : vct as string | undefined) ?? 'VerifiableCredential',
    };
    return cred;
  }

  getSubjectIdentity(): string {
    if (!this.payload.sub) throw new Error('No subject defined');
    return this.payload.sub
  }
    getIssuerIdentity(): string {
        return this.payload.iss
    }
    getValidFrom(): Date | undefined {
      if (!this.payload.nbf) return undefined;
      const nbf = this.payload.nbf;
      return new Date(nbf * 1000);
    }
    getValidUntil(): Date | undefined {
      if (!this.payload.exp) return undefined;
      const exp = this.payload.exp;
      return new Date(exp * 1000);
    }

  /**
   * Parses the compact serialization
   * `<jwt>~<disclosure>~...~`.
   *
   * This does NOT verify the issuer's signature, nor that the attached
   * disclosures actually hash to digests present in the payload — that
   * is the verifier's job.
   */
  static fromCompact(compact: string): SdJwtIetfCredential {
    const segments = compact.split(SD_JWT_SEPARATOR);
    const jwt = segments[0];
    if (jwt.split(".").length !== 3) {
      throw new Error("Invalid SD-JWT: expected a 3-part issuer-signed JWT");
    }

    return new SdJwtIetfCredential(compact);
  }

  getFormat(): CredentialFormat {
    return "vc+sd-jwt";
  }


  /**
   * Claims of `credentialSubject`, both the visible members and those
   * revealed by the attached disclosures, at identical paths either
   * way — a consumer should not have to care which of the two a claim
   * came from.
   *
   * Paths follow `JwtW3cCredential`: relative to `credentialSubject`
   * (`/familyName`, `/address/city`), indexed per subject when the
   * credential carries several.
   */
  async getClaims() {
    const serialize = this.serialize();
    const sdJwtInstance = new SDJwtInstance({
      hasher: digest,
    })
    const claims = await sdJwtInstance.getClaims(serialize);
    return claims as TClaims;
  }

  isSecured(): boolean {
    return true;
  }

  isSupportingSelectiveDisclosure(): boolean {
    return true;
  }

  serialize(): string {
    return this.raw;
  }

  private static decodePayload(encoded: string): W3cVerifiableCredential {
    const json = new TextDecoder().decode(base64url.decode(encoded));
    return JSON.parse(json);
  }

}
