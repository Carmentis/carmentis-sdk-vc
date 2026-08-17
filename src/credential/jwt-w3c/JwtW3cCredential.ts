
import { JwtW3cPayload } from "./JwtW3cPayload";
import { W3cVerifiableCredential } from "./W3cVerifiableCredential";
import {ICredential} from "../../core/ICredential";
import {IIssuerVerifier} from "../../core/IIssuerVerifier";
import {ClaimFilter} from "../../core/ClaimFilter";
import {Claim} from "../../core/Claim";

export class JwtW3cCredential implements ICredential<string, string> {
  private readonly raw: string;
  private readonly payload: JwtW3cPayload;
  private readonly vc: W3cVerifiableCredential;

  private constructor(raw: string, payload: JwtW3cPayload) {
    this.raw = raw;
    this.payload = payload;
    this.vc = payload.vc;
  }

  static fromCompactJwt(jwt: string): JwtW3cCredential {
    const parts = jwt.split(".");
    if (parts.length !== 3) {
      throw new Error("Invalid JWT format: expected 3 parts");
    }

    const payload = JwtW3cCredential.decodePayload(parts[1]);
    if (!payload.vc) {
      throw new Error("Invalid W3C JWT: missing 'vc' claim");
    }

    return new JwtW3cCredential(jwt, payload);
  }

  getFormat(): string {
    return "jwt_vc_json";
  }

  getSubjectIdentity(): string {
    return this.payload.sub || "";
  }

  getIssuerIdentity(): string {
    return this.payload.iss;
  }

  getIssuerVerifier(): IIssuerVerifier<string> {
    return {
      getSupportedCredentialFormats: () => ["jwt_vc_json"],
      getIdentity: () => this.payload.iss,
    };
  }

  getClaims(filter?: ClaimFilter): Claim[] {
    const claims: Claim[] = [];
    const subjects = Array.isArray(this.vc.credentialSubject)
      ? this.vc.credentialSubject
      : [this.vc.credentialSubject];

    subjects.forEach((subject, idx) => {
      const subjectPath = subjects.length > 1 ? `/credentialSubject/${idx}` : "";
      this.flattenClaims(subject, subjectPath, claims);
    });

    return filter ? this.filterClaims(claims, filter) : claims;
  }

  getIssuedAt(): Date | undefined {
    if (this.payload.iat) {
      return new Date(this.payload.iat * 1000);
    }
    return undefined;
  }

  getValidUntil(): Date | undefined {
    if (this.payload.exp) {
      return new Date(this.payload.exp * 1000);
    }
    return undefined;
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

  getVerifiableCredential(): W3cVerifiableCredential {
    return this.vc;
  }

  getPayload(): JwtW3cPayload {
    return this.payload;
  }

  private static decodePayload(encoded: string): JwtW3cPayload {
    const json = Buffer.from(encoded, "base64url").toString("utf-8");
    return JSON.parse(json);
  }

  private flattenClaims(
    obj: Record<string, unknown>,
    basePath: string,
    claims: Claim[]
  ): void {
    Object.entries(obj).forEach(([key, value]) => {
      const path = basePath ? `${basePath}/${key}` : `/${key}`;
      claims.push({ path, claim: value });

      if (
        value !== null &&
        typeof value === "object" &&
        !Array.isArray(value) &&
        !(value instanceof Date)
      ) {
        this.flattenClaims(value as Record<string, unknown>, path, claims);
      }
    });
  }

  private filterClaims(claims: Claim[], filter: ClaimFilter): Claim[] {
    return claims.filter((claim) => {
      if (filter.path && !claim.path.startsWith(filter.path)) {
        return false;
      }
      return true;
    });
  }
}
