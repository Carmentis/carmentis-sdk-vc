

import { W3cVerifiableCredential } from "../../core/types/w3c/W3cVerifiableCredential";
import {ICredential} from "../../core/ICredential";
import {ClaimFilter} from "../../core/ClaimFilter";
import {Claim} from "../../core/Claim";
import {match, P} from "ts-pattern";

export class JoseW3cCredential implements ICredential {
  private readonly raw: string;
  private readonly verifiableCredential: W3cVerifiableCredential;

  private constructor(raw: string, payload: W3cVerifiableCredential) {
    this.raw = raw;
    this.verifiableCredential = payload;
  }

  static fromCompactJwt(jwt: string): JoseW3cCredential {
    const parts = jwt.split(".");
    if (parts.length !== 3) {
      throw new Error("Invalid JWT format: expected 3 parts");
    }

    const payload = JoseW3cCredential.decodePayload(parts[1]);
    return new JoseW3cCredential(jwt, payload);
  }

  getFormat(): string {
    return "jwt_vc_json";
  }

  getSubjectIdentity(): string {
    const credentialSubjects = this.verifiableCredential.credentialSubject;
    const foundSubjectIdentities = match(credentialSubjects)
        .with(P.array(), (subjects) => {
          return subjects.map((subject) => subject.id);
        })
        .otherwise((subject) => [subject.id]);

    // return the verifiable credential subject identity only if all matches, otherwise raise an exception
    if (foundSubjectIdentities.length === 0) {
      throw new Error("Invalid JWT format: expected single subject identity, found none");
    }
    const firstId = foundSubjectIdentities[0];
    for (const id of foundSubjectIdentities) {
      if (id !== firstId) throw new Error(`Invalid ids: expected single subject identity, found ${foundSubjectIdentities.length} identities: ${foundSubjectIdentities.join(", ")}`);
    }
    return firstId;
  }

  getIssuerIdentity(): string {
    const issuer = this.verifiableCredential.issuer;
    return match(issuer)
        .with(P.string, (issuer) => issuer)
        .otherwise((issuer) => issuer.id)
  }

  getClaims(filter?: ClaimFilter): Claim[] {
    const claims: Claim[] = [];
    const subjects = Array.isArray(this.verifiableCredential.credentialSubject)
      ? this.verifiableCredential.credentialSubject
      : [this.verifiableCredential.credentialSubject];

    subjects.forEach((subject, idx) => {
      const subjectPath = subjects.length > 1 ? `/credentialSubject/${idx}` : "";
      this.flattenClaims(subject, subjectPath, claims);
    });

    return filter ? this.filterClaims(claims, filter) : claims;
  }

  getValidFrom(): Date | undefined {
    const validFrom = this.verifiableCredential.validFrom
    return validFrom ?
        new Date(validFrom) :
        undefined;
  }

  getValidUntil(): Date | undefined {
    const validUntil = this.verifiableCredential.validUntil
    return validUntil ?
        new Date(validUntil) :
        undefined;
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
