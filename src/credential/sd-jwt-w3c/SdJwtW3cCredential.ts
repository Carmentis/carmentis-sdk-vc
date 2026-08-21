import { base64url } from "jose";
import { ICredential } from "../../core/ICredential";
import { Claim } from "../../core/Claim";
import { ClaimFilter } from "../../core/ClaimFilter";
import { CredentialFormat } from "../../core/CredentialFormat";
import { W3cVerifiableCredential } from "../../core/types/w3c/W3cVerifiableCredential";
import { SdJwtW3cCredentialPayload } from "./types/SdJwtW3cCredentialPayload";
import { SdJwtDisclosure } from "./types/SdJwtDisclosure";
import {
  SD_JWT_SEPARATOR,
  decodeDisclosure,
} from "./SdJwtDisclosures";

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
export class SdJwtW3cCredential implements ICredential {
  private readonly raw: string;
  private readonly jwt: string;
  private readonly payload: SdJwtW3cCredentialPayload;
  private readonly vc: W3cVerifiableCredential;
  private readonly disclosures: SdJwtDisclosure[];
  private readonly disclosuresByDigest: Map<string, SdJwtDisclosure>;

  private constructor(
    raw: string,
    jwt: string,
    payload: SdJwtW3cCredentialPayload,
    disclosures: SdJwtDisclosure[]
  ) {
    this.raw = raw;
    this.jwt = jwt;
    this.payload = payload;
    this.vc = payload.vc;
    this.disclosures = disclosures;
    this.disclosuresByDigest = new Map(
      disclosures.map(
        (disclosure): [string, SdJwtDisclosure] => [
          disclosure.digest,
          disclosure,
        ]
      )
    );
  }

  /**
   * Parses the compact serialization
   * `<jwt>~<disclosure>~...~`.
   *
   * This does NOT verify the issuer's signature, nor that the attached
   * disclosures actually hash to digests present in the payload — that
   * is the verifier's job.
   */
  static fromCompact(compact: string): SdJwtW3cCredential {
    const segments = compact.split(SD_JWT_SEPARATOR);
    const jwt = segments[0];
    if (jwt.split(".").length !== 3) {
      throw new Error("Invalid SD-JWT: expected a 3-part issuer-signed JWT");
    }

    // The spec ends the serialization with a separator, so the last
    // segment is legitimately empty; any other empty one is malformed.
    const encodedDisclosures = segments
      .slice(1)
      .filter((segment, idx, all) => segment !== "" || idx !== all.length - 1);

    const disclosures = encodedDisclosures.map((segment) => {
      if (segment.includes(".")) {
        throw new Error(
          "Unsupported SD-JWT: a key binding JWT belongs to a presentation, not a credential"
        );
      }
      return decodeDisclosure(segment);
    });

    const payload = SdJwtW3cCredential.decodePayload(jwt.split(".")[1]);
    if (!payload.vc) {
      throw new Error("Invalid W3C SD-JWT: missing 'vc' claim");
    }

    return new SdJwtW3cCredential(compact, jwt, payload, disclosures);
  }

  /**
   * Assembles a credential from a freshly signed JWT and the
   * disclosures its digests stand for. Used by signers, so that the
   * compact serialization is written in exactly one place.
   */
  static fromParts(
    jwt: string,
    disclosures: SdJwtDisclosure[]
  ): SdJwtW3cCredential {
    const encoded = disclosures.map((disclosure) => disclosure.encoded);
    return SdJwtW3cCredential.fromCompact(
      [jwt, ...encoded, ""].join(SD_JWT_SEPARATOR)
    );
  }

  getFormat(): CredentialFormat {
    return "vc+sd-jwt";
  }

  getSubjectIdentity(): string {
    return this.payload.sub || "";
  }

  getIssuerIdentity(): string {
    return this.payload.iss;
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

  getValidFrom(): Date | undefined {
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
    return true;
  }

  serialize(): string {
    return this.raw;
  }

  /** The disclosures currently attached to this credential. */
  getDisclosures(): SdJwtDisclosure[] {
    return [...this.disclosures];
  }

  /**
   * Digests in the payload with no matching disclosure: claims that
   * exist but are not revealed by this copy of the credential. Decoy
   * digests are indistinguishable from withheld claims and so are
   * counted here too.
   *
   * Covers the whole payload, not just `credentialSubject`, so that a
   * credential blinding claims elsewhere is still reported honestly.
   */
  getUndisclosedDigests(): string[] {
    // A disclosed object can itself blind members, and those digests
    // sit in no visible `_sd`, so the disclosed values are searched
    // alongside the payload.
    const digests = [
      ...this.collectDigests(this.payload),
      ...this.disclosures.flatMap((disclosure) =>
        this.collectDigests(disclosure.claimValue)
      ),
    ];

    return Array.from(new Set(digests)).filter(
      (digest) => !this.disclosuresByDigest.has(digest)
    );
  }

  /** The `vc` claim, with blinded members still digested. */
  getVerifiableCredential(): W3cVerifiableCredential {
    return this.vc;
  }

  getPayload(): SdJwtW3cCredentialPayload {
    return this.payload;
  }

  /** The issuer-signed JWT alone, without the disclosures. */
  getIssuerSignedJwt(): string {
    return this.jwt;
  }

  private static decodePayload(encoded: string): SdJwtW3cCredentialPayload {
    const json = new TextDecoder().decode(base64url.decode(encoded));
    return JSON.parse(json);
  }

  /**
   * Flattens one object's claims, resolving its `_sd` digests through
   * the attached disclosures. Recurses into disclosed object values as
   * well as visible ones, so a blinded object's own blinded members
   * resolve too.
   */
  private flattenClaims(
    obj: Record<string, unknown>,
    basePath: string,
    claims: Claim[]
  ): void {
    Object.entries(obj).forEach(([key, value]) => {
      if (key === SD_KEY) return;
      this.pushClaim(claims, `${basePath}/${key}`, value);
    });

    const digests = obj[SD_KEY];
    if (!Array.isArray(digests)) return;

    digests.forEach((digest) => {
      const disclosure =
        typeof digest === "string"
          ? this.disclosuresByDigest.get(digest)
          : undefined;
      if (!disclosure) return;

      this.pushClaim(
        claims,
        `${basePath}/${disclosure.claimName}`,
        disclosure.claimValue
      );
    });
  }

  private pushClaim(claims: Claim[], path: string, value: unknown): void {
    claims.push({ path, claim: value });

    if (this.isPlainObject(value)) {
      this.flattenClaims(value, path, claims);
    }
  }

  /** Every digest listed in any `_sd` array reachable in `value`. */
  private collectDigests(value: unknown): string[] {
    if (Array.isArray(value)) {
      return value.flatMap((entry) => this.collectDigests(entry));
    }
    if (!this.isPlainObject(value)) {
      return [];
    }

    const own = Array.isArray(value[SD_KEY])
      ? (value[SD_KEY] as unknown[]).filter(
          (digest): digest is string => typeof digest === "string"
        )
      : [];

    const nested = Object.entries(value).flatMap(([key, nestedValue]) =>
      key === SD_KEY ? [] : this.collectDigests(nestedValue)
    );

    return [...own, ...nested];
  }

  private isPlainObject(value: unknown): value is Record<string, unknown> {
    return (
      value !== null &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      !(value instanceof Date)
    );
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
