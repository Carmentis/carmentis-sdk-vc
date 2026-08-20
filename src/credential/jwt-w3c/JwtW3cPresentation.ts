
import { JwtW3cPresentationPayload } from "./types/JwtW3cPresentationPayload";
import { W3cVerifiablePresentation } from "./types/W3cVerifiablePresentation";
import {IPresentation} from "../../core/IPresentation";
import {Claim} from "../../core/Claim";
import {ClaimFilter} from "../../core/ClaimFilter";
import {JwtW3cCredential} from "./JwtW3cCredential";

export class JwtW3cPresentation implements IPresentation {
  private readonly raw: string;
  private readonly payload: JwtW3cPresentationPayload;
  private credentials?: JwtW3cCredential[];

  static fromCompactJwt(jwt: string): JwtW3cPresentation {
    const parts = jwt.split(".");
    if (parts.length !== 3) {
      throw new Error("Invalid JWT format: expected 3 parts");
    }

    const payload = JwtW3cPresentation.decodePayload(parts[1]);
    if (!payload.vp) {
      throw new Error("Invalid W3C JWT: missing 'vp' claim");
    }

    return new JwtW3cPresentation(jwt, payload);
  }
  private static decodePayload(encoded: string): JwtW3cPresentationPayload {
    const json = Buffer.from(encoded, "base64url").toString("utf-8");
    return JSON.parse(json);
  }

  private constructor(
      raw: string,
      payload: JwtW3cPresentationPayload
  ) {
    this.raw = raw;
    this.payload = payload;
  }

  /**
   * The credentials embedded in the `vp` claim, parsed.
   *
   * Only compact JWT entries are supported: this class covers the
   * `jwt_vc_json` format, so an embedded-proof (JSON-LD) credential
   * object cannot be read here and is rejected rather than silently
   * dropped from `getClaims()`.
   */
  getCredentials(): JwtW3cCredential[] {
    if (!this.credentials) {
      const embedded = this.payload.vp.verifiableCredential || [];
      this.credentials = embedded.map((vc) => {
        if (typeof vc !== "string") {
          throw new Error(
            "Unsupported embedded credential: expected a compact JWT"
          );
        }
        return JwtW3cCredential.fromCompactJwt(vc);
      });
    }
    return this.credentials;
  }

  /** The holder, who signs the presentation. */
  getHolderIdentity(): string {
    return this.payload.iss;
  }

  /**
   * A VP is self-issued: the holder signing it is also what it is
   * about, so this is the same identity as the presentation issuer.
   */
  getAudienceIdentity(): string {
    if (!this.payload.aud) {
      throw new Error("No audience identity found in JWT payload");
    }
    return this.payload.aud as string;
  }

  /**
   * The issuer of the presented credential(s), not of the presentation
   * itself. Throws when the presentation embeds credentials from more
   * than one issuer, since a single identity cannot describe them.
   */
  getCredentialIssuerIdentity(): string {
    return this.singleCredentialIdentity(
      (cred) => cred.getIssuerIdentity(),
      "issuer"
    );
  }

  /**
   * The subject of the presented credential(s) — normally the holder,
   * but read from the credentials rather than assumed. Throws when the
   * embedded credentials are about more than one subject.
   */
  getCredentialSubjectIdentity(): string {
    return this.singleCredentialIdentity(
      (cred) => cred.getSubjectIdentity(),
      "subject"
    );
  }

  private singleCredentialIdentity(
    read: (cred: JwtW3cCredential) => string,
    label: string
  ): string {
    const identities = Array.from(new Set(this.getCredentials().map(read)));

    if (identities.length === 0) {
      throw new Error(`No embedded credential to read a ${label} from`);
    }
    if (identities.length > 1) {
      throw new Error(
        `Ambiguous ${label}: presentation embeds credentials with ${identities.length} distinct ${label} identities`
      );
    }

    return identities[0];
  }

  /**
   * Claims of the embedded credentials. Paths are prefixed with
   * `/verifiableCredential/{idx}` only when several credentials are
   * presented, so the single-credential case (the common one) keeps
   * the credential's own paths.
   */
  getClaims(filter?: ClaimFilter): Claim[] {
    const credentials = this.getCredentials();
    const claims = credentials.flatMap((cred, idx) => {
      const prefix =
        credentials.length > 1 ? `/verifiableCredential/${idx}` : "";
      return cred
        .getClaims()
        .map((claim) => ({ ...claim, path: `${prefix}${claim.path}` }));
    });

    const path = filter?.path;
    return path ? claims.filter((claim) => claim.path.startsWith(path)) : claims;
  }

  /** When the presentation was created, not when a credential was issued. */
  getPresentationIssuedAt(): Date | undefined {
    if (this.payload.iat) {
      return new Date(this.payload.iat * 1000);
    }
    return undefined;
  }


  getPresentationValidUntil(): Date | undefined {
    if (this.payload.exp) {
      return new Date(this.payload.exp * 1000);
    }
    return undefined;
  }

  /**
   * Issuance of the presented credential(s). When several are
   * presented, the latest issuance wins: the presented set as a whole
   * only exists once every credential in it has been issued.
   *
   * Undefined when no embedded credential carries an issuance date.
   */
  getCredentialIssuedAt(): Date | undefined {
    const dates = this.credentialDates((cred) => cred.getIssuedAt());
    return dates.length ? new Date(Math.max(...dates)) : undefined;
  }

  /**
   * Expiration of the presented credential(s). When several are
   * presented, the earliest expiration wins: the presented set stops
   * being fully valid as soon as one of its credentials expires.
   *
   * Undefined when no embedded credential carries an expiration.
   */
  getCredentialValidUntil(): Date | undefined {
    const dates = this.credentialDates((cred) => cred.getValidUntil());
    return dates.length ? new Date(Math.min(...dates)) : undefined;
  }

  private credentialDates(
    read: (cred: JwtW3cCredential) => Date | undefined
  ): number[] {
    return this.getCredentials()
      .map(read)
      .filter((date): date is Date => date !== undefined)
      .map((date) => date.getTime());
  }

  isSecured(): boolean {
      return true;
  }


  getNonce(): string {
    if (!this.payload.nonce)
      throw new Error("Nonce not found");
    return this.payload.nonce;
  }

  getAudience(): string[] {
    if (!this.payload.aud)
      return []
    if (typeof this.payload.aud === "string")
      return [this.payload.aud];
    return this.payload.aud;
  }

  getFormat() {
    return "jwt_vc_json" as const;
  }

  serialize(): string {
    return this.raw;
  }
}
