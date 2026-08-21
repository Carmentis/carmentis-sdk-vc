import { W3cVerifiablePresentation } from "../../core/types/w3c/W3cVerifiablePresentation";
import {IPresentation} from "../../core/IPresentation";
import {Claim} from "../../core/Claim";
import {ClaimFilter} from "../../core/ClaimFilter";
import {JoseW3cCredential} from "./JoseW3cCredential";
import {match, P} from "ts-pattern";
import {EnvelopedJoseCredential} from "./jwt-w3c/EnvelopedJoseCredential";

export class JoseW3cPresentation implements IPresentation {
  private readonly raw: string;
  private readonly vp: W3cVerifiablePresentation;
  private credentials?: JoseW3cCredential[];

  static fromCompactJwt(jwt: string): JoseW3cPresentation {
    const parts = jwt.split(".");
    if (parts.length !== 3) {
      throw new Error("Invalid JWT format: expected 3 parts");
    }

    const payload = JoseW3cPresentation.decodePayload(parts[1]);

    return new JoseW3cPresentation(jwt, payload);
  }
  private static decodePayload(encoded: string): W3cVerifiablePresentation {
    const json = Buffer.from(encoded, "base64url").toString("utf-8");
    return JSON.parse(json);
  }

  private constructor(
      raw: string,
      payload: W3cVerifiablePresentation
  ) {
    this.raw = raw;
    this.vp = payload;
  }

  /**
   * The credentials embedded in the `vp` claim, parsed.
   *
   * Only compact JWT entries are supported: this class covers the
   * `jwt_vc_json` format, so an embedded-proof (JSON-LD) credential
   * object cannot be read here and is rejected rather than silently
   * dropped from `getClaims()`.
   */
  getCredentials(): JoseW3cCredential[] {
    if (!this.credentials) {
      const embedded = this.vp.verifiableCredential || [];
      this.credentials = embedded.map((vc) => {
        return EnvelopedJoseCredential.decodeUriToJwtCredential(vc.id);
      });
    }
    return this.credentials;
  }

  /** The holder, who signs the presentation. */
  getHolderIdentity(): string {
    return match(this.vp.holder)
        .with(P.string, (holder) => holder)
        .with(P.record('id'), (holder) => holder.id)
        .otherwise(() => {
          throw new Error("No holder provided")
        });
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
    read: (cred: JoseW3cCredential) => string,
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
    // no issued at field is defined in the W3C presentation spec
    return undefined;
  }


  getPresentationValidUntil(): Date | undefined {
    // no expiration field is defined in the W3C presentation spec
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
    const dates = this.credentialDates((cred) => cred.getValidFrom());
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
    read: (cred: JoseW3cCredential) => Date | undefined
  ): number[] {
    return this.getCredentials()
      .map(read)
      .filter((date): date is Date => date !== undefined)
      .map((date) => date.getTime());
  }

  isSecured(): boolean {
      return true;
  }


  getNonce(): string | undefined {
    const proofs = this.vp.proof;
    if (!proofs) return undefined;
    if (Array.isArray(proofs)) {
      const proof = proofs[0];
      const challence = proof.challenge
      if (challence) return challence;
    } else if (!Array.isArray(proofs)){
      const challence = proofs.challenge
      if (challence) return challence;
    }
    return undefined
  }

  getAudience(): string[] {
    return []
  }

  getFormat() {
    return "jwt_vc_json" as const;
  }

  serialize(): string {
    return this.raw;
  }
}
