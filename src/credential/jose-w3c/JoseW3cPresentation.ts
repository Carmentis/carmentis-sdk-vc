import { W3cVerifiablePresentation } from "../../core/types/w3c/W3cVerifiablePresentation";
import {IPresentation} from "../../core/IPresentation";
import {Claim} from "../../core/Claim";
import {ClaimFilter} from "../../core/ClaimFilter";
import {JoseW3cCredential} from "./JoseW3cCredential";
import {base64url} from "jose";
import {match, P} from "ts-pattern";
import {EnvelopedJoseCredential} from "./EnvelopedJoseCredential";
import {AbstractW3cPresentation} from "../AbstractW3cPresentation";
import {W3cVerifiableCredential} from "../../core/types/w3c/W3cVerifiableCredential";

export class JoseW3cPresentation<TClaims = unknown> extends AbstractW3cPresentation<TClaims> {
  private readonly raw: string;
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
    const json = new TextDecoder().decode(base64url.decode(encoded));
    return JSON.parse(json);
  }

  private constructor(
      raw: string,
      payload: W3cVerifiablePresentation
  ) {
    super(payload);
    this.raw = raw;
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

  async getClaims(): Promise<TClaims> {
    const credentials = this.getCredentials();
    return await credentials[0].getClaims() as TClaims;
    /*
    const claims = credentials.flatMap((cred, idx) => {
      const prefix =
        credentials.length > 1 ? `/verifiableCredential/${idx}` : "";
      return cred
        .getClaims()
        .map((claim) => ({ ...claim, path: `${prefix}${claim.path}` }));
    });

    const path = filter?.path;
    return path ? claims.filter((claim) => claim.path.startsWith(path)) : claims;

     */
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



  getFormat() {
    return "jwt_vc_json" as const;
  }

  serialize(): string {
    return this.raw;
  }
}
