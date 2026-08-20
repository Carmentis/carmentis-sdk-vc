import { Credential, type ICredentialIssuerInfo, type ICredentialValidity } from "../../core/Credential";
import type { IClaimsDisclosure, IDisclosedClaim } from "../../core/IClaimsDisclosure";
import { CredentialFormat } from "../../core/CredentialFormat";

export interface IVerifiableCredentialSubject {
  id?: string;
  [key: string]: unknown;
}

export interface IW3cVerifiableCredential {
  "@context": string | readonly (string | Record<string, unknown>)[];
  id?: string;
  type: string | readonly string[];
  issuer: string | { id: string; [key: string]: unknown };
  issuanceDate?: string;
  validFrom?: string;
  validUntil?: string;
  expirationDate?: string;
  credentialSubject: IVerifiableCredentialSubject | readonly IVerifiableCredentialSubject[];
  credentialStatus?: { id: string; type: string; [key: string]: unknown };
  proof?: unknown;
  [key: string]: unknown;
}

export interface IW3cJwtPayload {
  iss: string;
  sub?: string;
  nbf?: number;
  exp?: number;
  iat?: number;
  jti?: string;
  vc: IW3cVerifiableCredential;
  [key: string]: unknown;
}

/**
 * W3C VC JSON-LD credential implementation.
 * Represents a credential secured with a JWT (vc+json-ld format per DCQL).
 */
export class W3cJwtCredential extends Credential {
  private readonly _format = CredentialFormat.W3C_VC_JSON;
  private readonly _raw: string;
  private readonly _issuer: ICredentialIssuerInfo;
  private readonly _subjectId?: string;
  private readonly _validity: ICredentialValidity;
  private readonly _claims: IClaimsDisclosure;
  private readonly payload: IW3cJwtPayload;
  private readonly vc: IW3cVerifiableCredential;

  get format(): CredentialFormat {
    return this._format;
  }

  get raw(): string {
    return this._raw;
  }

  get issuer(): ICredentialIssuerInfo {
    return this._issuer;
  }

  get subjectId(): string | undefined {
    return this._subjectId;
  }

  get validity(): ICredentialValidity {
    return this._validity;
  }

  get claims(): IClaimsDisclosure {
    return this._claims;
  }

  private constructor(
    raw: string,
    payload: IW3cJwtPayload,
    issuer: ICredentialIssuerInfo,
    subjectId: string | undefined,
    validity: ICredentialValidity,
    claims: IClaimsDisclosure
  ) {
    super();
    this._raw = raw;
    this.payload = payload;
    this.vc = payload.vc;
    this._issuer = issuer;
    this._subjectId = subjectId;
    this._validity = validity;
    this._claims = claims;
  }

  /**
   * Decode a W3C JWT credential from a compact JWT string.
   * This does NOT verify the signature - use a ISignatureVerifier for that.
   */
  static fromCompactJwt(jwt: string): W3cJwtCredential {
    const parts = jwt.split(".");
    if (parts.length !== 3) {
      throw new Error("Invalid JWT format: expected 3 parts separated by dots");
    }

    const payload = W3cJwtCredential.decodePayload(parts[1]);

    if (!payload.vc) {
      throw new Error("Invalid W3C JWT: missing 'vc' claim");
    }

    const issuer = W3cJwtCredential.extractIssuer(payload);
    const subjectId = payload.sub;
    const validity = W3cJwtCredential.extractValidity(payload);
    const claims = W3cJwtCredential.extractClaims(payload.vc);

    return new W3cJwtCredential(jwt, payload, issuer, subjectId, validity, claims);
  }

  /**
   * Get the underlying VC object.
   */
  getVerifiableCredential(): IW3cVerifiableCredential {
    return this.vc;
  }

  /**
   * Get the JWT payload (useful for accessing iss, exp, nbf, etc.).
   */
  getPayload(): IW3cJwtPayload {
    return this.payload;
  }

  /**
   * Check if this credential includes a specific VC type.
   */
  hasType(type: string): boolean {
    const types = Array.isArray(this.vc.type)
      ? (this.vc.type as readonly string[])
      : [this.vc.type as string];
    return types.includes(type);
  }

  /**
   * Get all VC types.
   */
  getTypes(): string[] {
    const types = Array.isArray(this.vc.type)
      ? (this.vc.type as readonly string[])
      : [this.vc.type as string];
    return Array.from(types);
  }

  /**
   * Get the credential subject(s).
   */
  getCredentialSubjects(): IVerifiableCredentialSubject[] {
    const subject = this.vc.credentialSubject;
    return Array.isArray(subject)
      ? (subject as IVerifiableCredentialSubject[])
      : [subject as IVerifiableCredentialSubject];
  }

  /**
   * Decode JWT payload from base64url.
   */
  private static decodePayload(encoded: string): IW3cJwtPayload {
    const json = Buffer.from(encoded, "base64url").toString("utf-8");
    return JSON.parse(json);
  }

  /**
   * Extract issuer information from JWT payload.
   */
  private static extractIssuer(payload: IW3cJwtPayload): ICredentialIssuerInfo {
    const issuerId = payload.iss;
    if (!issuerId) {
      throw new Error("Invalid W3C JWT: missing 'iss' claim");
    }

    return {
      id: issuerId,
      // TODO: resolve issuer name from DID/URL when DID resolver is available
    };
  }

  /**
   * Extract validity information from JWT payload and VC.
   */
  private static extractValidity(payload: IW3cJwtPayload): ICredentialValidity {
    const issuedAt = payload.iat ? new Date(payload.iat * 1000) : undefined;
    const validFrom = payload.nbf ? new Date(payload.nbf * 1000) : undefined;
    const validUntil = payload.exp ? new Date(payload.exp * 1000) : undefined;

    return {
      issuedAt,
      validFrom,
      validUntil,
      isCurrentlyValid: (at: Date = new Date()): boolean => {
        if (validFrom && at < validFrom) return false;
        if (validUntil && at > validUntil) return false;
        return true;
      },
    };
  }

  /**
   * Extract claims from credential subject.
   * W3C VC JWT has no selective disclosure - all claims are disclosed.
   */
  private static extractClaims(vc: IW3cVerifiableCredential): IClaimsDisclosure {
    const disclosed: IDisclosedClaim[] = [];
    const subjects = Array.isArray(vc.credentialSubject)
      ? (vc.credentialSubject as IVerifiableCredentialSubject[])
      : [vc.credentialSubject as IVerifiableCredentialSubject];

    subjects.forEach((subject, subjectIndex) => {
      Object.entries(subject).forEach(([key, value]) => {
        const path = subjects.length > 1 ? ["credentialSubject", `[${subjectIndex}]`, key] : [key];
        disclosed.push({ path, value });
      });
    });

    return {
      disclosed,
      undisclosedPaths: [],
      toObject: () => {
        const obj: Record<string, unknown> = {};
        disclosed.forEach((claim) => {
          // Flatten paths for simplicity
          const key = claim.path[claim.path.length - 1];
          obj[key] = claim.value;
        });
        return obj;
      },
    };
  }
}
