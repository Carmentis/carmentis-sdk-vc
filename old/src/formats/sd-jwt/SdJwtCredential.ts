import { Credential, type ICredentialIssuerInfo, type ICredentialValidity } from "../../core/Credential";
import type { IClaimsDisclosure, IDisclosedClaim } from "../../core/IClaimsDisclosure";
import { CredentialFormat } from "../../core/CredentialFormat";

export interface ISdJwtVcPayload {
  iss: string;
  vct: string;
  sub?: string;
  iat?: number;
  nbf?: number;
  exp?: number;
  _sd?: string[];
  [key: string]: unknown;
}

/**
 * SD-JWT VC credential implementation.
 * Represents a credential with selective disclosure (dc+sd-jose-w3c format per DCQL).
 */
export class SdJwtCredential extends Credential {
  private readonly _format = CredentialFormat.DC_SD_JWT;
  private readonly _raw: string;
  private readonly _issuer: ICredentialIssuerInfo;
  private readonly _subjectId?: string;
  private readonly _validity: ICredentialValidity;
  private readonly _claims: IClaimsDisclosure;
  private readonly payload: ISdJwtVcPayload;
  private readonly disclosedClaims: Map<string, unknown>;
  private readonly selectivelyDisclosablePaths: Set<string>;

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
    payload: ISdJwtVcPayload,
    issuer: ICredentialIssuerInfo,
    subjectId: string | undefined,
    validity: ICredentialValidity,
    claims: IClaimsDisclosure,
    disclosedClaims: Map<string, unknown>,
    selectivelyDisclosablePaths: Set<string>
  ) {
    super();
    this._raw = raw;
    this.payload = payload;
    this._issuer = issuer;
    this._subjectId = subjectId;
    this._validity = validity;
    this._claims = claims;
    this.disclosedClaims = disclosedClaims;
    this.selectivelyDisclosablePaths = selectivelyDisclosablePaths;
  }

  /**
   * Decode an SD-JWT VC credential from a compact format string.
   * Format: <JWT>~<disclosure1>~<disclosure2>~...[~<key-binding-jwt>]
   * This does NOT verify the signature - use a ISignatureVerifier for that.
   */
  static fromCompact(compact: string): SdJwtCredential {
    const parts = compact.split("~");
    if (parts.length === 0) {
      throw new Error("Invalid SD-JWT format: empty string");
    }

    const jwtPart = parts[0];
    const disclosureParts = parts.slice(1);

    // Extract and decode JWT payload
    const jwtParts = jwtPart.split(".");
    if (jwtParts.length !== 3) {
      throw new Error("Invalid JWT format in SD-JWT: expected 3 parts");
    }

    const payload = SdJwtCredential.decodePayload(jwtParts[1]);

    if (!payload.vct) {
      throw new Error("Invalid SD-JWT VC: missing 'vct' claim");
    }

    const issuer = SdJwtCredential.extractIssuer(payload);
    const subjectId = payload.sub;
    const validity = SdJwtCredential.extractValidity(payload);

    // Extract disclosed claims from JWT payload
    const disclosedClaims = new Map<string, unknown>();
    const selectivelyDisclosablePaths = new Set<string>();

    // Add non-SD claims directly from payload
    Object.entries(payload).forEach(([key, value]) => {
      if (!key.startsWith("_") && typeof value !== "object") {
        disclosedClaims.set(key, value);
      }
    });

    // Track selectively disclosable claims
    if (payload._sd && Array.isArray(payload._sd)) {
      payload._sd.forEach((hash) => {
        selectivelyDisclosablePaths.add(hash);
      });
    }

    // TODO: Parse actual disclosures from disclosureParts
    // For now, we just track that they exist

    const claims = SdJwtCredential.buildClaimsDisclosure(
      disclosedClaims,
      disclosureParts,
      selectivelyDisclosablePaths
    );

    return new SdJwtCredential(
      compact,
      payload,
      issuer,
      subjectId,
      validity,
      claims,
      disclosedClaims,
      selectivelyDisclosablePaths
    );
  }

  /**
   * Get the VCT (Verifiable Credential Type).
   */
  getVct(): string {
    return this.payload.vct;
  }

  /**
   * Get all directly disclosed claims (non-selectively-disclosable).
   */
  getDisclosedClaims(): Record<string, unknown> {
    const obj: Record<string, unknown> = {};
    this.disclosedClaims.forEach((value, key) => {
      obj[key] = value;
    });
    return obj;
  }

  /**
   * Check if a claim is marked as selectively disclosable.
   */
  isSelectivelyDisclosable(claimName: string): boolean {
    // In a real implementation, we'd check the digest mapping
    return this.selectivelyDisclosablePaths.size > 0;
  }

  /**
   * Get the number of selectively disclosable claims.
   */
  getSelectivelyDisclosableCount(): number {
    return this.selectivelyDisclosablePaths.size;
  }

  /**
   * Get the JWT payload (useful for accessing iss, exp, nbf, vct, etc.).
   */
  getPayload(): ISdJwtVcPayload {
    return this.payload;
  }

  /**
   * Decode JWT payload from base64url.
   */
  private static decodePayload(encoded: string): ISdJwtVcPayload {
    const json = Buffer.from(encoded, "base64url").toString("utf-8");
    return JSON.parse(json);
  }

  /**
   * Extract issuer information from JWT payload.
   */
  private static extractIssuer(payload: ISdJwtVcPayload): ICredentialIssuerInfo {
    const issuerId = payload.iss;
    if (!issuerId) {
      throw new Error("Invalid SD-JWT VC: missing 'iss' claim");
    }

    return {
      id: issuerId,
      // TODO: resolve issuer name from DID/URL when DID resolver is available
    };
  }

  /**
   * Extract validity information from JWT payload.
   */
  private static extractValidity(payload: ISdJwtVcPayload): ICredentialValidity {
    const issuedAt = payload.iat ? new Date(payload.iat * 1000) : undefined;
    const validFrom = payload.nbf ? new Date(payload.nbf * 1000) : undefined;
    const validUntil = payload.exp ? new Date(payload.exp * 1000) : undefined;

    return {
      issuedAt,
      validFrom,
      validUntil,
      isCurrentlyValid: (at: Date = new Date()) => {
        if (validFrom && at < validFrom) return false;
        if (validUntil && at > validUntil) return false;
        return true;
      },
    };
  }

  /**
   * Build IClaimsDisclosure from disclosed claims and undisclosed paths.
   */
  private static buildClaimsDisclosure(
    disclosedClaims: Map<string, unknown>,
    disclosureParts: string[],
    selectivelyDisclosablePaths: Set<string>
  ): IClaimsDisclosure {
    const disclosed: IDisclosedClaim[] = [];
    const undisclosedPaths: (string[])[] = [];

    // Add disclosed claims
    disclosedClaims.forEach((value, key) => {
      disclosed.push({ path: [key], value });
    });

    // TODO: Parse disclosure parts and add to disclosed
    // For now, track undisclosed paths from _sd hashes
    selectivelyDisclosablePaths.forEach((hash) => {
      undisclosedPaths.push([`_sd_${hash}`]);
    });

    return {
      disclosed,
      undisclosedPaths,
      toObject: () => {
        const obj: Record<string, unknown> = {};
        disclosed.forEach((claim) => {
          obj[claim.path[0]] = claim.value;
        });
        return obj;
      },
    };
  }
}
