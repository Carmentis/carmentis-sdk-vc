import { DcqlQuery, type DcqlCredential } from "dcql";
import type { Credential } from "../core/Credential";
import { CredentialFormat } from "../core/CredentialFormat";

/**
 * Represents a parsed DCQL query for credential matching.
 * Encapsulates the logic to match credentials against DCQL requirements.
 */
export interface IParsedDcqlQuery {
  /** Raw DCQL query string or object */
  query: string | Record<string, unknown>;
  /** Parsed query structure from dcql package */
  parsed: ReturnType<typeof DcqlQuery.parse>;
  /** Format filters from the query */
  formats: CredentialFormat[];
}

/**
 * Represents a matching credential with metadata.
 */
export interface IMatchingCredential {
  /** The credential that matched */
  credential: Credential;
  /** Whether this credential fully satisfies the query */
  isMatch: boolean;
  /** Specific claims that matched the query */
  matchedClaims: string[];
}

/**
 * CredentialMatching handles DCQL (Distributed Credential Query Language) queries
 * for filtering and matching credentials against requirements.
 */
export class CredentialMatching {
  private readonly dcqlQuery: IParsedDcqlQuery;

  private constructor(dcqlQuery: IParsedDcqlQuery) {
    this.dcqlQuery = dcqlQuery;
  }

  /**
   * Create a CredentialMatching instance from a DCQL query string or object.
   * @param query The DCQL query string or object
   * @returns A new CredentialMatching instance
   * @throws Error if the query is invalid DCQL
   */
  static fromDcqlQuery(
    query: string | Record<string, unknown>
  ): CredentialMatching {
    try {
      // Convert string to object if needed
      let queryObj: Record<string, unknown>;
      if (typeof query === "string") {
        queryObj = JSON.parse(query) as Record<string, unknown>;
      } else {
        queryObj = query;
      }

      // Parse the DCQL query
      const parsed = DcqlQuery.parse(queryObj as DcqlQuery.Input);

      // Validate the parsed query
      DcqlQuery.validate(parsed);

      // Extract format requirements from the query
      const formats = CredentialMatching.extractFormats(parsed);

      const dcqlQuery: IParsedDcqlQuery = {
        query: typeof query === "string" ? query : JSON.stringify(query),
        parsed,
        formats,
      };

      return new CredentialMatching(dcqlQuery);
    } catch (error) {
      throw new Error(
        `Invalid DCQL query: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  }

  /**
   * Filter and match credentials against this DCQL query.
   * @param credentials Array of credentials to match
   * @returns Array of matching credentials with metadata
   */
  matchCredentials(
    credentials: Credential[]
  ): IMatchingCredential[] {
    return credentials
      .map((credential) => ({
        credential,
        isMatch: this.credentialMatches(credential),
        matchedClaims: this.extractMatchedClaims(credential),
      }))
      .filter((match) => match.isMatch);
  }

  /**
   * Check if a single credential matches the DCQL query.
   * @param credential The credential to check
   * @returns True if the credential matches the query
   */
  private credentialMatches(credential: Credential): boolean {
    // Check format requirements
    if (this.dcqlQuery.formats.length > 0) {
      if (!this.dcqlQuery.formats.includes(credential.format)) {
        return false;
      }
    }

    // Check claim requirements
    const requiredClaims = CredentialMatching.extractRequiredClaims(
      this.dcqlQuery.parsed
    );
    for (const claimPath of requiredClaims) {
      if (!credential.hasDisclosedClaim(claimPath)) {
        return false;
      }
    }

    return true;
  }

  /**
   * Extract claims from a credential that match the query requirements.
   * @param credential The credential to extract claims from
   * @returns Array of claim paths that match the query
   */
  private extractMatchedClaims(credential: Credential): string[] {
    const requiredClaims = CredentialMatching.extractRequiredClaims(
      this.dcqlQuery.parsed
    );
    return requiredClaims
      .filter((claimPath) => credential.hasDisclosedClaim(claimPath))
      .map((claimPath) => claimPath[0]);
  }

  /**
   * Extract required claim paths from a parsed DCQL query.
   * @param parsed The parsed DCQL query structure
   * @returns Array of required claim paths
   */
  private static extractRequiredClaims(
    parsed: ReturnType<typeof DcqlQuery.parse>
  ): string[][] {
    const claims: string[][] = [];

    // Extract claims from credential requirements
    if (parsed.credentials && Array.isArray(parsed.credentials)) {
      for (const credentialReq of parsed.credentials) {
        const credObj = credentialReq as Record<string, unknown>;

        // Check for claims array
        if (credObj.claims && Array.isArray(credObj.claims)) {
          for (const claim of credObj.claims) {
            const claimObj = claim as Record<string, unknown>;
            if (claimObj.path && Array.isArray(claimObj.path)) {
              claims.push(claimObj.path as string[]);
            }
          }
        }
      }
    }

    return claims;
  }

  /**
   * Extract credential format requirements from a parsed DCQL query.
   * @param parsed The parsed DCQL query structure
   * @returns Array of supported credential formats
   */
  private static extractFormats(
    parsed: ReturnType<typeof DcqlQuery.parse>
  ): CredentialFormat[] {
    const formats: CredentialFormat[] = [];
    const seenFormats = new Set<string>();

    // Extract formats from credential requirements
    if (parsed.credentials && Array.isArray(parsed.credentials)) {
      for (const credentialReq of parsed.credentials) {
        const credObj = credentialReq as Record<string, unknown>;
        if (credObj.format && typeof credObj.format === "string") {
          const format = credObj.format;

          if (seenFormats.has(format)) {
            continue;
          }
          seenFormats.add(format);

          if (format === "jwt_vc_json" || format === "ldp_vc") {
            formats.push(CredentialFormat.W3C_VC_JSON);
          } else if (format === "dc+sd-jwt" || format === "vc+sd-jwt") {
            formats.push(CredentialFormat.DC_SD_JWT);
          } else if (format === "mso_mdoc") {
            formats.push(CredentialFormat.MSO_MDOC);
          }
        }
      }
    }

    return formats;
  }

  /**
   * Get the parsed DCQL query structure.
   * @returns The parsed query
   */
  getParsedQuery(): ReturnType<typeof DcqlQuery.parse> {
    return this.dcqlQuery.parsed;
  }

  /**
   * Get the format requirements from the query.
   * @returns Array of credential formats required by the query
   */
  getFormatRequirements(): CredentialFormat[] {
    return this.dcqlQuery.formats;
  }
}
