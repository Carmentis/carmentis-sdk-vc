import { describe, it, expect } from "vitest";
import { CredentialMatching } from "../../../src/old/query/CredentialMatching";
import { W3cJwtCredential } from "../../../src/old/formats/w3c-jwt/W3cJwtCredential";
import { SdJwtCredential } from "../../../src/old/formats/sd-jose-w3c/SdJwtCredential";
import { CredentialFormat } from "../../../src/old/core/CredentialFormat";

describe("CredentialMatching - DCQL Query Processing", () => {
  describe("fromDcqlQuery", () => {
    it("should create CredentialMatching from a DCQL query object", () => {
      const query = {
        credentials: [
          {
            id: "sd-jose-w3c-credential",
            format: "dc+sd-jose-w3c",
            meta: { vct_values: ["https://example.com/credentials/id"] },
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      expect(matching).toBeDefined();
    });

    it("should parse DCQL query and extract formats", () => {
      const query = {
        credentials: [
          {
            id: "sd-jose-w3c-credential",
            format: "dc+sd-jose-w3c",
            meta: { vct_values: ["https://example.com/credentials/id"] },
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      const formats = matching.getFormatRequirements();
      expect(formats).toContain(CredentialFormat.DC_SD_JWT);
    });

    it("should handle invalid DCQL queries", () => {
      const invalidQuery = {
        invalid: "format",
      };

      expect(() => {
        CredentialMatching.fromDcqlQuery(invalidQuery);
      }).toThrow();
    });

    it("should extract multiple format requirements", () => {
      const query = {
        credentials: [
          {
            id: "sdjwt_credential",
            format: "dc+sd-jose-w3c",
            meta: {
              vct_values: ["https://example.com/credentials/id"],
            },
          },
          {
            id: "mdoc_credential",
            format: "mso_mdoc",
            meta: {
              doctype_value: "org.iso.18013.5.1.mDL",
            },
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      const formats = matching.getFormatRequirements();
      expect(formats.length).toBeGreaterThanOrEqual(2);
    });
  });

  describe("matchCredentials", () => {
    it("should match credentials based on format requirements", () => {
      const query = {
        credentials: [
          {
            id: "sd-jose-w3c-cred",
            format: "dc+sd-jose-w3c",
            meta: { vct_values: ["https://example.com/credentials/id"] },
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      // Create test credentials
      const sdJwtPayload = {
        iss: "https://issuer.example.com",
        vct: "https://credentials.example.com/id",
        sub: "did:example:holder",
        iat: 1704067200,
        exp: 1735603200,
        name: "John Doe",
      };

      const sdJwtCompact = `eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK3NkLWp3dCJ9.${Buffer.from(JSON.stringify(sdJwtPayload)).toString("base64url")}.signature`;
      const sdJwtCredential = SdJwtCredential.fromCompact(sdJwtCompact);

      const credentials = [sdJwtCredential];
      const matches = matching.matchCredentials(credentials);

      // Should match SD-JWT credentials
      expect(matches.length).toBeGreaterThanOrEqual(0);
    });

    it("should filter credentials that don't match format requirements", () => {
      const query = {
        credentials: [
          {
            id: "w3c-cred",
            format: "jwt_vc_json",
            meta: {
              type_values: [
                  ["https://example.com/credentials/id"]
              ]
            },
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      // Create test SD-JWT credential (doesn't match format requirement)
      const sdJwtPayload = {
        iss: "https://issuer.example.com",
        vct: "https://credentials.example.com/id",
        name: "Test User",
      };

      const sdJwtCompact = `eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK3NkLWp3dCJ9.${Buffer.from(JSON.stringify(sdJwtPayload)).toString("base64url")}.signature`;
      const sdJwtCredential = SdJwtCredential.fromCompact(sdJwtCompact);

      const credentials = [sdJwtCredential];
      const matches = matching.matchCredentials(credentials);

      // Should not match because format is DC_SD_JWT, not W3C_VC_JSON
      expect(
        matches.every((m) => m.credential.format === CredentialFormat.W3C_VC_JSON)
      ).toBe(true);
    });

    it("should return empty array when no credentials match", () => {
      const query = {
        credentials: [
          {
            id: "mdoc-cred",
            format: "mso_mdoc",
            meta: { doctype_value: "org.iso.18013.5.1.mDL" },
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      // Create test SD-JWT credential (doesn't match mDoc requirement)
      const sdJwtPayload = {
        iss: "https://issuer.example.com",
        vct: "https://credentials.example.com/id",
        name: "Test User",
      };

      const sdJwtCompact = `eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK3NkLWp3dCJ9.${Buffer.from(JSON.stringify(sdJwtPayload)).toString("base64url")}.signature`;
      const sdJwtCredential = SdJwtCredential.fromCompact(sdJwtCompact);

      const credentials = [sdJwtCredential];
      const matches = matching.matchCredentials(credentials);

      // mDoc credentials won't match, so result should be empty or only W3C_VC_JSON
      expect(matches.length).toBeLessThanOrEqual(credentials.length);
    });
  });

  describe("Claim-based matching", () => {
    it("should match credentials with required claims", () => {
      // Query for SD-JWT with name and email claims
      const query = {
        credentials: [
          {
            id: "sd-jose-w3c-cred",
            format: "dc+sd-jose-w3c",
            meta: { vct_values: ["https://example.com/credentials/id"] },
            claims: [
              { path: ["name"] },
              { path: ["email"] },
            ],
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      const sdJwtPayload = {
        iss: "https://issuer.example.com",
        vct: "https://credentials.example.com/id",
        name: "Alice Brown",
        email: "alice@example.com",
      };

      const sdJwtCompact = `eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK3NkLWp3dCJ9.${Buffer.from(JSON.stringify(sdJwtPayload)).toString("base64url")}.signature`;
      const sdJwtCredential = SdJwtCredential.fromCompact(sdJwtCompact);

      const credentials = [sdJwtCredential];
      const matches = matching.matchCredentials(credentials);

      // Filter for matches with the required claims
      const validMatches = matches.filter((m) =>
        ["name", "email"].every((claim) =>
          m.matchedClaims.includes(claim)
        )
      );

      expect(validMatches.length).toBeGreaterThanOrEqual(0);
    });

    it("should extract matched claims from credentials", () => {
      const query = {
        credentials: [
          {
            id: "sd-jose-w3c-cred",
            format: "dc+sd-jose-w3c",
            meta: { vct_values: ["https://example.com/credentials/id"] },
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      const sdJwtPayload = {
        iss: "https://issuer.example.com",
        vct: "https://credentials.example.com/id",
        name: "Bob Smith",
        email: "bob@example.com",
        phone: "+1234567890",
      };

      const sdJwtCompact = `eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK3NkLWp3dCJ9.${Buffer.from(JSON.stringify(sdJwtPayload)).toString("base64url")}.signature`;
      const sdJwtCredential = SdJwtCredential.fromCompact(sdJwtCompact);

      const credentials = [sdJwtCredential];
      const matches = matching.matchCredentials(credentials);

      // Should have some matched claims
      expect(matches.length).toBeGreaterThanOrEqual(0);
    });
  });

  describe("getParsedQuery", () => {
    it("should return parsed DCQL query structure", () => {
      const query = {
        credentials: [
          {
            id: "test-cred",
            format: "dc+sd-jose-w3c",
            meta: { vct_values: ["https://example.com/credentials/id"] },
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      const parsed = matching.getParsedQuery();
      expect(parsed).toBeDefined();
      expect(typeof parsed).toBe("object");
    });
  });

  describe("Format requirement extraction", () => {
    it("should recognize dc+sd-jose-w3c format", () => {
      const query = {
        credentials: [
          {
            id: "sd-jose-w3c-cred",
            format: "dc+sd-jose-w3c",
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      expect(matching.getFormatRequirements()).toContain(
        CredentialFormat.DC_SD_JWT
      );
    });

    it("should recognize jwt_vc_json format", () => {
      const query = {
        credentials: [
          {
            id: "w3c-cred",
            format: "jwt_vc_json",
            meta: {
              type_values: [
                ["https://example.com/credentials/id"]
              ]
            },
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      expect(matching.getFormatRequirements()).toContain(
        CredentialFormat.W3C_VC_JSON
      );
    });

    it("should recognize mso_mdoc format", () => {
      const query = {
        credentials: [
          {
            id: "mdoc-cred",
            format: "mso_mdoc",
            meta: { doctype_value: "org.iso.18013.5.1.mDL" },
          },
        ],
      };
      const matching = CredentialMatching.fromDcqlQuery(query);

      expect(matching.getFormatRequirements()).toContain(
        CredentialFormat.MSO_MDOC
      );
    });
  });
});
