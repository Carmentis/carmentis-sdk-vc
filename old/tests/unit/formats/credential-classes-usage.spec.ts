import { describe, it, expect } from "vitest";
import { W3cJwtCredential } from "../../../src/old/formats/w3c-jwt/W3cJwtCredential";
import { SdJwtCredential } from "../../../src/old/formats/sd-jose-w3c/SdJwtCredential";
import { MDocCredential } from "../../../src/old/formats/mdoc/MDocCredential";
import { CredentialFormat } from "../../../src/old/core/CredentialFormat";

describe("Credential Classes - OOP Usage and Extensibility", () => {
  describe("W3C JWT Credential - OOP Pattern", () => {
    const w3cVcPayload = {
      iss: "did:jwk:eyJjcnYiOiJQLTI1NiIsImtpZCI6IkExMjMiLCJrdHkiOiJFQyIsIngiOiI1VmljV1VjR0ZQKkZFWEsyTHdqKnVqVDVKUnRIVmhNQ000MXpIVzQxZFEiLCJ5IjoiYV82NUE3ZGU2MUkxMEFRUEY2bGU4ZklPZmhFYXdxQVhYRXVXRzBEQ2lsSSJ9",
      vc: {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        type: ["VerifiableCredential", "AlumniCredential"],
        issuer: "did:jwk:...",
        credentialSubject: {
          id: "did:example:student123",
          name: "Alice Brown",
          degreeType: "Bachelor of Science",
        },
      },
      iat: 1704067200,
      exp: 1735603200,
    };

    const w3cJwt = `eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.${Buffer.from(JSON.stringify(w3cVcPayload)).toString("base64url")}.signature`;

    it("should create W3C JWT credential from compact format", () => {
      const credential = W3cJwtCredential.fromCompactJwt(w3cJwt);

      expect(credential.format).toBe(CredentialFormat.W3C_VC_JSON);
      expect(credential.issuer.id).toContain("did:jwk:");
    });

    it("should provide OOP methods for credential inspection", () => {
      const credential = W3cJwtCredential.fromCompactJwt(w3cJwt);

      // Method: check credential types
      expect(credential.hasType("VerifiableCredential")).toBe(true);
      expect(credential.hasType("AlumniCredential")).toBe(true);
      expect(credential.hasType("UnknownType")).toBe(false);

      // Method: get all types
      const types = credential.getTypes();
      expect(types).toContain("VerifiableCredential");
      expect(types).toContain("AlumniCredential");

      // Method: get subjects
      const subjects = credential.getCredentialSubjects();
      expect(subjects).toHaveLength(1);
      expect(subjects[0].name).toBe("Alice Brown");
    });

    it("should provide base class methods for claims access", () => {
      const credential = W3cJwtCredential.fromCompactJwt(w3cJwt);

      // Base class method: check if claim exists
      expect(credential.hasDisclosedClaim(["name"])).toBe(true);
      expect(credential.hasDisclosedClaim(["email"])).toBe(false);

      // Base class method: get specific claim
      const nameValue = credential.getDisclosedClaim(["name"]);
      expect(nameValue).toBe("Alice Brown");

      // Base class method: get all claims as object
      const claimsObj = credential.getClaimsObject();
      expect(claimsObj).toHaveProperty("name", "Alice Brown");
      expect(claimsObj).toHaveProperty("degreeType");
    });

    it("should expose underlying VC and payload for deeper access", () => {
      const credential = W3cJwtCredential.fromCompactJwt(w3cJwt);

      // Access underlying VC for format-specific operations
      const vc = credential.getVerifiableCredential();
      expect(vc.type).toContain("AlumniCredential");

      // Access JWT payload for registered claims
      const payload = credential.getPayload();
      expect(payload.iss).toBe(w3cVcPayload.iss);
      expect(payload.exp).toBe(w3cVcPayload.exp);
    });
  });

  describe("SD-JWT Credential - OOP Pattern", () => {
    const sdJwtPayload = {
      iss: "https://issuer.example.com",
      vct: "https://credentials.example.com/id",
      sub: "did:example:holder123",
      iat: 1704067200,
      exp: 1735603200,
      name: "John Doe",
      email: "john@example.com",
      _sd: ["hash_address", "hash_phone"],
    };

    const sdJwtCompact = `eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK3NkLWp3dCJ9.${Buffer.from(JSON.stringify(sdJwtPayload)).toString("base64url")}.signature~disclosure1~disclosure2`;

    it("should create SD-JWT credential from compact format", () => {
      const credential = SdJwtCredential.fromCompact(sdJwtCompact);

      expect(credential.format).toBe(CredentialFormat.DC_SD_JWT);
      expect(credential.issuer.id).toBe("https://issuer.example.com");
    });

    it("should provide OOP methods for selective disclosure inspection", () => {
      const credential = SdJwtCredential.fromCompact(sdJwtCompact);

      // Method: get VCT
      expect(credential.getVct()).toBe("https://credentials.example.com/id");

      // Method: get disclosed claims (non-SD)
      const disclosed = credential.getDisclosedClaims();
      expect(disclosed.name).toBe("John Doe");
      expect(disclosed.email).toBe("john@example.com");

      // Method: check if selectively disclosable
      expect(credential.isSelectivelyDisclosable("address")).toBe(true);

      // Method: count SD claims
      expect(credential.getSelectivelyDisclosableCount()).toBe(2);
    });

    it("should provide base class methods for SD-JWT", () => {
      const credential = SdJwtCredential.fromCompact(sdJwtCompact);

      // Base class method: check if claim is disclosed
      expect(credential.hasDisclosedClaim(["name"])).toBe(true);

      // Base class method: get all claims as object
      const claimsObj = credential.getClaimsObject();
      expect(claimsObj).toHaveProperty("name", "John Doe");
    });
  });

  describe("mDoc Credential - OOP Pattern", () => {
    const mdocStructure = {
      docType: "org.iso.18013.5.1.mDL",
      issuerSigned: {
        issuerNamespaces: {
          "org.iso.18013.5.1": [
            { elementIdentifier: "family_name", elementValue: "Smith" },
            { elementIdentifier: "given_name", elementValue: "Bob" },
            { elementIdentifier: "date_of_birth", elementValue: "1995-01-15" },
          ],
          "org.iso.18013.5.1.aamva": [
            { elementIdentifier: "DL_class", elementValue: "D" },
          ],
        },
      },
    };

    const issuerInfo = { id: "cn=MDL Issuer" };
    const validity = {
      issuedAt: new Date("2024-01-01"),
      validFrom: new Date("2024-01-01"),
      validUntil: new Date("2029-01-01"),
      isCurrentlyValid: () => true,
    };

    it("should create mDoc credential from structure", () => {
      const credential = MDocCredential.fromStructure(
        new Uint8Array([0x01, 0x02, 0x03]),
        mdocStructure,
        issuerInfo,
        validity
      );

      expect(credential.format).toBe(CredentialFormat.MSO_MDOC);
      expect(credential.getDocType()).toBe("org.iso.18013.5.1.mDL");
    });

    it("should provide OOP methods for namespace inspection", () => {
      const credential = MDocCredential.fromStructure(
        new Uint8Array([0x01, 0x02, 0x03]),
        mdocStructure,
        issuerInfo,
        validity
      );

      // Method: get all namespaces
      const namespaces = credential.getNamespaces();
      expect(namespaces).toContain("org.iso.18013.5.1");
      expect(namespaces).toContain("org.iso.18013.5.1.aamva");

      // Method: get items in namespace
      const dlItems = credential.getNamespaceItems("org.iso.18013.5.1");
      expect(dlItems).toHaveLength(3);

      // Method: get specific element
      const givenName = credential.getElement("org.iso.18013.5.1", "given_name");
      expect(givenName).toBe("Bob");
    });

    it("should provide OOP methods for disclosure state", () => {
      const credential = MDocCredential.fromStructure(
        new Uint8Array([0x01, 0x02, 0x03]),
        mdocStructure,
        issuerInfo,
        validity
      );

      // Method: check if element is disclosed
      expect(credential.isElementDisclosed("org.iso.18013.5.1", "family_name")).toBe(
        true
      );

      // Method: get disclosed by namespace
      const disclosed = credential.getDisclosedByNamespace();
      expect(disclosed["org.iso.18013.5.1"]).toHaveProperty(
        "family_name",
        "Smith"
      );
      expect(disclosed["org.iso.18013.5.1"]).toHaveProperty("given_name", "Bob");
    });
  });
});
