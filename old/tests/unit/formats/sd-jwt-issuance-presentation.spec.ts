import { describe, it, expect, beforeAll } from "vitest";
import { SdJwtIssuer } from "../../../src/old/formats/sd-jose-w3c/SdJwtIssuer";
import { SdJwtVerifier } from "../../../src/old/formats/sd-jose-w3c/SdJwtVerifier";
import { SdJwtHolder } from "../../../src/old/formats/sd-jose-w3c/SdJwtHolder";
import { CredentialFormat } from "../../../src/old/core/CredentialFormat";
import { SimpleSigner } from "../../../src/old/crypto/SimpleSigner";

describe("SD-JWT - Issuance and Presentation", () => {
  let signer: SimpleSigner;

  beforeAll(async () => {
    // Create a simple HMAC signer for testing
    const secret = new TextEncoder().encode("test-secret-key-for-hmac-256");
    signer = new SimpleSigner(secret, "HS256", "test-key-1");
  });

  const issuerInfo = {
    id: "did:example:issuer",
    name: "Test Issuer",
  };

  const validity = {
    issuedAt: new Date("2024-01-01"),
    validFrom: new Date("2024-01-01"),
    validUntil: new Date("2025-01-01"),
    isCurrentlyValid: () => true,
  };

  describe("Issuance", () => {
    it("should issue an SD-JWT credential", async () => {
      const issuer = new SdJwtIssuer();

      const claims = {
        name: "John Doe",
        email: "john@example.com",
        birthdate: "1990-01-15",
      };

      const credential = await issuer.issue(claims, {
        signer,
        issuer: issuerInfo,
        validity,
        subjectId: "did:example:holder",
      });

      expect(credential).toBeDefined();
      expect(credential.format).toBe(CredentialFormat.DC_SD_JWT);
      expect(credential.issuer.id).toBe("did:example:issuer");
      expect(credential.subjectId).toBe("did:example:holder");
    });

    it("should include claims in the issued credential", async () => {
      const issuer = new SdJwtIssuer();

      const claims = {
        name: "Alice Brown",
        email: "alice@example.com",
        phone: "+1234567890",
      };

      const credential = await issuer.issue(claims, {
        signer,
        issuer: issuerInfo,
        validity,
      });

      // Verify claims are accessible
      const payload = credential.getPayload();
      expect(payload.name).toBe("Alice Brown");
      expect(payload.email).toBe("alice@example.com");
      expect(payload.phone).toBe("+1234567890");
    });

    it("should set iss, iat, and exp in the credential", async () => {
      const issuer = new SdJwtIssuer();

      const claims = { data: "test" };

      const credential = await issuer.issue(claims, {
        signer,
        issuer: issuerInfo,
        validity,
      });

      const payload = credential.getPayload();
      expect(payload.iss).toBe("did:example:issuer");
      expect(payload.vct).toBeDefined();
      expect(payload.iat).toBeDefined();
      expect(payload.exp).toBeDefined();
    });
  });

  describe("Presentation", () => {
    it("should present an SD-JWT credential", async () => {
      const issuer = new SdJwtIssuer();
      const holder = new SdJwtHolder();

      const claims = {
        name: "Bob Smith",
        email: "bob@example.com",
        address: "123 Main St",
      };

      const credential = await issuer.issue(claims, {
        signer,
        issuer: issuerInfo,
        validity,
        subjectId: "did:example:holder",
      });

      const presentation = await holder.present(credential);

      expect(presentation).toBeDefined();
      expect(presentation.format).toBe(CredentialFormat.DC_SD_JWT);
      expect(presentation.holderBound).toBe(false);
      expect(presentation.credentials).toHaveLength(1);
      expect(presentation.credentials[0]).toBe(credential);
    });

    it("should present with holder binding option", async () => {
      const issuer = new SdJwtIssuer();
      const holder = new SdJwtHolder();

      const claims = { name: "Charlie" };

      const credential = await issuer.issue(claims, {
        signer,
        issuer: issuerInfo,
        validity,
      });

      const presentation = await holder.present(credential, {
        holderBinding: true,
      });

      expect(presentation.holderBound).toBe(true);
    });

    it("should preserve claims through issuance and presentation", async () => {
      const issuer = new SdJwtIssuer();
      const holder = new SdJwtHolder();

      const originalClaims = {
        fullName: "David Johnson",
        email: "david@example.com",
        age: 30,
      };

      const credential = await issuer.issue(originalClaims, {
        signer,
        issuer: issuerInfo,
        validity,
      });

      const presentation = await holder.present(credential);

      const presentedCredential = presentation.credentials[0];
      const claimsObj = presentedCredential.getClaimsObject();

      expect(claimsObj.fullName).toBe("David Johnson");
      expect(claimsObj.email).toBe("david@example.com");
      expect(claimsObj.age).toBe(30);
    });
  });

  describe("Verification", () => {
    it("should verify an issued SD-JWT credential", async () => {
      const issuer = new SdJwtIssuer();
      const verifier = new SdJwtVerifier();

      const claims = {
        name: "Eve Davis",
        email: "eve@example.com",
      };

      const credential = await issuer.issue(claims, {
        signer,
        issuer: issuerInfo,
        validity,
      });

      const result = await verifier.verify(credential, {
        checkExpiration: false,
        checkIssuerTrust: false,
      });

      expect(result).toBeDefined();
      expect(result.format).toBe(CredentialFormat.DC_SD_JWT);
      expect(result.issuer.id).toBe("did:example:issuer");
      expect(result.valid).toBe(true);
      expect(result.notExpired).toBe(true);
    });

    it("should detect expired credentials", async () => {
      const issuer = new SdJwtIssuer();
      const verifier = new SdJwtVerifier();

      const expiredValidity = {
        issuedAt: new Date("2023-01-01"),
        validFrom: new Date("2023-01-01"),
        validUntil: new Date("2023-12-31"),
        isCurrentlyValid: () => false,
      };

      const claims = { name: "Expired User" };

      const credential = await issuer.issue(claims, {
        signer,
        issuer: issuerInfo,
        validity: expiredValidity,
      });

      const result = await verifier.verify(credential, {
        checkExpiration: true,
      });

      expect(result.notExpired).toBe(false);
      expect(result.valid).toBe(false);
    });
  });

  describe("Full Issuance → Presentation → Verification Flow", () => {
    it("should complete full credential lifecycle", async () => {
      const issuer = new SdJwtIssuer();
      const holder = new SdJwtHolder();
      const verifier = new SdJwtVerifier();

      // Step 1: Issue
      const issuedCredential = await issuer.issue(
        {
          name: "Frank Wilson",
          email: "frank@example.com",
          department: "Engineering",
        },
        {
          signer,
          issuer: issuerInfo,
          validity,
          subjectId: "did:example:frank",
        }
      );

      expect(issuedCredential.format).toBe(CredentialFormat.DC_SD_JWT);

      // Step 2: Present
      const presentation = await holder.present(issuedCredential, {
        holderBinding: false,
      });

      expect(presentation.credentials).toHaveLength(1);
      expect(presentation.format).toBe(CredentialFormat.DC_SD_JWT);

      // Step 3: Verify the presented credential
      const presentedCredential = presentation.credentials[0];
      const verificationResult = await verifier.verify(presentedCredential, {
        checkExpiration: false,
        checkIssuerTrust: false,
      });

      expect(verificationResult.valid).toBe(true);
      expect(verificationResult.issuer.id).toBe("did:example:issuer");
      expect(verificationResult.format).toBe(CredentialFormat.DC_SD_JWT);

      // Verify claims are preserved
      const claimsObj = presentedCredential.getClaimsObject();
      expect(claimsObj.name).toBe("Frank Wilson");
      expect(claimsObj.email).toBe("frank@example.com");
      expect(claimsObj.department).toBe("Engineering");
    });
  });
});
