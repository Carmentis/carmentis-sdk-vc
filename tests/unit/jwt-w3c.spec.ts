import { describe, it, expect } from "vitest";
import {ISigner} from "../../src/core/ISigner";
import {CredentialFormat} from "../../src/core/CredentialFormat";
import {JwtW3cIssuer} from "../../src/credential/jwt-w3c/JwtW3cIssuer";
import {JwtW3cCredential} from "../../src/credential/jwt-w3c/JwtW3cCredential";
import {Claim} from "../../src/core/Claim";
import {JwtW3cVerifier} from "../../src/credential/jwt-w3c/JwtW3cVerifier";

class MockSigner implements ISigner<Uint8Array, Uint8Array> {
  getSupportedCredentialFormats(): CredentialFormat[] {
    return ["jwt_vc_json"];
  }

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    // Simple mock: return a deterministic signature based on payload
    const hash = Buffer.alloc(64);
    let sum = 0;
    for (const byte of payload) {
      sum += byte;
    }
    hash.writeUInt32BE(sum, 0);
    return hash;
  }
}

describe("JwtW3cIssuer", () => {
  it("should issue a credential with claims", async () => {
    const issuer = new JwtW3cIssuer();
    const signer = new MockSigner();

    const claims: Claim[] = [
      { path: "/givenName", claim: "John" },
      { path: "/familyName", claim: "Doe" },
      { path: "/email", claim: "john.doe@example.com" },
    ];

    const options = {
      issuer: "https://issuer.example.com",
      issuanceDate: new Date("2024-01-01"),
      expirationDate: new Date("2025-01-01"),
      credentialSubjectId: "did:example:user123",
      type: "VerifiableCredential",
    };

    const credential = await issuer.issue(signer, claims, options);

    expect(credential).toBeDefined();
    expect(credential.getFormat()).toBe("jwt_vc_json");
    expect(credential.getIssuerIdentity()).toBe(options.issuer);
    expect(credential.getSubjectIdentity()).toBe(options.credentialSubjectId);
  });

  it("should serialize credential as JWT string", async () => {
    const issuer = new JwtW3cIssuer();
    const signer = new MockSigner();

    const claims: Claim[] = [{ path: "/name", claim: "Alice" }];
    const options = {
      issuer: "https://issuer.example.com",
      credentialSubjectId: "did:example:alice",
    };

    const credential = await issuer.issue(signer, claims, options);
    const serialized = credential.serialize();

    expect(typeof serialized).toBe("string");
    expect(serialized.split(".")).toHaveLength(3); // JWT format: header.payload.signature
  });

  it("should include all claims in credential subject", async () => {
    const issuer = new JwtW3cIssuer();
    const signer = new MockSigner();

    const claims: Claim[] = [
      { path: "/firstName", claim: "Bob" },
      { path: "/lastName", claim: "Smith" },
      { path: "/age", claim: 30 },
    ];

    const options = {
      issuer: "https://issuer.example.com",
    };

    const credential = (await issuer.issue(signer, claims, options)) as JwtW3cCredential;
    const retrievedClaims = credential.getClaims();

    expect(retrievedClaims).toHaveLength(3);
    expect(retrievedClaims.some((c) => c.path === "/firstName")).toBe(true);
    expect(retrievedClaims.some((c) => c.path === "/lastName")).toBe(true);
    expect(retrievedClaims.some((c) => c.path === "/age")).toBe(true);
  });

  it("should set issuance and expiration dates", async () => {
    const issuer = new JwtW3cIssuer();
    const signer = new MockSigner();

    const issuanceDate = new Date("2024-01-01T00:00:00Z");
    const expirationDate = new Date("2025-01-01T00:00:00Z");

    const claims: Claim[] = [{ path: "/name", claim: "Charlie" }];
    const options = {
      issuer: "https://issuer.example.com",
      issuanceDate,
      expirationDate,
    };

    const credential = await issuer.issue(signer, claims, options);

    const issuedAt = credential.getIssuedAt();
    const validUntil = credential.getValidUntil();

    expect(issuedAt).toBeDefined();
    expect(validUntil).toBeDefined();
    expect(issuedAt?.getTime()).toBe(issuanceDate.getTime());
    expect(validUntil?.getTime()).toBe(expirationDate.getTime());
  });

  it("should verify a freshly issued credential", async () => {
    const issuer = new JwtW3cIssuer();
    const verifier = new JwtW3cVerifier();
    const signer = new MockSigner();

    const now = new Date();
    const tomorrow = new Date(now.getTime() + 24 * 60 * 60 * 1000);

    const claims: Claim[] = [{ path: "/name", claim: "Diana" }];
    const options = {
      issuer: "https://issuer.example.com",
      issuanceDate: now,
      expirationDate: tomorrow,
    };

    const credential = await issuer.issue(signer, claims, options);
    const result = await verifier.verify(credential);

    expect(result.valid).toBe(true);
  });

  it("should reject expired credential", async () => {
    const issuer = new JwtW3cIssuer();
    const verifier = new JwtW3cVerifier();
    const signer = new MockSigner();

    const yesterday = new Date(Date.now() - 24 * 60 * 60 * 1000);
    const twoHoursAgo = new Date(Date.now() - 2 * 60 * 60 * 1000);

    const claims: Claim[] = [{ path: "/name", claim: "Eve" }];
    const options = {
      issuer: "https://issuer.example.com",
      issuanceDate: yesterday,
      expirationDate: twoHoursAgo,
    };

    const credential = await issuer.issue(signer, claims, options);
    const result = await verifier.verify(credential);

    expect(result.valid).toBe(false);
    if (!result.valid) {
      expect(result.reason).toBe("expired");
    }
  });

  it("should support nested claims with JSON Pointer paths", async () => {
    const issuer = new JwtW3cIssuer();
    const signer = new MockSigner();

    const claims: Claim[] = [
      { path: "/address/street", claim: "123 Main St" },
      { path: "/address/city", claim: "Springfield" },
      { path: "/address/postalCode", claim: "12345" },
    ];

    const options = {
      issuer: "https://issuer.example.com",
    };

    const credential = (await issuer.issue(signer, claims, options)) as JwtW3cCredential;
    const retrievedClaims = credential.getClaims();

    expect(retrievedClaims).toContainEqual(
      expect.objectContaining({ path: "/address/street", claim: "123 Main St" })
    );
    expect(retrievedClaims).toContainEqual(
      expect.objectContaining({ path: "/address/city", claim: "Springfield" })
    );
  });

  it("should parse issued JWT back into credential", async () => {
    const issuer = new JwtW3cIssuer();
    const signer = new MockSigner();

    const claims: Claim[] = [{ path: "/username", claim: "frank_user" }];
    const options = {
      issuer: "https://issuer.example.com",
      credentialSubjectId: "did:example:frank",
    };

    const credential = await issuer.issue(signer, claims, options);
    const jwt = credential.serialize() as string;

    const parsedCredential = JwtW3cCredential.fromCompactJwt(jwt);

    expect(parsedCredential.getIssuerIdentity()).toBe(options.issuer);
    expect(parsedCredential.getSubjectIdentity()).toBe(options.credentialSubjectId);
    console.log(parsedCredential.serialize());
    expect(parsedCredential.getClaims()).toHaveLength(2);
  });
});
