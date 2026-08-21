import { describe, it, expect } from "vitest";
import {CredentialFormat} from "../../src/core/CredentialFormat";
import {JoseW3cIssuer} from "../../src/credential/jose-w3c/JoseW3cIssuer";
import {JoseW3cCredential} from "../../src/credential/jose-w3c/JoseW3cCredential";
import {Claim} from "../../src/core/Claim";
import {JoseW3cVerifier} from "../../src/credential/jose-w3c/JoseW3cVerifier";
import {Secp256k1PrivateSignatureKey} from "@cmts-dev/carmentis-sdk-core";
import {JwtW3cPresenter} from "../../src/credential/jose-w3c/JwtW3cPresenter";
import {
  CredentialVerificationFailureReason
} from "../../src/core/CredentialVerificationFailureReason";
import {CarmentisCryptoW3cJwt} from "../../src/core/crypto/jwt-w3c/CarmentisCryptoW3cJwt";
import {JwkCryptoW3cJwtCredential} from "../../src/core/crypto/jwt-w3c/JwkCryptoW3cJwtCredential";

describe("JwtW3cIssuer", () => {

  it("should issue and validate a credential with claims", async () => {

    const { publicKey, privateKey } = await crypto.subtle.generateKey(
        {
          name: 'Ed25519',
        },
        true,
        ['sign', 'verify'],
    );
    const publicJwk = await crypto.subtle.exportKey('jwk', publicKey);
    const privateJwk = await crypto.subtle.exportKey('jwk', privateKey);



    const sk = Secp256k1PrivateSignatureKey.gen();
    const carmentisSigner = await CarmentisCryptoW3cJwt.fromPrivateSignatureKey(sk);
    const carmentisVerifier = carmentisSigner;
    const jwkSigner = JwkCryptoW3cJwtCredential.fromPrivateAndPublicJwk(privateJwk, publicJwk);
    const signers = [
        [carmentisSigner, carmentisVerifier],
        [jwkSigner, jwkSigner]
    ]
    for (const [cryptoSigner, cryptoVerifier] of signers ) {
      const claims: Claim[] = [
        { path: "givenName/test", claim: { 'test': 'test' } },
        { path: "familyName", claim: "Doe" },
        { path: "email", claim: "john.doe@example.com" },
      ];

      const options = {
        issuanceDate: new Date(),
        expirationDate: new Date(Date.now() + 1000 * 60 * 60 * 24 * 365),
        credentialSubjectId: "did:example:user123",
        type: "VerifiableCredential",
      };

      const issuer = new JoseW3cIssuer();
      const credential = await issuer.issue(cryptoSigner, claims, options);

      expect(credential).toBeDefined();
      expect(credential.getFormat()).toBe("jwt_vc_json");
      expect(credential.getIssuerIdentity()).toBe(await cryptoVerifier.getIdentity());
      expect(credential.getSubjectIdentity()).toBe(options.credentialSubjectId);
      expect(credential.serialize().startsWith("e")).toBe(true);

      const verifier = new JoseW3cVerifier();
      const verified = await verifier.verifyCredential(cryptoVerifier, credential);
      expect(verified.valid).toBe(true);
    }

  });

  it("should present a credential", async () => {

    // generate issuer key pair
    const { publicKey, privateKey } = await crypto.subtle.generateKey(
        {
          name: 'Ed25519',
        },
        true,
        ['sign', 'verify'],
    );
    const publicJwk = await crypto.subtle.exportKey('jwk', publicKey);
    const privateJwk = await crypto.subtle.exportKey('jwk', privateKey);
    const jwkSigner = JwkCryptoW3cJwtCredential.fromPrivateAndPublicJwk(privateJwk, publicJwk);


    // generate the holder key pair
    const sk = Secp256k1PrivateSignatureKey.gen();
    const carmentisSigner = await CarmentisCryptoW3cJwt.fromPrivateSignatureKey(sk);
    const carmentisVerifier = carmentisSigner;


    const claims: Claim[] = [
      { path: "givenName/test", claim: { 'test': 'test' } },
      { path: "familyName", claim: "Doe" },
      { path: "email", claim: "john.doe@example.com" },
    ];

    const options = {
      context: ['https://www.w3.org/ns/credentials/v2'],
      issuanceDate: new Date(),
      expirationDate: new Date(Date.now() + 1000 * 60 * 60 * 24 * 365),
      credentialSubjectId: await carmentisSigner.getIdentity(),
      type: "VerifiableCredential",
    };

    // emit the credential
    const issuer = new JoseW3cIssuer();
    const credential = await issuer.issue(jwkSigner, claims, options);
    console.log(credential.serialize())
    expect(credential).toBeDefined();
    expect(credential.getFormat()).toBe("jwt_vc_json");
    expect(credential.getIssuerIdentity()).toBe(await jwkSigner.getIdentity());
    expect(credential.getSubjectIdentity()).toBe(await carmentisSigner.getIdentity());
    expect(credential.serialize().startsWith("e")).toBe(true);

    // verify the credential
    const verifier = new JoseW3cVerifier();
    const verified = await verifier.verifyCredential(jwkSigner, credential);
    expect(verified.valid).toBe(true);


    // emit the presentation
    const nonce = '1234'
    const audience = 'https://example.com'
    const presenter = new JwtW3cPresenter();
    const holderCrypto = await CarmentisCryptoW3cJwt.fromPrivateSignatureKey(sk)
    const presentation = await presenter.issuePresentation(
        holderCrypto,
        credential,
        {
          nonce,
          audience
        });
    expect(presentation.getCredentials().length).toBe(1)
    expect(presentation.getNonce()).toBe(nonce)
    expect(presentation.getHolderIdentity()).toBe(await holderCrypto.getIdentity())
    console.log(presentation.serialize());

    // verify the presentation for the holder and the issuer
    const verifiedPresentation = await verifier.verifyPresentation(
        holderCrypto,
        jwkSigner,
        presentation
    );
    expect(verifiedPresentation.valid).toBe(true);


    // perform some invalid verification (mainly cryptographic ones)
    const invalidIssuerVerification = await verifier.verifyPresentation(
        jwkSigner,
        jwkSigner,
        presentation
    );
    expect(invalidIssuerVerification.valid).toBe(false);
    if (!invalidIssuerVerification.valid) {
        expect(invalidIssuerVerification.reason).toBe(
            CredentialVerificationFailureReason.INVALID_HOLDER_BINDING
        );
    }

    const invalidHolderVerification = await verifier.verifyPresentation(
        holderCrypto,
        holderCrypto,
        presentation
    );
    expect(invalidHolderVerification.valid).toBe(false);
    if (!invalidHolderVerification.valid) {
      expect(invalidHolderVerification.reason).toBe(
          CredentialVerificationFailureReason.INVALID_SIGNATURE
      );
    }
  });

  /*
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

   */
});
