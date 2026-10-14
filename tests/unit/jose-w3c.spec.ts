import { describe, it, expect } from "vitest";
import {CredentialFormat} from "../../src/core/CredentialFormat";
import {JoseW3cIssuer} from "../../src/credential/jose-w3c/JoseW3cIssuer";
import {JoseW3cCredential} from "../../src/credential/jose-w3c/JoseW3cCredential";
import {Claim} from "../../src/core/Claim";
import {JoseW3cVerifier} from "../../src/credential/jose-w3c/JoseW3cVerifier";
import {Secp256k1PrivateSignatureKey} from "@cmts-dev/carmentis-sdk-core";
import {JoseW3cPresenter} from "../../src/credential/jose-w3c/JoseW3cPresenter";
import {
  CredentialVerificationFailureReason
} from "../../src/core/CredentialVerificationFailureReason";
import {CarmentisJoseW3cCrypto} from "../../src/core/crypto/jose-w3c/CarmentisJoseW3cCrypto";
import {JwkJoseW3cCrypto} from "../../src/core/crypto/jose-w3c/JwkJoseW3cCrypto";
import {JoseW3cCredentialIssueOptions} from "../../src/core/types/w3c/jose/JoseW3cCredentialIssueOptions";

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
    const carmentisSigner = await CarmentisJoseW3cCrypto.fromPrivateSignatureKey(sk);
    const carmentisVerifier = carmentisSigner;
    const jwkSigner = JwkJoseW3cCrypto.fromPrivateAndPublicJwk(privateJwk, publicJwk);
    const signers = [
        [carmentisSigner, carmentisVerifier],
        [jwkSigner, jwkSigner]
    ]
    for (const [cryptoSigner, cryptoVerifier] of signers ) {
      const options: JoseW3cCredentialIssueOptions = {
        issuer: cryptoSigner,
        issuanceDate: new Date(),
        expirationDate: new Date(Date.now() + 1000 * 60 * 60 * 24 * 365),
        credentialSubjectId: "did:example:user123",
        type: "VerifiableCredential",
        claims: {
          givenName: { path: "givenName/test", claim: { 'test': 'test' } },
          familyName: { path: "familyName", claim: "Doe" },
          email: { path: "email", claim: "john.doe@example.com" },
        }
      };

      const issuer = new JoseW3cIssuer();
      const credential = await issuer.issueCredential(
          options
      );

      expect(credential).toBeDefined();
      expect(credential.getFormat()).toBe("jwt_vc_json");
      expect(credential.getIssuerIdentity()).toBe(await cryptoVerifier.getIdentity());
      expect(credential.getSubjectIdentity()).toBe(options.credentialSubjectId);
      expect(credential.serialize().startsWith("e")).toBe(true);

      /*
      const verifier = new JoseW3cVerifier();
      const verified = await verifier.verifyCredential(cryptoVerifier, credential);
      expect(verified.valid).toBe(true);

       */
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
    const jwkSigner = JwkJoseW3cCrypto.fromPrivateAndPublicJwk(privateJwk, publicJwk);


    // generate the holder key pair
    const sk = Secp256k1PrivateSignatureKey.gen();
    const carmentisSigner = await CarmentisJoseW3cCrypto.fromPrivateSignatureKey(sk);


    const options: JoseW3cCredentialIssueOptions = {
      issuer: jwkSigner,
      context: ['https://www.w3.org/ns/credentials/v2'],
      issuanceDate: new Date(),
      expirationDate: new Date(Date.now() + 1000 * 60 * 60 * 24 * 365),
      credentialSubjectId: await carmentisSigner.getIdentity(),
      type: "VerifiableCredential",
      claims: {
        givenName: { path: "givenName/test", claim: { 'test': 'test' } },
        familyName: { path: "familyName", claim: "Doe" },
        email: { path: "email", claim: "john.doe@example.com" },
      }
    };

    // emit the credential
    const issuer = new JoseW3cIssuer();
    const credential = await issuer.issueCredential(options);
    console.log(credential.serialize())
    expect(credential).toBeDefined();
    expect(credential.getFormat()).toBe("jwt_vc_json");
    expect(credential.getIssuerIdentity()).toBe(await jwkSigner.getIdentity());
    expect(credential.getSubjectIdentity()).toBe(await carmentisSigner.getIdentity());
    expect(credential.serialize().startsWith("e")).toBe(true);

    // verify the credential
    const verifier = new JoseW3cVerifier();
    const verified = await verifier.verifyCredential(credential, {
      issuer: jwkSigner
    });
    expect(verified.valid).toBe(true);


    // emit the presentation
    const nonce = '1234'
    const audience = 'https://example.com'
    const presenter = new JoseW3cPresenter();
    const holderCrypto = await CarmentisJoseW3cCrypto.fromPrivateSignatureKey(sk)
    const presentation = await presenter.issuePresentation(
        credential,
        {
          holder: holderCrypto,
          nonce,
          audience
        });


    expect(presentation.getCredentials().length).toBe(1)
    expect(await presentation.getNonce()).toBe(nonce)
    expect(presentation.getHolderIdentity()).toBe(await holderCrypto.getIdentity())
    console.log(presentation.serialize());

    // verify the presentation for the holder and the issuer
    const verifiedPresentation = await verifier.verifyPresentation(
        presentation,
        {
          holder: holderCrypto,
          issuer: jwkSigner,
        }
    );
    expect(verifiedPresentation.valid).toBe(true);


    // perform some invalid verification (mainly cryptographic ones)
    const invalidIssuerVerification = await verifier.verifyPresentation(
        presentation,
        {
          holder: jwkSigner,
          issuer: jwkSigner,
        }
    );
    expect(invalidIssuerVerification.valid).toBe(false);
    if (!invalidIssuerVerification.valid) {
        expect(invalidIssuerVerification.reasons).toContain(
            CredentialVerificationFailureReason.INVALID_HOLDER_BINDING
        );
    }

    const invalidHolderVerification = await verifier.verifyPresentation(
        presentation,
        {
          holder: holderCrypto,
          issuer: holderCrypto,
        }
    );
    expect(invalidHolderVerification.valid).toBe(false);
    if (!invalidHolderVerification.valid) {
      expect(invalidHolderVerification.reasons).toContain(
          CredentialVerificationFailureReason.INVALID_SIGNATURE
      );
    }
  });

});
