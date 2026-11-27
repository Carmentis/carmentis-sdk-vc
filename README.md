# @cmts-dev/carmentis-sdk-vc

Issue, present and verify verifiable credentials, with DCQL / OpenID4VP support.
Runs in Node.js (≥ 20.19) and in browsers (WebCrypto only, no polyfill), and works
natively with Carmentis keys.

| Format | `getFormat()` | DCQL format | Selective disclosure |
|---|---|---|---|
| IETF SD-JWT VC | `dc+sd-jwt` | `dc+sd-jwt` | yes |
| W3C VCDM 1.1 secured by a JWT | `jwt_vc_json` | `jwt_vc_json` | no |
| W3C VCDM 2.0 secured with JOSE (VC-JOSE-COSE) | `vc+jwt` | `jwt_vc_json` | no |

## Keys

Every operation takes a **Carmentis key** (`PrivateSignatureKey`: native keys, `JwkPrivateSignatureKey`,
KMS keys) or a **WebCrypto key pair**
(`CryptoKeyPair`, the private key may be non-extractable). `createSigner` turns either into a
`Signer`, the single signing abstraction used by every format.

```ts
import {createSigner, importJwkKeyPair} from "@cmts-dev/carmentis-sdk-vc";
import {JwkPrivateSignatureKey, Secp256k1PrivateSignatureKey} from "@cmts-dev/carmentis-sdk-core";

const carmentis = await createSigner(Secp256k1PrivateSignatureKey.gen());
const carmentisJwk = await createSigner(await JwkPrivateSignatureKey.gen("ES256"));
const webCrypto = await createSigner(
    await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, false, ["sign", "verify"]),
);
const fromJwk = await createSigner(await importJwkKeyPair(privateJwk));
```

| Key | JOSE `alg` | Identifier (`iss`, holder) |
|---|---|---|
| Carmentis secp256k1 | `ES256K` | `sig:secp256k1:pk:…` |
| Carmentis ML-DSA-65 | `ML-DSA-65` | `sig:mldsa65:pk:…` |
| Carmentis Ed25519 | `EdDSA` | `did:jwk:…` |
| Carmentis `JwkPrivateSignatureKey` / KMS | the key's `alg`: `ES256/384/512`, `ES256K`, `Ed25519`, `Ed448`, `RS*`, `PS*`, `ML-DSA-44/65/87` | `did:jwk:…` (Carmentis encoder) |
| WebCrypto P-256 / P-384 / P-521 | `ES256` / `ES384` / `ES512` | `did:jwk:…` |
| WebCrypto Ed25519 | `EdDSA` | `did:jwk:…` |
| WebCrypto RSA | `RS*` / `PS*` | `did:jwk:…` |

Carmentis JWK keys (and the KMS keys, which extend them) sign with JOSE semantics. Native
Carmentis secp256k1 signatures are standard ES256K signatures, native ML-DSA-65 signatures are
standard ML-DSA-65 signatures. The Carmentis Ed25519 scheme
signs a SHA-256 digest of the message, which no JOSE verifier accepts: the SDK signs plain
EdDSA with the Carmentis Ed25519 key instead.

## Issue

```ts
import {SdJwtVcIssuer, JwtVcIssuer, CredentialFormat} from "@cmts-dev/carmentis-sdk-vc";

// SD-JWT VC: every claim is selectively disclosable by default, nested ones included
const credential = await new SdJwtVcIssuer(issuer).issue({
    vct: "https://example.com/identity",
    claims: {firstName: "John", lastName: "Doe", address: {city: "Paris", zip: "75001"}},
    holder,                       // holder public key (e.g. JwkPublicSignatureKey), Signer, or {jwk} / {kid}
    validUntil: new Date("2030-01-01"),
});

// W3C: jwt_vc_json (VCDM 1.1) by default, or vc+jwt (VCDM 2.0)
const diploma = await new JwtVcIssuer(issuer, {format: CredentialFormat.VC_JWT}).issue({
    type: "UniversityDegreeCredential",
    claims: {degree: {name: "Bachelor of Science"}},
    holder,
});

const wire = credential.serialize();
```

## Present and verify

```ts
import {VcSdk, AllowListTrustPolicy} from "@cmts-dev/carmentis-sdk-vc";

const sdk = new VcSdk({trust: new AllowListTrustPolicy([issuerIdentifier])});

// holder
const credential = await sdk.parseCredential(wire);          // format detected
const presentation = await sdk.present(credential, {
    holder: holderKey,                                         // Carmentis key, CryptoKeyPair or Signer
    nonce, audience: "https://verifier.example",
    disclose: [["lastName"], ["address", "city"]],             // DCQL claim paths
});

// verifier: keys are resolved from the identifiers, nothing to configure for did:jwk and Carmentis identities
const result = await sdk.verifyPresentation(presentation.serialize(), {nonce, audience: "https://verifier.example"});
if (!result.valid) console.log(result.errors);                 // every failed check, with its reason
```

A presentation is verified for: issuer signature, holder binding (`cnf` / subject), nonce,
audience, validity periods (with a 60 s clock tolerance), issuer trust, and, for SD-JWT VC,
the disclosures and the Token Status List when the credential has a `status` claim.

## OpenID4VP with DCQL

```ts
// wallet
const match = sdk.matchDcqlQuery(dcqlQuery, walletCredentials);
match.getRequestSummary();                 // requested credentials, claims and purposes, to show the user
match.getCandidates("identity_card");      // credentials able to answer, the holder may choose
const vpToken = (await match.createPresentations({holder, nonce, audience})).toVpToken();
// or in one call: await sdk.createVpToken(dcqlQuery, walletCredentials, {holder, nonce, audience})

// verifier
const result = await sdk.verifyVpToken(vpToken, {query: dcqlQuery, nonce, audience: clientId});
result.valid;    // every presentation verified and the query (credential sets included) satisfied
result.claims;   // disclosed claims, by credential query id
```

## Extending

- **Key resolution**: `new VcSdk({keyResolver: new DefaultKeyResolver([myMethod])})` where `myMethod`
  implements `KeyResolutionMethod` (e.g. `did:web`). `StaticKeyResolutionMethod` maps fixed identifiers to keys.
- **Trust**: implement `TrustPolicy`, or use `AllowListTrustPolicy` / `CallbackTrustPolicy`.
- **Formats**: implement `CredentialFormatHandler` and pass it in `new VcSdk({handlers: [...]})`.

## Errors

Unusable inputs and programming errors throw a `VcError` with a `code`. A well-formed credential
or presentation that fails verification never throws: the verifiers return
`{valid: false, errors: [{reason, message}]}`.
