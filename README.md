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

**HTTPS issuers (OpenID4VCI, HAIP).** By default `iss` is the identifier of the signer
(`did:jwk:…` or Carmentis identity). An issuer identified by an HTTPS URL sets `issuer`, and
publishes its key either in an `x5c` certificate chain or in its JWT VC Issuer Metadata:

```ts
import {encodeDidJwk, X509Certificate} from "@cmts-dev/carmentis-sdk-vc";

// self-signed certificate, signed by the issuer key itself: works for every key the SDK
// signs with (EC including secp256k1, EdDSA, RSA, ML-DSA, SLH-DSA, KMS keys)
const certificate = await X509Certificate.createSelfSigned({
    signer: issuer,
    subject: {commonName: "Example issuer", organization: "Example", country: "FR"},
    subjectAltNames: {dns: ["issuer.example"]},
});

const credential = await new SdJwtVcIssuer(issuer).issue({
    vct: "https://issuer.example/vct/identity",
    claims: {given_name: "Ada"},
    issuer: "https://issuer.example/tenant",
    x5c: [certificate.toX5c()],
    holder: {jwk: holderJwk},          // the key of the OpenID4VCI proof → cnf.jwk
    subject: encodeDidJwk(holderJwk),  // sub = did:jwk of the holder
});
```

`X509Certificate.parse` reads DER, `x5c` or PEM certificates of any of these algorithms;
`certificateChainMatchesKey(pem, jwk)` checks that an imported chain certifies a key, and
`supportedJoseAlgorithms()` lists the algorithms to advertise in issuer metadata.
`JwtVcIssuerMetadataResolutionMethod` resolves issuers publishing their keys at
`/.well-known/jwt-vc-issuer` (`jwtVcIssuerMetadataUrl(issuer)`).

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
the disclosures and the revocation status when the credential has a `status` claim.

## Revocation status

SD-JWT VCs carrying a `status.status_list = {uri, idx}` claim (IETF Token Status List) are
checked on every `verifyCredential`, `verifyPresentation` and `verifyVpToken`. The status list token
(`application/statuslist+jwt`) is downloaded, its signature, `typ`, `sub` (must be the `uri`) and
`exp` are checked, then the status at `idx` is read (1, 2, 4 or 8 bits per status).

| Outcome | `reason` |
|---|---|
| `0x00` VALID | — |
| `0x01` INVALID | `REVOKED` |
| `0x02` SUSPENDED | `SUSPENDED` |
| other value | `UNKNOWN` |
| list unreachable, wrong content type, invalid JWT, bad signature, wrong `sub`, expired | `STATUS_UNAVAILABLE` |

The other checks keep running, so a policy such as "block revoked credentials only" is a filter on
the reasons:

```ts
const result = await sdk.verifyCredential(credential);
const blocking = result.errors.filter((e) => e.reason !== VerificationFailureReason.STATUS_UNAVAILABLE);
```

The status list key is, in this order: the leaf certificate of the `x5c` header, the `kid` / `iss`
of the token (through the key resolver), the key of the credential issuer.
`credential.getStatusReference()` returns `{uri, idx}` for display.

**Fetching the lists.** By default the global `fetch` is used (10 s timeout). Inject a
`StatusListFetcher` (`fetch(uri): Promise<string>`), or simply a `fetch` compatible function, in
the SDK options or for a single call. In a Tauri webview, status endpoints usually send no CORS
headers: route the requests through the HTTP plugin.

```ts
import {fetch as tauriFetch} from "@tauri-apps/plugin-http";

// the plugin scope (capabilities) must allow the status list URLs
const sdk = new VcSdk({statusListFetcher: tauriFetch});

// or per call, e.g. with a caching fetcher
await sdk.verifyCredential(credential, {statusListFetcher: {fetch: (uri) => cache.getOrFetch(uri)}});

// or skip the check (no request at all)
await sdk.verifyCredential(credential, {checkStatus: false});
```

**x5c.** Issuers signing with an X.509 certificate (`x5c` header, HAIP) are resolved by
`X5cResolutionMethod`, which is not enabled by default: without a chain check, anyone could sign
under any `iss`. Give a validator (trust anchors, SAN, dates: your policy, nothing is hard-coded),
which also applies to the `x5c` of status list tokens:

```ts
const sdk = new VcSdk({
    x5cChainValidator: async (chain, {identifier}) => myPki.validate(chain, identifier),
});
// or, accepting the leaf certificate as is:
new VcSdk({keyResolver: new DefaultKeyResolver([new X5cResolutionMethod()])});
```

**Publishing status lists.** Issuers keep a `StatusList` per published list, persist it with
`toBytes()` / `StatusList.fromBytes()`, and sign it as a token with `StatusListTokenIssuer`:

```ts
import {StatusList, StatusListTokenIssuer, TokenStatus} from "@cmts-dev/carmentis-sdk-vc";

const list = StatusList.empty(131072, 2);       // 2 bits: VALID, INVALID, SUSPENDED
list.setStatus(42, TokenStatus.SUSPENDED);
const token = await new StatusListTokenIssuer(issuer).issue({
    list, uri: "https://issuer.example/status/1", x5c: [certificate.toX5c()], ttlSeconds: 300,
});
// serve it with Content-Type: application/statuslist+jwt
```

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
  implements `KeyResolutionMethod` (e.g. `did:web`). `StaticKeyResolutionMethod` maps fixed identifiers to keys,
  `X5cResolutionMethod` resolves `x5c` certificates.
- **Status lists**: implement `StatusListFetcher` (proxy, cache, CORS-free HTTP stack).
- **Trust**: implement `TrustPolicy`, or use `AllowListTrustPolicy` / `CallbackTrustPolicy`.
- **Formats**: implement `CredentialFormatHandler` and pass it in `new VcSdk({handlers: [...]})`.

## Errors

Unusable inputs and programming errors throw a `VcError` with a `code`. A well-formed credential
or presentation that fails verification never throws: the verifiers return
`{valid: false, errors: [{reason, message}]}`.
