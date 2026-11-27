# Architecture de `@cmts-dev/carmentis-sdk-vc`

Ce document décrit la structure de la librairie, le rôle de chaque composant et la façon dont
ils collaborent. Pour l'usage, voir le [README](../README.md).

## 1. Objectifs et principes

La librairie émet, présente et vérifie des *verifiable credentials*. Elle doit pouvoir servir dans
un serveur (verifier, implémentation OID4VP / OID4VCI), dans un navigateur (wallet, vérification
côté client) ou comme brique d'une autre librairie.

Elle repose sur six principes :

1. **Une seule abstraction crypto.** Un `Signer` signe des octets, rien de plus. L'encodage (JWS,
   KB-JWT, plus tard COSE) vit dans des classes à part. La même clé sert donc à tous les formats.
2. **Deux familles de clés, traitées à égalité.** D'un côté les clés Carmentis
   (`PrivateSignatureKey` : clés natives, `JwkPrivateSignatureKey`, clés KMS), de l'autre les clés
   WebCrypto (`CryptoKeyPair`, dont la clé privée peut être non-extractible).
3. **Les formats sont des plugins.** Chaque format implémente `CredentialFormatHandler`. Le reste
   du code ne connaît pas les formats concrets.
4. **Le verifier ne reçoit jamais de clé.** Il retrouve les clés à partir des identifiants
   (`iss`, holder, `cnf`) grâce à un `KeyResolver`.
5. **Exceptions et échecs de vérification sont séparés.** Une entrée inutilisable ou une erreur de
   programmation lève une `VcError`. Un credential bien formé mais invalide produit un
   `VerificationResult` qui liste **tous** les contrôles échoués.
6. **Le cœur ne dépend que de WebCrypto.** Pas de polyfill Node ni d'API spécifique à Node : le même
   code tourne dans Node.js (≥ 20.19) et dans les navigateurs.

## 2. Vue d'ensemble

```
                          ┌──────────────────────────────────────────┐
                          │                 VcSdk                    │  façade
                          │  parse · verify · present · DCQL         │
                          └───────┬───────────────┬──────────────────┘
                                  │               │
               ┌──────────────────▼───┐   ┌───────▼─────────────────────────┐
               │ CredentialFormat     │   │ dcql/                           │
               │ Registry             │◄──┤  DcqlQueryMatcher   (wallet)    │
               │  détection + routage │   │  DcqlVpTokenVerifier (verifier) │
               └──────────┬───────────┘   │  DcqlQueryInspector, ClaimPaths │
                          │               └─────────────────────────────────┘
          ┌───────────────┴───────────────┐
┌─────────▼──────────┐          ┌─────────▼──────────┐
│ formats/sd-jwt-vc  │          │ formats/jwt-vc     │   plugins de format
│  Handler, Issuer,  │          │  Handler, Issuer,  │   (CredentialFormatHandler)
│  Credential,       │          │  Credential,       │
│  Presentation      │          │  Presentation      │
└─────────┬──────────┘          └─────────┬──────────┘
          │  @sd-jwt/*                    │
          └───────────────┬───────────────┘
              ┌───────────▼────────────┐     ┌──────────────────────────┐
              │ jose/Jws               │     │ resolver/                │
              │  encodage JWS compact  │     │  KeyResolver, méthodes,  │
              └───────────┬────────────┘     │  holder binding          │
                          │                  └────────────┬─────────────┘
              ┌───────────▼───────────────────────────────▼─────────────┐
              │ crypto/  Signer · SignatureVerifier                     │
              │   CarmentisKeys (natives, JWK, KMS)                     │
              │   WebCryptoKeys (P-256/384/521, Ed25519, RSA), JWK      │
              └─────────────────────────────────────────────────────────┘
              ┌─────────────────────────────────────────────────────────┐
              │ core/  Credential · Presentation · VerificationResult   │  modèle commun,
              │        TrustPolicy · HolderBinding · erreurs · temps    │  sans dépendance
              └─────────────────────────────────────────────────────────┘
```

Les dépendances vont toujours vers le bas : `core` ne dépend de rien, `crypto` ne dépend que de
`core`, et les formats ne se connaissent pas entre eux.

## 3. Arborescence

```
src/
├── index.ts                         API publique, exports choisis à la main
├── VcSdk.ts                         façade
├── core/
│   ├── Credential.ts                interface Credential
│   ├── Presentation.ts              interface Presentation
│   ├── CredentialFormat.ts          identifiants de format
│   ├── HolderBinding.ts             liaison credential ↔ clé du holder
│   ├── TrustPolicy.ts               confiance dans l'émetteur
│   ├── VerificationResult.ts        résultat, raisons d'échec, accumulateur
│   ├── errors.ts                    VcError + codes
│   ├── encoding.ts                  base64url, UTF-8, JSON
│   └── time.ts                      NumericDate (secondes), tolérance d'horloge
├── crypto/
│   ├── Signer.ts                    interfaces Signer / SignatureVerifier
│   ├── algorithms.ts                identifiants JOSE, algorithmes interdits
│   ├── keys.ts                      createSigner / createSignatureVerifier
│   ├── CarmentisKeys.ts             clés Carmentis
│   ├── WebCryptoKeys.ts             clés WebCrypto et JWK
│   └── jwk.ts                       JWK publique, empreinte RFC 7638, did:jwk
├── jose/
│   └── Jws.ts                       signature / décodage / vérification JWS compact
├── resolver/
│   ├── KeyResolver.ts               résolution identifiant → clé
│   └── holderBinding.ts             résolution et contrôle du holder binding
├── formats/
│   ├── CredentialFormatHandler.ts   contrat des plugins + contrôles partagés
│   ├── CredentialFormatRegistry.ts  liste des handlers, détection, routage
│   ├── sd-jwt-vc/
│   │   ├── SdJwtVcIssuer.ts
│   │   ├── SdJwtVcCredential.ts
│   │   ├── SdJwtVcPresentation.ts
│   │   ├── SdJwtVcHandler.ts
│   │   └── sdJwtAdapters.ts         Signer/Verifier → callbacks @sd-jwt
│   └── jwt-vc/
│       ├── JwtVcIssuer.ts
│       ├── JwtVcCredential.ts
│       ├── JwtVcPresentation.ts
│       ├── JwtVcHandler.ts
│       └── W3cDataModel.ts          schémas valibot VCDM 1.1 / 2.0
└── dcql/
    ├── DcqlQueryInspector.ts        lecture d'une requête (champs, purposes)
    ├── DcqlClaimPaths.ts            chemins DCQL → frame de présentation SD-JWT
    ├── DcqlQueryMatcher.ts          côté wallet : matching et présentations
    └── DcqlVpTokenVerifier.ts       côté verifier : vérification d'un vp_token
```

## 4. Le modèle commun (`core/`)

### `Credential`

Un credential, quel que soit son format. Le parsing **ne vérifie rien**. Toutes les méthodes sont
synchrones : le travail asynchrone (hachage des disclosures SD-JWT) se fait une seule fois, au
parsing.

| Méthode | Rôle |
|---|---|
| `getFormat()` | `dc+sd-jwt`, `jwt_vc_json`, `vc+jwt`, ou le format d'un plugin |
| `getIssuer()` / `getSubject()` | identifiants de l'émetteur et du sujet |
| `getTypes()` | `vct` pour SD-JWT VC, liste `type` pour W3C |
| `getClaims()` | claims sur le sujet, **sans les métadonnées du format** (`iss`, `vct`, `cnf`, `@context`…) |
| `getIssuedAt()` / `getValidFrom()` / `getValidUntil()` | période de validité |
| `getHolderBinding()` | clé à laquelle le credential est lié, ou `undefined` |
| `isSelectivelyDisclosable()` | si le format permet la divulgation sélective |
| `serialize()` | forme transmise sur le réseau |
| `toDcqlCredential()` | représentation attendue par le moteur DCQL |

`getClaims()` donne une vue normalisée commune à tous les formats. Les formats exposent en plus leur
représentation brute : `SdJwtVcCredential.getPayload()`, `JwtVcCredential.getVerifiableCredential()`.

### `Presentation`

Une preuve, par le holder, d'un ou plusieurs credentials, destinée à un verifier (`audience`) pour
une requête donnée (`nonce`). Elle expose `getHolder`, `getNonce`, `getAudience`, `getIssuedAt`,
`getCredentials()` (credentials restreints aux claims divulguées) et `serialize()`.

### `HolderBinding`

```ts
type HolderBinding = { jwk: JWK } | { kid: string };
```

- `jwk` : la clé publique elle-même (`cnf.jwk`). C'est la forme la plus interopérable, et celle que
  l'issuer écrit quand on lui donne le `Signer` du holder.
- `kid` : un identifiant qu'il faut résoudre (`cnf.kid`, ou le `credentialSubject.id` d'un
  credential W3C).

À l'émission, `HolderBindingInput` accepte trois formes :

- la clé publique du holder sous forme de `PublicSignatureKey` Carmentis, typiquement une
  `JwkPublicSignatureKey` construite à partir de la preuve de possession OID4VCI ;
- le `Signer` du holder (émission locale, tests) ;
- un binding déjà extrait (`{jwk}` / `{kid}`).

La normalisation (`toHolderBinding`, `holderIdentifierOf`) se trouve dans `resolver/holderBinding.ts`,
ce qui évite que `core/` dépende de la crypto.

### `VerificationResult`

```ts
interface VerificationResult { valid: boolean; errors: { reason: VerificationFailureReason; message: string }[] }
```

`VerificationErrors` accumule les erreurs pendant la vérification. Tous les contrôles sont exécutés,
ce qui permet à l'appelant de voir d'un coup qu'une présentation est à la fois expirée **et** mal liée
à son holder. `reason` est stable et sert au code. `message` est destiné aux logs.

### `TrustPolicy`

Vérifier une signature prouve seulement qui a signé, pas qu'il faut faire confiance au signataire.
`TrustPolicy.isTrustedIssuer(issuer, {format, types})` porte cette décision. Deux implémentations
sont fournies : `AllowListTrustPolicy` et `CallbackTrustPolicy`. Sans politique, la confiance n'est
pas contrôlée.

### `VcError`

Les exceptions portent un `code` (`VcErrorCode`) : `MALFORMED`, `UNSUPPORTED_FORMAT`,
`UNSUPPORTED_ALGORITHM`, `UNSUPPORTED_KEY`, `UNRESOLVABLE_KEY`, `INVALID_ARGUMENT`,
`HOLDER_KEY_MISMATCH`, `DCQL_NOT_SATISFIABLE`.

### Temps

Les dates JWT sont des NumericDate **en secondes** (`toNumericDate` / `fromNumericDate`). Les
contrôles de période appliquent une tolérance d'horloge, 60 s par défaut.

## 5. La couche crypto (`crypto/`)

### Interfaces

```ts
interface Signer {
  getAlgorithm(): string;                 // alg JOSE : ES256K, ES256, EdDSA, ML-DSA-65…
  getIdentifier(): Promise<string>;       // iss / holder
  getKeyId(): Promise<string | undefined>;// kid du header JWS (did:jwk:…#0)
  getPublicJwk(): Promise<JWK>;           // pour cnf.jwk
  getVerifier(): Promise<SignatureVerifier>;
  sign(data: Uint8Array): Promise<Uint8Array>;
}

interface SignatureVerifier {
  isSupportingAlgorithm(alg: string): boolean;   // anti-confusion d'algorithme
  getPublicJwk(): Promise<JWK>;
  verify(alg: string, data: Uint8Array, signature: Uint8Array): Promise<boolean>;
}
```

Ce sont des interfaces composées uniquement de méthodes. Les implémentations gardent leur état en
champs privés.

### Fabriques

`createSigner(key)` accepte un `PrivateSignatureKey` Carmentis, un `CryptoKeyPair` ou un `Signer`
existant. Une valeur n'est considérée comme un `Signer` que si elle expose aussi `getIdentifier` et
`getVerifier` : une `JwkPrivateSignatureKey` possède `sign` et `getAlgorithm`, et serait sinon prise
pour un `Signer`. `createSignatureVerifier(key)` accepte un `PublicSignatureKey`, une `CryptoKey`, une JWK ou
un `SignatureVerifier`. Les clés Carmentis sont reconnues par *duck typing* plutôt que par
`instanceof`, pour rester robuste si `carmentis-sdk-core` est installé en plusieurs copies.

### Clés Carmentis (`CarmentisKeys.ts`)

| Schéma | `alg` | Signature | Identifiant | JWK |
|---|---|---|---|---|
| SECP256K1, PKMS_SECP256K1 | `ES256K` | Carmentis (r‖s sur SHA-256, standard) | `sig:secp256k1:pk:…` | `EC` / `secp256k1` |
| ML_DSA_65 | `ML-DSA-65` | Carmentis | `sig:mldsa65:pk:…` | `AKP` |
| ED25519 | `EdDSA` | EdDSA standard (`@noble/curves`) | `did:jwk:…` | `OKP` / `Ed25519` |
| JWK (`JwkPrivateSignatureKey`, KMS) | `alg` de la clé : `ES256/384/512`, `ES256K`, `Ed25519`, `Ed448`, `RS*`, `PS*`, `ML-DSA-44/65/87` | Carmentis (sémantique JOSE) | `did:jwk:…` | la JWK publique de la clé |

Les clés JWK (`SignatureSchemeId.JWK`) et les clés KMS, qui en héritent, signent le message tel quel
(sémantique JOSE). L'`alg` est celui de la clé (`getAlgorithm()`) et la JWK publique vient de
`getPublicJwk()`. Le SDK n'en lit jamais la matière privée, ce qui permet la signature à distance
(KMS). Pour une clé Ed25519, un vérificateur accepte indifféremment `EdDSA` et `Ed25519` (RFC 9864).

Le ML-DSA-65 natif signe aussi le message brut : il est conforme JOSE et sa graine est compatible
avec l'implémentation JWK (FIPS 204, `@noble/post-quantum`).

Le schéma Ed25519 de Carmentis signe `SHA-256(message)`, ce qu'aucun vérificateur JOSE n'accepte.
`CarmentisSigner` signe donc en EdDSA standard avec les octets de la clé Carmentis, et
`CarmentisSignatureVerifier` vérifie de la même façon.

L'identifiant est celui de l'encodeur Carmentis
(`CryptoEncoderFactory.defaultStringSignatureEncoder()`). Quand l'encodeur ne connaît pas le schéma
(cas d'Ed25519), on utilise le `did:jwk` de la clé publique.

### Clés WebCrypto (`WebCryptoKeys.ts`)

- `CryptoKeySigner` déduit l'`alg` JOSE de `key.algorithm` (ECDSA + courbe, Ed25519,
  RSASSA-PKCS1-v1_5, RSA-PSS). Seule la clé publique est exportée : la clé privée peut rester
  non-extractible. L'identifiant est le `did:jwk` de la clé publique.
- `CryptoKeySignatureVerifier` importe la JWK à la demande, une fois par algorithme, et garde le
  résultat en cache.
- `createJwkVerifier(jwk)` délègue à la `JwkPublicSignatureKey` de Carmentis, qui couvre toutes
  les clés de signature JOSE (EC dont secp256k1, OKP dont Ed448, RSA, AKP / ML-DSA) de façon
  identique dans Node.js et dans les navigateurs. Seule exception : une JWK RSA sans `alg`, qui ne
  dit pas à quel algorithme RSA elle sert, est vérifiée via WebCrypto pour les familles RS* et PS*.
- `importJwkKeyPair(privateJwk)` importe une JWK privée en `CryptoKeyPair`, avec une clé privée
  non-extractible.

### Utilitaires JWK (`jwk.ts`)

- `toPublicJwk` ne garde que les membres publics.
- `jwkThumbprint` calcule l'empreinte RFC 7638 (EC, OKP, RSA, AKP) ; elle sert à comparer des clés de
  holder.
- `encodeDidJwk` / `decodeDidJwk` / `didJwkKeyId` gèrent les identifiants `did:jwk`.

## 6. Encodage JWS (`jose/Jws.ts`)

`Jws` fait le pont entre le format JOSE et un `Signer` qui ne connaît pas JOSE :

- `Jws.sign(header, payload, signer)` construit `base64url(header).base64url(payload)`, fait signer
  ces octets, puis assemble le JWS compact. `alg` vient toujours du signer.
- `Jws.decode(compact)` décode sans vérifier.
- `Jws.verify(decoded, verifier)` refuse `none`, les `HS*` et tout `alg` que la clé ne supporte pas,
  puis vérifie.
- `Jws.isCompactJws(value)` teste la forme syntaxique (trois segments base64url séparés par des
  points).

## 7. Résolution des clés (`resolver/`)

```ts
interface KeyResolver { resolve(identifier, {kid?}): Promise<SignatureVerifier> }
interface KeyResolutionMethod { isSupporting(identifier): boolean; resolve(identifier, options) }
```

`DefaultKeyResolver` essaie ses méthodes dans l'ordre. Les méthodes passées au constructeur passent
en premier, puis viennent les deux méthodes intégrées :

| Méthode | Identifiants | Clé |
|---|---|---|
| `DidJwkResolutionMethod` | `did:jwk:…` | décodée de l'identifiant |
| `CarmentisResolutionMethod` | `sig:…` | décodée par l'encodeur Carmentis |
| `StaticKeyResolutionMethod` | liste fixe | associations identifiant → clé (ex. issuer identifié par une URL) |

Pour ajouter `did:web` ou des métadonnées d'issuer JWT VC, il suffit d'implémenter une
`KeyResolutionMethod`.

`holderBinding.ts` fournit deux fonctions :

- `resolveHolderBinding(binding, resolver)` renvoie le vérificateur de la clé holder (`jwk` →
  vérificateur direct, `kid` → résolution).
- `isBoundTo(signer, binding)` dit si un signer possède la clé liée (comparaison d'empreintes pour
  `jwk`, d'identifiants pour `kid`). Le presenter s'en sert pour échouer tôt avec
  `HOLDER_KEY_MISMATCH`.

## 8. Les formats (`formats/`)

### Contrat de plugin

```ts
interface CredentialFormatHandler {
  getFormats(): CredentialFormat[];     // valeurs de Credential.getFormat() prises en charge
  getDcqlFormats(): string[];           // identifiants DCQL traités
  isCredential(raw): boolean;           // détection structurelle
  isPresentation(raw): boolean;
  parseCredential(raw): Promise<Credential>;
  parsePresentation(raw): Promise<Presentation>;
  verifyCredential(credential, context): Promise<VerificationResult>;
  present(credential, request): Promise<Presentation>;
  verifyPresentation(presentation, context): Promise<VerificationResult>;
}
```

L'émission reste propre à chaque format (`SdJwtVcIssuer`, `JwtVcIssuer`), parce que ses options sont
spécifiques. Tout le reste passe par le contrat commun.

`CredentialFormatHandler.ts` contient aussi les contrôles communs à tous les formats :
`checkValidityPeriod`, `checkIssuerTrust` et `checkPresentationRequest` (nonce, audience, `iat` dans
le futur, âge maximal).

**Contextes.** Les handlers ne reçoivent pas les options de l'utilisateur mais un contexte déjà
résolu par la façade :

```ts
VerificationContext             = { keyResolver, now, clockToleranceSeconds, trust? }
PresentationVerificationContext = VerificationContext & { nonce, audience, maxAgeSeconds? }
PresentationRequest             = { holder: Signer, nonce, audience, issuedAt?, disclose?: DcqlClaimPath[] }
```

### Registre (`CredentialFormatRegistry`)

Le registre tient la liste ordonnée des handlers :

- `getHandler(format)` route selon `Credential.getFormat()`.
- `getHandlerForDcqlFormat(dcqlFormat)` route selon le `format` d'une requête DCQL.
- `parseCredential(raw, format?)` / `parsePresentation(raw, format?)` utilisent le format explicite
  s'il est fourni. Sinon, le premier handler dont `isCredential` / `isPresentation` répond `true`
  l'emporte.

`CredentialFormatRegistry.default()` contient `SdJwtVcHandler` puis `JwtVcHandler`.
`with(handler)` ajoute un handler en tête de liste.

#### Comment les formats sont détectés

La détection est **structurelle**, jamais cryptographique : elle sert à choisir un parseur, pas à
juger de la validité.

- **SD-JWT VC** (`isSdJwt`) :
  1. la valeur contient `~` ;
  2. le segment avant le premier `~` est un JWS compact ;
  3. son header a un `typ` absent ou égal à `dc+sd-jwt` / `vc+sd-jwt`.

  Un credential se termine par `~`. Une présentation peut finir par un KB-JWT (pas de `~` final) ou
  par `~` si elle n'a pas de key binding ; elle est alors acceptée au parsing puis rejetée à la
  vérification.
- **JWT W3C** :
  1. la valeur doit être un JWS compact. Le caractère `~` ne fait pas partie de l'alphabet base64url,
     donc **un SD-JWT n'est jamais reconnu comme un JWT** ;
  2. le header et le payload sont décodés pour trouver le profil :
     - credential : claim `vc` objet → `jwt_vc_json` ; `typ: vc+jwt`, ou `@context` +
       `credentialSubject` dans le payload → `vc+jwt` ;
     - présentation : claim `vp` objet → `jwt_vc_json` ; `typ: vp+jwt`, ou `type` contenant
       `VerifiablePresentation` → `vc+jwt`.

Les deux formats intégrés s'excluent mutuellement : l'ordre du registre ne compte donc pas pour eux.
Dans `verifyVpToken`, il n'y a aucune détection : le format vient de la requête DCQL.

### SD-JWT VC (`formats/sd-jwt-vc/`)

S'appuie sur `@sd-jwt/core` et `@sd-jwt/sd-jwt-vc`. Le fichier `sdJwtAdapters.ts` les branche sur
les abstractions du SDK :

- `sdJwtHasher` : SHA-256/384/512 via WebCrypto.
- `sdJwtSaltGenerator` : sels aléatoires de 128 bits au minimum.
- `toSdJwtSigner` / `toSdJwtVerifier` : `Signer` / `SignatureVerifier` → callbacks de la lib.
- `toSdJwtKbVerifier` : le callback KB reçoit le payload du credential, la clé holder est résolue
  depuis son `cnf`.

**Émission (`SdJwtVcIssuer`).**

- Le payload contient `iss` (identifiant du signer), `vct`, `iat`, ainsi que `sub`, `nbf`, `exp`,
  `cnf` et `status` (Token Status List) quand ils sont fournis.
- Le header vaut `{typ: "dc+sd-jwt", alg, kid?}`.
- Par défaut, `defaultDisclosureFrame` rend chaque claim divulgable, y compris les membres des objets
  imbriqués : une claim oubliée reste privée.

**Credential (`SdJwtVcCredential`).** `parse()` retire un éventuel KB-JWT, décode, vérifie le `typ`,
recalcule les claims divulguées puis exige `iss` et `vct`. `getClaims()` retire les claims
enregistrées (`iss`, `vct`, `cnf`, `status`…). `toDcqlCredential()` fournit le payload complet,
parce que les chemins DCQL d'un SD-JWT VC portent sur tout le payload.

**Présentation.**

1. `present()` exige un `cnf` et contrôle `isBoundTo`.
2. Les chemins DCQL sont convertis en frame de présentation (`claimPathsToPresentationFrame`).
3. Le KB-JWT est signé avec `{nonce, aud, iat}`.

**Vérification.**

1. Résolution de la clé de l'issuer depuis `iss` (+ `kid`).
2. `safeVerify` de la lib : signature, disclosures, `sd_hash`, signature du KB-JWT, dates, statut.
3. Nonce, audience et `iat` contrôlés par le SDK, avec des raisons explicites.
4. Contrôle de la confiance dans l'issuer.

Les codes d'erreur de la lib sont convertis en `VerificationFailureReason`. Le message sert à
corriger un défaut de la lib, qui classe « invalid JWT signature » en `INVALID_SD_JWT`.

### W3C JWT (`formats/jwt-vc/`)

Les deux profils sont gérés par les mêmes classes, paramétrées par le format :

| | `jwt_vc_json` (VCDM 1.1) | `vc+jwt` (VCDM 2.0, VC-JOSE-COSE) |
|---|---|---|
| Header du credential | `typ: JWT` | `typ: vc+jwt`, `cty: vc` |
| Payload | claims JWT (`iss`, `sub`, `nbf`, `exp`, `jti`, `cnf`) + `vc` | le credential lui-même (+ `iat`, `cnf`) |
| Contexte | `https://www.w3.org/2018/credentials/v1` | `https://www.w3.org/ns/credentials/v2` |
| Header de la présentation | `typ: JWT` | `typ: vp+jwt` |
| Credentials embarqués | JWT compacts dans `vp.verifiableCredential` | `EnvelopedVerifiableCredential` (`data:application/vc+jwt,…`) |
| Holder | `iss` du VP | `holder` du VP |
| Liaison à la requête | `nonce`, `aud`, `iat` du VP | idem |

`W3cDataModel.ts` valide la structure avec des schémas valibot *loose* : les membres inconnus sont
conservés.

- **Holder binding.** `cnf` s'il existe, sinon `credentialSubject.id` comme `kid`.
- **Vérification d'un credential.**
  1. Cohérence entre l'`iss` du JWT et l'`issuer` du corps.
  2. Signature avec la clé résolue.
  3. Période de validité.
  4. Confiance dans l'issuer.
- **Vérification d'une présentation.**
  1. Signature du VP avec la clé résolue depuis le holder.
  2. Nonce, audience, âge et expiration.
  3. Vérification de chaque credential embarqué.
  4. Chaque credential doit être lié au holder : même identifiant, ou même empreinte de clé.
- **Format DCQL.** Les deux profils répondent au format `jwt_vc_json`, le seul identifiant OID4VP
  pour un VC W3C sécurisé par JWT. Les chemins DCQL portent sur le VC (`credentialSubject…`).

## 9. DCQL et OpenID4VP (`dcql/`)

Le moteur de requête est la librairie de référence `dcql`. Le SDK l'entoure de quatre composants.

- **`DcqlQueryInspector`.** `parse()` parse et valide une requête (objet ou JSON). `inspect()` en
  donne un résumé lisible : credentials demandés, champs, `claim_sets`, `credential_sets`, et
  `purpose` de chaque requête, pour l'interface du wallet.
- **`DcqlClaimPaths`.** `claimPathsToPresentationFrame` convertit des chemins DCQL (avec jokers
  `null`) en frame de présentation SD-JWT.
- **`DcqlQueryMatcher` / `DcqlMatchResult`** (côté wallet) :
  - `match(query, credentials)` lance `DcqlQuery.query` sur les `toDcqlCredential()`.
  - Le résultat expose `canBeSatisfied`, `getSelectedQueryIds` (première option satisfiable de chaque
    `credential_set`), `getCandidates` (`DcqlCandidate` : credential, chemins à divulguer, `exact`
    ou `all` selon que le format permet ou non la divulgation sélective) et `getFailures`.
  - `createPresentation` / `createPresentations` construisent les présentations via le handler de
    chaque credential, en ne divulguant que les chemins demandés. La sélection manuelle et
    `multiple` sont gérés. Le résultat, `DcqlPresentations`, produit le `vp_token` via
    `toVpToken()`.
- **`DcqlVpTokenVerifier`** (côté verifier) :
  1. Parse le `vp_token` et la requête.
  2. Pour chaque requête : contrôle que l'id est connu et que `multiple` est respecté, choisit le
     handler à partir du **format DCQL de la requête**, puis parse et vérifie complètement chaque
     présentation.
  3. Si tout est valide, vérifie avec `DcqlPresentationResult.fromDcqlPresentation` que les claims
     divulguées satisfont la requête, `credential_sets` compris.
  4. Renvoie `valid`, `errors`, les présentations et les claims reçues, par id de requête.

## 10. La façade (`VcSdk`)

`VcSdk` assemble un registre (formats intégrés + `handlers` fournis), un `KeyResolver` (par défaut
`DefaultKeyResolver`) et des valeurs par défaut (`trust`, `clockToleranceSeconds`).

| Méthode | Rôle |
|---|---|
| `parseCredential(raw, format?)` / `parsePresentation(raw, format?)` | parsing avec détection du format |
| `verifyCredential(credential \| raw, options?)` | signature, validité, confiance |
| `present(credential, {holder, nonce, audience, disclose?})` | `holder` accepte une `SigningKey` brute |
| `verifyPresentation(presentation \| raw, {nonce, audience, …})` | vérification complète |
| `matchDcqlQuery(query, credentials)` | wallet : matching |
| `createVpToken(query, credentials, options)` | wallet : matching + présentations |
| `verifyVpToken(vpToken, {query, nonce, audience, …})` | verifier : vérification OID4VP |

La façade construit les contextes de vérification. Elle transforme aussi une entrée impossible à
parser en `VerificationResult` en échec (`MALFORMED` / `UNSUPPORTED_FORMAT`) au lieu de lever une
exception : l'appelant d'une méthode `verify*` n'a qu'un seul cas à gérer.

## 11. Parcours de bout en bout

### Émission → présentation → vérification (SD-JWT VC)

```
Issuer                                   Holder                                  Verifier
──────                                   ──────                                  ────────
SdJwtVcIssuer(issuerSigner).issue({
  vct, claims, holder })
  ├─ payload : iss, vct, iat, cnf.jwk…
  ├─ claims masquées (_sd + disclosures)
  └─ JWS signé (typ dc+sd-jwt)  ──────►  sdk.parseCredential(raw)
                                         sdk.present(cred, {holder,
                                           nonce, audience, disclose})
                                           ├─ isBoundTo(holder, cnf)
                                           ├─ disclosures sélectionnées
                                           └─ KB-JWT {nonce, aud, iat,
                                              sd_hash}            ──────►  sdk.verifyPresentation(raw, {nonce, audience})
                                                                             ├─ clé issuer ← KeyResolver(iss)
                                                                             ├─ signature, disclosures, sd_hash
                                                                             ├─ clé holder ← cnf ; signature KB
                                                                             ├─ nonce, aud, iat, nbf/exp
                                                                             └─ TrustPolicy(iss)
```

### OpenID4VP avec DCQL

```
Verifier ── requête DCQL + nonce + client_id ──► Wallet
                                                  sdk.matchDcqlQuery(query, credentials)
                                                    → résumé, candidats, choix de l'utilisateur
                                                  match.createPresentations({holder, nonce, audience})
                                                    → présentations ne divulguant que les chemins demandés
Verifier ◄──────────── vp_token ───────────────── toVpToken()
sdk.verifyVpToken(vpToken, {query, nonce, audience})
  → chaque présentation vérifiée + requête satisfaite → claims par id de requête
```

## 12. Points d'extension

| Besoin | Point d'extension |
|---|---|
| Nouveau format (mdoc…) | implémenter `CredentialFormatHandler`, puis `new VcSdk({handlers: [h]})` |
| Nouvelle méthode d'identifiant (`did:web`…) | implémenter `KeyResolutionMethod`, puis `new DefaultKeyResolver([m])` |
| Clé dans un HSM / KMS | implémenter `Signer`, ou fournir une `CryptoKey` non-extractible |
| Politique de confiance (registre, ETSI TL…) | implémenter `TrustPolicy` |

## 13. Choix techniques

- **Dépendances.** `@sd-jwt/*` pour SD-JWT (conformité), `dcql` pour les requêtes, `jose`
  (base64url), `valibot` (schémas W3C), `@noble/curves` (point secp256k1, EdDSA pour les clés
  Carmentis Ed25519), `@cmts-dev/carmentis-sdk-core` (≥ 1.17, pour les clés JWK).
- **Packaging.** ESM d'abord (`"type": "module"`), build CJS fourni, dépendances externalisées
  (bundle d'environ 50 ko), `sideEffects: false`. `dcql` étant ESM-only, le build CJS exige
  Node ≥ 20.19 (`require(esm)`).
- **Qualité.** TypeScript strict sur les sources et les tests, ESLint (`typescript-eslint`
  recommended), Vitest. La CI (`.github/workflows/ci.yml`) lance typecheck, lint, tests et build sur
  Node 20.19, 22 et 24.

## 14. Limites connues

- **Credentials sans clé holder (bearer)** : ils ne sont pas présentables, un holder binding est
  toujours exigé.
- **Token Status List** : la vérification est déléguée à `@sd-jwt` (appel `fetch` vers l'URI du
  statut) et n'est pas couverte par les tests.
- **Résolution** : seuls `did:jwk`, les identités Carmentis et les associations statiques sont
  résolus (pas encore de `did:web`, `did:key`, x5c ni métadonnées d'issuer).
- **mdoc / ISO 18013-5** : non encore pris en charge.
- **Clés KMS** : elles passent par le même chemin que les clés JWK, dont elles héritent, mais elles
  ne sont pas couvertes par les tests (un wallet KMS est nécessaire).
- **W3C avec plusieurs sujets** : `getClaims()` renvoie les claims du premier sujet.
