// Facade
export {VcSdk} from "./VcSdk";
export type {VcSdkOptions, PresentOptions, VpTokenOptions, VpTokenVerificationOptions} from "./VcSdk";

// Core model
export type {Credential} from "./core/Credential";
export type {Presentation} from "./core/Presentation";
export {CredentialFormat} from "./core/CredentialFormat";
export type {HolderBinding, HolderBindingInput} from "./core/HolderBinding";
export {VcError, VcErrorCode} from "./core/errors";
export {VerificationFailureReason} from "./core/VerificationResult";
export type {VerificationError, VerificationResult} from "./core/VerificationResult";
export {AllowListTrustPolicy, CallbackTrustPolicy} from "./core/TrustPolicy";
export type {TrustPolicy, TrustContext} from "./core/TrustPolicy";

// Crypto
export type {Signer, SignatureVerifier} from "./crypto/Signer";
export {createSigner, createSignatureVerifier} from "./crypto/keys";
export type {SigningKey, VerificationKey} from "./crypto/keys";
export {CarmentisSigner, CarmentisSignatureVerifier} from "./crypto/CarmentisKeys";
export {CryptoKeySigner, CryptoKeySignatureVerifier, importJwkKeyPair} from "./crypto/WebCryptoKeys";
export {JoseAlgorithm, supportedJoseAlgorithms} from "./crypto/algorithms";
export {decodeDidJwk, encodeDidJwk, isSameKey, jwkThumbprint, toPublicJwk} from "./crypto/jwk";
export {Jws} from "./jose/Jws";
export type {DecodedJws, JwsHeader} from "./jose/Jws";

// Key resolution
export {
    CarmentisResolutionMethod,
    DefaultKeyResolver,
    DidJwkResolutionMethod,
    StaticKeyResolutionMethod,
} from "./resolver/KeyResolver";
export type {KeyResolutionMethod, KeyResolutionOptions, KeyResolver} from "./resolver/KeyResolver";
export {CallbackX5cChainValidator, X5cResolutionMethod} from "./resolver/X5cResolutionMethod";
export {
    JWT_VC_ISSUER_WELL_KNOWN,
    JwtVcIssuerMetadataResolutionMethod,
    jwtVcIssuerMetadataUrl,
} from "./resolver/JwtVcIssuerMetadataResolutionMethod";
export type {
    JwtVcIssuerMetadata,
    JwtVcIssuerMetadataResolutionOptions,
} from "./resolver/JwtVcIssuerMetadataResolutionMethod";

// X.509
export {certificateChainMatchesKey, pemChainToX5c, validateCertificatePath, X509Certificate, x5cToPem} from "./x509/X509Certificate";
export type {CertificatePathValidationOptions, SelfSignedCertificateOptions, X509Subject, X509SubjectAltNames} from "./x509/X509Certificate";
export type {
    X5cChainValidationCallback,
    X5cChainValidator,
    X5cValidationContext,
} from "./resolver/X5cResolutionMethod";

// Revocation status (Token Status List)
export {
    DEFAULT_STATUS_LIST_TIMEOUT_MS,
    HttpStatusListFetcher,
    STATUS_LIST_JWT_MEDIA_TYPE,
} from "./status/StatusListFetcher";
export type {FetchFunction, HttpStatusListFetcherOptions, StatusListFetcher} from "./status/StatusListFetcher";
export {StatusList, TokenStatus} from "./status/StatusList";
export type {StatusListBits, StatusListReference} from "./status/StatusList";
export {STATUS_LIST_JWT_TYPE, StatusListTokenVerifier} from "./status/StatusListTokenVerifier";
export {StatusListTokenIssuer} from "./status/StatusListTokenIssuer";
export type {StatusListTokenIssueOptions} from "./status/StatusListTokenIssuer";
export type {StatusListTokenVerificationContext} from "./status/StatusListTokenVerifier";

// Formats
export type {
    CredentialFormatHandler,
    CredentialVerificationOptions,
    PresentationRequest,
    PresentationVerificationContext,
    PresentationVerificationOptions,
    VerificationContext,
} from "./formats/CredentialFormatHandler";
export {CredentialFormatRegistry} from "./formats/CredentialFormatRegistry";
export {SdJwtVcCredential} from "./formats/sd-jwt-vc/SdJwtVcCredential";
export type {SdJwtVcPayload} from "./formats/sd-jwt-vc/SdJwtVcCredential";
export {SdJwtVcPresentation} from "./formats/sd-jwt-vc/SdJwtVcPresentation";
export {SdJwtVcIssuer} from "./formats/sd-jwt-vc/SdJwtVcIssuer";
export type {SdJwtVcIssueOptions} from "./formats/sd-jwt-vc/SdJwtVcIssuer";
export {SdJwtVcHandler} from "./formats/sd-jwt-vc/SdJwtVcHandler";
export {JwtVcCredential} from "./formats/jwt-vc/JwtVcCredential";
export type {JwtVcFormat} from "./formats/jwt-vc/JwtVcCredential";
export {JwtVcPresentation} from "./formats/jwt-vc/JwtVcPresentation";
export {JwtVcIssuer} from "./formats/jwt-vc/JwtVcIssuer";
export type {JwtVcIssueOptions, JwtVcIssuerOptions} from "./formats/jwt-vc/JwtVcIssuer";
export {JwtVcHandler} from "./formats/jwt-vc/JwtVcHandler";
export {W3cVerifiableCredentialSchema, W3cVerifiablePresentationSchema} from "./formats/jwt-vc/W3cDataModel";
export type {W3cVerifiableCredential, W3cVerifiablePresentation} from "./formats/jwt-vc/W3cDataModel";

// DCQL / OpenID4VP
export {DcqlQueryInspector} from "./dcql/DcqlQueryInspector";
export type {
    DcqlRequestSummary,
    RequestedCredential,
    RequestedCredentialSet,
    RequestedField,
} from "./dcql/DcqlQueryInspector";
export {
    DcqlCandidate,
    DcqlMatchResult,
    DcqlNotSatisfiableError,
    DcqlPresentations,
    DcqlQueryMatcher,
} from "./dcql/DcqlQueryMatcher";
export type {DcqlMatchFailure, DcqlPresentationOptions} from "./dcql/DcqlQueryMatcher";
export {DcqlVpTokenVerifier} from "./dcql/DcqlVpTokenVerifier";
export type {VpTokenVerificationResult} from "./dcql/DcqlVpTokenVerifier";
export {claimPathsToPresentationFrame, claimPathToString} from "./dcql/DcqlClaimPaths";
export type {DcqlClaimPath} from "./dcql/DcqlClaimPaths";
