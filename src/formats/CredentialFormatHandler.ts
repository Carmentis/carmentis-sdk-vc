import type {Credential} from "../core/Credential";
import type {CredentialFormat} from "../core/CredentialFormat";
import type {Presentation} from "../core/Presentation";
import type {TrustPolicy} from "../core/TrustPolicy";
import {VerificationErrors, VerificationFailureReason, type VerificationResult} from "../core/VerificationResult";
import type {SignatureVerifier, Signer} from "../crypto/Signer";
import type {JwsHeader} from "../jose/Jws";
import type {DcqlClaimPath} from "../dcql/DcqlClaimPaths";
import type {KeyResolver} from "../resolver/KeyResolver";
import {readX5c, type X5cChainValidator} from "../resolver/X5cResolutionMethod";
import type {FetchFunction, StatusListFetcher} from "../status/StatusListFetcher";

/** Options of a credential verification. */
export interface CredentialVerificationOptions {
    /** Date of the verification, now by default. */
    now?: Date;
    /** Tolerance applied to time checks, 60 seconds by default. */
    clockToleranceSeconds?: number;
    /** Issuers to trust. Without a policy, the issuer trust is not checked. */
    trust?: TrustPolicy;
    /**
     * Whether to check the revocation status (Token Status List) of the
     * credentials having a `status` claim. True by default.
     */
    checkStatus?: boolean;
    /**
     * Downloads the status lists, for this verification only: a
     * `StatusListFetcher` or a `fetch` compatible function. Defaults to
     * the fetcher of the `VcSdk`.
     */
    statusListFetcher?: StatusListFetcher | FetchFunction;
}

/** Options of a presentation verification. */
export interface PresentationVerificationOptions extends CredentialVerificationOptions {
    /** Nonce of the request the presentation must answer. */
    nonce: string;
    /** Identifier of the verifier (OID4VP `client_id`) the presentation must be bound to. */
    audience: string;
    /** When set, presentations created longer ago than this are rejected. */
    maxAgeSeconds?: number;
}

/** Everything a handler needs to verify a credential. */
export interface VerificationContext {
    keyResolver: KeyResolver;
    now: Date;
    clockToleranceSeconds: number;
    trust?: TrustPolicy;
    /** Whether to check the revocation status, true when undefined. */
    checkStatus?: boolean;
    /** Downloads the status lists, with the global `fetch` when undefined. */
    statusListFetcher?: StatusListFetcher;
    /** Validates the `x5c` chains of the status list tokens. Without it, the leaf certificate is accepted. */
    x5cChainValidator?: X5cChainValidator;
}

export interface PresentationVerificationContext extends VerificationContext {
    nonce: string;
    audience: string;
    maxAgeSeconds?: number;
}

/** What the holder needs to build a presentation. */
export interface PresentationRequest {
    /** Key of the holder, the one the credential is bound to. */
    holder: Signer;
    nonce: string;
    /** Identifier of the verifier (OID4VP `client_id`). */
    audience: string;
    issuedAt?: Date;
    /**
     * Claims to disclose, as DCQL claim paths (`[["address", "city"]]`).
     * Undefined: every disclosable claim is disclosed. Ignored by the
     * formats without selective disclosure.
     */
    disclose?: DcqlClaimPath[];
}

/**
 * Support of a credential format. Implement it to add a format (e.g.
 * mdoc) and register it in the `VcSdk`.
 */
export interface CredentialFormatHandler {
    /** Formats this handler owns (values of `Credential.getFormat()`). */
    getFormats(): CredentialFormat[];

    /** DCQL format identifiers this handler answers (`dc+sd-jwt`, `jwt_vc_json`...). */
    getDcqlFormats(): string[];

    /** Whether a raw value looks like a credential of this format. */
    isCredential(raw: string): boolean;

    /** Whether a raw value looks like a presentation of this format. */
    isPresentation(raw: string): boolean;

    parseCredential(raw: string): Promise<Credential>;

    parsePresentation(raw: string): Promise<Presentation>;

    verifyCredential(credential: Credential, context: VerificationContext): Promise<VerificationResult>;

    present(credential: Credential, request: PresentationRequest): Promise<Presentation>;

    verifyPresentation(presentation: Presentation, context: PresentationVerificationContext): Promise<VerificationResult>;
}

/** Records the errors of the validity period of a credential or presentation. */
export function checkValidityPeriod(
    errors: VerificationErrors,
    context: VerificationContext,
    validFrom: Date | undefined,
    validUntil: Date | undefined,
    label: string,
): void {
    const now = context.now.getTime();
    const tolerance = context.clockToleranceSeconds * 1000;
    if (validFrom && now + tolerance < validFrom.getTime()) {
        errors.add(VerificationFailureReason.NOT_YET_VALID, `The ${label} is not valid before ${validFrom.toISOString()}`);
    }
    if (validUntil && now - tolerance > validUntil.getTime()) {
        errors.add(VerificationFailureReason.EXPIRED, `The ${label} expired on ${validUntil.toISOString()}`);
    }
}

/** Records the errors of the issuer trust, when a trust policy is set. */
export async function checkIssuerTrust(
    errors: VerificationErrors,
    context: VerificationContext,
    credential: Credential,
    signature?: { header?: JwsHeader; verifier?: SignatureVerifier },
): Promise<void> {
    if (!context.trust) return;
    const issuer = credential.getIssuer();
    const x5c = readX5c(signature?.header);
    const issuerKey = signature?.verifier ? await signature.verifier.getPublicJwk() : undefined;
    const trusted = await context.trust.isTrustedIssuer(issuer, {
        format: credential.getFormat(),
        types: credential.getTypes(),
        ...(x5c && {x5c}),
        ...(issuerKey && {issuerKey}),
    });
    if (!trusted) {
        errors.add(VerificationFailureReason.UNTRUSTED_ISSUER, `The issuer ${issuer} is not trusted`);
    }
}

/** Records the errors of the binding of a presentation to a request. */
export function checkPresentationRequest(
    errors: VerificationErrors,
    context: PresentationVerificationContext,
    nonce: string | undefined,
    audience: string[],
    issuedAt: Date | undefined,
): void {
    if (nonce !== context.nonce) {
        errors.add(VerificationFailureReason.INVALID_NONCE, "The presentation does not answer the expected nonce");
    }
    if (!audience.includes(context.audience)) {
        errors.add(VerificationFailureReason.INVALID_AUDIENCE, `The presentation is not intended to ${context.audience}`);
    }
    const now = context.now.getTime();
    const tolerance = context.clockToleranceSeconds * 1000;
    if (issuedAt && issuedAt.getTime() > now + tolerance) {
        errors.add(VerificationFailureReason.NOT_YET_VALID, "The presentation is issued in the future");
    }
    if (context.maxAgeSeconds !== undefined) {
        if (!issuedAt) {
            errors.add(VerificationFailureReason.MALFORMED, "The presentation has no issuance date");
        } else if (now - issuedAt.getTime() > context.maxAgeSeconds * 1000 + tolerance) {
            errors.add(VerificationFailureReason.EXPIRED, "The presentation is too old");
        }
    }
}
