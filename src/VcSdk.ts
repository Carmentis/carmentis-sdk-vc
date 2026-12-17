import type {DcqlQuery} from "dcql";
import type {Credential} from "./core/Credential";
import type {Presentation} from "./core/Presentation";
import {DEFAULT_CLOCK_TOLERANCE_SECONDS} from "./core/time";
import type {TrustPolicy} from "./core/TrustPolicy";
import {VerificationErrors, VerificationFailureReason, type VerificationResult} from "./core/VerificationResult";
import {createSigner, type SigningKey} from "./crypto/keys";
import {DcqlMatchResult, type DcqlPresentationOptions, DcqlPresentations, DcqlQueryMatcher} from "./dcql/DcqlQueryMatcher";
import {DcqlVpTokenVerifier, type VpTokenVerificationResult} from "./dcql/DcqlVpTokenVerifier";
import type {
    CredentialFormatHandler,
    CredentialVerificationOptions,
    PresentationVerificationContext,
    PresentationVerificationOptions,
    VerificationContext,
} from "./formats/CredentialFormatHandler";
import {CredentialFormatRegistry} from "./formats/CredentialFormatRegistry";
import {DefaultKeyResolver, type KeyResolver} from "./resolver/KeyResolver";
import {
    toX5cChainValidator,
    type X5cChainValidationCallback,
    type X5cChainValidator,
    X5cResolutionMethod,
} from "./resolver/X5cResolutionMethod";
import {type FetchFunction, type StatusListFetcher, toStatusListFetcher} from "./status/StatusListFetcher";
import type {DcqlClaimPath} from "./dcql/DcqlClaimPaths";
import {VcError, VcErrorCode} from "./core/errors";

export interface VcSdkOptions {
    /**
     * Finds the keys of issuers and holders. Knows `did:jwk` and Carmentis
     * identities by default, and `x5c` signed tokens when an
     * `x5cChainValidator` is given.
     */
    keyResolver?: KeyResolver;
    /** Default trust policy of the verifications. */
    trust?: TrustPolicy;
    /** Default clock tolerance of the verifications, 60 seconds by default. */
    clockToleranceSeconds?: number;
    /** Additional credential formats (tried before the built-in ones). */
    handlers?: CredentialFormatHandler[];
    /**
     * Default of `checkStatus`: whether to check the revocation status
     * (Token Status List) of the credentials. True by default.
     */
    checkStatus?: boolean;
    /**
     * Downloads the status lists: a `StatusListFetcher`, or a `fetch`
     * compatible function (e.g. the `fetch` of `@tauri-apps/plugin-http`,
     * to avoid CORS in a webview). The global `fetch` by default.
     */
    statusListFetcher?: StatusListFetcher | FetchFunction;
    /**
     * Validates `x5c` certificate chains (trust anchors, SAN...). Used for
     * the status list tokens (without it, their leaf certificate is
     * accepted) and, when no `keyResolver` is given, to resolve the keys
     * of `x5c` signed credentials.
     */
    x5cChainValidator?: X5cChainValidator | X5cChainValidationCallback;
}

export interface PresentOptions {
    /** Key of the holder: a Carmentis key, a WebCrypto key pair or a `Signer`. */
    holder: SigningKey;
    nonce: string;
    /** Identifier of the verifier (OID4VP `client_id`). */
    audience: string;
    issuedAt?: Date;
    /** Claims to disclose (DCQL claim paths). Every disclosable claim by default. */
    disclose?: DcqlClaimPath[];
}

export interface VpTokenOptions extends Omit<DcqlPresentationOptions, "holder"> {
    holder: SigningKey;
}

export interface VpTokenVerificationOptions extends PresentationVerificationOptions {
    /** The DCQL query the `vp_token` must answer. */
    query: DcqlQuery | unknown;
}

/**
 * Entry point of the SDK, format agnostic: the format of each credential
 * or presentation is detected and routed to its handler.
 *
 * ```ts
 * const sdk = new VcSdk();
 * const credential = await sdk.parseCredential(raw);
 * const result = await sdk.verifyCredential(credential);
 * ```
 */
export class VcSdk {
    private readonly registry: CredentialFormatRegistry;
    private readonly keyResolver: KeyResolver;
    private readonly statusListFetcher: StatusListFetcher;
    private readonly x5cChainValidator: X5cChainValidator | undefined;

    constructor(private readonly options: VcSdkOptions = {}) {
        this.x5cChainValidator = toX5cChainValidator(options.x5cChainValidator);
        // an x5c leaf is trusted for credentials only when a validator
        // anchors it: otherwise anyone could sign under any `iss`
        this.keyResolver = options.keyResolver ?? new DefaultKeyResolver(
            this.x5cChainValidator ? [new X5cResolutionMethod(this.x5cChainValidator)] : [],
        );
        this.statusListFetcher = toStatusListFetcher(options.statusListFetcher);
        let registry = CredentialFormatRegistry.default();
        for (const handler of [...(options.handlers ?? [])].reverse()) registry = registry.with(handler);
        this.registry = registry;
    }

    getRegistry(): CredentialFormatRegistry {
        return this.registry;
    }

    getKeyResolver(): KeyResolver {
        return this.keyResolver;
    }

    /** Parses a credential, detecting its format. Does not verify it. */
    parseCredential(raw: string, format?: string): Promise<Credential> {
        return this.registry.parseCredential(raw, format);
    }

    /** Parses a presentation, detecting its format. Does not verify it. */
    parsePresentation(raw: string, format?: string): Promise<Presentation> {
        return this.registry.parsePresentation(raw, format);
    }

    /**
     * Verifies the issuer signature, the validity period, the revocation
     * status and the issuer trust of a credential.
     */
    async verifyCredential(
        credential: Credential | string,
        options: CredentialVerificationOptions = {},
    ): Promise<VerificationResult> {
        const parsed = await this.parseOrFail(() =>
            typeof credential === "string" ? this.parseCredential(credential) : Promise.resolve(credential));
        if ("errors" in parsed) return parsed;
        return this.registry.getHandler(parsed.getFormat()).verifyCredential(parsed, this.context(options));
    }

    /** Presents a credential to a verifier, disclosing the requested claims only. */
    async present(credential: Credential, options: PresentOptions): Promise<Presentation> {
        return this.registry.getHandler(credential.getFormat()).present(credential, {
            ...options,
            holder: await createSigner(options.holder),
        });
    }

    /**
     * Verifies a presentation: issuer signature, holder binding, nonce,
     * audience, validity periods, revocation status and issuer trust.
     */
    async verifyPresentation(
        presentation: Presentation | string,
        options: PresentationVerificationOptions,
    ): Promise<VerificationResult> {
        const parsed = await this.parseOrFail(() =>
            typeof presentation === "string" ? this.parsePresentation(presentation) : Promise.resolve(presentation));
        if ("errors" in parsed) return parsed;
        return this.registry.getHandler(parsed.getFormat())
            .verifyPresentation(parsed, this.presentationContext(options));
    }

    /** Wallet side of OpenID4VP: finds the credentials answering a DCQL query. */
    matchDcqlQuery(query: DcqlQuery | unknown, credentials: Credential[]): DcqlMatchResult {
        return new DcqlQueryMatcher(this.registry).match(query, credentials);
    }

    /**
     * Wallet side of OpenID4VP, in one call: matches the query and
     * builds the presentations. Throws `DcqlNotSatisfiableError` when the
     * wallet cannot answer the query.
     */
    async createVpToken(
        query: DcqlQuery | unknown,
        credentials: Credential[],
        options: VpTokenOptions,
    ): Promise<DcqlPresentations> {
        return this.matchDcqlQuery(query, credentials).createPresentations({
            ...options,
            holder: await createSigner(options.holder),
        });
    }

    /** Verifier side of OpenID4VP: checks that a `vp_token` answers a DCQL query. */
    verifyVpToken(
        vpToken: string | Record<string, unknown>,
        options: VpTokenVerificationOptions,
    ): Promise<VpTokenVerificationResult> {
        return new DcqlVpTokenVerifier(this.registry).verify(vpToken, options.query, this.presentationContext(options));
    }

    private context(options: CredentialVerificationOptions): VerificationContext {
        return {
            keyResolver: this.keyResolver,
            now: options.now ?? new Date(),
            clockToleranceSeconds: options.clockToleranceSeconds ??
                this.options.clockToleranceSeconds ?? DEFAULT_CLOCK_TOLERANCE_SECONDS,
            trust: options.trust ?? this.options.trust,
            checkStatus: options.checkStatus ?? this.options.checkStatus ?? true,
            statusListFetcher: options.statusListFetcher
                ? toStatusListFetcher(options.statusListFetcher)
                : this.statusListFetcher,
            x5cChainValidator: this.x5cChainValidator,
        };
    }

    private presentationContext(options: PresentationVerificationOptions): PresentationVerificationContext {
        return {
            ...this.context(options),
            nonce: options.nonce,
            audience: options.audience,
            maxAgeSeconds: options.maxAgeSeconds,
        };
    }

    /** Unparsable inputs are verification failures, not exceptions. */
    private async parseOrFail<T>(parse: () => Promise<T>): Promise<T | VerificationResult> {
        try {
            return await parse();
        } catch (error) {
            const reason = error instanceof VcError && error.code === VcErrorCode.UNSUPPORTED_FORMAT
                ? VerificationFailureReason.UNSUPPORTED_FORMAT
                : VerificationFailureReason.MALFORMED;
            return VerificationErrors.failure(reason, (error as Error).message);
        }
    }
}
