import type {JWK} from "jose";
import {VcError, VcErrorCode} from "../core/errors";
import {createSignatureVerifier} from "../crypto/keys";
import type {SignatureVerifier} from "../crypto/Signer";
import type {FetchFunction} from "../status/StatusListFetcher";
import type {KeyResolutionMethod, KeyResolutionOptions} from "./KeyResolver";
import {readX5c} from "./X5cResolutionMethod";

/** Default timeout of a metadata download. */
const DEFAULT_TIMEOUT_MS = 10_000;

/** Path prefix of the JWT VC Issuer Metadata (SD-JWT VC). */
export const JWT_VC_ISSUER_WELL_KNOWN = "/.well-known/jwt-vc-issuer";

/** JWT VC Issuer Metadata document. */
export interface JwtVcIssuerMetadata {
    issuer: string;
    jwks?: { keys: JWK[] };
    jwks_uri?: string;
}

export interface JwtVcIssuerMetadataResolutionOptions {
    /** `fetch` compatible function, the global one by default. */
    fetch?: FetchFunction;
    /** 10 seconds by default. */
    timeoutMs?: number;
    /** Also resolve `http://` issuers. For tests and local development only. */
    allowHttp?: boolean;
}

/**
 * URL of the JWT VC Issuer Metadata of an issuer identifier: the
 * well-known path is inserted between the host and the path of the
 * identifier (`https://host/tenant` → `https://host/.well-known/jwt-vc-issuer/tenant`).
 */
export function jwtVcIssuerMetadataUrl(issuer: string): string {
    const url = new URL(issuer);
    const path = url.pathname === "/" ? "" : url.pathname.replace(/\/$/, "");
    return `${url.origin}${JWT_VC_ISSUER_WELL_KNOWN}${path}`;
}

function unresolvable(message: string, cause?: unknown): VcError {
    return new VcError(VcErrorCode.UNRESOLVABLE_KEY, message, cause === undefined ? undefined : {cause});
}

/**
 * Issuers identified by an HTTPS URL and signing without `x5c`: the key
 * is published in their JWT VC Issuer Metadata (SD-JWT VC,
 * `/.well-known/jwt-vc-issuer`), inline (`jwks`) or by reference
 * (`jwks_uri`). The key is selected by the `kid` of the token, or is the
 * single published key.
 */
export class JwtVcIssuerMetadataResolutionMethod implements KeyResolutionMethod {
    private readonly fetchFunction: FetchFunction;
    private readonly timeoutMs: number;
    private readonly allowHttp: boolean;

    constructor(options: JwtVcIssuerMetadataResolutionOptions | FetchFunction = {}) {
        const resolved = typeof options === "function" ? {fetch: options} : options;
        this.fetchFunction = resolved.fetch ?? ((input, init) => globalThis.fetch(input, init));
        this.timeoutMs = resolved.timeoutMs ?? DEFAULT_TIMEOUT_MS;
        this.allowHttp = resolved.allowHttp ?? false;
    }

    isSupporting(identifier: string, options?: KeyResolutionOptions): boolean {
        const supportedScheme = identifier.startsWith("https://") || (this.allowHttp && identifier.startsWith("http://"));
        return supportedScheme && readX5c(options?.header) === undefined;
    }

    async resolve(identifier: string, options?: KeyResolutionOptions): Promise<SignatureVerifier> {
        const metadata = await this.fetchJson(jwtVcIssuerMetadataUrl(identifier)) as Partial<JwtVcIssuerMetadata>;
        if (metadata.issuer !== identifier) {
            throw unresolvable(`The JWT VC Issuer Metadata does not belong to ${identifier}`);
        }
        let jwks = metadata.jwks;
        if (!jwks && typeof metadata.jwks_uri === "string") {
            jwks = await this.fetchJson(metadata.jwks_uri) as { keys: JWK[] };
        }
        const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
        const kid = options?.kid;
        const key = kid ? keys.find((candidate) => candidate.kid === kid) : keys.length === 1 ? keys[0] : undefined;
        if (!key) {
            throw unresolvable(`The key that signed the token is not published by ${identifier}`);
        }
        const alg = key.alg ?? options?.header?.alg;
        return createSignatureVerifier(alg ? {...key, alg} : key);
    }

    private async fetchJson(url: string): Promise<Record<string, unknown>> {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
        try {
            const response = await this.fetchFunction(url, {
                headers: {Accept: "application/json"},
                signal: controller.signal,
            });
            if (!response.ok) throw unresolvable(`Cannot fetch ${url}: HTTP ${response.status}`);
            const body = await response.json() as unknown;
            if (body === null || typeof body !== "object" || Array.isArray(body)) {
                throw unresolvable(`${url} is not a JSON object`);
            }
            return body as Record<string, unknown>;
        } catch (error) {
            if (error instanceof VcError) throw error;
            const reason = controller.signal.aborted ? `timeout after ${this.timeoutMs} ms` : (error as Error).message;
            throw unresolvable(`Cannot fetch ${url}: ${reason}`, error);
        } finally {
            clearTimeout(timeout);
        }
    }
}
