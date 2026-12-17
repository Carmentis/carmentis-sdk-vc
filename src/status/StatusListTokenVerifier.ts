import {VcError, VcErrorCode} from "../core/errors";
import {fromNumericDate} from "../core/time";
import {isForbiddenAlgorithm} from "../crypto/algorithms";
import type {SignatureVerifier} from "../crypto/Signer";
import {type DecodedJws, Jws, type JwsHeader} from "../jose/Jws";
import type {KeyResolver} from "../resolver/KeyResolver";
import {readX5c, X5cResolutionMethod} from "../resolver/X5cResolutionMethod";
import {StatusList} from "./StatusList";

/** `typ` of a status list token in its JWT form. */
export const STATUS_LIST_JWT_TYPE = "statuslist+jwt";

/** What is needed to verify a status list token. */
export interface StatusListTokenVerificationContext {
    /** URI the token was fetched from: its `sub` must be this URI. */
    uri: string;
    /** Issuer of the credential referencing the list. */
    issuer: string;
    /** Key of the credential issuer, the last resort key of the list. */
    issuerVerifier?: SignatureVerifier;
    keyResolver: KeyResolver;
    now: Date;
    clockToleranceSeconds: number;
}

interface StatusListTokenPayload {
    sub?: unknown;
    iss?: unknown;
    iat?: unknown;
    exp?: unknown;
    ttl?: unknown;
    status_list?: unknown;
}

function unavailable(message: string, cause?: unknown): VcError {
    return new VcError(VcErrorCode.STATUS_UNAVAILABLE, message, cause === undefined ? undefined : {cause});
}

function isStatusListType(typ: unknown): boolean {
    if (typeof typ !== "string") return false;
    const type = typ.toLowerCase();
    return type === STATUS_LIST_JWT_TYPE || type === `application/${STATUS_LIST_JWT_TYPE}`;
}

/**
 * Verifies a status list token (JWT form) and returns its list.
 *
 * Checks the `typ` (`statuslist+jwt`), the algorithm, the signature, the
 * `sub` (the URI the list was fetched from) and the `exp`. The signing
 * key is looked for in this order:
 *
 * 1. the leaf certificate of the `x5c` header, through the
 *    `X5cResolutionMethod` (and its chain validator, if any);
 * 2. the `kid` / `iss` of the token, through the `KeyResolver`;
 * 3. the key of the credential issuer.
 *
 * The first key found is used. Every failure throws a `VcError` with
 * the `STATUS_UNAVAILABLE` code.
 */
export class StatusListTokenVerifier {
    private readonly x5c: X5cResolutionMethod;

    constructor(x5c?: X5cResolutionMethod) {
        this.x5c = x5c ?? new X5cResolutionMethod();
    }

    async verify(token: string, context: StatusListTokenVerificationContext): Promise<StatusList> {
        if (!Jws.isCompactJws(token)) throw unavailable("The status list is not a compact JWT");
        let jws: DecodedJws<StatusListTokenPayload>;
        try {
            jws = Jws.decode<StatusListTokenPayload>(token);
        } catch (cause) {
            throw unavailable(`The status list is not a valid JWT: ${(cause as Error).message}`, cause);
        }
        const {header, payload} = jws;
        if (!isStatusListType(header.typ)) {
            throw unavailable(`The status list token has an unexpected typ: ${String(header.typ)}`);
        }
        if (isForbiddenAlgorithm(header.alg)) {
            throw unavailable(`The status list token uses a forbidden algorithm: ${header.alg}`);
        }

        const verifier = await this.resolveKey(header, payload, context);
        if (!(await Jws.verify(jws, verifier))) {
            throw unavailable("The status list token signature is invalid");
        }

        if (payload.sub !== context.uri) {
            throw unavailable(`The status list token is about ${String(payload.sub)}, not ${context.uri}`);
        }
        this.checkDates(payload, context);
        try {
            return await StatusList.decode(payload.status_list);
        } catch (cause) {
            throw unavailable((cause as Error).message, cause);
        }
    }

    private checkDates(payload: StatusListTokenPayload, context: StatusListTokenVerificationContext): void {
        const now = context.now.getTime();
        const tolerance = context.clockToleranceSeconds * 1000;
        if (payload.iat !== undefined && (typeof payload.iat !== "number" || !Number.isFinite(payload.iat))) {
            throw unavailable("The status list token has an invalid iat");
        }
        if (payload.exp !== undefined) {
            if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
                throw unavailable("The status list token has an invalid exp");
            }
            const exp = fromNumericDate(payload.exp);
            if (now - tolerance > exp.getTime()) {
                throw unavailable(`The status list token expired on ${exp.toISOString()}`);
            }
        }
        // `ttl` tells how long a fetched list may be cached: it does not
        // invalidate a list that has just been fetched
        if (payload.ttl !== undefined && (typeof payload.ttl !== "number" || !(payload.ttl > 0))) {
            throw unavailable("The status list token has an invalid ttl");
        }
    }

    private async resolveKey(
        header: JwsHeader,
        payload: StatusListTokenPayload,
        context: StatusListTokenVerificationContext,
    ): Promise<SignatureVerifier> {
        const identifier = typeof payload.iss === "string" ? payload.iss : context.issuer;
        const {x5c: _x5c, ...headerWithoutX5c} = header;
        const candidates: [string, () => Promise<SignatureVerifier>][] = [];
        if (readX5c(header)) {
            candidates.push(["x5c", () => this.x5c.resolve(identifier, {header})]);
        }
        if (typeof header.kid === "string" || typeof payload.iss === "string") {
            candidates.push(["kid/iss", () => context.keyResolver.resolve(identifier, {
                kid: header.kid,
                header: headerWithoutX5c as JwsHeader,
            })]);
        }
        const issuerVerifier = context.issuerVerifier;
        if (issuerVerifier) {
            candidates.push(["credential issuer", async () => issuerVerifier]);
        }

        const failures: string[] = [];
        for (const [label, resolve] of candidates) {
            try {
                return await resolve();
            } catch (error) {
                failures.push(`${label}: ${(error as Error).message}`);
            }
        }
        throw unavailable(
            `Cannot resolve the key of the status list token${failures.length ? ` (${failures.join("; ")})` : ""}`,
        );
    }
}
