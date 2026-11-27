import * as v from "valibot";
import {CredentialFormat} from "../../core/CredentialFormat";
import {VcError, VcErrorCode} from "../../core/errors";
import type {Presentation} from "../../core/Presentation";
import {parseNumericDate} from "../../core/time";
import {type DecodedJws, Jws} from "../../jose/Jws";
import {JwtVcCredential, type JwtVcFormat} from "./JwtVcCredential";
import {
    asArray,
    ENVELOPED_JWT_PREFIX,
    idOf,
    VERIFIABLE_PRESENTATION_TYPE,
    type W3cVerifiablePresentation,
    W3cVerifiablePresentationSchema,
} from "./W3cDataModel";

interface JwtVpPayload {
    iss?: string;
    aud?: string | string[];
    nonce?: string;
    iat?: number;
    nbf?: number;
    exp?: number;
    vp?: unknown;

    [claim: string]: unknown;
}

/** Whether a decoded JWT payload is a W3C presentation, and which profile. */
export function detectJwtVpFormat(jws: DecodedJws<Record<string, unknown>>): JwtVcFormat | undefined {
    const payload = jws.payload;
    if (payload.vp !== null && typeof payload.vp === "object") return CredentialFormat.JWT_VC_JSON;
    if (jws.header.typ === "vp+jwt") return CredentialFormat.VC_JWT;
    if (asArray(payload.type as string | string[] | undefined).includes(VERIFIABLE_PRESENTATION_TYPE)) {
        return CredentialFormat.VC_JWT;
    }
    return undefined;
}

/** Compact JWT of an embedded credential: a JWT string or an enveloped credential. */
function embeddedJwt(entry: string | { id: string }): string {
    if (typeof entry === "string") {
        return entry.startsWith(ENVELOPED_JWT_PREFIX) ? entry.slice(ENVELOPED_JWT_PREFIX.length) : entry;
    }
    if (!entry.id.startsWith(ENVELOPED_JWT_PREFIX)) {
        throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, "Only JWT credentials can be embedded in a JWT presentation");
    }
    return entry.id.slice(ENVELOPED_JWT_PREFIX.length);
}

/**
 * A W3C verifiable presentation secured by a JWT, signed by the holder:
 * - `jwt_vc_json` (VCDM 1.1): the presentation is in the `vp` claim,
 *   the holder is `iss`, the credentials are compact JWTs;
 * - `vc+jwt` (VCDM 2.0): the JWT payload is the presentation, the
 *   credentials are `EnvelopedVerifiableCredential`s.
 * In both cases `nonce` and `aud` bind it to the verifier's request.
 */
export class JwtVcPresentation implements Presentation {
    static parse(compact: string): JwtVcPresentation {
        const jws = Jws.decode<JwtVpPayload>(compact);
        const format = detectJwtVpFormat(jws);
        if (!format) {
            throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, "The JWT does not carry a W3C verifiable presentation");
        }
        const candidate = format === CredentialFormat.JWT_VC_JSON ? jws.payload.vp : jws.payload;
        const parsed = v.safeParse(W3cVerifiablePresentationSchema, candidate);
        if (!parsed.success) {
            throw new VcError(
                VcErrorCode.MALFORMED,
                `Invalid W3C presentation: ${parsed.issues.map((issue) => issue.message).join(", ")}`,
            );
        }
        const credentials = asArray(parsed.output.verifiableCredential)
            .map((entry) => JwtVcCredential.parse(embeddedJwt(entry)));
        return new JwtVcPresentation(compact, jws, format, parsed.output, credentials);
    }

    private constructor(
        private readonly raw: string,
        private readonly jws: DecodedJws<JwtVpPayload>,
        private readonly format: JwtVcFormat,
        private readonly vp: W3cVerifiablePresentation,
        private readonly credentials: JwtVcCredential[],
    ) {
    }

    getFormat(): JwtVcFormat {
        return this.format;
    }

    getJws(): DecodedJws<JwtVpPayload> {
        return this.jws;
    }

    getHolder(): string | undefined {
        if (this.format === CredentialFormat.JWT_VC_JSON) return this.jws.payload.iss ?? idOf(this.vp.holder);
        return idOf(this.vp.holder) ?? this.jws.payload.iss;
    }

    getNonce(): string | undefined {
        return this.jws.payload.nonce;
    }

    getAudience(): string[] {
        return asArray(this.jws.payload.aud);
    }

    getIssuedAt(): Date | undefined {
        return parseNumericDate(this.jws.payload.iat) ?? parseNumericDate(this.jws.payload.nbf);
    }

    getValidUntil(): Date | undefined {
        return parseNumericDate(this.jws.payload.exp);
    }

    getCredentials(): JwtVcCredential[] {
        return [...this.credentials];
    }

    serialize(): string {
        return this.raw;
    }
}
