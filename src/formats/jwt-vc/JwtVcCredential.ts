import type {DcqlCredential} from "dcql";
import type {JWK} from "jose";
import * as v from "valibot";
import type {Credential} from "../../core/Credential";
import {CredentialFormat} from "../../core/CredentialFormat";
import {VcError, VcErrorCode} from "../../core/errors";
import type {HolderBinding} from "../../core/HolderBinding";
import {parseIsoDate, parseNumericDate} from "../../core/time";
import {type DecodedJws, Jws} from "../../jose/Jws";
import {
    asArray,
    idOf,
    W3cVerifiableCredential,
    W3cVerifiableCredentialSchema,
} from "./W3cDataModel";

/** Format of a W3C credential secured by a JWT. */
export type JwtVcFormat = typeof CredentialFormat.JWT_VC_JSON | typeof CredentialFormat.VC_JWT;

interface JwtVcPayload {
    iss?: string;
    sub?: string;
    iat?: number;
    nbf?: number;
    exp?: number;
    jti?: string;
    cnf?: { jwk?: JWK; kid?: string };
    vc?: unknown;

    [claim: string]: unknown;
}

/** Whether a decoded JWT payload is a W3C credential, and which profile. */
export function detectJwtVcFormat(jws: DecodedJws<Record<string, unknown>>): JwtVcFormat | undefined {
    const payload = jws.payload;
    if (payload.vc !== null && typeof payload.vc === "object") return CredentialFormat.JWT_VC_JSON;
    if (jws.header.typ === "vc+jwt") return CredentialFormat.VC_JWT;
    if (payload["@context"] !== undefined && payload.credentialSubject !== undefined) return CredentialFormat.VC_JWT;
    return undefined;
}

/**
 * A W3C verifiable credential secured by a JWT:
 * - `jwt_vc_json` (VCDM 1.1): the credential is in the `vc` claim, the
 *   JWT claims (`iss`, `sub`, `nbf`, `exp`, `jti`) carry its metadata;
 * - `vc+jwt` (VCDM 2.0, VC-JOSE-COSE): the JWT payload is the credential.
 */
export class JwtVcCredential<TClaims extends Record<string, unknown> = Record<string, unknown>>
    implements Credential<TClaims> {

    /** Parses a compact JWT. Does NOT verify the signature. */
    static parse<TClaims extends Record<string, unknown> = Record<string, unknown>>(
        compact: string,
    ): JwtVcCredential<TClaims> {
        const jws = Jws.decode<JwtVcPayload>(compact);
        const format = detectJwtVcFormat(jws);
        if (!format) {
            throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, "The JWT does not carry a W3C verifiable credential");
        }
        const candidate = format === CredentialFormat.JWT_VC_JSON ? jws.payload.vc : jws.payload;
        const parsed = v.safeParse(W3cVerifiableCredentialSchema, candidate);
        if (!parsed.success) {
            throw new VcError(
                VcErrorCode.MALFORMED,
                `Invalid W3C credential: ${parsed.issues.map((issue) => issue.message).join(", ")}`,
            );
        }
        const credential = new JwtVcCredential<TClaims>(compact, jws, format, parsed.output);
        if (!credential.getIssuer()) {
            throw new VcError(VcErrorCode.MALFORMED, "Invalid W3C credential: no issuer");
        }
        return credential;
    }

    private constructor(
        private readonly raw: string,
        private readonly jws: DecodedJws<JwtVcPayload>,
        private readonly format: JwtVcFormat,
        private readonly vc: W3cVerifiableCredential,
    ) {
    }

    getFormat(): JwtVcFormat {
        return this.format;
    }

    /** The decoded JWT, for the verifier. */
    getJws(): DecodedJws<JwtVcPayload> {
        return this.jws;
    }

    /** The W3C credential (the `vc` claim for `jwt_vc_json`). */
    getVerifiableCredential(): W3cVerifiableCredential {
        return structuredClone(this.vc);
    }

    getIssuer(): string {
        if (this.format === CredentialFormat.JWT_VC_JSON) {
            return this.jws.payload.iss ?? idOf(this.vc.issuer) ?? "";
        }
        return idOf(this.vc.issuer) ?? this.jws.payload.iss ?? "";
    }

    /** Issuer named in the credential body, which must match the JWT `iss`. */
    getCredentialIssuer(): string | undefined {
        return idOf(this.vc.issuer);
    }

    getSubject(): string | undefined {
        return this.getSubjects()[0]?.id ?? this.jws.payload.sub;
    }

    getTypes(): string[] {
        return asArray(this.vc.type);
    }

    /**
     * Members of `credentialSubject` except `id`. When the credential
     * has several subjects, those of the first one.
     */
    getClaims(): TClaims {
        const {id: _id, ...claims} = this.getSubjects()[0] ?? {};
        return structuredClone(claims) as TClaims;
    }

    getIssuedAt(): Date | undefined {
        return parseNumericDate(this.jws.payload.iat) ?? this.getValidFrom();
    }

    getValidFrom(): Date | undefined {
        return parseNumericDate(this.jws.payload.nbf) ?? parseIsoDate(this.vc.validFrom ?? this.vc.issuanceDate);
    }

    getValidUntil(): Date | undefined {
        return parseNumericDate(this.jws.payload.exp) ?? parseIsoDate(this.vc.validUntil ?? this.vc.expirationDate);
    }

    /**
     * The holder key: `cnf` when present, otherwise the subject
     * identifier (the holder proves it owns the subject's key).
     */
    getHolderBinding(): HolderBinding | undefined {
        const cnf = this.jws.payload.cnf;
        if (cnf?.jwk) return {jwk: cnf.jwk};
        if (typeof cnf?.kid === "string") return {kid: cnf.kid};
        const subject = this.getSubject();
        return subject ? {kid: subject} : undefined;
    }

    isSelectivelyDisclosable(): boolean {
        return false;
    }

    serialize(): string {
        return this.raw;
    }

    toDcqlCredential(): DcqlCredential {
        return {
            credential_format: "jwt_vc_json",
            type: this.getTypes(),
            claims: this.getVerifiableCredential() as Extract<DcqlCredential, { credential_format: "jwt_vc_json" }>["claims"],
            cryptographic_holder_binding: this.getHolderBinding() !== undefined,
        };
    }

    private getSubjects() {
        return asArray(this.vc.credentialSubject);
    }
}
