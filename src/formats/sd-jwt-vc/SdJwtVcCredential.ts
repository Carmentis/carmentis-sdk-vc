import {decodeSdJwt, getClaims} from "@sd-jwt/core";
import type {DcqlCredential} from "dcql";
import type {JWK} from "jose";
import type {Credential} from "../../core/Credential";
import {CredentialFormat} from "../../core/CredentialFormat";
import {VcError, VcErrorCode} from "../../core/errors";
import type {HolderBinding} from "../../core/HolderBinding";
import {parseNumericDate} from "../../core/time";
import type {JwsHeader} from "../../jose/Jws";
import {readStatusListReference, type StatusListReference} from "../../status/StatusList";
import {sdJwtHasher} from "./sdJwtAdapters";

/** `typ` header values of an SD-JWT VC (`vc+sd-jwt` is the legacy one). */
export const SD_JWT_VC_TYPES = ["dc+sd-jwt", "vc+sd-jwt"];

/** Claims carrying SD-JWT VC metadata rather than claims about the subject. */
const REGISTERED_CLAIMS = new Set([
    "iss", "sub", "iat", "nbf", "exp", "jti", "aud", "cnf", "vct", "vct#integrity", "status", "_sd_alg", "_sd",
]);

export interface SdJwtVcPayload {
    iss: string;
    vct: string;
    sub?: string;
    iat?: number;
    nbf?: number;
    exp?: number;
    cnf?: { jwk?: JWK; kid?: string };
    status?: { status_list?: StatusListReference; [mechanism: string]: unknown };

    [claim: string]: unknown;
}

/** Splits a compact SD-JWT into its issuer-signed part (`<jwt>~<disclosures>~`) and its key binding JWT. */
export function splitSdJwt(compact: string): { sdJwt: string; kbJwt: string | undefined } {
    const index = compact.lastIndexOf("~");
    if (index < 0) {
        throw new VcError(VcErrorCode.MALFORMED, "Invalid SD-JWT: no disclosure separator");
    }
    const kbJwt = compact.slice(index + 1);
    return {sdJwt: compact.slice(0, index + 1), kbJwt: kbJwt.length > 0 ? kbJwt : undefined};
}

/**
 * An IETF SD-JWT VC. Its claims are the visible members of the payload
 * plus those revealed by the attached disclosures.
 */
export class SdJwtVcCredential<TClaims extends Record<string, unknown> = Record<string, unknown>>
    implements Credential<TClaims> {

    /**
     * Parses `<jwt>~<disclosure>~...~`. Does NOT verify the signature;
     * a trailing key binding JWT, if any, is ignored.
     */
    static async parse<TClaims extends Record<string, unknown> = Record<string, unknown>>(
        compact: string,
    ): Promise<SdJwtVcCredential<TClaims>> {
        const {sdJwt} = splitSdJwt(compact);
        let decoded;
        try {
            decoded = await decodeSdJwt(sdJwt, sdJwtHasher);
        } catch (cause) {
            throw new VcError(VcErrorCode.MALFORMED, "Invalid SD-JWT", {cause});
        }
        const header = decoded.jwt.header as JwsHeader | undefined;
        const rawPayload = decoded.jwt.payload as Record<string, unknown> | undefined;
        if (!header || !rawPayload) {
            throw new VcError(VcErrorCode.MALFORMED, "Invalid SD-JWT: missing header or payload");
        }
        if (header.typ !== undefined && !SD_JWT_VC_TYPES.includes(header.typ)) {
            throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, `Not an SD-JWT VC: typ is ${header.typ}`);
        }
        const payload = await getClaims<SdJwtVcPayload>(rawPayload, decoded.disclosures, sdJwtHasher);
        if (typeof payload.iss !== "string" || typeof payload.vct !== "string") {
            throw new VcError(VcErrorCode.MALFORMED, "Invalid SD-JWT VC: iss and vct claims are required");
        }
        return new SdJwtVcCredential<TClaims>(sdJwt, header, payload, decoded.disclosures.length);
    }

    private constructor(
        private readonly raw: string,
        private readonly header: JwsHeader,
        private readonly payload: SdJwtVcPayload,
        private readonly disclosureCount: number,
    ) {
    }

    getFormat(): CredentialFormat {
        return CredentialFormat.SD_JWT_VC;
    }

    getHeader(): JwsHeader {
        return {...this.header};
    }

    /** The whole payload with the disclosed claims, metadata included. */
    getPayload(): SdJwtVcPayload {
        return structuredClone(this.payload);
    }

    getIssuer(): string {
        return this.payload.iss;
    }

    getSubject(): string | undefined {
        return this.payload.sub;
    }

    getVct(): string {
        return this.payload.vct;
    }

    getTypes(): string[] {
        return [this.payload.vct];
    }

    getClaims(): TClaims {
        const claims: Record<string, unknown> = {};
        for (const [name, value] of Object.entries(this.payload)) {
            if (!REGISTERED_CLAIMS.has(name)) claims[name] = structuredClone(value);
        }
        return claims as TClaims;
    }

    getIssuedAt(): Date | undefined {
        return parseNumericDate(this.payload.iat);
    }

    getValidFrom(): Date | undefined {
        return parseNumericDate(this.payload.nbf);
    }

    getValidUntil(): Date | undefined {
        return parseNumericDate(this.payload.exp);
    }

    getHolderBinding(): HolderBinding | undefined {
        const cnf = this.payload.cnf;
        if (cnf?.jwk) return {jwk: cnf.jwk};
        if (typeof cnf?.kid === "string") return {kid: cnf.kid};
        return undefined;
    }

    /**
     * Entry of the credential in a Token Status List (`status.status_list`),
     * `undefined` when the credential has none or when it is malformed.
     */
    getStatusReference(): StatusListReference | undefined {
        try {
            return readStatusListReference(this.payload.status);
        } catch {
            return undefined;
        }
    }

    isSelectivelyDisclosable(): boolean {
        return true;
    }

    /** Number of disclosures attached, i.e. of claims revealed. */
    getDisclosureCount(): number {
        return this.disclosureCount;
    }

    serialize(): string {
        return this.raw;
    }

    toDcqlCredential(): DcqlCredential {
        return {
            credential_format: "dc+sd-jwt",
            vct: this.payload.vct,
            claims: this.getPayload() as Extract<DcqlCredential, { credential_format: "dc+sd-jwt" }>["claims"],
            cryptographic_holder_binding: this.getHolderBinding() !== undefined,
        };
    }
}
