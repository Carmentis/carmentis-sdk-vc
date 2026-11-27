import {base64UrlDecode, base64UrlDecodeJson, base64UrlEncode, base64UrlEncodeJson, utf8Encode} from "../core/encoding";
import {VcError, VcErrorCode} from "../core/errors";
import {isForbiddenAlgorithm} from "../crypto/algorithms";
import type {SignatureVerifier, Signer} from "../crypto/Signer";

export interface JwsHeader {
    alg: string;
    typ?: string;
    kid?: string;
    [key: string]: unknown;
}

export interface DecodedJws<TPayload = Record<string, unknown>> {
    header: JwsHeader;
    payload: TPayload;
    /** `<header>.<payload>`, the signed bytes. */
    signingInput: string;
    signature: Uint8Array;
}

/**
 * Compact JWS encoding (RFC 7515). Builds the signing input and hands
 * the bytes to a `Signer`, which is unaware of the JOSE encoding.
 */
export class Jws {
    static async sign(header: Omit<JwsHeader, "alg">, payload: unknown, signer: Signer): Promise<string> {
        const fullHeader: JwsHeader = {alg: signer.getAlgorithm(), ...header};
        const signingInput = `${base64UrlEncodeJson(fullHeader)}.${base64UrlEncodeJson(payload)}`;
        const signature = await signer.sign(utf8Encode(signingInput));
        return `${signingInput}.${base64UrlEncode(signature)}`;
    }

    static isCompactJws(value: string): boolean {
        return /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(value);
    }

    /** Decodes a compact JWS, without verifying it. */
    static decode<TPayload = Record<string, unknown>>(compact: string): DecodedJws<TPayload> {
        const parts = compact.split(".");
        if (parts.length !== 3) {
            throw new VcError(VcErrorCode.MALFORMED, "Invalid JWS: expected 3 parts");
        }
        const [encodedHeader, encodedPayload, encodedSignature] = parts;
        const header = base64UrlDecodeJson<JwsHeader>(encodedHeader);
        if (typeof header.alg !== "string") {
            throw new VcError(VcErrorCode.MALFORMED, "Invalid JWS: missing alg header");
        }
        return {
            header,
            payload: base64UrlDecodeJson<TPayload>(encodedPayload),
            signingInput: `${encodedHeader}.${encodedPayload}`,
            signature: base64UrlDecode(encodedSignature),
        };
    }

    /**
     * Verifies the signature of a decoded JWS. `none` and symmetric
     * algorithms are always rejected, as well as algorithms the key was
     * not made for.
     */
    static async verify(jws: DecodedJws<unknown>, verifier: SignatureVerifier): Promise<boolean> {
        const algorithm = jws.header.alg;
        if (isForbiddenAlgorithm(algorithm) || !verifier.isSupportingAlgorithm(algorithm)) return false;
        return verifier.verify(algorithm, utf8Encode(jws.signingInput), jws.signature);
    }
}
