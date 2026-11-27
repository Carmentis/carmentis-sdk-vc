import {base64url} from "jose";
import {VcError, VcErrorCode} from "./errors";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function utf8Encode(value: string): Uint8Array {
    return textEncoder.encode(value);
}

export function utf8Decode(bytes: Uint8Array): string {
    return textDecoder.decode(bytes);
}

export function base64UrlEncode(value: Uint8Array | string): string {
    return base64url.encode(value);
}

export function base64UrlDecode(value: string): Uint8Array {
    try {
        return base64url.decode(value);
    } catch (cause) {
        throw new VcError(VcErrorCode.MALFORMED, "Invalid base64url value", {cause});
    }
}

/** Encodes a JSON value as base64url, as done for JWS headers and payloads. */
export function base64UrlEncodeJson(value: unknown): string {
    return base64UrlEncode(JSON.stringify(value));
}

/** Decodes a base64url encoded JSON object (JWS header or payload). */
export function base64UrlDecodeJson<T = Record<string, unknown>>(value: string): T {
    let parsed: unknown;
    try {
        parsed = JSON.parse(utf8Decode(base64UrlDecode(value)));
    } catch (cause) {
        if (cause instanceof VcError) throw cause;
        throw new VcError(VcErrorCode.MALFORMED, "Invalid base64url encoded JSON", {cause});
    }
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new VcError(VcErrorCode.MALFORMED, "Expected a base64url encoded JSON object");
    }
    return parsed as T;
}

export function bytesToHex(bytes: Uint8Array): string {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Copies the bytes into a fresh `ArrayBuffer`, as expected by WebCrypto. */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
    return bytes.slice().buffer as ArrayBuffer;
}
