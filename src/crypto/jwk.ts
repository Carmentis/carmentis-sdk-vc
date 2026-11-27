import type {JWK} from "jose";
import {base64UrlDecodeJson, base64UrlEncode, base64UrlEncodeJson, utf8Encode} from "../core/encoding";
import {VcError, VcErrorCode} from "../core/errors";

const DID_JWK_PREFIX = "did:jwk:";

/** Members defining a public key, per key type (RFC 7638, AKP draft). */
const REQUIRED_PUBLIC_MEMBERS: Record<string, string[]> = {
    EC: ["crv", "kty", "x", "y"],
    OKP: ["crv", "kty", "x"],
    RSA: ["e", "kty", "n"],
    AKP: ["alg", "kty", "pub"],
};

/**
 * Keeps only the members describing the public key, dropping the
 * private parts (`d`, `p`...) and the WebCrypto metadata (`ext`,
 * `key_ops`). The result is what gets published (`did:jwk`, `cnf.jwk`).
 */
export function toPublicJwk(jwk: JWK): JWK {
    const kty = jwk.kty;
    if (!kty || !REQUIRED_PUBLIC_MEMBERS[kty]) {
        throw new VcError(VcErrorCode.UNSUPPORTED_KEY, `Unsupported JWK key type: ${kty}`);
    }
    const members = new Set([...REQUIRED_PUBLIC_MEMBERS[kty], "alg"]);
    const source = jwk as Record<string, unknown>;
    const result: Record<string, unknown> = {};
    for (const member of members) {
        if (source[member] !== undefined) result[member] = source[member];
    }
    for (const member of REQUIRED_PUBLIC_MEMBERS[kty]) {
        if (result[member] === undefined) {
            throw new VcError(VcErrorCode.UNSUPPORTED_KEY, `Invalid ${kty} JWK: missing "${member}"`);
        }
    }
    return result as JWK;
}

/** JWK thumbprint (RFC 7638), base64url encoded SHA-256. */
export async function jwkThumbprint(jwk: JWK): Promise<string> {
    const kty = jwk.kty;
    const members = kty ? REQUIRED_PUBLIC_MEMBERS[kty] : undefined;
    if (!members) {
        throw new VcError(VcErrorCode.UNSUPPORTED_KEY, `Unsupported JWK key type: ${kty}`);
    }
    const source = jwk as Record<string, unknown>;
    // members are listed in lexicographic order, as RFC 7638 requires
    const canonical = JSON.stringify(Object.fromEntries(members.map((m) => [m, source[m]])));
    const digest = await crypto.subtle.digest("SHA-256", utf8Encode(canonical) as BufferSource);
    return base64UrlEncode(new Uint8Array(digest));
}

/** Whether two JWKs describe the same public key. */
export async function isSameKey(a: JWK, b: JWK): Promise<boolean> {
    try {
        return (await jwkThumbprint(a)) === (await jwkThumbprint(b));
    } catch {
        return false;
    }
}

export function encodeDidJwk(jwk: JWK): string {
    return `${DID_JWK_PREFIX}${base64UrlEncodeJson(toPublicJwk(jwk))}`;
}

export function isDidJwk(identifier: string): boolean {
    return identifier.startsWith(DID_JWK_PREFIX);
}

/** Decodes the JWK of a `did:jwk` identifier, with or without a fragment. */
export function decodeDidJwk(identifier: string): JWK {
    if (!isDidJwk(identifier)) {
        throw new VcError(VcErrorCode.INVALID_ARGUMENT, `Not a did:jwk identifier: ${identifier}`);
    }
    const encoded = identifier.slice(DID_JWK_PREFIX.length).split("#")[0];
    return base64UrlDecodeJson<JWK>(encoded);
}

/** The key id of a `did:jwk`: its single verification method. */
export function didJwkKeyId(did: string): string {
    return `${did.split("#")[0]}#0`;
}
