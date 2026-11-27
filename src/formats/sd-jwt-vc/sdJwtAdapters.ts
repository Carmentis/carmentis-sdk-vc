import type {Hasher, KbVerifier, SaltGenerator, Signer as SdJwtSigner, Verifier as SdJwtVerifier} from "@sd-jwt/core";
import {base64UrlDecode, base64UrlEncode, toArrayBuffer, utf8Encode} from "../../core/encoding";
import {VcError, VcErrorCode} from "../../core/errors";
import type {SignatureVerifier, Signer} from "../../crypto/Signer";

const HASH_ALGORITHMS: Record<string, string> = {
    "sha-256": "SHA-256",
    "sha-384": "SHA-384",
    "sha-512": "SHA-512",
};

/** SD-JWT hasher backed by WebCrypto (works in browsers and Node.js). */
export const sdJwtHasher: Hasher = async (data, algorithm) => {
    const webCryptoAlgorithm = HASH_ALGORITHMS[algorithm.toLowerCase()];
    if (!webCryptoAlgorithm) {
        throw new VcError(VcErrorCode.UNSUPPORTED_ALGORITHM, `Unsupported SD-JWT hash algorithm: ${algorithm}`);
    }
    const bytes = typeof data === "string" ? toArrayBuffer(utf8Encode(data)) : data;
    return new Uint8Array(await crypto.subtle.digest(webCryptoAlgorithm, bytes));
};

/** Salts of the disclosures: 128 random bits, as recommended by RFC 9901. */
export const sdJwtSaltGenerator: SaltGenerator = (length) =>
    base64UrlEncode(crypto.getRandomValues(new Uint8Array(Math.max(length, 16))));

/** Adapts a `Signer` to the signer callback of `@sd-jwt`. */
export function toSdJwtSigner(signer: Signer): SdJwtSigner {
    return async (data) => base64UrlEncode(await signer.sign(utf8Encode(data)));
}

/** Adapts a `SignatureVerifier` to the verifier callback of `@sd-jwt`. */
export function toSdJwtVerifier(verifier: SignatureVerifier, algorithm: string): SdJwtVerifier {
    return async (data, signature) => {
        if (!verifier.isSupportingAlgorithm(algorithm)) return false;
        return verifier.verify(algorithm, utf8Encode(data), base64UrlDecode(signature));
    };
}

/**
 * Adapts a key lookup to the key binding verifier callback of
 * `@sd-jwt`: the holder key is found from the `cnf` claim of the
 * credential, which the callback receives.
 */
export function toSdJwtKbVerifier(
    resolve: (payload: Record<string, unknown>) => Promise<SignatureVerifier>,
    algorithm: string,
): KbVerifier {
    return async (data, signature, payload) => {
        const verifier = await resolve(payload as Record<string, unknown>);
        if (!verifier.isSupportingAlgorithm(algorithm)) return false;
        return verifier.verify(algorithm, utf8Encode(data), base64UrlDecode(signature));
    };
}
