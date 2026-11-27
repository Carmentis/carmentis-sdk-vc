import type {PrivateSignatureKey, PublicSignatureKey} from "@cmts-dev/carmentis-sdk-core";
import type {JWK} from "jose";
import {VcError, VcErrorCode} from "../core/errors";
import {
    CarmentisSignatureVerifier,
    CarmentisSigner,
    isCarmentisPrivateKey,
    isCarmentisPublicKey,
} from "./CarmentisKeys";
import type {SignatureVerifier, Signer} from "./Signer";
import {createJwkVerifier, CryptoKeySignatureVerifier, CryptoKeySigner} from "./WebCryptoKeys";

/**
 * A private key usable by the SDK: a Carmentis key, or a WebCrypto key
 * pair for those who do not want to hand a raw private key over (the
 * private `CryptoKey` may be non-extractable, e.g. kept in a HSM or in
 * the browser key store).
 */
export type SigningKey = PrivateSignatureKey | CryptoKeyPair | Signer;

/** A public key usable to verify signatures. */
export type VerificationKey = PublicSignatureKey | CryptoKey | JWK | SignatureVerifier;

/**
 * Whether a value is already a `Signer`. `sign` and `getAlgorithm` alone
 * are not enough: Carmentis `JwkPrivateSignatureKey`s have both.
 */
function isSigner(key: unknown): key is Signer {
    const candidate = key as Partial<Signer> | null;
    return typeof candidate === "object" && candidate !== null &&
        typeof candidate.sign === "function" &&
        typeof candidate.getAlgorithm === "function" &&
        typeof candidate.getIdentifier === "function" &&
        typeof candidate.getVerifier === "function";
}

function isSignatureVerifier(key: unknown): key is SignatureVerifier {
    const candidate = key as Partial<SignatureVerifier> | null;
    return typeof candidate === "object" && candidate !== null &&
        typeof candidate.verify === "function" && typeof candidate.isSupportingAlgorithm === "function";
}

function isCryptoKeyPair(key: unknown): key is CryptoKeyPair {
    const candidate = key as Partial<CryptoKeyPair> | null;
    return typeof candidate === "object" && candidate !== null &&
        candidate.privateKey instanceof CryptoKey && candidate.publicKey instanceof CryptoKey;
}

/** Builds the signer of a Carmentis key or of a WebCrypto key pair. */
export async function createSigner(key: SigningKey): Promise<Signer> {
    if (isSigner(key)) return key;
    if (isCarmentisPrivateKey(key)) return CarmentisSigner.create(key);
    if (isCryptoKeyPair(key)) return CryptoKeySigner.create(key);
    throw new VcError(
        VcErrorCode.UNSUPPORTED_KEY,
        "Unsupported signing key: expected a Carmentis PrivateSignatureKey or a WebCrypto CryptoKeyPair",
    );
}

/** Builds the verifier of a Carmentis public key, a WebCrypto public key or a JWK. */
export async function createSignatureVerifier(key: VerificationKey): Promise<SignatureVerifier> {
    if (isSignatureVerifier(key)) return key;
    if (isCarmentisPublicKey(key)) return new CarmentisSignatureVerifier(key);
    if (key instanceof CryptoKey) return CryptoKeySignatureVerifier.fromCryptoKey(key);
    if (typeof key === "object" && key !== null && typeof (key as JWK).kty === "string") {
        return createJwkVerifier(key as JWK);
    }
    throw new VcError(VcErrorCode.UNSUPPORTED_KEY, "Unsupported verification key");
}
