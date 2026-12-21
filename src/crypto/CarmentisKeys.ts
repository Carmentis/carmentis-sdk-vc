import {
    CryptoEncoderFactory,
    JwkPublicSignatureKey,
    type PrivateSignatureKey,
    type PublicSignatureKey,
    SignatureSchemeId,
} from "@cmts-dev/carmentis-sdk-core";
import {ed25519} from "@noble/curves/ed25519.js";
import {secp256k1} from "@noble/curves/secp256k1.js";
import type {JWK} from "jose";
import {base64UrlEncode} from "../core/encoding";
import {VcError, VcErrorCode} from "../core/errors";
import {ED25519_ALGORITHMS, JoseAlgorithm} from "./algorithms";
import {didJwkKeyId, encodeDidJwk, isDidJwk, toPublicJwk} from "./jwk";
import type {SignatureVerifier, Signer} from "./Signer";

/** Prefix of the identities produced by the Carmentis string encoder. */
export const CARMENTIS_IDENTITY_PREFIX = "sig:";

export function isCarmentisIdentity(identifier: string): boolean {
    return identifier.startsWith(CARMENTIS_IDENTITY_PREFIX);
}

/** Duck-typing check, to avoid `instanceof` across duplicated packages. */
export function isCarmentisPrivateKey(key: unknown): key is PrivateSignatureKey {
    const candidate = key as Partial<PrivateSignatureKey> | null;
    return (
        typeof candidate === "object" && candidate !== null &&
        typeof candidate.sign === "function" &&
        typeof candidate.getPublicKey === "function" &&
        typeof candidate.getSignatureSchemeId === "function"
    );
}

export function isCarmentisPublicKey(key: unknown): key is PublicSignatureKey {
    const candidate = key as Partial<PublicSignatureKey> | null;
    return (
        typeof candidate === "object" && candidate !== null &&
        typeof candidate.verify === "function" &&
        typeof candidate.getPublicKeyAsBytes === "function" &&
        typeof candidate.getSignatureSchemeId === "function"
    );
}

/**
 * The members of the Carmentis JWK keys (`JwkPrivateSignatureKey`,
 * `JwkPublicSignatureKey` and their KMS subclasses) the SDK relies on.
 */
interface JwkSchemeKey {
    getAlgorithm(): string;
}

interface JwkSchemePublicKey extends JwkSchemeKey {
    getPublicJwk(): JWK;
}

/**
 * Whether a Carmentis key is a JWK key (`SignatureSchemeId.JWK`): a
 * `JwkPrivateSignatureKey` / `JwkPublicSignatureKey`, or a KMS key,
 * which extends them. Unlike the native Carmentis keys, these sign the
 * message as-is, following JOSE semantics.
 */
function isJwkSchemeKey(key: PrivateSignatureKey | PublicSignatureKey): boolean {
    return key.getSignatureSchemeId() === SignatureSchemeId.JWK &&
        typeof (key as Partial<JwkSchemeKey>).getAlgorithm === "function";
}

/** JOSE algorithm of the signatures of a Carmentis key. */
export function carmentisAlgorithm(key: PrivateSignatureKey | PublicSignatureKey): string {
    if (isJwkSchemeKey(key)) return (key as unknown as JwkSchemeKey).getAlgorithm();
    switch (key.getSignatureSchemeId()) {
        case SignatureSchemeId.SECP256K1:
        case SignatureSchemeId.PKMS_SECP256K1:
            return JoseAlgorithm.ES256K;
        case SignatureSchemeId.ED25519:
            return JoseAlgorithm.EDDSA;
        case SignatureSchemeId.ML_DSA_65:
            return JoseAlgorithm.ML_DSA_65;
        default:
            throw new VcError(
                VcErrorCode.UNSUPPORTED_KEY,
                `Unsupported Carmentis signature scheme: ${key.getSignatureSchemeId()}`,
            );
    }
}

/** Public JWK of a Carmentis public key. */
export async function carmentisPublicKeyToJwk(publicKey: PublicSignatureKey): Promise<JWK> {
    if (isJwkSchemeKey(publicKey)) {
        return toPublicJwk((publicKey as unknown as JwkSchemePublicKey).getPublicJwk());
    }
    const bytes = await publicKey.getPublicKeyAsBytes();
    switch (publicKey.getSignatureSchemeId()) {
        case SignatureSchemeId.SECP256K1:
        case SignatureSchemeId.PKMS_SECP256K1: {
            const uncompressed = secp256k1.Point.fromBytes(bytes).toBytes(false);
            return {
                kty: "EC",
                crv: "secp256k1",
                x: base64UrlEncode(uncompressed.slice(1, 33)),
                y: base64UrlEncode(uncompressed.slice(33, 65)),
            };
        }
        case SignatureSchemeId.ED25519:
            return {kty: "OKP", crv: "Ed25519", x: base64UrlEncode(bytes)};
        case SignatureSchemeId.ML_DSA_65:
            return {kty: "AKP", alg: JoseAlgorithm.ML_DSA_65, pub: base64UrlEncode(bytes)} as JWK;
        default:
            throw new VcError(
                VcErrorCode.UNSUPPORTED_KEY,
                `Unsupported Carmentis signature scheme: ${publicKey.getSignatureSchemeId()}`,
            );
    }
}

/**
 * Imports a public JWK as a Carmentis `JwkPublicSignatureKey`, which
 * verifies every JOSE algorithm (EC with secp256k1, OKP, RSA, AKP / ML-DSA)
 * identically in Node.js and in browsers.
 */
export async function jwkToCarmentisPublicKey(jwk: JWK): Promise<PublicSignatureKey> {
    try {
        return await JwkPublicSignatureKey.fromJwk(toPublicJwk(jwk));
    } catch (cause) {
        if (cause instanceof VcError) throw cause;
        throw new VcError(VcErrorCode.UNSUPPORTED_KEY, `Unsupported JWK: ${(cause as Error).message}`, {cause});
    }
}

/**
 * Identifier of a Carmentis public key, as given by the Carmentis
 * encoder: `sig:secp256k1:pk:...` / `sig:mldsa65:pk:...` for the native
 * keys, `did:jwk:...` for the JWK keys. A `did:jwk` is built when the
 * encoder does not support the scheme (native Ed25519).
 */
export async function carmentisIdentifier(publicKey: PublicSignatureKey): Promise<string> {
    try {
        return await CryptoEncoderFactory.defaultStringSignatureEncoder().encodePublicKey(publicKey);
    } catch {
        return encodeDidJwk(await carmentisPublicKeyToJwk(publicKey));
    }
}

/** Decodes a Carmentis identity (`sig:...`) to its public key. */
export async function decodeCarmentisIdentity(identifier: string): Promise<PublicSignatureKey> {
    try {
        return await CryptoEncoderFactory.defaultStringSignatureEncoder().decodePublicKey(identifier);
    } catch (cause) {
        throw new VcError(VcErrorCode.UNRESOLVABLE_KEY, `Invalid Carmentis identity: ${identifier}`, {cause});
    }
}

/** Whether a key of algorithm `keyAlgorithm` may verify a signature of algorithm `algorithm`. */
function isAlgorithmAccepted(keyAlgorithm: string, algorithm: string): boolean {
    // EdDSA and Ed25519 (RFC 9864) name the same algorithm for an Ed25519 key
    if (ED25519_ALGORITHMS.includes(keyAlgorithm)) return ED25519_ALGORITHMS.includes(algorithm);
    // the polymorphic EdDSA identifier (RFC 8037) also covers Ed448 keys
    if (keyAlgorithm === JoseAlgorithm.ED448) return algorithm === JoseAlgorithm.ED448 || algorithm === JoseAlgorithm.EDDSA;
    return keyAlgorithm === algorithm;
}

/**
 * Verifies signatures with a Carmentis public key.
 *
 * JWK keys (and KMS keys) verify with JOSE semantics, as do the native
 * secp256k1 keys (standard ES256K) and ML-DSA-65 keys. Native Ed25519
 * signatures are verified as standard EdDSA: the Carmentis Ed25519
 * scheme signs a SHA-256 digest of the message, which no JOSE verifier
 * would accept, so the SDK signs and verifies plain EdDSA instead.
 */
export class CarmentisSignatureVerifier implements SignatureVerifier {
    private readonly algorithm: string;
    private readonly isNativeEd25519: boolean;

    constructor(private readonly publicKey: PublicSignatureKey) {
        this.algorithm = carmentisAlgorithm(publicKey);
        this.isNativeEd25519 = publicKey.getSignatureSchemeId() === SignatureSchemeId.ED25519;
    }

    isSupportingAlgorithm(algorithm: string): boolean {
        return isAlgorithmAccepted(this.algorithm, algorithm);
    }

    getPublicJwk(): Promise<JWK> {
        return carmentisPublicKeyToJwk(this.publicKey);
    }

    async verify(algorithm: string, data: Uint8Array, signature: Uint8Array): Promise<boolean> {
        if (!this.isSupportingAlgorithm(algorithm)) return false;
        try {
            if (this.isNativeEd25519) {
                return ed25519.verify(signature, data, await this.publicKey.getPublicKeyAsBytes());
            }
            if (this.algorithm === JoseAlgorithm.ES256K && signature.length !== 64) return false;
            return await this.publicKey.verify(data, signature);
        } catch {
            return false;
        }
    }
}

/**
 * Signs with a Carmentis private key: a native key (secp256k1,
 * Ed25519, ML-DSA-65, PKMS), a `JwkPrivateSignatureKey` or a KMS key.
 * The private key material is only read for native Ed25519 keys.
 */
export class CarmentisSigner implements Signer {
    static async create(privateKey: PrivateSignatureKey): Promise<CarmentisSigner> {
        const publicKey = await privateKey.getPublicKey();
        return new CarmentisSigner(privateKey, publicKey, await carmentisIdentifier(publicKey));
    }

    private readonly algorithm: string;
    private readonly isNativeEd25519: boolean;

    private constructor(
        private readonly privateKey: PrivateSignatureKey,
        private readonly publicKey: PublicSignatureKey,
        private readonly identifier: string,
    ) {
        this.algorithm = carmentisAlgorithm(privateKey);
        this.isNativeEd25519 = privateKey.getSignatureSchemeId() === SignatureSchemeId.ED25519;
    }

    getAlgorithm(): string {
        return this.algorithm;
    }

    async getIdentifier(): Promise<string> {
        return this.identifier;
    }

    async getKeyId(): Promise<string | undefined> {
        return isDidJwk(this.identifier) ? didJwkKeyId(this.identifier) : undefined;
    }

    getPublicJwk(): Promise<JWK> {
        return carmentisPublicKeyToJwk(this.publicKey);
    }

    async getVerifier(): Promise<SignatureVerifier> {
        return new CarmentisSignatureVerifier(this.publicKey);
    }

    getPublicKey(): PublicSignatureKey {
        return this.publicKey;
    }

    async sign(data: Uint8Array): Promise<Uint8Array> {
        if (this.isNativeEd25519) {
            return ed25519.sign(data, this.privateKey.getPrivateKeyAsBytes());
        }
        return this.privateKey.sign(data);
    }
}
