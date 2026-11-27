import {
    CryptoEncoderFactory,
    CryptoSchemeFactory,
    type PrivateSignatureKey,
    type PublicSignatureKey,
    SignatureSchemeId,
} from "@cmts-dev/carmentis-sdk-core";
import {ed25519} from "@noble/curves/ed25519.js";
import {secp256k1} from "@noble/curves/secp256k1.js";
import type {JWK} from "jose";
import {base64UrlDecode, base64UrlEncode} from "../core/encoding";
import {VcError, VcErrorCode} from "../core/errors";
import {ED25519_ALGORITHMS, JoseAlgorithm} from "./algorithms";
import {didJwkKeyId, encodeDidJwk, isDidJwk} from "./jwk";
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

/** JOSE algorithm used for the signatures of a Carmentis signature scheme. */
export function carmentisAlgorithm(schemeId: SignatureSchemeId): string {
    switch (schemeId) {
        case SignatureSchemeId.SECP256K1:
        case SignatureSchemeId.PKMS_SECP256K1:
            return JoseAlgorithm.ES256K;
        case SignatureSchemeId.ED25519:
            return JoseAlgorithm.EDDSA;
        case SignatureSchemeId.ML_DSA_65:
            return JoseAlgorithm.ML_DSA_65;
        default:
            throw new VcError(VcErrorCode.UNSUPPORTED_KEY, `Unsupported Carmentis signature scheme: ${schemeId}`);
    }
}

/** Public JWK of a Carmentis public key. */
export async function carmentisPublicKeyToJwk(publicKey: PublicSignatureKey): Promise<JWK> {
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
 * Carmentis public key of a JWK, for the key types verified with the
 * Carmentis implementation (secp256k1 and ML-DSA-65). `undefined` for
 * the other key types.
 */
export async function jwkToCarmentisPublicKey(jwk: JWK): Promise<PublicSignatureKey | undefined> {
    if (jwk.kty === "EC" && jwk.crv === "secp256k1" && jwk.x && jwk.y) {
        const x = base64UrlDecode(jwk.x);
        const y = base64UrlDecode(jwk.y);
        if (x.length !== 32 || y.length !== 32) {
            throw new VcError(VcErrorCode.UNSUPPORTED_KEY, "Invalid secp256k1 JWK coordinates");
        }
        const compressed = new Uint8Array(33);
        compressed[0] = (y[31] & 1) === 0 ? 0x02 : 0x03;
        compressed.set(x, 1);
        // rejects points that are not on the curve
        secp256k1.Point.fromBytes(compressed);
        return CryptoSchemeFactory.createPublicSignatureKey(SignatureSchemeId.SECP256K1, compressed);
    }
    const akp = jwk as JWK & { pub?: string };
    if (akp.kty === "AKP" && akp.alg === JoseAlgorithm.ML_DSA_65 && akp.pub) {
        return CryptoSchemeFactory.createPublicSignatureKey(SignatureSchemeId.ML_DSA_65, base64UrlDecode(akp.pub));
    }
    return undefined;
}

/**
 * Identifier of a Carmentis public key: the Carmentis identity
 * (`sig:secp256k1:pk:...`) when the Carmentis encoder supports the
 * scheme, a `did:jwk` otherwise.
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

/**
 * Verifies signatures with a Carmentis public key.
 *
 * secp256k1 and ML-DSA-65 signatures are verified by Carmentis itself
 * (its secp256k1 signatures are standard ES256K signatures). Ed25519
 * signatures are verified as standard EdDSA: the Carmentis Ed25519
 * scheme signs a SHA-256 digest of the message, which no JOSE verifier
 * would accept, so the SDK signs and verifies plain EdDSA instead.
 */
export class CarmentisSignatureVerifier implements SignatureVerifier {
    private readonly algorithm: string;

    constructor(private readonly publicKey: PublicSignatureKey) {
        this.algorithm = carmentisAlgorithm(publicKey.getSignatureSchemeId());
    }

    isSupportingAlgorithm(algorithm: string): boolean {
        return this.algorithm === JoseAlgorithm.EDDSA
            ? ED25519_ALGORITHMS.includes(algorithm)
            : this.algorithm === algorithm;
    }

    getPublicJwk(): Promise<JWK> {
        return carmentisPublicKeyToJwk(this.publicKey);
    }

    async verify(algorithm: string, data: Uint8Array, signature: Uint8Array): Promise<boolean> {
        if (!this.isSupportingAlgorithm(algorithm)) return false;
        try {
            if (this.algorithm === JoseAlgorithm.EDDSA) {
                return ed25519.verify(signature, data, await this.publicKey.getPublicKeyAsBytes());
            }
            if (this.algorithm === JoseAlgorithm.ES256K && signature.length !== 64) return false;
            return await this.publicKey.verify(data, signature);
        } catch {
            return false;
        }
    }
}

/** Signs with a Carmentis private key (`PrivateSignatureKey`). */
export class CarmentisSigner implements Signer {
    static async create(privateKey: PrivateSignatureKey): Promise<CarmentisSigner> {
        const publicKey = await privateKey.getPublicKey();
        return new CarmentisSigner(privateKey, publicKey, await carmentisIdentifier(publicKey));
    }

    private readonly algorithm: string;

    private constructor(
        private readonly privateKey: PrivateSignatureKey,
        private readonly publicKey: PublicSignatureKey,
        private readonly identifier: string,
    ) {
        this.algorithm = carmentisAlgorithm(privateKey.getSignatureSchemeId());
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
        if (this.algorithm === JoseAlgorithm.EDDSA) {
            return ed25519.sign(data, this.privateKey.getPrivateKeyAsBytes());
        }
        return this.privateKey.sign(data);
    }
}
