import type {JWK} from "jose";
import {toArrayBuffer} from "../core/encoding";
import {VcError, VcErrorCode} from "../core/errors";
import {ED25519_ALGORITHMS, JoseAlgorithm} from "./algorithms";
import {CarmentisSignatureVerifier, jwkToCarmentisPublicKey} from "./CarmentisKeys";
import {didJwkKeyId, encodeDidJwk, toPublicJwk} from "./jwk";
import type {SignatureVerifier, Signer} from "./Signer";

interface WebCryptoAlgorithm {
    /** Parameters to import the key. */
    importParams: AlgorithmIdentifier | EcKeyImportParams | RsaHashedImportParams;
    /** Parameters to sign / verify. */
    signParams: AlgorithmIdentifier | EcdsaParams | RsaPssParams;
}

const EC_CURVES: Record<string, { algorithm: string; hash: string }> = {
    "P-256": {algorithm: JoseAlgorithm.ES256, hash: "SHA-256"},
    "P-384": {algorithm: JoseAlgorithm.ES384, hash: "SHA-384"},
    "P-521": {algorithm: JoseAlgorithm.ES512, hash: "SHA-512"},
};

const RSA_HASHES: Record<string, string> = {"256": "SHA-256", "384": "SHA-384", "512": "SHA-512"};

/** WebCrypto parameters of a JOSE algorithm. */
function webCryptoAlgorithm(algorithm: string): WebCryptoAlgorithm {
    if (ED25519_ALGORITHMS.includes(algorithm)) {
        return {importParams: {name: "Ed25519"}, signParams: {name: "Ed25519"}};
    }
    const ec = Object.entries(EC_CURVES).find(([, value]) => value.algorithm === algorithm);
    if (ec) {
        const [namedCurve, {hash}] = ec;
        return {importParams: {name: "ECDSA", namedCurve}, signParams: {name: "ECDSA", hash}};
    }
    const rsa = /^(RS|PS)(256|384|512)$/.exec(algorithm);
    if (rsa) {
        const hash = RSA_HASHES[rsa[2]];
        if (rsa[1] === "RS") {
            return {importParams: {name: "RSASSA-PKCS1-v1_5", hash}, signParams: {name: "RSASSA-PKCS1-v1_5"}};
        }
        return {importParams: {name: "RSA-PSS", hash}, signParams: {name: "RSA-PSS", saltLength: Number(rsa[2]) / 8}};
    }
    throw new VcError(VcErrorCode.UNSUPPORTED_ALGORITHM, `Unsupported algorithm for WebCrypto keys: ${algorithm}`);
}

/** JOSE algorithm matching a WebCrypto key. */
export function cryptoKeyAlgorithm(key: CryptoKey): string {
    const algorithm = key.algorithm as KeyAlgorithm & { namedCurve?: string; hash?: { name: string } };
    switch (algorithm.name) {
        case "Ed25519":
            return JoseAlgorithm.EDDSA;
        case "ECDSA": {
            const curve = algorithm.namedCurve ? EC_CURVES[algorithm.namedCurve] : undefined;
            if (curve) return curve.algorithm;
            break;
        }
        case "RSASSA-PKCS1-v1_5":
        case "RSA-PSS": {
            const size = algorithm.hash?.name.replace("SHA-", "");
            if (size && RSA_HASHES[size]) return `${algorithm.name === "RSA-PSS" ? "PS" : "RS"}${size}`;
            break;
        }
    }
    throw new VcError(VcErrorCode.UNSUPPORTED_KEY, `Unsupported WebCrypto key algorithm: ${algorithm.name}`);
}

/** JOSE algorithms a public JWK can verify. */
function jwkAlgorithms(jwk: JWK): string[] {
    if (jwk.kty === "OKP" && jwk.crv === "Ed25519") return [...ED25519_ALGORITHMS];
    if (jwk.kty === "EC" && jwk.crv && EC_CURVES[jwk.crv]) return [EC_CURVES[jwk.crv].algorithm];
    if (jwk.kty === "RSA") {
        if (jwk.alg) return [jwk.alg];
        return ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"];
    }
    throw new VcError(VcErrorCode.UNSUPPORTED_KEY, `Unsupported JWK: kty=${jwk.kty} crv=${jwk.crv ?? "-"}`);
}

/** Verifies signatures with a public WebCrypto key. */
export class CryptoKeySignatureVerifier implements SignatureVerifier {
    private readonly keys = new Map<string, Promise<CryptoKey>>();

    /**
     * @param jwk the public key
     * @param algorithms JOSE algorithms the key is allowed to verify
     * @param key the already imported key, when available
     */
    constructor(
        private readonly jwk: JWK,
        private readonly algorithms: string[],
        key?: CryptoKey,
    ) {
        if (key) {
            for (const algorithm of algorithms) this.keys.set(algorithm, Promise.resolve(key));
        }
    }

    static fromJwk(jwk: JWK): CryptoKeySignatureVerifier {
        const publicJwk = toPublicJwk(jwk);
        return new CryptoKeySignatureVerifier(publicJwk, jwkAlgorithms(publicJwk));
    }

    static async fromCryptoKey(publicKey: CryptoKey): Promise<CryptoKeySignatureVerifier> {
        const jwk = toPublicJwk(await crypto.subtle.exportKey("jwk", publicKey) as JWK);
        return new CryptoKeySignatureVerifier(jwk, [cryptoKeyAlgorithm(publicKey)], publicKey);
    }

    isSupportingAlgorithm(algorithm: string): boolean {
        return this.algorithms.includes(algorithm);
    }

    async getPublicJwk(): Promise<JWK> {
        return this.jwk;
    }

    async verify(algorithm: string, data: Uint8Array, signature: Uint8Array): Promise<boolean> {
        if (!this.isSupportingAlgorithm(algorithm)) return false;
        try {
            const {signParams} = webCryptoAlgorithm(algorithm);
            const key = await this.importKey(algorithm);
            return await crypto.subtle.verify(signParams, key, toArrayBuffer(signature), toArrayBuffer(data));
        } catch {
            return false;
        }
    }

    private importKey(algorithm: string): Promise<CryptoKey> {
        let key = this.keys.get(algorithm);
        if (!key) {
            const {importParams} = webCryptoAlgorithm(algorithm);
            const {alg: _alg, ...jwk} = this.jwk;
            key = crypto.subtle.importKey("jwk", jwk as JsonWebKey, importParams, true, ["verify"]);
            this.keys.set(algorithm, key);
        }
        return key;
    }
}

/**
 * Builds the verifier of a public JWK with the Carmentis
 * `JwkPublicSignatureKey`, which supports every JOSE signature key (EC
 * including secp256k1, OKP, RSA, AKP / ML-DSA). An RSA JWK without `alg`
 * does not tell which RSA algorithm it is for: it is verified with
 * WebCrypto, for the RS* and PS* algorithms.
 */
export async function createJwkVerifier(jwk: JWK): Promise<SignatureVerifier> {
    if (jwk.kty === "RSA" && !jwk.alg) return CryptoKeySignatureVerifier.fromJwk(jwk);
    return new CarmentisSignatureVerifier(await jwkToCarmentisPublicKey(jwk));
}

/**
 * Signs with a WebCrypto key pair. The private key may be
 * non-extractable: only the public key is exported.
 */
export class CryptoKeySigner implements Signer {
    static async create(keyPair: CryptoKeyPair): Promise<CryptoKeySigner> {
        if (keyPair.privateKey.type !== "private" || keyPair.publicKey.type !== "public") {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "Expected a WebCrypto key pair (private and public keys)");
        }
        const algorithm = cryptoKeyAlgorithm(keyPair.privateKey);
        const verifier = await CryptoKeySignatureVerifier.fromCryptoKey(keyPair.publicKey);
        const jwk = await verifier.getPublicJwk();
        return new CryptoKeySigner(keyPair.privateKey, algorithm, jwk, verifier);
    }

    private readonly identifier: string;

    private constructor(
        private readonly privateKey: CryptoKey,
        private readonly algorithm: string,
        private readonly publicJwk: JWK,
        private readonly verifier: SignatureVerifier,
    ) {
        this.identifier = encodeDidJwk(publicJwk);
    }

    getAlgorithm(): string {
        return this.algorithm;
    }

    async getIdentifier(): Promise<string> {
        return this.identifier;
    }

    async getKeyId(): Promise<string | undefined> {
        return didJwkKeyId(this.identifier);
    }

    async getPublicJwk(): Promise<JWK> {
        return this.publicJwk;
    }

    async getVerifier(): Promise<SignatureVerifier> {
        return this.verifier;
    }

    async sign(data: Uint8Array): Promise<Uint8Array> {
        const {signParams} = webCryptoAlgorithm(this.algorithm);
        const signature = await crypto.subtle.sign(signParams, this.privateKey, toArrayBuffer(data));
        return new Uint8Array(signature);
    }
}

/**
 * Imports a private JWK as a WebCrypto key pair, e.g. to build a
 * `CryptoKeySigner` from a key stored as JSON. The private key is
 * imported as non-extractable.
 */
export async function importJwkKeyPair(privateJwk: JWK, algorithm?: string): Promise<CryptoKeyPair> {
    if (!privateJwk.d) {
        throw new VcError(VcErrorCode.INVALID_ARGUMENT, "Expected a private JWK");
    }
    const alg = algorithm ?? privateJwk.alg ?? jwkAlgorithms(toPublicJwk(privateJwk))[0];
    const {importParams} = webCryptoAlgorithm(alg);
    const {alg: _alg, key_ops: _ops, ext: _ext, ...jwk} = privateJwk;
    const privateKey = await crypto.subtle.importKey("jwk", jwk as JsonWebKey, importParams, false, ["sign"]);
    const publicKey = await crypto.subtle.importKey(
        "jwk", toPublicJwk({...jwk, alg: undefined}) as JsonWebKey, importParams, true, ["verify"],
    );
    return {privateKey, publicKey};
}
