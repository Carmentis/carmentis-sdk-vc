import {
    ECDSASigValue,
    id_ecdsaWithSHA256,
    id_ecdsaWithSHA384,
    id_ecdsaWithSHA512,
} from "@peculiar/asn1-ecc";
import {
    id_mgf1,
    id_RSASSA_PSS,
    id_sha256WithRSAEncryption,
    id_sha384WithRSAEncryption,
    id_sha512WithRSAEncryption,
    RsaSaPssParams,
    sha256,
    sha384,
    sha512,
} from "@peculiar/asn1-rsa";
import {AsnConvert} from "@peculiar/asn1-schema";
import {AlgorithmIdentifier} from "@peculiar/asn1-x509";
import type {JWK} from "jose";
import {VcError, VcErrorCode} from "../core/errors";
import {ED25519_ALGORITHMS, JoseAlgorithm} from "../crypto/algorithms";
import {ecCurveByName, id_Ed25519, id_Ed448, leftPad, POST_QUANTUM_OIDS, postQuantumAlgorithmOf, toDerInteger} from "./spki";

const RSA_HASHES = {"256": sha256, "384": sha384, "512": sha512} as const;
const RSA_PKCS1_OIDS: Record<string, string> = {
    RS256: id_sha256WithRSAEncryption,
    RS384: id_sha384WithRSAEncryption,
    RS512: id_sha512WithRSAEncryption,
};
const ECDSA_OIDS: Record<string, string> = {
    ES256: id_ecdsaWithSHA256,
    ES256K: id_ecdsaWithSHA256,
    ES384: id_ecdsaWithSHA384,
    ES512: id_ecdsaWithSHA512,
};

function unsupported(message: string): VcError {
    return new VcError(VcErrorCode.UNSUPPORTED_ALGORITHM, message);
}

/**
 * X.509 signature AlgorithmIdentifier of a JOSE algorithm, for a key
 * described by `jwk` (needed to tell Ed25519 from Ed448 behind `EdDSA`).
 */
export function x509SignatureAlgorithm(alg: string, jwk: JWK): AlgorithmIdentifier {
    if (ECDSA_OIDS[alg]) return new AlgorithmIdentifier({algorithm: ECDSA_OIDS[alg]});
    if (ED25519_ALGORITHMS.includes(alg) || alg === JoseAlgorithm.ED448) {
        if (jwk.crv === "Ed25519") return new AlgorithmIdentifier({algorithm: id_Ed25519});
        if (jwk.crv === "Ed448") return new AlgorithmIdentifier({algorithm: id_Ed448});
        throw unsupported(`Unsupported curve for ${alg}: ${jwk.crv}`);
    }
    if (RSA_PKCS1_OIDS[alg]) return new AlgorithmIdentifier({algorithm: RSA_PKCS1_OIDS[alg], parameters: null});
    const pss = /^PS(256|384|512)$/.exec(alg);
    if (pss) {
        const hash = RSA_HASHES[pss[1] as keyof typeof RSA_HASHES];
        const params = new RsaSaPssParams({
            hashAlgorithm: hash,
            maskGenAlgorithm: new AlgorithmIdentifier({algorithm: id_mgf1, parameters: AsnConvert.serialize(hash)}),
            saltLength: Number(pss[1]) / 8,
        });
        return new AlgorithmIdentifier({algorithm: id_RSASSA_PSS, parameters: AsnConvert.serialize(params)});
    }
    if (POST_QUANTUM_OIDS[alg]) return new AlgorithmIdentifier({algorithm: POST_QUANTUM_OIDS[alg]});
    throw unsupported(`No X.509 signature algorithm for ${alg}`);
}

/**
 * JOSE algorithm of an X.509 signature AlgorithmIdentifier, given the
 * key of the signer (ECDSA with SHA-256 is ES256 or ES256K depending on
 * the curve).
 */
export function joseAlgorithmOfX509Signature(algorithm: AlgorithmIdentifier, signerJwk: JWK): string {
    const oid = algorithm.algorithm;
    if (oid === id_ecdsaWithSHA256) return signerJwk.crv === "secp256k1" ? JoseAlgorithm.ES256K : JoseAlgorithm.ES256;
    if (oid === id_ecdsaWithSHA384) return JoseAlgorithm.ES384;
    if (oid === id_ecdsaWithSHA512) return JoseAlgorithm.ES512;
    if (oid === id_Ed25519) return JoseAlgorithm.ED25519;
    if (oid === id_Ed448) return JoseAlgorithm.ED448;
    const pkcs1 = Object.entries(RSA_PKCS1_OIDS).find(([, value]) => value === oid);
    if (pkcs1) return pkcs1[0];
    if (oid === id_RSASSA_PSS && algorithm.parameters) {
        const params = AsnConvert.parse(algorithm.parameters, RsaSaPssParams);
        const hash = Object.entries(RSA_HASHES).find(([, id]) => id.algorithm === params.hashAlgorithm.algorithm);
        if (hash && params.saltLength === Number(hash[0]) / 8) return `PS${hash[0]}`;
        throw unsupported("RSASSA-PSS parameters without a JOSE equivalent");
    }
    const postQuantum = postQuantumAlgorithmOf(oid);
    if (postQuantum) return postQuantum;
    throw unsupported(`Unsupported X.509 signature algorithm: ${oid}`);
}

/** Converts a JOSE signature to its X.509 encoding (DER for ECDSA, as-is otherwise). */
export function joseSignatureToX509(alg: string, signature: Uint8Array): Uint8Array {
    if (!ECDSA_OIDS[alg]) return signature;
    const half = signature.length / 2;
    const value = new ECDSASigValue({
        r: toDerInteger(signature.slice(0, half)),
        s: toDerInteger(signature.slice(half)),
    });
    return new Uint8Array(AsnConvert.serialize(value));
}

/** Converts an X.509 signature to its JOSE encoding (`r || s` for ECDSA). */
export function x509SignatureToJose(alg: string, signature: Uint8Array, signerJwk: JWK): Uint8Array {
    if (!ECDSA_OIDS[alg]) return signature;
    const curve = ecCurveByName(signerJwk.crv);
    if (!curve) throw unsupported(`Unsupported EC curve: ${signerJwk.crv}`);
    const value = AsnConvert.parse(signature, ECDSASigValue);
    const result = new Uint8Array(2 * curve.size);
    result.set(leftPad(new Uint8Array(value.r), curve.size));
    result.set(leftPad(new Uint8Array(value.s), curve.size), curve.size);
    return result;
}
