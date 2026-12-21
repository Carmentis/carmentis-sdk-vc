import {SLH_DSA_PARAMETERS} from "@cmts-dev/carmentis-sdk-core";
import {
    ECParameters,
    id_ecPublicKey,
    id_secp256r1,
    id_secp384r1,
    id_secp521r1,
} from "@peculiar/asn1-ecc";
import {id_rsaEncryption, id_RSASSA_PSS, RSAPublicKey} from "@peculiar/asn1-rsa";
import {AsnConvert} from "@peculiar/asn1-schema";
import {AlgorithmIdentifier, SubjectPublicKeyInfo} from "@peculiar/asn1-x509";
import {p256, p384, p521} from "@noble/curves/nist.js";
import {secp256k1} from "@noble/curves/secp256k1.js";
import type {JWK} from "jose";
import {base64UrlDecode, base64UrlEncode} from "../core/encoding";
import {VcError, VcErrorCode} from "../core/errors";
import {toPublicJwk} from "../crypto/jwk";

/** OID of the secp256k1 curve (SEC 2). */
export const id_secp256k1 = "1.3.132.0.10";
/** OIDs of EdDSA (RFC 8410), used both for the keys and the signatures. */
export const id_Ed25519 = "1.3.101.112";
export const id_Ed448 = "1.3.101.113";

/**
 * OIDs of the post-quantum algorithms (NIST CSOR, RFC 9881 for ML-DSA,
 * RFC 9909 for SLH-DSA), used both for the keys and the signatures.
 */
export const POST_QUANTUM_OIDS: Record<string, string> = {
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
    "SLH-DSA-SHA2-128s": "2.16.840.1.101.3.4.3.20",
    "SLH-DSA-SHA2-128f": "2.16.840.1.101.3.4.3.21",
    "SLH-DSA-SHA2-192s": "2.16.840.1.101.3.4.3.22",
    "SLH-DSA-SHA2-192f": "2.16.840.1.101.3.4.3.23",
    "SLH-DSA-SHA2-256s": "2.16.840.1.101.3.4.3.24",
    "SLH-DSA-SHA2-256f": "2.16.840.1.101.3.4.3.25",
    "SLH-DSA-SHAKE-128s": "2.16.840.1.101.3.4.3.26",
    "SLH-DSA-SHAKE-128f": "2.16.840.1.101.3.4.3.27",
    "SLH-DSA-SHAKE-192s": "2.16.840.1.101.3.4.3.28",
    "SLH-DSA-SHAKE-192f": "2.16.840.1.101.3.4.3.29",
    "SLH-DSA-SHAKE-256s": "2.16.840.1.101.3.4.3.30",
    "SLH-DSA-SHAKE-256f": "2.16.840.1.101.3.4.3.31",
};

interface EcCurve {
    crv: string;
    oid: string;
    /** Size in bytes of a coordinate. */
    size: number;
    decompress(bytes: Uint8Array): Uint8Array;
}

const EC_CURVES: EcCurve[] = [
    {crv: "P-256", oid: id_secp256r1, size: 32, decompress: (b) => p256.Point.fromBytes(b).toBytes(false)},
    {crv: "P-384", oid: id_secp384r1, size: 48, decompress: (b) => p384.Point.fromBytes(b).toBytes(false)},
    {crv: "P-521", oid: id_secp521r1, size: 66, decompress: (b) => p521.Point.fromBytes(b).toBytes(false)},
    {crv: "secp256k1", oid: id_secp256k1, size: 32, decompress: (b) => secp256k1.Point.fromBytes(b).toBytes(false)},
];

export function ecCurveByName(crv: string | undefined): EcCurve | undefined {
    return EC_CURVES.find((curve) => curve.crv === crv);
}

function unsupported(message: string): VcError {
    return new VcError(VcErrorCode.UNSUPPORTED_KEY, message);
}

/** Big-endian unsigned integer bytes, without leading zeros. */
export function stripLeadingZeros(bytes: Uint8Array): Uint8Array {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    return bytes.slice(start);
}

/** Big-endian unsigned integer bytes, as a DER INTEGER content (positive). */
export function toDerInteger(bytes: Uint8Array): ArrayBuffer {
    const stripped = stripLeadingZeros(bytes);
    if (stripped[0] & 0x80) {
        const padded = new Uint8Array(stripped.length + 1);
        padded.set(stripped, 1);
        return padded.buffer;
    }
    return stripped.slice().buffer;
}

/** Left pads big-endian bytes to `size` bytes. */
export function leftPad(bytes: Uint8Array, size: number): Uint8Array {
    const stripped = stripLeadingZeros(bytes);
    if (stripped.length > size) throw new VcError(VcErrorCode.MALFORMED, "Integer too large");
    const result = new Uint8Array(size);
    result.set(stripped, size - stripped.length);
    return result;
}

/** Name of the post-quantum algorithm of an OID, if any. */
export function postQuantumAlgorithmOf(oid: string): string | undefined {
    return Object.entries(POST_QUANTUM_OIDS).find(([, value]) => value === oid)?.[0];
}

/**
 * Encodes a public JWK as an X.509 SubjectPublicKeyInfo: EC keys
 * (P-256, P-384, P-521, secp256k1), OKP keys (Ed25519, Ed448), RSA keys
 * and AKP keys (ML-DSA, SLH-DSA).
 */
export function jwkToSubjectPublicKeyInfo(jwk: JWK): SubjectPublicKeyInfo {
    const key = toPublicJwk(jwk) as JWK & { pub?: string };
    switch (key.kty) {
        case "EC": {
            const curve = ecCurveByName(key.crv);
            if (!curve) throw unsupported(`Unsupported EC curve for X.509: ${key.crv}`);
            const x = leftPad(base64UrlDecode(key.x!), curve.size);
            const y = leftPad(base64UrlDecode(key.y!), curve.size);
            const point = new Uint8Array(1 + 2 * curve.size);
            point[0] = 0x04;
            point.set(x, 1);
            point.set(y, 1 + curve.size);
            return new SubjectPublicKeyInfo({
                algorithm: new AlgorithmIdentifier({
                    algorithm: id_ecPublicKey,
                    parameters: AsnConvert.serialize(new ECParameters({namedCurve: curve.oid})),
                }),
                subjectPublicKey: point.buffer,
            });
        }
        case "OKP": {
            const oid = key.crv === "Ed25519" ? id_Ed25519 : key.crv === "Ed448" ? id_Ed448 : undefined;
            if (!oid) throw unsupported(`Unsupported OKP curve for X.509: ${key.crv}`);
            return new SubjectPublicKeyInfo({
                algorithm: new AlgorithmIdentifier({algorithm: oid}),
                subjectPublicKey: base64UrlDecode(key.x!).slice().buffer,
            });
        }
        case "RSA": {
            const rsa = new RSAPublicKey({
                modulus: toDerInteger(base64UrlDecode(key.n!)),
                publicExponent: toDerInteger(base64UrlDecode(key.e!)),
            });
            return new SubjectPublicKeyInfo({
                algorithm: new AlgorithmIdentifier({algorithm: id_rsaEncryption, parameters: null}),
                subjectPublicKey: AsnConvert.serialize(rsa),
            });
        }
        case "AKP": {
            const oid = key.alg ? POST_QUANTUM_OIDS[key.alg] : undefined;
            if (!oid) throw unsupported(`Unsupported AKP algorithm for X.509: ${key.alg}`);
            return new SubjectPublicKeyInfo({
                algorithm: new AlgorithmIdentifier({algorithm: oid}),
                subjectPublicKey: base64UrlDecode(key.pub!).slice().buffer,
            });
        }
        default:
            throw unsupported(`Unsupported JWK key type for X.509: ${key.kty}`);
    }
}

/** Decodes an X.509 SubjectPublicKeyInfo as a public JWK. */
export function subjectPublicKeyInfoToJwk(spki: SubjectPublicKeyInfo): JWK {
    const oid = spki.algorithm.algorithm;
    const bytes = new Uint8Array(spki.subjectPublicKey);
    if (oid === id_ecPublicKey) {
        const parameters = spki.algorithm.parameters;
        if (!parameters) throw unsupported("EC key without curve parameters");
        const namedCurve = AsnConvert.parse(parameters, ECParameters).namedCurve;
        const curve = EC_CURVES.find((c) => c.oid === namedCurve);
        if (!curve) throw unsupported(`Unsupported EC curve: ${namedCurve ?? "explicit parameters"}`);
        let point: Uint8Array;
        try {
            point = bytes[0] === 0x04 ? bytes : curve.decompress(bytes);
        } catch (cause) {
            throw new VcError(VcErrorCode.MALFORMED, "Invalid EC public key", {cause});
        }
        if (point.length !== 1 + 2 * curve.size) throw new VcError(VcErrorCode.MALFORMED, "Invalid EC public key");
        return {
            kty: "EC",
            crv: curve.crv,
            x: base64UrlEncode(point.slice(1, 1 + curve.size)),
            y: base64UrlEncode(point.slice(1 + curve.size)),
        };
    }
    if (oid === id_Ed25519) return {kty: "OKP", crv: "Ed25519", x: base64UrlEncode(bytes)};
    if (oid === id_Ed448) return {kty: "OKP", crv: "Ed448", x: base64UrlEncode(bytes)};
    if (oid === id_rsaEncryption || oid === id_RSASSA_PSS) {
        const rsa = AsnConvert.parse(bytes, RSAPublicKey);
        return {
            kty: "RSA",
            n: base64UrlEncode(stripLeadingZeros(new Uint8Array(rsa.modulus))),
            e: base64UrlEncode(stripLeadingZeros(new Uint8Array(rsa.publicExponent))),
        };
    }
    const alg = postQuantumAlgorithmOf(oid);
    if (alg && (alg.startsWith("ML-DSA") || alg in SLH_DSA_PARAMETERS)) {
        return {kty: "AKP", alg, pub: base64UrlEncode(bytes)} as JWK;
    }
    throw unsupported(`Unsupported public key algorithm: ${oid}`);
}
