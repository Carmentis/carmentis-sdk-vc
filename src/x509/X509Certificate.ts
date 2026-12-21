import {AsnConvert, OctetString} from "@peculiar/asn1-schema";
import {
    AttributeTypeAndValue,
    AttributeValue,
    BasicConstraints,
    Certificate,
    Extension,
    Extensions,
    GeneralName,
    id_ce_basicConstraints,
    id_ce_keyUsage,
    id_ce_subjectAltName,
    id_ce_subjectKeyIdentifier,
    KeyUsage,
    KeyUsageFlags,
    Name,
    RelativeDistinguishedName,
    SubjectAlternativeName,
    SubjectKeyIdentifier,
    TBSCertificate,
    Validity,
    Version,
} from "@peculiar/asn1-x509";
import type {JWK} from "jose";
import {base64Decode, base64Encode, bytesToHex} from "../core/encoding";
import {VcError, VcErrorCode} from "../core/errors";
import {isSameKey} from "../crypto/jwk";
import type {Signer} from "../crypto/Signer";
import {createJwkVerifier} from "../crypto/WebCryptoKeys";
import {jwkToSubjectPublicKeyInfo, subjectPublicKeyInfoToJwk} from "./spki";
import {
    joseAlgorithmOfX509Signature,
    joseSignatureToX509,
    x509SignatureAlgorithm,
    x509SignatureToJose,
} from "./signatureAlgorithms";

/** Distinguished name attributes supported when building a certificate. */
export interface X509Subject {
    commonName: string;
    organization?: string;
    organizationalUnit?: string;
    locality?: string;
    /** Two-letter ISO 3166 country code. */
    country?: string;
}

/** Subject alternative names. */
export interface X509SubjectAltNames {
    dns?: string[];
    uri?: string[];
}

export interface SelfSignedCertificateOptions {
    /** Signer of the key to certify: the certificate is signed with it. */
    signer: Signer;
    subject: X509Subject;
    /**
     * Names the key is bound to. For an SD-JWT VC issuer identified by an
     * HTTPS URL, the host of the URL (`dns`) or the URL itself (`uri`).
     */
    subjectAltNames?: X509SubjectAltNames;
    /** Defaults to now. */
    notBefore?: Date;
    /** Defaults to one year after `notBefore`. */
    notAfter?: Date;
}

const ATTRIBUTES: { key: keyof X509Subject; oid: string; short: string }[] = [
    {key: "country", oid: "2.5.4.6", short: "C"},
    {key: "organization", oid: "2.5.4.10", short: "O"},
    {key: "organizationalUnit", oid: "2.5.4.11", short: "OU"},
    {key: "locality", oid: "2.5.4.7", short: "L"},
    {key: "commonName", oid: "2.5.4.3", short: "CN"},
];

const PEM_CERTIFICATE = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----/g;

function malformed(message: string, cause?: unknown): VcError {
    return new VcError(VcErrorCode.MALFORMED, message, cause === undefined ? undefined : {cause});
}

function buildName(subject: X509Subject): Name {
    if (!subject.commonName) throw new VcError(VcErrorCode.INVALID_ARGUMENT, "The common name is required");
    if (subject.country !== undefined && !/^[A-Z]{2}$/.test(subject.country)) {
        throw new VcError(VcErrorCode.INVALID_ARGUMENT, "The country must be a two-letter code");
    }
    const rdns = ATTRIBUTES
        .filter(({key}) => subject[key])
        .map(({key, oid}) => new RelativeDistinguishedName([new AttributeTypeAndValue({
            type: oid,
            value: new AttributeValue(key === "country" ? {printableString: subject[key]} : {utf8String: subject[key]}),
        })]));
    return new Name(rdns);
}

function nameToString(name: Name): string {
    return name.map((rdn) => rdn.map((attribute) => {
        const short = ATTRIBUTES.find((a) => a.oid === attribute.type)?.short ?? attribute.type;
        return `${short}=${attribute.value.toString()}`;
    }).join("+")).join(", ");
}

function extension(id: string, critical: boolean, value: unknown): Extension {
    return new Extension({extnID: id, critical, extnValue: new OctetString(AsnConvert.serialize(value))});
}

function randomSerialNumber(): ArrayBuffer {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    return bytes.buffer;
}

async function digest(algorithm: "SHA-1" | "SHA-256", data: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.digest(algorithm, data as BufferSource));
}

/** Splits a PEM bundle into its certificates, as `x5c` entries (base64 DER), in order. */
export function pemChainToX5c(pem: string): string[] {
    const chain = [...pem.matchAll(PEM_CERTIFICATE)].map((match) => match[1].replace(/\s+/g, ""));
    if (chain.length === 0) throw malformed("No PEM certificate found");
    return chain;
}

/** Encodes `x5c` entries (base64 DER) as a PEM bundle. */
export function x5cToPem(chain: readonly string[]): string {
    return chain.map((der) => {
        const lines = der.match(/.{1,64}/g) ?? [];
        return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
    }).join("");
}

/**
 * A parsed X.509 certificate. Unlike WebCrypto based parsers, it reads
 * every key the SDK supports: EC (including secp256k1), EdDSA, RSA,
 * ML-DSA and SLH-DSA.
 */
export class X509Certificate {
    private constructor(
        private readonly der: Uint8Array,
        private readonly certificate: Certificate,
    ) {
    }

    /** Parses a DER certificate, a base64 `x5c` entry or a PEM certificate (the first one of a bundle). */
    static parse(input: Uint8Array | string): X509Certificate {
        let der: Uint8Array;
        if (typeof input === "string") {
            der = base64Decode(input.includes("-----BEGIN") ? pemChainToX5c(input)[0] : input);
        } else {
            der = Uint8Array.from(input);
        }
        try {
            return new X509Certificate(der, AsnConvert.parse(der, Certificate));
        } catch (cause) {
            throw malformed(`Invalid X.509 certificate: ${(cause as Error).message}`, cause);
        }
    }

    /** Parses a PEM bundle, the leaf first. */
    static parseChain(pem: string): X509Certificate[] {
        return pemChainToX5c(pem).map((der) => X509Certificate.parse(der));
    }

    /**
     * Builds a self-signed certificate for the key of `signer`, signed
     * with it: works with every key the SDK signs with (Carmentis, KMS,
     * JWK, WebCrypto keys), post-quantum keys included. The certificate is
     * an end-entity one (`cA` false), for digital signatures.
     */
    static async createSelfSigned(options: SelfSignedCertificateOptions): Promise<X509Certificate> {
        const {signer} = options;
        const publicJwk = await signer.getPublicJwk();
        const alg = signer.getAlgorithm();
        const signatureAlgorithm = x509SignatureAlgorithm(alg, publicJwk);
        const subjectPublicKeyInfo = jwkToSubjectPublicKeyInfo(publicJwk);
        const notBefore = options.notBefore ?? new Date();
        const notAfter = options.notAfter ?? new Date(notBefore.getTime() + 365 * 24 * 3600 * 1000);
        if (notAfter.getTime() <= notBefore.getTime()) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "notAfter must be after notBefore");
        }
        const name = buildName(options.subject);
        const keyIdentifier = await digest("SHA-1", new Uint8Array(subjectPublicKeyInfo.subjectPublicKey));

        const extensions = [
            extension(id_ce_basicConstraints, true, new BasicConstraints({cA: false})),
            extension(id_ce_keyUsage, true, new KeyUsage(KeyUsageFlags.digitalSignature)),
            extension(id_ce_subjectKeyIdentifier, false, new SubjectKeyIdentifier(keyIdentifier)),
        ];
        const altNames = [
            ...(options.subjectAltNames?.dns ?? []).map((dNSName) => new GeneralName({dNSName})),
            ...(options.subjectAltNames?.uri ?? []).map((uniformResourceIdentifier) => new GeneralName({uniformResourceIdentifier})),
        ];
        if (altNames.length > 0) {
            extensions.push(extension(id_ce_subjectAltName, false, new SubjectAlternativeName(altNames)));
        }

        const tbsCertificate = new TBSCertificate({
            version: Version.v3,
            serialNumber: randomSerialNumber(),
            signature: signatureAlgorithm,
            issuer: name,
            validity: new Validity({notBefore, notAfter}),
            subject: name,
            subjectPublicKeyInfo,
            extensions: new Extensions(extensions),
        });
        const tbs = new Uint8Array(AsnConvert.serialize(tbsCertificate));
        const signature = joseSignatureToX509(alg, await signer.sign(tbs));
        const certificate = new Certificate({
            tbsCertificate,
            signatureAlgorithm,
            signatureValue: signature.slice().buffer,
        });
        return X509Certificate.parse(new Uint8Array(AsnConvert.serialize(certificate)));
    }

    toDer(): Uint8Array {
        return Uint8Array.from(this.der);
    }

    /** The certificate as an `x5c` entry (base64 DER). */
    toX5c(): string {
        return base64Encode(this.der);
    }

    toPem(): string {
        return x5cToPem([this.toX5c()]);
    }

    getSubject(): string {
        return nameToString(this.certificate.tbsCertificate.subject);
    }

    getIssuer(): string {
        return nameToString(this.certificate.tbsCertificate.issuer);
    }

    getSerialNumber(): string {
        return bytesToHex(new Uint8Array(this.certificate.tbsCertificate.serialNumber));
    }

    getNotBefore(): Date {
        return this.certificate.tbsCertificate.validity.notBefore.getTime();
    }

    getNotAfter(): Date {
        return this.certificate.tbsCertificate.validity.notAfter.getTime();
    }

    isValidAt(date: Date = new Date()): boolean {
        const time = date.getTime();
        return this.getNotBefore().getTime() <= time && time <= this.getNotAfter().getTime();
    }

    /** Subject alternative names: DNS names and URIs. */
    getSubjectAltNames(): Required<X509SubjectAltNames> {
        const result: Required<X509SubjectAltNames> = {dns: [], uri: []};
        const san = this.certificate.tbsCertificate.extensions?.find((e) => e.extnID === id_ce_subjectAltName);
        if (!san) return result;
        for (const name of AsnConvert.parse(san.extnValue.buffer, SubjectAlternativeName)) {
            if (name.dNSName) result.dns.push(name.dNSName);
            if (name.uniformResourceIdentifier) result.uri.push(name.uniformResourceIdentifier);
        }
        return result;
    }

    /** Public key of the certificate. */
    getPublicJwk(): JWK {
        return subjectPublicKeyInfoToJwk(this.certificate.tbsCertificate.subjectPublicKeyInfo);
    }

    /** JOSE algorithm of the signature of the certificate, given the key of its issuer. */
    getSignatureAlgorithm(issuerJwk: JWK): string {
        return joseAlgorithmOfX509Signature(this.certificate.signatureAlgorithm, issuerJwk);
    }

    /** Uppercase hexadecimal SHA-256 fingerprint of the DER encoding. */
    async getSha256Fingerprint(): Promise<string> {
        return bytesToHex(await digest("SHA-256", this.der)).toUpperCase();
    }

    /**
     * Whether the certificate belongs to a certification authority (`cA`
     * of the basic constraints extension); `undefined` without that
     * extension (e.g. version 1 root certificates).
     */
    isCertificateAuthority(): boolean | undefined {
        const extension = this.certificate.tbsCertificate.extensions?.find((e) => e.extnID === id_ce_basicConstraints);
        if (!extension) return undefined;
        return AsnConvert.parse(extension.extnValue.buffer, BasicConstraints).cA;
    }

    isSelfIssued(): boolean {
        return this.getSubject() === this.getIssuer();
    }

    /** Whether the certificate certifies the given public key. */
    certifies(publicJwk: JWK): Promise<boolean> {
        return isSameKey(this.getPublicJwk(), publicJwk);
    }

    /**
     * Verifies the signature of the certificate with the key of its
     * issuer (its own key when omitted, for a self-signed certificate).
     */
    async verifySignature(issuerJwk?: JWK): Promise<boolean> {
        const jwk = issuerJwk ?? this.getPublicJwk();
        try {
            const alg = this.getSignatureAlgorithm(jwk);
            const verifier = await createJwkVerifier(jwk.kty === "RSA" ? {...jwk, alg} : jwk);
            const tbs = this.certificate.tbsCertificateRaw
                ? new Uint8Array(this.certificate.tbsCertificateRaw)
                : new Uint8Array(AsnConvert.serialize(this.certificate.tbsCertificate));
            const signature = x509SignatureToJose(alg, new Uint8Array(this.certificate.signatureValue), jwk);
            return await verifier.verify(alg, tbs, signature);
        } catch {
            return false;
        }
    }
}

/**
 * Checks a certificate chain (PEM bundle or `x5c` entries, the leaf
 * first) before using it for a key: the leaf certifies `publicJwk` and
 * every certificate is signed by the next one (the last one may be
 * self-signed). Path validation up to a trust anchor is out of scope.
 */
export async function certificateChainMatchesKey(chain: string | readonly string[], publicJwk: JWK): Promise<boolean> {
    const certificates = typeof chain === "string"
        ? X509Certificate.parseChain(chain)
        : chain.map((der) => X509Certificate.parse(der));
    if (certificates.length === 0 || !(await certificates[0].certifies(publicJwk))) return false;
    for (let i = 0; i < certificates.length - 1; i++) {
        if (!(await certificates[i].verifySignature(certificates[i + 1].getPublicJwk()))) return false;
    }
    return true;
}

/** Options of `validateCertificatePath`. */
export interface CertificatePathValidationOptions {
    /**
     * Trusted certificates (PEM, base64 DER or parsed): root or
     * intermediate certification authorities, or end-entity certificates
     * trusted as such (pinning).
     */
    trustAnchors: readonly (string | X509Certificate)[];
    /** Date the certificates must be valid at, now by default. */
    now?: Date;
}

/**
 * Path validation of a certificate chain (`x5c` entries or PEM bundle,
 * the leaf first) up to a trust anchor. The chain is valid when:
 * - every certificate up to the anchor is valid at `now`;
 * - each certificate is signed by the next one, whose subject is its
 *   issuer, and every certificate signing another one is a CA;
 * - a certificate of the chain is an anchor, or is signed by an anchor
 *   (a CA valid at `now`): the anchor may be a root or an intermediate,
 *   and the chain may stop before the root.
 *
 * Name constraints, policies, key usages and revocation (CRL, OCSP) are
 * not checked.
 */
export async function validateCertificatePath(
    chain: string | readonly string[],
    options: CertificatePathValidationOptions,
): Promise<boolean> {
    const now = options.now ?? new Date();
    let certificates: X509Certificate[];
    let anchors: X509Certificate[];
    try {
        certificates = typeof chain === "string"
            ? X509Certificate.parseChain(chain)
            : chain.map((der) => X509Certificate.parse(der));
        anchors = options.trustAnchors.flatMap((anchor) =>
            anchor instanceof X509Certificate
                ? [anchor]
                : anchor.includes("-----BEGIN") ? X509Certificate.parseChain(anchor) : [X509Certificate.parse(anchor)],
        );
    } catch {
        return false;
    }
    if (certificates.length === 0 || anchors.length === 0) return false;
    const anchorFingerprints = new Set(await Promise.all(anchors.map((anchor) => anchor.getSha256Fingerprint())));

    for (let i = 0; i < certificates.length; i++) {
        const certificate = certificates[i];
        if (!certificate.isValidAt(now)) return false;
        // a certificate signing the previous one must be a CA
        if (i > 0 && certificate.isCertificateAuthority() === false) return false;
        if (anchorFingerprints.has(await certificate.getSha256Fingerprint())) return true;
        for (const anchor of anchors) {
            if (anchor.getSubject() !== certificate.getIssuer()) continue;
            if (!anchor.isValidAt(now) || anchor.isCertificateAuthority() === false) continue;
            if (await certificate.verifySignature(anchor.getPublicJwk())) return true;
        }
        const next = certificates[i + 1];
        if (!next || next.getSubject() !== certificate.getIssuer()) return false;
        if (!(await certificate.verifySignature(next.getPublicJwk()))) return false;
    }
    return false;
}
