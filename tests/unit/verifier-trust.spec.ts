import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import {describe, expect, it} from "vitest";
import {
    CallbackTrustPolicy,
    createSigner,
    DefaultKeyResolver,
    isSameKey,
    SdJwtVcIssuer,
    type TrustContext,
    validateCertificatePath,
    VcSdk,
    X509Certificate,
    X5cResolutionMethod,
} from "../../src";
import {DAY, reasons, webCryptoP256} from "./helpers";

x509.cryptoProvider.set(crypto);

const ALGORITHM = {name: "ECDSA", namedCurve: "P-256", hash: "SHA-256"};

interface Authority {
    keys: CryptoKeyPair;
    certificate: x509.X509Certificate;
}

async function keyPair(): Promise<CryptoKeyPair> {
    return await crypto.subtle.generateKey(ALGORITHM, true, ["sign", "verify"]) as CryptoKeyPair;
}

function validity(offsetDays = 0, lengthDays = 30) {
    const notBefore = new Date(Date.now() + offsetDays * DAY - 60_000);
    return {notBefore, notAfter: new Date(notBefore.getTime() + lengthDays * DAY)};
}

async function rootCa(name = "CN=Test Root CA", period = validity()): Promise<Authority> {
    const keys = await keyPair();
    const certificate = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: "01",
        name,
        ...period,
        signingAlgorithm: ALGORITHM,
        keys,
        extensions: [new x509.BasicConstraintsExtension(true, undefined, true)],
    });
    return {keys, certificate};
}

async function issue(
    issuer: Authority,
    subject: string,
    publicKey: CryptoKey,
    options: { ca?: boolean; period?: ReturnType<typeof validity> } = {},
): Promise<x509.X509Certificate> {
    return x509.X509CertificateGenerator.create({
        serialNumber: String(Math.floor(Math.random() * 1e9)),
        subject,
        issuer: issuer.certificate.subject,
        ...(options.period ?? validity()),
        signingAlgorithm: ALGORITHM,
        publicKey,
        signingKey: issuer.keys.privateKey,
        extensions: [new x509.BasicConstraintsExtension(options.ca ?? false, undefined, true)],
    });
}

const b64 = (certificate: x509.X509Certificate) => certificate.toString("base64");

describe("validateCertificatePath", () => {
    it("accepts a leaf issued by a trusted root, with or without the root in the chain", async () => {
        const root = await rootCa();
        const leaf = await issue(root, "CN=issuer.example", (await keyPair()).publicKey);

        expect(await validateCertificatePath([b64(leaf)], {trustAnchors: [b64(root.certificate)]})).toBe(true);
        expect(await validateCertificatePath([b64(leaf), b64(root.certificate)], {trustAnchors: [root.certificate.toString("pem")]})).toBe(true);
    });

    it("accepts a chain through an intermediate, trusting the root or only the intermediate", async () => {
        const root = await rootCa();
        const intermediateKeys = await keyPair();
        const intermediate: Authority = {
            keys: intermediateKeys,
            certificate: await issue(root, "CN=Test Intermediate CA", intermediateKeys.publicKey, {ca: true}),
        };
        const leaf = await issue(intermediate, "CN=issuer.example", (await keyPair()).publicKey);
        const chain = [b64(leaf), b64(intermediate.certificate)];

        expect(await validateCertificatePath(chain, {trustAnchors: [b64(root.certificate)]})).toBe(true);
        expect(await validateCertificatePath([b64(leaf)], {trustAnchors: [b64(intermediate.certificate)]})).toBe(true);
        // the intermediate is missing: the root cannot be reached
        expect(await validateCertificatePath([b64(leaf)], {trustAnchors: [b64(root.certificate)]})).toBe(false);
    });

    it("refuses a chain of another authority", async () => {
        const root = await rootCa();
        const other = await rootCa("CN=Other Root CA");
        const leaf = await issue(other, "CN=issuer.example", (await keyPair()).publicKey);

        expect(await validateCertificatePath([b64(leaf), b64(other.certificate)], {trustAnchors: [b64(root.certificate)]})).toBe(false);
    });

    it("refuses a forged certificate naming a trusted root as issuer", async () => {
        const root = await rootCa();
        const impostor = await rootCa("CN=Test Root CA");
        const leaf = await issue(impostor, "CN=issuer.example", (await keyPair()).publicKey);

        expect(await validateCertificatePath([b64(leaf)], {trustAnchors: [b64(root.certificate)]})).toBe(false);
    });

    it("refuses an intermediate that is not a CA", async () => {
        const root = await rootCa();
        const notCaKeys = await keyPair();
        const notCa: Authority = {keys: notCaKeys, certificate: await issue(root, "CN=Not a CA", notCaKeys.publicKey)};
        const leaf = await issue(notCa, "CN=issuer.example", (await keyPair()).publicKey);

        expect(await validateCertificatePath([b64(leaf), b64(notCa.certificate)], {trustAnchors: [b64(root.certificate)]})).toBe(false);
    });

    it("refuses expired certificates", async () => {
        const root = await rootCa();
        const expired = await issue(root, "CN=issuer.example", (await keyPair()).publicKey, {period: validity(-60, 10)});

        expect(await validateCertificatePath([b64(expired)], {trustAnchors: [b64(root.certificate)]})).toBe(false);
        expect(await validateCertificatePath([b64(expired)], {trustAnchors: [b64(root.certificate)], now: new Date(Date.now() - 55 * DAY)})).toBe(false);
    });

    it("trusts a pinned end-entity certificate", async () => {
        const signer = await webCryptoP256();
        const certificate = await X509Certificate.createSelfSigned({signer, subject: {commonName: "issuer.example"}});

        expect(certificate.isCertificateAuthority()).toBe(false);
        expect(await validateCertificatePath([certificate.toX5c()], {trustAnchors: [certificate.toPem()]})).toBe(true);
        expect(await validateCertificatePath([certificate.toX5c()], {trustAnchors: []})).toBe(false);
    });

    it("refuses malformed input", async () => {
        const root = await rootCa();
        expect(await validateCertificatePath(["not-a-certificate"], {trustAnchors: [b64(root.certificate)]})).toBe(false);
        expect(await validateCertificatePath([], {trustAnchors: [b64(root.certificate)]})).toBe(false);
    });
});

describe("Trust context", () => {
    it("gives the trust policy the x5c chain and the issuer key", async () => {
        const root = await rootCa();
        const issuerKeys = await keyPair();
        const leaf = await issue(root, "CN=issuer.example", issuerKeys.publicKey);
        const issuer = await createSigner(issuerKeys);
        const holder = await webCryptoP256();
        const credential = await new SdJwtVcIssuer(issuer).issue({
            vct: "urn:test:pid",
            issuer: "https://issuer.example",
            claims: {given_name: "Ada"},
            holder,
            x5c: [b64(leaf)],
        });

        const seen: TrustContext[] = [];
        const policy = (trusted: (context: TrustContext) => Promise<boolean>) => new CallbackTrustPolicy(async (_issuer, context) => {
            seen.push(context);
            return trusted(context);
        });
        const sdk = (trust: CallbackTrustPolicy) => new VcSdk({
            keyResolver: new DefaultKeyResolver([new X5cResolutionMethod()]),
            trust,
            checkStatus: false,
        });

        const byCa = await sdk(policy(async (context) =>
            validateCertificatePath(context.x5c ?? [], {trustAnchors: [b64(root.certificate)]}),
        )).verifyCredential(credential.serialize());
        expect(byCa.valid).toBe(true);
        expect(seen[0].x5c).toEqual([b64(leaf)]);
        expect(await isSameKey(seen[0].issuerKey!, await issuer.getPublicJwk())).toBe(true);
        expect(seen[0].types).toEqual(["urn:test:pid"]);

        const other = await rootCa("CN=Other Root CA");
        const refused = await sdk(policy(async (context) =>
            validateCertificatePath(context.x5c ?? [], {trustAnchors: [b64(other.certificate)]}),
        )).verifyCredential(credential.serialize());
        expect(reasons(refused)).toContain("untrusted_issuer");
    });
});
