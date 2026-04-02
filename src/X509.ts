import * as x509 from "@peculiar/x509";
import { XMLParser } from "fast-xml-parser";

export class X509 {
    private cert: x509.X509Certificate;

    constructor(cert: x509.X509Certificate) {
        this.cert = cert;
    }

    getCert() {
        return this.cert;
    }

    static async fetchRootCertificates() {
        const url = "https://messervices.cyber.gouv.fr/visas/tl-fr.xml";
        const response = await fetch(url);

        if (!response.ok) {
            throw new Error(`Response status: ${response.status}`);
        }
        const XMLData = await response.text();
        const parser = new XMLParser();
        const obj = parser.parse(XMLData);
        const list = obj.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider;
        return obj;
    }

    static fromEncodedCert(content: any) {
        const cert = new x509.X509Certificate(content);
        return new X509(cert);
    }
}
