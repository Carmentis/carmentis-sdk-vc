import { describe, expect } from '@jest/globals';
import { X509 } from '../X509';
import * as fs from 'fs';

describe('X509 test', () => {
    it("Should parse an X509 certificate", async() => {
//      const content = fs.readFileSync('./src/x509-test/public.pem').toString();
//      const content = fs.readFileSync('./src/x509-test/root-ca.cer');
        const content = fs.readFileSync('./src/x509-test/tsu-02-20240911.cer');
        console.log(content);
        const x509 = X509.fromEncodedCert(content);
        const cert = x509.getCert();
        console.log(cert.toTextObject());
        const obj = await X509.fetchRootCertificates();
        console.log(JSON.stringify(obj, null, 2));
    });
});
