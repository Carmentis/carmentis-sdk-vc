import { describe, expect } from '@jest/globals';
import { VerifiableCredential } from '../VerifiableCredential';
import { VerifiablePresentation } from '../VerifiablePresentation';
import { CanonicalForm} from '../CanonicalForm';
import { Ed25519PrivateSignatureKey } from '@cmts-dev/carmentis-sdk';

// from https://www.rfc-editor.org/rfc/rfc8785#section-3.2.2
const TEST_OBJECT =   {
    "numbers": [ 333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001 ],
    "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
    "literals": [ null, true, false ]
};

// from https://www.rfc-editor.org/rfc/rfc8785#section-3.2.3
const EXPECTED_CANONICAL_TEST_OBJECT =
    "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"€$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}";

// from https://www.rfc-editor.org/rfc/rfc8785#section-3.2.4
const EXPECTED_HEX_TEST_OBJECT =
    "7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72 " +
    "75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a " +
    "5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31 " +
    "65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37 " +
    "5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30 " +
    "30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d";

// from https://www.rfc-editor.org/rfc/rfc8785#section-appendix.b
const IEEE_754_TEST_SUITE = [
    [ "0000000000000000", "0" ], // Zero
    [ "8000000000000000", "0" ], // Minus zero
    [ "0000000000000001", "5e-324" ], // Min positive number
    [ "8000000000000001", "-5e-324" ], // Min negative number
    [ "7fefffffffffffff", "1.7976931348623157e+308" ], // Max positive number
    [ "ffefffffffffffff", "-1.7976931348623157e+308" ], // Max negative number
    [ "4340000000000000", "9007199254740992" ], // Max positive int
    [ "c340000000000000", "-9007199254740992" ], // Max negative int
    [ "4430000000000000", "295147905179352830000" ], // ~2**68
    [ "7fffffffffffffff", "" ], // NaN
    [ "7ff0000000000000", "" ], // Infinity
    [ "44b52d02c7e14af5", "9.999999999999997e+22" ],
    [ "44b52d02c7e14af6", "1e+23" ],
    [ "44b52d02c7e14af7", "1.0000000000000001e+23" ],
    [ "444b1ae4d6e2ef4e", "999999999999999700000" ],
    [ "444b1ae4d6e2ef4f", "999999999999999900000" ],
    [ "444b1ae4d6e2ef50", "1e+21" ],
    [ "3eb0c6f7a0b5ed8c", "9.999999999999997e-7" ],
    [ "3eb0c6f7a0b5ed8d", "0.000001" ],
    [ "41b3de4355555553", "333333333.3333332" ],
    [ "41b3de4355555554", "333333333.33333325" ],
    [ "41b3de4355555555", "333333333.3333333" ],
    [ "41b3de4355555556", "333333333.3333334" ],
    [ "41b3de4355555557", "333333333.33333343" ],
    [ "becbf647612f3696", "-0.0000033333333333333333" ],
];

describe('Verifiable credentials test', () => {
    it("Should normalize an object as expected", async() => {
        const content = TEST_OBJECT;
        const canonicalForm = new CanonicalForm(content);
        const str = canonicalForm.getCanonicalForm();
        const bytes = canonicalForm.getCanonicalBytes();
        const hex = Array.from(bytes).map((v) => v.toString(16).padStart(2, "0")).join(" ");
        expect(str).toEqual(EXPECTED_CANONICAL_TEST_OBJECT);
        expect(hex).toEqual(EXPECTED_HEX_TEST_OBJECT);
    });

    it("Should normalize floats as expected", async () => {
        IEEE_754_TEST_SUITE.forEach(([ hex, expected ]) => {
            const buffer = new ArrayBuffer(8);
            const bytes = new Uint8Array(buffer);
            const doubles = new Float64Array(buffer);

            for (let i = 0; i < 8; i++) {
                bytes[7 - i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
            }

            const double = doubles[0];
            const content = { number: double };
            let canonicalFormString = "";
            let isError = false;
            try {
                const canonicalForm = new CanonicalForm(content);
                canonicalFormString = canonicalForm.getCanonicalForm();
            }
            catch (err) {
                isError = true;
            }
            if (expected === "") {
                expect(isError).toBe(true);
            }
            else {
                expect(isError).toBe(false);
                expect(canonicalFormString).toEqual(`{"number":${expected}}`);
            }
        });
    })

    it("Should correctly sign and verify a VC", async () => {
        const sk = Ed25519PrivateSignatureKey.gen();
        const pk = await sk.getPublicKey();
        const vc = VerifiableCredential.createBlank();
        await vc.sign(sk);
        const verified = await vc.verify(pk);
        expect(verified).toEqual(true);
    });

    it("Should correctly sign and verify a VP", async () => {
        const sk = Ed25519PrivateSignatureKey.gen();
        const pk = await sk.getPublicKey();
        const dummySdJwt = "aB123xf4";
        const vp = VerifiablePresentation.fromSdJwt(dummySdJwt);
        const challenge = "123456789";
        await vp.sign(sk, challenge);
        const content = vp.getContent();
        const vpClone = VerifiablePresentation.fromContent(content);
        const verified = await vpClone.verify(pk);
        expect(verified).toEqual(true);
    });
});
