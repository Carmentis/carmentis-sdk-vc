import {describe, expect, it} from "vitest";
import {JwkSdJwtIetfCrypto} from "../../src/core/crypto/sd-jwt-ietf/JwkSdJwtIetfCrypto";
import {SdJwtIetfIssuer, SdJwtIetfIssuerOptions} from "../../src/credential/sd-jwt-ietf/SdJwtIetfIssuer";
import {SdJwtIetfPresenter} from "../../src/credential/sd-jwt-ietf/SdJwtIetfPresenter";
import {SdJwtIetfVerifier} from "../../src/credential/sd-jwt-ietf/SdJwtIetfVerifier";

type Person = {
    firstName: string,
    lastName: string,
    email: string,
}

describe("SD-JWT IETF Tests", () => {

    it("should issue a credential  and present it with validFrom and validUntil", async () => {

        const { publicKey, privateKey } = await crypto.subtle.generateKey(
            {
                name: 'Ed25519',
            },
            true,
            ['sign', 'verify'],
        );

        const publicJwk = await crypto.subtle.exportKey('jwk', publicKey);
        const privateJwk = await crypto.subtle.exportKey('jwk', privateKey);
        console.log(privateJwk, publicJwk)
        const jwkSigner = JwkSdJwtIetfCrypto.fromPrivateAndPublicJwk(privateJwk, publicJwk);

        const options: SdJwtIetfIssuerOptions<Person> = {
            issuer: jwkSigner,
            issuanceDate: new Date(0),
            expirationDate: new Date(Date.now() + 1000 * 60 * 60 * 24 * 365),
            credentialSubjectId: await jwkSigner.getIdentity(),
            claims: {
                firstName: 'John',
                lastName: 'Doe',
                email: 'john.doe@example.com'
            },
            disclosableClaims: {
                '_sd': ['firstName', 'lastName', 'email'],
            }
        };

        const issuer = new SdJwtIetfIssuer();
        const credential = await issuer.issueCredential(options);
        expect(credential).toBeDefined();
        expect(credential.getFormat()).toBe("vc+sd-jwt");
        expect(credential.getIssuerIdentity()).toBe(await jwkSigner.getIdentity());
        expect(credential.getSubjectIdentity()).toBe(options.credentialSubjectId);
        expect(credential.serialize().startsWith("e")).toBeTruthy();
        expect(credential.isSecured()).toBeTruthy()
        let claims = await credential.getClaims()
        expect(claims).toHaveProperty("iss")
        expect(claims).toHaveProperty("lastName")
        expect(claims).toHaveProperty("firstName")
        expect(claims).toHaveProperty("email")

        const nonce = "123"
        const audience = "did:example:verifier"
        const presenter = new SdJwtIetfPresenter<Person>();
        const presentation = await presenter.issuePresentation(
            credential,
            {
                holder: jwkSigner,
                audience,
                nonce,
                disclosedClaims: {
                    lastName: true
                }
            }
        )

        expect(await presentation.getNonce()).toBe(nonce);
        const verifier = new SdJwtIetfVerifier();
        const cases: { expectedResult: boolean, nonceToProvide: string }[] = [
            { expectedResult: true, nonceToProvide: nonce },
            { expectedResult: false, nonceToProvide: "1345" },
        ]
        for (const { expectedResult, nonceToProvide } of cases)
        {
            const verificationResult = await verifier.verifyPresentation(
                presentation,
                {
                    nonce: nonceToProvide,
                    issuer: jwkSigner,
                    holder: jwkSigner
                }
            )
            expect(verificationResult.valid).toBe(expectedResult)
        }

        let presentationClaims = await presentation.getClaims();
        expect(presentationClaims).toHaveProperty("iss")
        expect(presentationClaims).toHaveProperty("lastName")
        expect(presentationClaims).not.toHaveProperty("firstName")
        expect(presentationClaims).not.toHaveProperty("email")

    })

    it("Should verify data", async () => {
        const privateJwk = {
            key_ops: [ 'sign' ],
            ext: true,
            alg: 'Ed25519',
            crv: 'Ed25519',
            d: 'w16M0E1S5X2esK8XlhnE4NaVjhTSxMKnaaiajtYTulQ',
            x: 'k_thynEZ6MVwwMwe90kM8QjhnbboD4Vg9nPSrFng6WM',
            kty: 'OKP'
        }
        const publicJwk = {
            key_ops: [ 'verify' ],
            ext: true,
            alg: 'Ed25519',
            crv: 'Ed25519',
            x: 'k_thynEZ6MVwwMwe90kM8QjhnbboD4Vg9nPSrFng6WM',
            kty: 'OKP'
        }

        // signature 1 (issuing)
        const data1 = "eyJ0eXAiOiJkYytzZC1qd3QiLCJhbGciOiJFZDI1NTE5In0.eyJpc3MiOiJkaWQ6andrOmV5SnJaWGxmYjNCeklqcGJJblpsY21sbWVTSmRMQ0psZUhRaU9uUnlkV1VzSW1Gc1p5STZJa1ZrTWpVMU1Ua2lMQ0pqY25ZaU9pSkZaREkxTlRFNUlpd2llQ0k2SW10ZmRHaDVia1ZhTmsxV2QzZE5kMlU1TUd0Tk9GRnFhRzVpWW05RU5GWm5PVzVRVTNKR2JtYzJWMDBpTENKcmRIa2lPaUpQUzFBaWZRIiwic3ViIjoiZGlkOmp3azpleUpyWlhsZmIzQnpJanBiSW5abGNtbG1lU0pkTENKbGVIUWlPblJ5ZFdVc0ltRnNaeUk2SWtWa01qVTFNVGtpTENKamNuWWlPaUpGWkRJMU5URTVJaXdpZUNJNkltdGZkR2g1YmtWYU5rMVdkM2ROZDJVNU1HdE5PRkZxYUc1aVltOUVORlpuT1c1UVUzSkdibWMyVjAwaUxDSnJkSGtpT2lKUFMxQWlmUSIsImlhdCI6MTc4Nzc0NzkzODY0NywibmJmIjowLCJleHAiOjE4MTkyODM5Mzg2NDYsIl9zZCI6WyJTTHg3MG8xR0VEcEVkYUwyMUdjNUlRYTVYWEpjeUxOQWZybHkwWkEwOGtnIiwidG5jeUdTZ0M5SVR6SV82RWZPSXVGVkdDSE1oYVlLN1Bvb0ZrMnM3aF9UWSIsIno3amJCYUxDOExmMWhYNDQwOTlEcmxuR2NMNnktem41R3NlVmZmUU5kMFEiXSwiX3NkX2FsZyI6InNoYS0yNTYifQ"
        const signature = "jaihsm--GYFbIRTGzGoYiA29S_Vt6ZRQCzRc1twMSq1AB_EUyy4wOxiHymgOJxUc9Gk8Xhxh5jlChB5S_uHfAA"


        // signature 2 (presentation)
        const data_presentation = 'eyJ0eXAiOiJrYitqd3QiLCJhbGciOiJFZDI1NTE5In0.eyJub25jZSI6IjEyMyIsImlhdCI6MTc4Nzc0NzkzODY1MywiYXVkIjoiIiwic2RfaGFzaCI6IlRTVVpSRDZPMTdpczNkX2NzS192aHZuVDZrXzdaQ214eV9MR09YY29PSUUifQ'
        const signature_presentation = 'RRqQTWtyr1-joqpiL3tV49Py8BGNZ_YZiLv3vOplIbeJsIsItxWQzuny5c-s3nWegyZkbLrZhofP-vvowRM1CA'

        // signature 3 (validation)
        const data3 = "eyJ0eXAiOiJkYytzZC1qd3QiLCJhbGciOiJFZDI1NTE5In0.eyJpc3MiOiJkaWQ6andrOmV5SnJaWGxmYjNCeklqcGJJblpsY21sbWVTSmRMQ0psZUhRaU9uUnlkV1VzSW1Gc1p5STZJa1ZrTWpVMU1Ua2lMQ0pqY25ZaU9pSkZaREkxTlRFNUlpd2llQ0k2SW10ZmRHaDVia1ZhTmsxV2QzZE5kMlU1TUd0Tk9GRnFhRzVpWW05RU5GWm5PVzVRVTNKR2JtYzJWMDBpTENKcmRIa2lPaUpQUzFBaWZRIiwic3ViIjoiZGlkOmp3azpleUpyWlhsZmIzQnpJanBiSW5abGNtbG1lU0pkTENKbGVIUWlPblJ5ZFdVc0ltRnNaeUk2SWtWa01qVTFNVGtpTENKamNuWWlPaUpGWkRJMU5URTVJaXdpZUNJNkltdGZkR2g1YmtWYU5rMVdkM2ROZDJVNU1HdE5PRkZxYUc1aVltOUVORlpuT1c1UVUzSkdibWMyVjAwaUxDSnJkSGtpT2lKUFMxQWlmUSIsImlhdCI6MTc4Nzc0NzkzODY0NywibmJmIjowLCJleHAiOjE4MTkyODM5Mzg2NDYsIl9zZCI6WyJTTHg3MG8xR0VEcEVkYUwyMUdjNUlRYTVYWEpjeUxOQWZybHkwWkEwOGtnIiwidG5jeUdTZ0M5SVR6SV82RWZPSXVGVkdDSE1oYVlLN1Bvb0ZrMnM3aF9UWSIsIno3amJCYUxDOExmMWhYNDQwOTlEcmxuR2NMNnktem41R3NlVmZmUU5kMFEiXSwiX3NkX2FsZyI6InNoYS0yNTYifQ"
        const signature3 = "jaihsm--GYFbIRTGzGoYiA29S_Vt6ZRQCzRc1twMSq1AB_EUyy4wOxiHymgOJxUc9Gk8Xhxh5jlChB5S_uHfAA"
        const signer = await JwkSdJwtIetfCrypto.createSdJwtSignerFromJwk(privateJwk)
        const verifier = await JwkSdJwtIetfCrypto.createSdJwtVerifierFromJwk(publicJwk);


    })
})