import {describe, expect, it, beforeAll} from "vitest";
import {DcqlQuery} from "dcql";
import {JwkJoseW3cCrypto} from "../../src/core/crypto/jose-w3c/JwkJoseW3cCrypto";
import {Secp256k1PrivateSignatureKey} from "@cmts-dev/carmentis-sdk-core";
import {CarmentisJoseW3cCrypto} from "../../src/core/crypto/jose-w3c/CarmentisJoseW3cCrypto";
import {JoseW3cCredentialIssueOptions} from "../../src/core/types/w3c/jose/JoseW3cCredentialIssueOptions";
import {JoseW3cIssuer} from "../../src/credential/jose-w3c/JoseW3cIssuer";
import {DcqlNotSatisfiableError, DcqlQueryMatcher} from "../../src/dcql/DcqlQueryMatcher";
import {DcqlQueryInspector} from "../../src/dcql/DcqlQueryInspector";
import {claimPathsToPresentationFrame} from "../../src/dcql/DcqlClaimPaths";
import {SdJwtIetfVerifier} from "../../src/credential/sd-jwt-ietf/SdJwtIetfVerifier";
import {SdJwtIetfIssuer, SdJwtIetfIssuerOptions} from "../../src/credential/sd-jwt-ietf/SdJwtIetfIssuer";
import {JwkSdJwtIetfCrypto} from "../../src/core/crypto/sd-jwt-ietf/JwkSdJwtIetfCrypto";


describe('DCQL Query', () => {

    let issuerPublicJwk: JsonWebKey, issuerPrivateKey : JsonWebKey;
    let holderSigner: CarmentisJoseW3cCrypto;

    beforeAll(async () => {
        // generate issuer key pair
        const { publicKey, privateKey } = await crypto.subtle.generateKey(
            {
                name: 'Ed25519',
            },
            true,
            ['sign', 'verify'],
        );
        issuerPublicJwk = await crypto.subtle.exportKey('jwk', publicKey);
        issuerPrivateKey = await crypto.subtle.exportKey('jwk', privateKey);

        // generate the holder key pair
        const sk = Secp256k1PrivateSignatureKey.gen();
        holderSigner = await CarmentisJoseW3cCrypto.fromPrivateSignatureKey(sk);
    })

    // Used for identity credentials
    type Person = {
        cardId: string,
        firstName: string,
        lastName: string,
        email: string,
        isOver18: boolean,
    }

    // Used for insurance
    type Insurance = {
        provider: string
        policyNumber: string
        type: string
        validFrom: string
        validUntil: string
    }

    // Used for driver license
    type DriverLicence = {
        licenseNumber: string,
        categories: string[],
        issueDate: string,
        expiryDate: string,
    }


    async function wallet() {
        const sdJwtKey = JwkSdJwtIetfCrypto.fromPrivateAndPublicJwk(issuerPrivateKey, issuerPublicJwk);
        const joseKey = JwkJoseW3cCrypto.fromPrivateAndPublicJwk(issuerPrivateKey, issuerPublicJwk);
        const base = {
            issuanceDate: new Date(0),
            expirationDate: new Date(Date.now() + 1000 * 60 * 60 * 24 * 365),
            credentialSubjectId: await holderSigner.getIdentity(),
        };
        const sdJwtIssuer = new SdJwtIetfIssuer();
        const identity = await sdJwtIssuer.issueCredential<Person>({
            ...base, issuer: sdJwtKey, type: 'https://example.com/credentials/identity',
            claims: {cardId: '123456789', firstName: 'John', lastName: 'Doe', email: 'john.doe@example.com', isOver18: true},
            disclosableClaims: {_sd: ['firstName', 'lastName', 'email', 'isOver18', 'cardId']},
        } as SdJwtIetfIssuerOptions<Person>);
        const licence = await sdJwtIssuer.issueCredential({
            ...base, issuer: sdJwtKey, type: 'https://example.com/credentials/driver-license',
            claims: {licenseNumber: 'FR-123456789', categories: ['B'], issueDate: '2022-05-10', expiryDate: '2032-05-10'},
            disclosableClaims: {_sd: ['categories', 'licenseNumber']},
        } as SdJwtIetfIssuerOptions<DriverLicence>);
        const insurance = await new JoseW3cIssuer().issueCredential<Insurance>({
            issuer: joseKey,
            context: ['https://www.w3.org/ns/credentials/v2'],
            issuanceDate: new Date(),
            expirationDate: new Date(Date.now() + 1000 * 60 * 60 * 24 * 365),
            credentialSubjectId: await holderSigner.getIdentity(),
            type: 'VerifiableCredential',
            claims: {provider: 'My Auto Insurance', policyNumber: 'IN-12334', type: 'Auto', validFrom: '2026', validUntil: '2027'},
        });
        return {identity, licence, insurance, sdJwtKey};
    }

    const identityQuery = {
        id: 'identity_card', format: 'dc+sd-jwt',
        meta: {vct_values: ['https://example.com/credentials/identity']},
        claims: [{path: ['isOver18'], values: [true]}],
    };
    const licenceQuery = {
        id: 'driver_license', format: 'dc+sd-jwt',
        meta: {vct_values: ['https://example.com/credentials/driver-license']},
        claims: [{path: ['licenseNumber']}, {path: ['categories']}],
    };
    const insuranceQuery = {
        id: 'insurance', format: 'jwt_vc_json',
        meta: {type_values: [['VerifiableCredential']]},
        claims: [{path: ['credentialSubject', 'provider']}],
    };

    it('Should extract requested fields and the purpose', () => {
        const dcql = DcqlQueryInspector.parse({
            credentials: [identityQuery, licenceQuery, insuranceQuery],
            credential_sets: [
                {options: [['identity_card']], purpose: 'Check age'},
                {options: [['driver_license'], ['insurance']], required: true},
            ],
        });
        const summary = DcqlQueryInspector.inspect(dcql);
        expect(summary.credentials.map(c => c.id)).toEqual(['identity_card', 'driver_license', 'insurance']);
        expect(summary.getCredential('identity_card')!.fields).toEqual([
            {path: ['isOver18'], pathString: 'isOver18', values: [true]},
        ]);
        expect(summary.getCredential('identity_card')!.purposes).toEqual(['Check age']);
        expect(summary.getCredential('driver_license')!.purposes).toEqual([]);
        expect(summary.getCredential('insurance')!.fields[0].pathString).toBe('credentialSubject/provider');
    });

    it('Should build a presentation frame from claim paths', () => {
        const frame = claimPathsToPresentationFrame(
            [['address', 'city'], ['address', 'zip'], ['degrees', null, 'name'], ['email']],
            {address: {}, degrees: [{name: 'a'}, {name: 'b'}]},
        );
        expect(frame).toEqual({
            address: {city: true, zip: true},
            degrees: {0: {name: true}, 1: {name: true}},
            email: true,
        });
    });

    it('Should answer several requests at once, disclosing only what is requested', async () => {
        const {identity, licence, insurance, sdJwtKey} = await wallet();
        const dcql = DcqlQueryInspector.parse({
            credentials: [identityQuery, licenceQuery, insuranceQuery],
            credential_sets: [
                {options: [['identity_card']], purpose: 'Check age'},
                {options: [['driver_license', 'insurance'], ['driver_license']]},
            ],
        });

        const result = await DcqlQueryMatcher.matchQuery(dcql, [identity, licence, insurance]);
        expect(result.canBeSatisfied()).toBe(true);
        expect(result.getSelectedQueryIds().sort()).toEqual(['driver_license', 'identity_card', 'insurance']);
        expect(result.getCandidates('identity_card')).toHaveLength(1);
        expect(result.getCandidates('identity_card')[0].claimPaths).toEqual([['isOver18']]);
        expect(result.getCandidates('insurance')[0].discloses).toBe('all');
        expect(result.satisfiedCredentials().size).toBe(3);

        const nonce = 'n-123';
        const audience = 'did:example:verifier';
        const presentations = await result.createPresentations({
            nonce, audience,
            holders: {'vc+sd-jwt': sdJwtKey, 'jwt_vc_json': holderSigner},
        });
        expect(presentations.queryIds().sort()).toEqual(['driver_license', 'identity_card', 'insurance']);

        const [identityPresentation] = presentations.get('identity_card');
        const claims = await identityPresentation.getClaims() as Record<string, unknown>;
        expect(claims.isOver18).toBe(true);
        expect(claims).not.toHaveProperty('email');
        expect(claims).not.toHaveProperty('cardId');
        const [licencePresentation] = presentations.get('driver_license');
        const licenceClaims = await licencePresentation.getClaims() as Record<string, unknown>;
        expect(licenceClaims).toHaveProperty('licenseNumber');
        expect(licenceClaims).toHaveProperty('categories');

        const verified = await new SdJwtIetfVerifier().verifyPresentation(
            identityPresentation as any,
            {nonce, issuer: sdJwtKey, holder: sdJwtKey},
        );
        expect(verified.valid).toBe(true);

        const token = presentations.toVpToken();
        expect(Object.keys(token).sort()).toEqual(['driver_license', 'identity_card', 'insurance']);
        expect(token.identity_card).toHaveLength(1);
    });

    it('Should honour credential_sets alternatives', async () => {
        const {identity, licence} = await wallet();
        const dcql = DcqlQueryInspector.parse({
            credentials: [licenceQuery, insuranceQuery],
            credential_sets: [{options: [['insurance'], ['driver_license']]}],
        });
        // no insurance in the wallet: the second option is used
        const result = await DcqlQueryMatcher.matchQuery(dcql, [identity, licence]);
        expect(result.canBeSatisfied()).toBe(true);
        expect(result.getSelectedQueryIds()).toEqual(['driver_license']);
    });

    it('Should let the caller choose among several candidates', async () => {
        const {identity, licence, sdJwtKey} = await wallet();
        const other = await new SdJwtIetfIssuer().issueCredential({
            issuer: sdJwtKey, credentialSubjectId: await holderSigner.getIdentity(),
            type: 'https://example.com/credentials/identity',
            claims: {isOver18: true, firstName: 'Jane'},
            disclosableClaims: {_sd: ['isOver18', 'firstName']},
        });
        const dcql = DcqlQueryInspector.parse({credentials: [identityQuery]});
        const result = await DcqlQueryMatcher.matchQuery(dcql, [identity, licence, other]);
        expect(result.getCandidates('identity_card').map(c => c.credentialIndex)).toEqual([0, 2]);

        const [p] = await result.createPresentation('identity_card', {
            nonce: 'n', audience: 'a', holders: {'vc+sd-jwt': sdJwtKey},
            selection: {identity_card: other},
        });
        expect(await p.getClaims()).not.toHaveProperty('cardId');
        await expect(result.createPresentation('identity_card', {
            nonce: 'n', audience: 'a', holders: {'vc+sd-jwt': sdJwtKey},
            selection: {identity_card: [0, 1]},
        })).rejects.toThrow();
    });

    it('Should report an unsatisfiable query', async () => {
        const {licence, sdJwtKey} = await wallet();
        const dcql = DcqlQueryInspector.parse({credentials: [identityQuery]});
        const result = await DcqlQueryMatcher.matchQuery(dcql, [licence]);
        expect(result.canBeSatisfied()).toBe(false);
        expect(result.getFailures('identity_card')[0].reasons).toContain('format_or_meta');
        await expect(result.createPresentations({
            nonce: 'n', audience: 'a', holders: {'vc+sd-jwt': sdJwtKey},
        })).rejects.toBeInstanceOf(DcqlNotSatisfiableError);
    });
})
