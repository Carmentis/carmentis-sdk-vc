import {beforeAll, describe, expect, it} from "vitest";
import {
    claimPathsToPresentationFrame,
    DcqlNotSatisfiableError,
    DcqlQueryInspector,
    JwtVcIssuer,
    SdJwtVcIssuer,
    type Signer,
    VcSdk,
    VerificationFailureReason,
} from "../../src";
import {carmentisSecp256k1, DAY, reasons, webCryptoP256} from "./helpers";

describe("DCQL", () => {
    const sdk = new VcSdk();
    const nonce = "n-123";
    const audience = "https://verifier.example";
    let issuer: Signer;
    let holder: Signer;

    beforeAll(async () => {
        issuer = await webCryptoP256();
        holder = await carmentisSecp256k1();
    });

    async function wallet() {
        const sdJwtIssuer = new SdJwtVcIssuer(issuer);
        const validUntil = new Date(Date.now() + 365 * DAY);
        const identity = await sdJwtIssuer.issue({
            vct: "https://example.com/credentials/identity", holder, validUntil,
            claims: {cardId: "123456789", firstName: "John", lastName: "Doe", email: "john.doe@example.com", isOver18: true},
        });
        const licence = await sdJwtIssuer.issue({
            vct: "https://example.com/credentials/driver-license", holder, validUntil,
            claims: {licenseNumber: "FR-123456789", categories: ["B"], issueDate: "2022-05-10", expiryDate: "2032-05-10"},
        });
        const insurance = await new JwtVcIssuer(issuer).issue({
            type: "InsuranceCredential", holder, validUntil,
            claims: {provider: "My Auto Insurance", policyNumber: "IN-12334", type: "Auto"},
        });
        return {identity, licence, insurance};
    }

    const identityQuery = {
        id: "identity_card", format: "dc+sd-jwt",
        meta: {vct_values: ["https://example.com/credentials/identity"]},
        claims: [{path: ["isOver18"], values: [true]}],
    };
    const licenceQuery = {
        id: "driver_license", format: "dc+sd-jwt",
        meta: {vct_values: ["https://example.com/credentials/driver-license"]},
        claims: [{path: ["licenseNumber"]}, {path: ["categories"]}],
    };
    const insuranceQuery = {
        id: "insurance", format: "jwt_vc_json",
        meta: {type_values: [["VerifiableCredential", "InsuranceCredential"]]},
        claims: [{path: ["credentialSubject", "provider"]}],
    };

    it("extracts the requested fields and the purpose", () => {
        const dcql = DcqlQueryInspector.parse({
            credentials: [identityQuery, licenceQuery, insuranceQuery],
            credential_sets: [
                {options: [["identity_card"]], purpose: "Check age"},
                {options: [["driver_license"], ["insurance"]], required: true},
            ],
        });
        const summary = DcqlQueryInspector.inspect(dcql);
        expect(summary.credentials.map((c) => c.id)).toEqual(["identity_card", "driver_license", "insurance"]);
        expect(summary.getCredential("identity_card")!.fields).toEqual([
            {path: ["isOver18"], pathString: "isOver18", values: [true]},
        ]);
        expect(summary.getCredential("identity_card")!.purposes).toEqual(["Check age"]);
        expect(summary.getCredential("driver_license")!.purposes).toEqual([]);
        expect(summary.getCredential("insurance")!.fields[0].pathString).toBe("credentialSubject/provider");
    });

    it("builds a presentation frame from claim paths", () => {
        const frame = claimPathsToPresentationFrame(
            [["address", "city"], ["address", "zip"], ["degrees", null, "name"], ["email"]],
            {address: {}, degrees: [{name: "a"}, {name: "b"}]},
        );
        expect(frame).toEqual({
            address: {city: true, zip: true},
            degrees: {0: {name: true}, 1: {name: true}},
            email: true,
        });
    });

    it("answers several requests at once, disclosing only what is requested, and the verifier accepts it", async () => {
        const {identity, licence, insurance} = await wallet();
        const query = {
            credentials: [identityQuery, licenceQuery, insuranceQuery],
            credential_sets: [
                {options: [["identity_card"]], purpose: "Check age"},
                {options: [["driver_license", "insurance"], ["driver_license"]]},
            ],
        };

        const match = sdk.matchDcqlQuery(query, [identity, licence, insurance]);
        expect(match.canBeSatisfied()).toBe(true);
        expect(match.getSelectedQueryIds().sort()).toEqual(["driver_license", "identity_card", "insurance"]);
        expect(match.getCandidates("identity_card")).toHaveLength(1);
        expect(match.getCandidates("identity_card")[0].getClaimPaths()).toEqual([["isOver18"]]);
        expect(match.getCandidates("insurance")[0].getDisclosure()).toBe("all");

        const presentations = await sdk.createVpToken(query, [identity, licence, insurance], {holder, nonce, audience});
        const identityClaims = presentations.get("identity_card")[0].getCredentials()[0].getClaims();
        expect(identityClaims).toEqual({isOver18: true});
        const licenceClaims = presentations.get("driver_license")[0].getCredentials()[0].getClaims();
        expect(Object.keys(licenceClaims).sort()).toEqual(["categories", "licenseNumber"]);

        // verifier side: the vp_token travels serialized
        const vpToken = JSON.stringify(presentations.toVpToken());
        const result = await sdk.verifyVpToken(vpToken, {query, nonce, audience});
        expect(result.errors).toEqual([]);
        expect(result.valid).toBe(true);
        expect(result.claims.identity_card).toEqual([{isOver18: true}]);
        expect(result.claims.insurance[0]).toMatchObject({provider: "My Auto Insurance"});
    });

    it("rejects a vp_token answering another request", async () => {
        const {identity} = await wallet();
        const query = {credentials: [identityQuery]};
        const vpToken = (await sdk.createVpToken(query, [identity], {holder, nonce, audience})).toVpToken();

        const replayed = await sdk.verifyVpToken(vpToken, {query, nonce: "other", audience});
        expect(reasons(replayed)).toEqual([VerificationFailureReason.INVALID_NONCE]);
        const otherVerifier = await sdk.verifyVpToken(vpToken, {query, nonce, audience: "https://evil.example"});
        expect(reasons(otherVerifier)).toEqual([VerificationFailureReason.INVALID_AUDIENCE]);
    });

    it("rejects a vp_token that does not satisfy the query", async () => {
        const {identity, licence} = await wallet();
        const query = {credentials: [identityQuery, licenceQuery]};

        // a required query is not answered
        const partial = {
            identity_card: [(await sdk.present(identity, {holder, nonce, audience, disclose: [["isOver18"]]})).serialize()],
        };
        expect(reasons(await sdk.verifyVpToken(partial, {query, nonce, audience})))
            .toEqual([VerificationFailureReason.QUERY_NOT_SATISFIED]);

        // the requested claim is withheld
        const withheld = {
            identity_card: [(await sdk.present(identity, {holder, nonce, audience, disclose: [["firstName"]]})).serialize()],
            driver_license: [(await sdk.present(licence, {holder, nonce, audience})).serialize()],
        };
        expect(reasons(await sdk.verifyVpToken(withheld, {query, nonce, audience})))
            .toEqual([VerificationFailureReason.QUERY_NOT_SATISFIED]);

        // a presentation answers an unknown query
        const unknown = {...withheld, other: withheld.driver_license};
        expect(reasons(await sdk.verifyVpToken(unknown, {query, nonce, audience})))
            .toContain(VerificationFailureReason.QUERY_NOT_SATISFIED);
    });

    it("rejects a presentation replayed from an earlier request", async () => {
        const {identity} = await wallet();
        const query = {credentials: [identityQuery]};
        const earlier = await sdk.present(identity, {holder, nonce: "earlier", audience, disclose: [["isOver18"]]});
        const result = await sdk.verifyVpToken({identity_card: [earlier.serialize()]}, {query, nonce, audience});
        expect(reasons(result)).toEqual([VerificationFailureReason.INVALID_NONCE]);
    });

    it("honours credential_sets alternatives", async () => {
        const {identity, licence} = await wallet();
        const query = {
            credentials: [licenceQuery, insuranceQuery],
            credential_sets: [{options: [["insurance"], ["driver_license"]]}],
        };
        // no insurance in the wallet: the second option is used
        const match = sdk.matchDcqlQuery(query, [identity, licence]);
        expect(match.canBeSatisfied()).toBe(true);
        expect(match.getSelectedQueryIds()).toEqual(["driver_license"]);

        const vpToken = (await match.createPresentations({holder, nonce, audience})).toVpToken();
        expect((await sdk.verifyVpToken(vpToken, {query, nonce, audience})).valid).toBe(true);
    });

    it("lets the holder choose among several candidates", async () => {
        const {identity, licence} = await wallet();
        const other = await new SdJwtVcIssuer(issuer).issue({
            vct: "https://example.com/credentials/identity", holder,
            claims: {isOver18: true, firstName: "Jane"},
        });
        const match = sdk.matchDcqlQuery({credentials: [identityQuery]}, [identity, licence, other]);
        expect(match.getCandidates("identity_card").map((c) => c.getCredentialIndex())).toEqual([0, 2]);

        const [presentation] = await match.createPresentation("identity_card", {
            holder, nonce, audience, selection: {identity_card: other},
        });
        expect(presentation.getCredentials()[0].getClaims()).toEqual({isOver18: true});
        await expect(match.createPresentation("identity_card", {
            holder, nonce, audience, selection: {identity_card: [0, 1]},
        })).rejects.toThrow();
    });

    it("reports an unsatisfiable query", async () => {
        const {licence} = await wallet();
        const match = sdk.matchDcqlQuery({credentials: [identityQuery]}, [licence]);
        expect(match.canBeSatisfied()).toBe(false);
        expect(match.getFailures("identity_card")[0].reasons).toContain("format_or_meta");
        await expect(match.createPresentations({holder, nonce, audience}))
            .rejects.toBeInstanceOf(DcqlNotSatisfiableError);
    });
});
