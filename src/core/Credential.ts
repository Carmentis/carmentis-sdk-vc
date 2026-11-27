import type {DcqlCredential} from "dcql";
import type {CredentialFormat} from "./CredentialFormat";
import type {HolderBinding} from "./HolderBinding";

/**
 * A credential, whatever its format. Parsing a credential does NOT
 * verify it: use a verifier (or `VcSdk.verifyCredential`) for that.
 */
export interface Credential<TClaims extends Record<string, unknown> = Record<string, unknown>> {
    getFormat(): CredentialFormat;

    getIssuer(): string;

    /** Subject (`sub`, W3C `credentialSubject.id`), when the credential names one. */
    getSubject(): string | undefined;

    /** Types of the credential: the `vct` of a SD-JWT VC, the W3C `type` list. */
    getTypes(): string[];

    /**
     * The claims about the subject, without the format metadata
     * (`iss`, `vct`, `cnf`, `@context`...). For a W3C credential, the
     * members of `credentialSubject` except `id`. For a selectively
     * disclosable credential, only the disclosed claims.
     */
    getClaims(): TClaims;

    getIssuedAt(): Date | undefined;

    getValidFrom(): Date | undefined;

    getValidUntil(): Date | undefined;

    /** Key the credential is bound to, `undefined` for a bearer credential. */
    getHolderBinding(): HolderBinding | undefined;

    isSelectivelyDisclosable(): boolean;

    /** Wire representation (compact JWT, compact SD-JWT...). */
    serialize(): string;

    /** The credential as seen by the DCQL engine. */
    toDcqlCredential(): DcqlCredential;
}
