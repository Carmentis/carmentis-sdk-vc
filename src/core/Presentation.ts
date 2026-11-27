import type {Credential} from "./Credential";
import type {CredentialFormat} from "./CredentialFormat";

/**
 * A presentation: one or more credentials proven by their holder to a
 * verifier (`audience`) for a given request (`nonce`). Parsing a
 * presentation does NOT verify it.
 */
export interface Presentation {
    /** Format of the presented credential(s). */
    getFormat(): CredentialFormat;

    /** Identifier of the holder, when the format carries one. */
    getHolder(): string | undefined;

    getNonce(): string | undefined;

    getAudience(): string[];

    getIssuedAt(): Date | undefined;

    /** Presented credentials, restricted to the disclosed claims. */
    getCredentials(): Credential[];

    /** Wire representation, as put in a `vp_token`. */
    serialize(): string;
}
