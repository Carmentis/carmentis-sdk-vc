import type {PublicSignatureKey} from "@cmts-dev/carmentis-sdk-core";
import type {JWK} from "jose";
import type {Signer} from "../crypto/Signer";

/**
 * Key a credential is bound to: only the owner of this key can present
 * the credential.
 *
 * - `jwk`: the public key itself (`cnf.jwk`), the most interoperable form.
 * - `kid`: an identifier resolved to a key (`cnf.kid`, W3C `credentialSubject.id`).
 */
export type HolderBinding = { jwk: JWK } | { kid: string };

/**
 * What an issuer receives to bind a credential to its holder:
 * - the holder's public key: a Carmentis `PublicSignatureKey`, e.g. a
 *   `JwkPublicSignatureKey` built from the OID4VCI proof of possession;
 * - the holder's signer, when issuing locally (tests, self-issuance);
 * - a binding already extracted from the proof (`{jwk}` / `{kid}`).
 */
export type HolderBindingInput = HolderBinding | Signer | PublicSignatureKey;
