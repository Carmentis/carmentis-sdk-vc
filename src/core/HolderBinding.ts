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
 * What an issuer receives to bind a credential to its holder: the
 * holder's signer when issuing locally (tests, self-issuance), or the
 * binding read from the OID4VCI proof of possession.
 */
export type HolderBindingInput = Signer | HolderBinding;

function isSigner(value: HolderBindingInput): value is Signer {
    return typeof (value as Signer).sign === "function";
}

/** Normalizes a holder binding input into a `HolderBinding`. */
export async function toHolderBinding(input: HolderBindingInput): Promise<HolderBinding> {
    if (isSigner(input)) return {jwk: await input.getPublicJwk()};
    return input;
}

/** Identifier of the holder, when the binding names one. */
export async function holderIdentifierOf(input: HolderBindingInput): Promise<string | undefined> {
    if (isSigner(input)) return input.getIdentifier();
    return "kid" in input ? input.kid : undefined;
}
