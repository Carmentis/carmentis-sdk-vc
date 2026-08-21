import { SdJwtDisclosure } from "./SdJwtDisclosure";
import { SdJwtW3cCredentialPayload } from "./SdJwtW3cCredentialPayload";

/**
 * What an SD-JWT issuer hands to its crypto signer, i.e. the
 * `TPayload` of `ICryptoCredentialSigner` for this format.
 *
 * Unlike a plain JWT VC, an SD-JWT credential is not fully determined
 * by the signed payload: the disclosures are appended to the compact
 * serialization *after* signing, and are not covered by the signature
 * themselves (their digests are). A signer given only the payload
 * could therefore not produce a complete credential, hence this pair.
 *
 * Contract for an implementation: sign `payload` as a compact JWT,
 * then build the credential with
 * `SdJwtW3cCredential.fromParts(jwt, disclosures)`.
 */
export interface SdJwtW3cSigningInput {
  payload: SdJwtW3cCredentialPayload;
  disclosures: SdJwtDisclosure[];
}
