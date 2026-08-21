import { W3cVerifiableCredential } from "../../../core/types/w3c/W3cVerifiableCredential";
import { SdJwtDigestAlgorithm } from "./SdJwtDigestAlgorithm";

/**
 * Payload of the issuer-signed JWT of an SD-JWT carrying the W3C VC
 * data model.
 *
 * Same shape as `JwtW3cCredentialPayload` — the `vc` claim is the very
 * same `W3cVerifiableCredential` — except that blinded members of
 * `vc.credentialSubject` are replaced by digests listed in an `_sd`
 * array, and the digest algorithm is announced at the payload root.
 */
export interface SdJwtW3cCredentialPayload {
  iss: string;
  sub?: string;
  aud?: string | string[];
  iat?: number;
  exp?: number;
  nbf?: number;
  jti?: string;

  /**
   * Algorithm used for every `_sd` digest in this payload. Absent only
   * when nothing is blinded.
   */
  _sd_alg?: SdJwtDigestAlgorithm;

  vc: W3cVerifiableCredential;

  [key: string]: unknown;
}
