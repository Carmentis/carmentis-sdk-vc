import { Claim } from "./Claim";
import { ClaimFilter } from "./ClaimFilter";
import { CredentialFormat } from "./CredentialFormat";
import { IIssuerVerifier } from "./IIssuerVerifier";

export interface ICredential<
  TSubjectIdentity = unknown,
  TIssuerIdentity = unknown
> {
  /**
   * The credential's own format. Needed to route a heterogeneous
   * array of credentials (JWT-VC + SD-JWT + mDoc mixed, as held by
   * a wallet) to the right verifier/matcher/presentation builder
   * without falling back to `instanceof` on concrete classes.
   */
  getFormat(): CredentialFormat;

  getSubjectIdentity(): TSubjectIdentity;
  getIssuerIdentity(): TIssuerIdentity;

  /** Identity/key material of the issuer, usable to verify this credential's signature. */
  getIssuerVerifier(): IIssuerVerifier<TIssuerIdentity>;

  getClaims(filter?: ClaimFilter): Claim[];

  /** Undefined when the format/issuance does not carry an issuance timestamp. */
  getIssuedAt(): Date | undefined;

  /** Undefined when the credential does not carry an expiration. */
  getValidUntil(): Date | undefined;

  /**
   * Checks if the credential is secured.
   *
   * An unsigned credential is not secured.
   */
  isSecured(): boolean;

  /**
   * Returns true if the credential supports selective disclosure.
   *
   * This is a format-agnostic check that does not require the credential
   * to be parsed or verified.
   */
  isSupportingSelectiveDisclosure(): boolean;

  /**
   * Returns the wire-transmissible serialized form of the credential
   * (compact JWT, compact SD-JWT with disclosures, CBOR mDoc, ...),
   * in whatever encoding is canonical for its format.
   */
  serialize(): string | Uint8Array;
}
