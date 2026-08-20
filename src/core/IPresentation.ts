import { Claim } from "./Claim";
import { CredentialFormat } from "./CredentialFormat";
import {ICredential} from "./ICredential";
import {ClaimFilter} from "./ClaimFilter";

/**
 * A built presentation, ready to be embedded in a `vp_token` (or
 * equivalent transport). Distinct from `ICredential`: for SD-JWT this
 * wraps the credential + selected disclosures + KB-JWT; for mDoc this
 * is a COSE-signed `DeviceResponse` over the `SessionTranscript`; for
 * W3C it's a VP with its own proof — none of which is "a credential".
 */
export interface IPresentation  {
  getNonce(): string;
  getAudience(): string[];
  /**
   * The credential's own format. Needed to route a heterogeneous
   * array of credentials (JWT-VC + SD-JWT + mDoc mixed, as held by
   * a wallet) to the right verifier/matcher/presentation builder
   * without falling back to `instanceof` on concrete classes.
   */
  getFormat(): CredentialFormat;

  getHolderIdentity(): string;
  getCredentialIssuerIdentity(): string;
  getAudienceIdentity(): string;
  getCredentialSubjectIdentity(): string;

  getClaims(filter?: ClaimFilter): Claim[];

  /** Undefined when the format/issuance does not carry an issuance timestamp. */
  getCredentialIssuedAt(): Date | undefined;
  getPresentationIssuedAt(): Date | undefined;



  /** Undefined when the credential does not carry an expiration. */
  getCredentialValidUntil(): Date | undefined;
  getPresentationValidUntil(): Date | undefined;



  /**
   * Checks if the credential is secured.
   *
   * An unsigned credential is not secured.
   */
  isSecured(): boolean;

  /**
   * Returns the wire-transmissible serialized form of the credential
   * (compact JWT, compact SD-JWT with disclosures, ...),
   * in whatever encoding is canonical for its format.
   */
  serialize(): string;
}
