import { Claim } from "./Claim";
import { CredentialFormat } from "./CredentialFormat";

/**
 * A built presentation, ready to be embedded in a `vp_token` (or
 * equivalent transport). Distinct from `ICredential`: for SD-JWT this
 * wraps the credential + selected disclosures + KB-JWT; for mDoc this
 * is a COSE-signed `DeviceResponse` over the `SessionTranscript`; for
 * W3C it's a VP with its own proof — none of which is "a credential".
 */
export interface IPresentation {
  getFormat(): CredentialFormat;
  serialize(): string | Uint8Array;
  getDisclosedClaims(): Claim[];
}
