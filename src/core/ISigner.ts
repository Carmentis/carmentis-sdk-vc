import { CredentialFormat } from "./CredentialFormat";

/**
 * A key/identity capable of producing signatures or proofs.
 *
 * Reused for both issuer signing and holder (presentation) signing —
 * structurally identical, but the two are different security domains
 * (issuance key vs. holder-bound wallet key). Callers should not treat
 * an `ISigner` used for issuance and one used for holder binding as
 * interchangeable even though the interface is shared.
 *
 * `sign()` is intentionally low-level (raw bytes in, raw signature out):
 * it is the responsibility of the format-specific caller (`IIssuer`,
 * `IHolder`) to construct the correct payload to sign
 * beforehand — e.g. a JWS signing input for JWT/SD-JWT, or a COSE
 * `Sig_structure` over the `SessionTranscript` for mDoc. `ISigner` itself
 * has no opinion on that structure.
 */
export interface ISigner<TPayload = Uint8Array, TSignature = Uint8Array> {
  getSupportedCredentialFormats(): CredentialFormat[];
  /** Produces the raw signature/proof over `payload`, per the signer's key/format. */
  sign(payload: TPayload): Promise<TSignature>;
}
