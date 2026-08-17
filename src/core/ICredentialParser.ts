import { CredentialFormat } from "./CredentialFormat";
import { ICredential } from "./ICredential";

/**
 * Parses a raw credential received over the wire (compact JWT/SD-JWT string,
 * CBOR mDoc bytes, ...) back into an `ICredential`. The counterpart of
 * `ICredential.serialize()` — required to reach `ICredentialVerifier.verify()`
 * from an actual network payload (issuance response, wallet storage, VP token
 * content) rather than only from freshly-issued in-memory credentials.
 */
export interface ICredentialParser {
  getSupportedCredentialFormats(): CredentialFormat[];
  parse(
    raw: string | Uint8Array,
    format: CredentialFormat
  ): Promise<ICredential>;
}
