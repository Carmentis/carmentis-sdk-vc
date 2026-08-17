
import { JwtW3cCredential } from "./JwtW3cCredential";
import {ICredentialParser} from "../../core/ICredentialParser";
import {CredentialFormat} from "../../core/CredentialFormat";
import {ICredential} from "../../core/ICredential";

export class JwtW3cParser implements ICredentialParser {
  getSupportedCredentialFormats(): CredentialFormat[] {
    return ["jwt_vc_json"];
  }

  async parse(
    raw: string | Uint8Array,
    format: CredentialFormat
  ): Promise<ICredential> {
    if (format !== "jwt_vc_json") {
      throw new Error(`Unsupported format: ${format}`);
    }

    const jwt = typeof raw === "string" ? raw : new TextDecoder().decode(raw);
    return JwtW3cCredential.fromCompactJwt(jwt);
  }
}
