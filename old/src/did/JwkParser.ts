import { Base64 } from "../crypto/Base64";

export class JwkParser {
    static parse(jwk: string): Record<string, unknown> {
        return JSON.parse(Base64.decodeString(jwk, Base64.URL));
    }
}
