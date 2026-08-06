import { Base64 } from "./Base64";

export class JwkParser {
    static parse(jwk: string) {
        return JSON.parse(Base64.decodeString(jwk, Base64.URL));
    }
}
