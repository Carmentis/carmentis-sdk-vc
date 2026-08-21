import {JoseW3cCredential} from "../JoseW3cCredential";

export class EnvelopedJoseCredential {
    static JWT_PREFIX = "data:application/vc+jwt,"
    static encodeJwtCredentialToUri(credential: JoseW3cCredential): string {
        return `${this.JWT_PREFIX}${credential.serialize()}`
    }

    static decodeUriToJwtCredential(uri: string): JoseW3cCredential {
        const jwt = uri.replace(this.JWT_PREFIX, '')
        return JoseW3cCredential.fromCompactJwt(jwt)
    }
}