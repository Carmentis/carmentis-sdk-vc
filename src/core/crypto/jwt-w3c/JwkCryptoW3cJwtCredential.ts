import {JoseW3cCredential} from "../../../credential/jose-w3c/JoseW3cCredential";
import {JoseW3cPresentation} from "../../../credential/jose-w3c/JoseW3cPresentation";
import {JwtW3cCredentialPayload} from "../../types/w3c/jose/JwtW3cCredentialPayload";
import {JwtW3cPresentationPayload} from "../../types/w3c/jose/JwtW3cPresentationPayload";
import {base64url, CompactSign, JWK, jwtVerify, SignJWT} from "jose";
import {
    ICryptoCredentialSigner,
    ICryptoCredentialVerifier,
    ICryptoPresentationSigner,
    ICryptoPresentationVerifier
} from "../../ISigner";
import {W3cVerifiableCredential} from "../../types/w3c/W3cVerifiableCredential";

export class JwkCryptoW3cJwtCredential
    implements ICryptoCredentialVerifier<JoseW3cCredential>,
        ICryptoPresentationVerifier<JoseW3cPresentation>,
        ICryptoCredentialSigner<W3cVerifiableCredential, JoseW3cCredential>,
        ICryptoPresentationSigner<JwtW3cPresentationPayload, JoseW3cPresentation> {
    static fromPrivateAndPublicJwk(privateJwk: JWK, publicJwk: JWK): JwkCryptoW3cJwtCredential {
        return new JwkCryptoW3cJwtCredential(privateJwk, publicJwk)
    }


    private constructor(
        private readonly privateJwk: JWK,
        private readonly publicJwk: JWK
    ) {
    }

    async getIdentity(): Promise<string> {
        return `did:jwk:${base64url.encode(JSON.stringify(this.publicJwk))}`;
    }

    async signCredential(payload: W3cVerifiableCredential): Promise<JoseW3cCredential> {
        if (!this.privateJwk.alg) {
            throw new Error('JWK algorithm not specified')
        }
        const jwt = await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)),)
            .setProtectedHeader({alg: this.privateJwk.alg, typ: 'vc+jwt'})
            .sign(this.privateJwk)
        return JoseW3cCredential.fromCompactJwt(jwt)
    }

    async signPresentation(presentation: JwtW3cPresentationPayload): Promise<JoseW3cPresentation> {
        throw new Error('Method not implemented.')
    }

    async verifyCredentialIssuerEmission(credential: JoseW3cCredential): Promise<boolean> {
        return this.verifyJwt(credential.serialize())
    }

    async verifyPresentationIssuerEmission(presentation: JoseW3cPresentation): Promise<boolean> {
        const credentialsContainedInPresentation = presentation.getCredentials();
        for (let credential of credentialsContainedInPresentation) {
            const jwt = credential.serialize();
            const verified = await this.verifyJwt(jwt)
            if (!verified) {
                return false
            }
        }
        return true
    }

    async verifyPresentationHolderBinding(presentation: JoseW3cPresentation): Promise<boolean> {
        return this.verifyJwt(presentation.serialize())
    }

    private async verifyJwt(jwt: string): Promise<boolean> {
        try {
            await jwtVerify(jwt, this.publicJwk)
        } catch (e) {
            return false
        }
        return true
    }
}