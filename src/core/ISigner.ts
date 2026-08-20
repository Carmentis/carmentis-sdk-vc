import {JwtW3cCredentialPayload} from "../credential/jwt-w3c/types/JwtW3cCredentialPayload";
import {JwtW3cCredential} from "../credential/jwt-w3c/JwtW3cCredential";
import {ICredential} from "./ICredential";
import {base64url, JWK, jwtVerify, SignJWT} from "jose";
import {CryptoEncoderFactory, PrivateSignatureKey, PublicSignatureKey} from "@cmts-dev/carmentis-sdk-core";
import {JwtW3cPresentationPayload} from "../credential/jwt-w3c/types/JwtW3cPresentationPayload";
import {JwtW3cPresentation} from "../credential/jwt-w3c/JwtW3cPresentation";
import {IPresentation} from "./IPresentation";

export interface ICryptoCredentialSigner<TCredentialIn, TCredential> {
    getIdentity(): Promise<string>
    signCredential(payload: TCredentialIn): Promise<TCredential>
}


export interface ICryptoPresentationSigner<TPresentationIn, TPresentation extends IPresentation> {
    getIdentity(): Promise<string>
    signPresentation(payload: TPresentationIn): Promise<TPresentation>
}

export interface ICryptoCredentialVerifier<TCredential extends ICredential> {
    getIdentity(): Promise<string>
    verifyCredentialIssuerEmission(credential: TCredential): Promise<boolean>
}

export interface ICryptoPresentationVerifier<TPresentation extends IPresentation> {
    getIdentity(): Promise<string>
    verifyPresentationHolderBinding(presentation: TPresentation): Promise<boolean>
    verifyPresentationIssuerEmission(presentation: TPresentation): Promise<boolean>
}


export class CarmentisCryptoW3cJwt
    implements
        ICryptoCredentialVerifier<JwtW3cCredential>,
        ICryptoPresentationVerifier<JwtW3cPresentation>,
        ICryptoCredentialSigner<JwtW3cCredentialPayload, JwtW3cCredential>,
        ICryptoPresentationSigner<JwtW3cPresentationPayload, JwtW3cPresentation>
{

    static async fromPrivateSignatureKey(sk: PrivateSignatureKey): Promise<CarmentisCryptoW3cJwt> {
        return new CarmentisCryptoW3cJwt(sk, await sk.getPublicKey())
    }

    static async fromPublicSignatureKey(pk: PublicSignatureKey): Promise<CarmentisCryptoW3cJwt> {
        return new CarmentisCryptoW3cJwt(undefined, pk)
    }

    private constructor(
        private readonly sk: PrivateSignatureKey | undefined,
        private readonly pk: PublicSignatureKey
    ) {}


    getIdentity(): Promise<string> {
        const encoder = CryptoEncoderFactory.defaultStringSignatureEncoder();
        return encoder.encodePublicKey(this.pk)
    }



    async signCredential(payload: JwtW3cCredentialPayload): Promise<JwtW3cCredential> {
        return JwtW3cCredential.fromCompactJwt(
            await this.createSignedJwt(payload)
        )
    }

    async signPresentation(payload: JwtW3cPresentationPayload): Promise<JwtW3cPresentation> {
        return JwtW3cPresentation.fromCompactJwt(
            await this.createSignedJwt(payload)
        )
    }

    async verifyCredentialIssuerEmission(credential: JwtW3cCredential): Promise<boolean> {
        const jwt = credential.serialize();
        return this.verifyJwt(jwt)
    }

    async verifyPresentationIssuerEmission(presentation: JwtW3cPresentation): Promise<boolean> {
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

    async verifyPresentationHolderBinding(presentation: JwtW3cPresentation): Promise<boolean> {
        const jwt = presentation.serialize();
        return this.verifyJwt(jwt);
    }

    private async verifyJwt(jwt: string) {
        const [header, payload , encodedSig] = jwt.split('.');
        const signature = base64url.decode(encodedSig);
        const signingInput = `${header}.${payload}`;
        const bytes = new TextEncoder().encode(signingInput)
        return await this.pk.verify(bytes, signature)
    }

    private async createSignedJwt(payload: object) {
        if (!this.sk) throw new Error('Signing key is not available')
        const header = { alg: 'ES256K', typ: 'JWT' };
        const signingInput = `${this.b64urlJson(header)}.${this.b64urlJson(payload)}`;
        const bytes = new TextEncoder().encode(signingInput)
        const signature = base64url.encode(await this.sk.sign(bytes));
        return `${signingInput}.${signature}`
    }


    private b64urlJson(obj: unknown): string {
        return base64url.encode(new TextEncoder().encode(JSON.stringify(obj)));
    }



}

export class JwkCryptoW3cJwtCredential
    implements
        ICryptoCredentialVerifier<JwtW3cCredential>,
        ICryptoPresentationVerifier<JwtW3cPresentation>,
        ICryptoCredentialSigner<JwtW3cCredentialPayload, JwtW3cCredential>,
        ICryptoPresentationSigner<JwtW3cPresentationPayload, JwtW3cPresentation>
{
    static fromPrivateAndPublicJwk(privateJwk: JWK, publicJwk: JWK): JwkCryptoW3cJwtCredential {
        return new JwkCryptoW3cJwtCredential(privateJwk, publicJwk)
    }


    private constructor(
        private readonly privateJwk: JWK,
        private readonly publicJwk: JWK
    ) {}

    async getIdentity(): Promise<string> {
        return `did:jwk:${base64url.encode(JSON.stringify(this.publicJwk))}`;
    }

    async signCredential(payload: JwtW3cCredentialPayload): Promise<JwtW3cCredential> {
        if (!this.privateJwk.alg) {
            throw new Error('JWK algorithm not specified')
        }
        const jwt = await new SignJWT(payload)
            .setProtectedHeader({ alg: this.privateJwk.alg, typ: 'JWT' })
            .sign(this.privateJwk)
        return JwtW3cCredential.fromCompactJwt(jwt)
    }

    async signPresentation(presentation: JwtW3cPresentationPayload): Promise<JwtW3cPresentation> {
        throw new Error('Method not implemented.')
    }

    async verifyCredentialIssuerEmission(credential: JwtW3cCredential): Promise<boolean> {
        return this.verifyJwt(credential.serialize())
    }

    async verifyPresentationIssuerEmission(presentation: JwtW3cPresentation): Promise<boolean> {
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

    async verifyPresentationHolderBinding(presentation: JwtW3cPresentation): Promise<boolean> {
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