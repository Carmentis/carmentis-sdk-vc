import {JoseW3cCredential} from "../../../credential/jose-w3c/JoseW3cCredential";
import {JoseW3cPresentation} from "../../../credential/jose-w3c/JoseW3cPresentation";
import {CryptoEncoderFactory, PrivateSignatureKey, PublicSignatureKey} from "@cmts-dev/carmentis-sdk-core";
import {base64url} from "jose";
import {
    IIdentity
} from "../../ISigner";
import {W3cVerifiableCredential} from "../../types/w3c/W3cVerifiableCredential";
import {
    IW3cCredentialSigner,
    IW3cCredentialVerifier,
    IW3cPresentationSigner,
    IW3cPresentationVerifier
} from "../../types/w3c/W3cJoseCrypto";

export class CarmentisJoseW3cCrypto
    implements
        IIdentity,
        IW3cCredentialSigner,
        IW3cCredentialVerifier,
        IW3cPresentationSigner,
        IW3cPresentationVerifier

{

    static async fromPrivateSignatureKey(sk: PrivateSignatureKey): Promise<CarmentisJoseW3cCrypto> {
        return new CarmentisJoseW3cCrypto(sk, await sk.getPublicKey())
    }

    static async fromPublicSignatureKey(pk: PublicSignatureKey): Promise<CarmentisJoseW3cCrypto> {
        return new CarmentisJoseW3cCrypto(undefined, pk)
    }

    private constructor(
        private readonly sk: PrivateSignatureKey | undefined,
        private readonly pk: PublicSignatureKey
    ) {
    }


    getIdentity(): Promise<string> {
        const encoder = CryptoEncoderFactory.defaultStringSignatureEncoder();
        return encoder.encodePublicKey(this.pk)
    }


    async signCredential(payload: W3cVerifiableCredential): Promise<JoseW3cCredential> {
        return JoseW3cCredential.fromCompactJwt(
            await this.createSignedJwt(payload)
        )
    }

    async signPresentation(payload: any): Promise<JoseW3cPresentation> {
        return JoseW3cPresentation.fromCompactJwt(
            await this.createSignedJwt(payload)
        )
    }

    async verifyCredentialIssuerSignature(credential: JoseW3cCredential): Promise<boolean> {
        const jwt = credential.serialize();
        return this.verifyJwt(jwt)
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
        const jwt = presentation.serialize();
        return this.verifyJwt(jwt);
    }

    private async verifyJwt(jwt: string) {
        const [header, payload, encodedSig] = jwt.split('.');
        const signature = base64url.decode(encodedSig);
        const signingInput = `${header}.${payload}`;
        const bytes = new TextEncoder().encode(signingInput)
        return await this.pk.verify(bytes, signature)
    }

    private async createSignedJwt(payload: object) {
        if (!this.sk) throw new Error('Signing key is not available')
        const header = {alg: 'ES256K', typ: 'JWT'};
        const signingInput = `${this.b64urlJson(header)}.${this.b64urlJson(payload)}`;
        const bytes = new TextEncoder().encode(signingInput)
        const signature = base64url.encode(await this.sk.sign(bytes));
        return `${signingInput}.${signature}`
    }


    private b64urlJson(obj: unknown): string {
        return base64url.encode(new TextEncoder().encode(JSON.stringify(obj)));
    }


}