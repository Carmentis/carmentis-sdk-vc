import {JoseW3cCredential} from "../../../credential/jose-w3c/JoseW3cCredential";
import {JoseW3cPresentation} from "../../../credential/jose-w3c/JoseW3cPresentation";
import {JwtW3cCredentialPayload} from "../../types/w3c/jose/JwtW3cCredentialPayload";
import {JwtW3cPresentationPayload} from "../../types/w3c/jose/JwtW3cPresentationPayload";
import {CryptoEncoderFactory, PrivateSignatureKey, PublicSignatureKey} from "@cmts-dev/carmentis-sdk-core";
import {base64url} from "jose";
import {
    ICryptoCredentialSigner,
    ICryptoCredentialVerifier,
    ICryptoPresentationSigner,
    ICryptoPresentationVerifier
} from "../../ISigner";
import {W3cVerifiableCredential} from "../../types/w3c/W3cVerifiableCredential";

export class CarmentisCryptoW3cJwt
    implements ICryptoCredentialVerifier<JoseW3cCredential>,
        ICryptoPresentationVerifier<JoseW3cPresentation>,
        ICryptoCredentialSigner<W3cVerifiableCredential, JoseW3cCredential>,
        ICryptoPresentationSigner<JwtW3cPresentationPayload, JoseW3cPresentation> {

    static async fromPrivateSignatureKey(sk: PrivateSignatureKey): Promise<CarmentisCryptoW3cJwt> {
        return new CarmentisCryptoW3cJwt(sk, await sk.getPublicKey())
    }

    static async fromPublicSignatureKey(pk: PublicSignatureKey): Promise<CarmentisCryptoW3cJwt> {
        return new CarmentisCryptoW3cJwt(undefined, pk)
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

    async signPresentation(payload: JwtW3cPresentationPayload): Promise<JoseW3cPresentation> {
        return JoseW3cPresentation.fromCompactJwt(
            await this.createSignedJwt(payload)
        )
    }

    async verifyCredentialIssuerEmission(credential: JoseW3cCredential): Promise<boolean> {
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