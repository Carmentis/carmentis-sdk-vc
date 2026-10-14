import {base64url, importJWK, JWK} from "jose";
import {IIdentity} from "../../ISigner";
import {W3cVerifiableCredential} from "../../types/w3c/W3cVerifiableCredential";
import {DisclosureFrame, SDJwtInstance, Signer, Verifier} from "@sd-jwt/core";
import {digest} from "@sd-jwt/crypto-browser";
import {SdJwtIetfCredential} from "../../../credential/sd-jwt-ietf/SdJwtIetfCredential";
import {Jwt} from "../../types/w3c/jose/Jwt";
import {SdJwtIetfPresentation} from "../../../credential/sd-jwt-ietf/SdJwtIetfPresentation";
import {SdJwtIetfPresentationOptions} from "../../../credential/sd-jwt-ietf/SdJwtIetfPresenter";
import {ISdJwtCryptoSigner, ISdJwtCryptoVerifier} from "../../../credential/sd-jwt-ietf/SdJwtIetfVerifier";

export interface JwkSdJwtIetfCryptoOptions {
    disclosureFrame: DisclosureFrame<W3cVerifiableCredential>
}

export class JwkSdJwtIetfCrypto
    implements
        IIdentity,

        ISdJwtCryptoSigner,
        ISdJwtCryptoVerifier
{

    static async createSdJwtSignerFromJwk(jwk: JsonWebKey): Promise<Signer> {
        const privateKey = await importJWK(jwk, undefined, {
            extractable: true,
        }) as CryptoKey;
        return async (data: string) => {

            const encoder = new TextEncoder();
            const rawData = encoder.encode(data);
            const sig = await crypto.subtle.sign(
                'Ed25519',
                privateKey,
                rawData,
            );
            const signature = base64url.encode(new Uint8Array(sig));
            return signature;
        };
    }

    static async createSdJwtVerifierFromJwk(jwk: JsonWebKey): Promise<Verifier> {
        const publicKey = await importJWK(jwk) as CryptoKey;
        return async (data: string, signature: string) => {

            const encoder = new TextEncoder();
            const rawData = encoder.encode(data);
            const verified = await crypto.subtle.verify(
                "Ed25519",
                publicKey,
                base64url.decode(signature) as BufferSource,
                rawData,
            );
            return verified
        };
    }

    static fromPrivateAndPublicJwk(privateJwk: JWK, publicJwk: JWK): JwkSdJwtIetfCrypto {
        return new JwkSdJwtIetfCrypto(privateJwk, publicJwk)
    }


    private constructor(
        private readonly privateJwk: JWK,
        private readonly publicJwk: JWK
    ) {
    }

    async getIdentity(): Promise<string> {
        return `did:jwk:${base64url.encode(JSON.stringify(this.publicJwk))}`;
    }

    async getAlgorithm(): Promise<string> {
        return this.publicJwk.alg!;
    }

    async getSdJwtSigner(): Promise<Signer> {
        return await JwkSdJwtIetfCrypto.createSdJwtSignerFromJwk(this.privateJwk);
    }

    async getSdJwtVerifier(): Promise<Verifier> {
        return await JwkSdJwtIetfCrypto.createSdJwtVerifierFromJwk(this.publicJwk);
    }


}