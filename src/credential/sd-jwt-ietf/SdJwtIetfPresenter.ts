import {IPresentationRequest} from "../../core/IPresentationRequest";
import {ICredentialPresenter} from "../../core/ICredentialPresenter";
import {JoseW3cCredential} from "../jose-w3c/JoseW3cCredential";
import {
    W3cEnvelopedVerifiableCredential,
    W3cVerifiablePresentation
} from "../../core/types/w3c/W3cVerifiablePresentation";
import {JoseW3cPresentation} from "../jose-w3c/JoseW3cPresentation";
import {JoseW3cPresentationOptions} from "../jose-w3c/JoseW3cPresenter";
import {SdJwtIetfCredential} from "./SdJwtIetfCredential";
import {SdJwtIetfPresentation} from "./SdJwtIetfPresentation";
import {EnvelopedJoseCredential} from "../jose-w3c/EnvelopedJoseCredential";
import {SDJwtVcInstance} from "@sd-jwt/sd-jwt-vc";
import {digest, generateSalt} from "@sd-jwt/crypto-browser";
import {Extensible, PresentationFrame, SDJwtInstance} from "@sd-jwt/core";
import {base64url} from "jose";
import {IIdentity} from "../../core/ISigner";
import {ISdJwtCryptoSigner} from "./SdJwtIetfVerifier";

export interface SdJwtIetfPresentationOptions
    <TClaims extends Record<string, unknown> = Record<string, unknown>>
    extends IPresentationRequest
{
    /*
    holder: ICryptoPresentationSigner<
        string,
        SdJwtIetfPresentation<TClaims>,
        SdJwtIetfPresentationOptions<TClaims>
    >,

     */
    holder: IIdentity & ISdJwtCryptoSigner,

    issuedAt?: Date

    /**
     * If omitted, all disclosable claims are disclosed.
     */
    disclosedClaims?: PresentationFrame<TClaims>
}

export class SdJwtIetfPresenter<TClaims extends Extensible>
    implements ICredentialPresenter<
        SdJwtIetfCredential,
        SdJwtIetfPresentation<TClaims>,
        SdJwtIetfPresentationOptions
    >
{
    async issuePresentation(
        credential: SdJwtIetfCredential,
        options: SdJwtIetfPresentationOptions<TClaims>
    ): Promise<SdJwtIetfPresentation<TClaims>> {
        if (credential.getFormat() !== "vc+sd-jwt") {
            throw new Error("Credential format not supported");
        }

        // A key binding JWT with an absent or empty `aud` is rejected by the
        // verifier as structurally invalid, with an error that points at the
        // signature rather than at the audience. Fail here instead.
        if (!options.audience) {
            throw new Error("An audience is required to bind the presentation to its verifier");
        }

        const holder = options.holder;
        const signer = await holder.getSdJwtSigner();
        const alg = await holder.getAlgorithm();

        //const signer = await JwkSdJwtIetfCrypto.createSdJwtSignerFromJwk(this.privateJwk);
        const instance = new SDJwtVcInstance({
            hasher: digest,
            hashAlg: 'sha-256',
            kbSignAlg: alg,
            kbSigner: signer,
            saltGenerator: () => base64url.encode(globalThis.crypto.getRandomValues(new Uint8Array(16))),
        });

        const providedIat = options.issuedAt
        const iat = providedIat ? providedIat.getTime() : new Date().getTime();
        const jwt = await instance.present(
            credential.serialize(),
            options.disclosedClaims,
            {
                kb: {
                    payload: {
                        nonce: options.nonce,
                        iat: iat,
                        aud: options.audience
                    }
                }
            })
        return SdJwtIetfPresentation.fromCompact(jwt)
    }

}