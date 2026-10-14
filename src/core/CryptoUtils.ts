import {ICredential} from "./ICredential";
import {decodeJwk} from "../credential/did/DidJwkResolver";
import {CryptoEncoderFactory} from "@cmts-dev/carmentis-sdk-core";
import {IPresentation} from "./IPresentation";
import {ICredentialVerifier} from "./ICredentialVerifier";
import {CarmentisJoseW3cCrypto} from "./crypto/jose-w3c/CarmentisJoseW3cCrypto";
import {JwkJoseW3cCrypto} from "./crypto/jose-w3c/JwkJoseW3cCrypto";
import {ICryptoCredentialVerifier} from "./ISigner";

export class CryptoUtils {
    static async createVerifierToVerifyCredential(credential: ICredential): Promise<ICryptoCredentialVerifier<ICredential>> {
        const issuer = credential.getIssuerIdentity();
        const format = credential.getFormat();
        if (format === 'jwt_vc_json') {
            if (issuer.startsWith('did:jwk')) {
                const jwk = decodeJwk(issuer);
                return JwkJoseW3cCrypto.fromPublicJwk(jwk);
            } else if (issuer.startsWith('cmts:')) {
                const encoder = CryptoEncoderFactory.defaultStringSignatureEncoder();
                return CarmentisJoseW3cCrypto.fromPublicSignatureKey(await encoder.decodePublicKey(issuer));
            } else {
                throw new Error(`Unsupported issuer format: ${issuer}`);
            }
        } else {
            throw new Error(`Unsupported credential format: ${format}`);
        }
    }


    static async createVerifierToVerifyPresentationIssuerSignature(presentation: IPresentation) {
        const issuer = presentation.getIssuerIdentity();
        const format = presentation.getFormat();
        if (format === 'jwt_vc_json') {
            if (issuer.startsWith('did:jwk')) {
                const jwk = decodeJwk(issuer);
                return JwkJoseW3cCrypto.fromJwk(jwk);
            } else if (issuer.startsWith('cmts:')) {
                const encoder = CryptoEncoderFactory.defaultStringSignatureEncoder();
                return CarmentisJoseW3cCrypto.fromPublicSignatureKey(await encoder.decodePublicKey(issuer));
            }
        } else {
            throw new Error('Unsupported credential format');
        }
    }

    static async createVerifierToVerifyPresentationSubjectSignature(presentation: IPresentation) {
        const issuer = presentation.getHolderIdentity();
        const format = presentation.getFormat();
        if (format === 'jwt_vc_json') {
            if (issuer.startsWith('did:jwk')) {
                const jwk = decodeJwk(issuer);
                return JwkJoseW3cCrypto.fromJwk(jwk);
            } else if (issuer.startsWith('cmts:')) {
                const encoder = CryptoEncoderFactory.defaultStringSignatureEncoder();
                return CarmentisJoseW3cCrypto.fromPublicSignatureKey(await encoder.decodePublicKey(issuer));
            }
        } else {
            throw new Error('Unsupported credential format');
        }
    }
}