import {IPresentationVerifier} from "../../core/IPresentationVerifier";
import {SdJwtIetfPresentation} from "./SdJwtIetfPresentation";
import {SDJwtInstance, Signer, Verifier} from "@sd-jwt/core";
import {digest} from "@sd-jwt/crypto-browser";
import {SDJwtVcInstance} from "@sd-jwt/sd-jwt-vc";
import {match, P} from "ts-pattern";
import {CredentialVerificationFailureReason} from "../../core/CredentialVerificationFailureReason";
import {VerificationResult} from "../../core/VerificationResult";

export interface ISdJwtCryptoSigner {
    getSdJwtSigner(): Promise<Signer>,
    getAlgorithm(): Promise<string>,
}

export interface ISdJwtCryptoVerifier {
    getSdJwtVerifier(): Promise<Verifier>,
    getAlgorithm(): Promise<string>,
}

export interface SdJwtIetfVerifierOptions {
    issuer: ISdJwtCryptoVerifier,
    holder: ISdJwtCryptoVerifier,
    nonce: string,
}

type VerificationErrorCode = 'HASHER_NOT_FOUND' | 'VERIFIER_NOT_FOUND' | 'INVALID_SD_JWT' | 'INVALID_JWT_FORMAT' | 'JWT_NOT_YET_VALID' | 'JWT_EXPIRED' | 'INVALID_JWT_SIGNATURE' | 'MISSING_REQUIRED_CLAIMS' | 'KEY_BINDING_JWT_MISSING' | 'KEY_BINDING_VERIFIER_NOT_FOUND' | 'KEY_BINDING_SIGNATURE_INVALID' | 'KEY_BINDING_SD_HASH_INVALID' | 'STATUS_VERIFICATION_FAILED' | 'STATUS_INVALID' | 'VCT_VERIFICATION_FAILED' | 'UNKNOWN_ERROR';


export class SdJwtIetfVerifier
    implements IPresentationVerifier<
        SdJwtIetfPresentation<any>
    > {


    async verifyPresentation(
        presentation: SdJwtIetfPresentation<any>,
        options: SdJwtIetfVerifierOptions
    ): Promise<VerificationResult> {
        const verifier = await options.issuer.getSdJwtVerifier();
        const kbVerifier = await options.holder.getSdJwtVerifier();
        const instance = new SDJwtVcInstance({
            hasher: digest,
            hashAlg: 'sha-256',
            verifier,
            kbVerifier
        });

        const sdjwt = presentation.serialize();
        const result = await instance.safeVerify(sdjwt, {
            currentDate: new Date().getTime(),
            keyBindingNonce: options.nonce,
        })

        if (result.success) {
            return { valid: true }
        } else {
            const reasons = []
            for (let code of result.errors.map(e => e.code)) {
                const reason = match(code)
                    .with(
                        P.union(
                            "INVALID_SD_JWT",
                            "INVALID_JWT_FORMAT",
                        ),
                        () => CredentialVerificationFailureReason.MALFORMED
                    )
                    .with(
                        P.union(
                            "KEY_BINDING_JWT_MISSING",
                            "KEY_BINDING_SD_HASH_INVALID",
                            "KEY_BINDING_SIGNATURE_INVALID",
                            "KEY_BINDING_VERIFIER_NOT_FOUND"
                        ),
                        () => CredentialVerificationFailureReason.INVALID_HOLDER_BINDING
                    )
                    .otherwise(
                        () => CredentialVerificationFailureReason.UNKNOWN
                    )
                reasons.push(reason)
            }
            return { valid: false, reasons }
        }

    }

}