import type {PresentationFrame, VerificationError as SdJwtVerificationError} from "@sd-jwt/core";
import {SDJwtVcInstance} from "@sd-jwt/sd-jwt-vc";
import type {Credential} from "../../core/Credential";
import {CredentialFormat} from "../../core/CredentialFormat";
import {VcError, VcErrorCode} from "../../core/errors";
import type {HolderBinding} from "../../core/HolderBinding";
import type {Presentation} from "../../core/Presentation";
import {toNumericDate} from "../../core/time";
import {VerificationErrors, VerificationFailureReason, type VerificationResult} from "../../core/VerificationResult";
import type {SignatureVerifier} from "../../crypto/Signer";
import {claimPathsToPresentationFrame} from "../../dcql/DcqlClaimPaths";
import {Jws} from "../../jose/Jws";
import {isBoundTo, resolveHolderBinding} from "../../resolver/holderBinding";
import {checkCredentialStatus} from "../../status/checkCredentialStatus";
import {
    checkIssuerTrust,
    checkPresentationRequest,
    type CredentialFormatHandler,
    type PresentationRequest,
    type PresentationVerificationContext,
    type VerificationContext,
} from "../CredentialFormatHandler";
import {sdJwtHasher, sdJwtSaltGenerator, toSdJwtKbVerifier, toSdJwtSigner, toSdJwtVerifier} from "./sdJwtAdapters";
import {SD_JWT_VC_TYPES, SdJwtVcCredential} from "./SdJwtVcCredential";
import {SdJwtVcPresentation} from "./SdJwtVcPresentation";

/** Reasons of the `@sd-jwt` verification error codes. */
const ERROR_REASONS: Record<string, VerificationFailureReason> = {
    INVALID_SD_JWT: VerificationFailureReason.MALFORMED,
    INVALID_JWT_FORMAT: VerificationFailureReason.MALFORMED,
    MISSING_REQUIRED_CLAIMS: VerificationFailureReason.MALFORMED,
    INVALID_JWT_SIGNATURE: VerificationFailureReason.INVALID_SIGNATURE,
    JWT_NOT_YET_VALID: VerificationFailureReason.NOT_YET_VALID,
    JWT_EXPIRED: VerificationFailureReason.EXPIRED,
    KEY_BINDING_JWT_MISSING: VerificationFailureReason.INVALID_HOLDER_BINDING,
    KEY_BINDING_VERIFIER_NOT_FOUND: VerificationFailureReason.INVALID_HOLDER_BINDING,
    KEY_BINDING_SIGNATURE_INVALID: VerificationFailureReason.INVALID_HOLDER_BINDING,
    KEY_BINDING_SD_HASH_INVALID: VerificationFailureReason.INVALID_HOLDER_BINDING,
    STATUS_INVALID: VerificationFailureReason.REVOKED,
    STATUS_VERIFICATION_FAILED: VerificationFailureReason.STATUS_UNAVAILABLE,
};

function sdJwtErrorReason(error: SdJwtVerificationError): VerificationFailureReason {
    const message = error.message.toLowerCase();
    if (error.code.startsWith("KEY_BINDING") || message.includes("key binding") || message.includes("kb jwt")) {
        return VerificationFailureReason.INVALID_HOLDER_BINDING;
    }
    // `@sd-jwt` classifies "Invalid JWT Signature" as INVALID_SD_JWT
    if (message.includes("signature")) return VerificationFailureReason.INVALID_SIGNATURE;
    return ERROR_REASONS[error.code] ?? VerificationFailureReason.UNKNOWN;
}

function isSdJwt(raw: string): boolean {
    if (!raw.includes("~")) return false;
    const jwt = raw.slice(0, raw.indexOf("~"));
    if (!Jws.isCompactJws(jwt)) return false;
    try {
        const typ = Jws.decode(jwt).header.typ;
        return typ === undefined || SD_JWT_VC_TYPES.includes(typ);
    } catch {
        return false;
    }
}

/** IETF SD-JWT VC support (`dc+sd-jwt`). */
export class SdJwtVcHandler implements CredentialFormatHandler {
    getFormats(): CredentialFormat[] {
        return [CredentialFormat.SD_JWT_VC];
    }

    getDcqlFormats(): string[] {
        return [CredentialFormat.SD_JWT_VC];
    }

    isCredential(raw: string): boolean {
        return isSdJwt(raw) && raw.endsWith("~");
    }

    isPresentation(raw: string): boolean {
        return isSdJwt(raw);
    }

    parseCredential(raw: string): Promise<SdJwtVcCredential> {
        return SdJwtVcCredential.parse(raw);
    }

    parsePresentation(raw: string): Promise<SdJwtVcPresentation> {
        return SdJwtVcPresentation.parse(raw);
    }

    async verifyCredential(credential: Credential, context: VerificationContext): Promise<VerificationResult> {
        const sdJwtCredential = this.asSdJwtCredential(credential);
        const errors = new VerificationErrors();
        const verifier = await this.resolveIssuerKey(sdJwtCredential, context, errors);
        if (verifier) {
            const instance = new SDJwtVcInstance({
                hasher: sdJwtHasher,
                verifier: toSdJwtVerifier(verifier, sdJwtCredential.getHeader().alg),
            });
            // the status is checked below by the SDK, with its own fetcher
            // and status list verification
            const result = await instance.safeVerify(sdJwtCredential.serialize(), {
                currentDate: toNumericDate(context.now),
                skewSeconds: context.clockToleranceSeconds,
                disableStatusVerification: true,
            });
            if (!result.success) {
                for (const error of result.errors) errors.add(sdJwtErrorReason(error), error.message);
            }
        }
        await this.checkStatus(sdJwtCredential, context, verifier, errors);
        await checkIssuerTrust(errors, context, sdJwtCredential, {header: sdJwtCredential.getHeader(), verifier});
        return errors.toResult();
    }

    async present(credential: Credential, request: PresentationRequest): Promise<SdJwtVcPresentation> {
        const sdJwtCredential = this.asSdJwtCredential(credential);
        if (!request.nonce || !request.audience) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "A nonce and an audience are required to present a credential");
        }
        const binding = sdJwtCredential.getHolderBinding();
        if (!binding) {
            throw new VcError(VcErrorCode.HOLDER_KEY_MISMATCH, "The credential is not bound to a holder key (no cnf claim)");
        }
        if (!(await isBoundTo(request.holder, binding))) {
            throw new VcError(VcErrorCode.HOLDER_KEY_MISMATCH, "The holder key is not the key the credential is bound to");
        }

        const frame = request.disclose
            ? claimPathsToPresentationFrame(request.disclose, sdJwtCredential.getPayload())
            : undefined;
        const instance = new SDJwtVcInstance({
            hasher: sdJwtHasher,
            hashAlg: "sha-256",
            saltGenerator: sdJwtSaltGenerator,
            kbSigner: toSdJwtSigner(request.holder),
            kbSignAlg: request.holder.getAlgorithm(),
        });
        const compact = await instance.present(
            sdJwtCredential.serialize(),
            frame as PresentationFrame<Record<string, unknown>> | undefined,
            {
                kb: {
                    payload: {
                        nonce: request.nonce,
                        aud: request.audience,
                        iat: toNumericDate(request.issuedAt ?? new Date()),
                    },
                },
            },
        );
        return SdJwtVcPresentation.parse(compact);
    }

    async verifyPresentation(
        presentation: Presentation,
        context: PresentationVerificationContext,
    ): Promise<VerificationResult> {
        if (!(presentation instanceof SdJwtVcPresentation)) {
            throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, "Not an SD-JWT VC presentation");
        }
        const credential = presentation.getCredential();
        const errors = new VerificationErrors();
        const keyBinding = presentation.getKeyBinding();
        const binding = credential.getHolderBinding();

        if (!binding) {
            errors.add(VerificationFailureReason.INVALID_HOLDER_BINDING, "The credential is not bound to a holder key (no cnf claim)");
        }
        if (!keyBinding) {
            errors.add(VerificationFailureReason.INVALID_HOLDER_BINDING, "The presentation has no key binding JWT");
        }

        const verifier = await this.resolveIssuerKey(credential, context, errors);
        if (verifier && keyBinding && binding) {
            const instance = new SDJwtVcInstance({
                hasher: sdJwtHasher,
                verifier: toSdJwtVerifier(verifier, credential.getHeader().alg),
                kbVerifier: toSdJwtKbVerifier(
                    () => this.resolveHolderKey(binding, context),
                    keyBinding.header.alg,
                ),
            });
            // the nonce is checked below, with an explicit error: the
            // library is only asked to check the key binding signature
            const result = await instance.safeVerify(presentation.serialize(), {
                currentDate: toNumericDate(context.now),
                skewSeconds: context.clockToleranceSeconds,
                keyBindingNonce: keyBinding.payload.nonce ?? "",
                disableStatusVerification: true,
            });
            if (!result.success) {
                for (const error of result.errors) errors.add(sdJwtErrorReason(error), error.message);
            }
        }

        if (keyBinding) {
            checkPresentationRequest(
                errors, context, presentation.getNonce(), presentation.getAudience(), presentation.getIssuedAt(),
            );
        }
        await this.checkStatus(credential, context, verifier, errors);
        await checkIssuerTrust(errors, context, credential, {header: credential.getHeader(), verifier});
        return errors.toResult();
    }

    private asSdJwtCredential(credential: Credential): SdJwtVcCredential {
        if (!(credential instanceof SdJwtVcCredential)) {
            throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, `Not an SD-JWT VC: ${credential.getFormat()}`);
        }
        return credential;
    }

    private async resolveIssuerKey(
        credential: SdJwtVcCredential,
        context: VerificationContext,
        errors: VerificationErrors,
    ): Promise<SignatureVerifier | undefined> {
        try {
            const header = credential.getHeader();
            return await context.keyResolver.resolve(credential.getIssuer(), {kid: header.kid, header});
        } catch (error) {
            errors.add(VerificationFailureReason.UNRESOLVABLE_KEY, `Cannot resolve the issuer key: ${(error as Error).message}`);
            return undefined;
        }
    }

    private checkStatus(
        credential: SdJwtVcCredential,
        context: VerificationContext,
        issuerVerifier: SignatureVerifier | undefined,
        errors: VerificationErrors,
    ): Promise<void> {
        return checkCredentialStatus(errors, context, credential.getPayload().status, credential.getIssuer(), issuerVerifier);
    }

    private async resolveHolderKey(binding: HolderBinding, context: VerificationContext): Promise<SignatureVerifier> {
        return resolveHolderBinding(binding, context.keyResolver);
    }
}
