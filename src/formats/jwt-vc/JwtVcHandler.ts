import type {Credential} from "../../core/Credential";
import {CredentialFormat} from "../../core/CredentialFormat";
import {VcError, VcErrorCode} from "../../core/errors";
import type {HolderBinding} from "../../core/HolderBinding";
import type {Presentation} from "../../core/Presentation";
import {toNumericDate} from "../../core/time";
import {VerificationErrors, VerificationFailureReason, type VerificationResult} from "../../core/VerificationResult";
import {isSameKey} from "../../crypto/jwk";
import type {SignatureVerifier} from "../../crypto/Signer";
import {Jws, type JwsHeader} from "../../jose/Jws";
import {isBoundTo} from "../../resolver/holderBinding";
import {
    checkIssuerTrust,
    checkPresentationRequest,
    checkValidityPeriod,
    type CredentialFormatHandler,
    type PresentationRequest,
    type PresentationVerificationContext,
    type VerificationContext,
} from "../CredentialFormatHandler";
import {detectJwtVcFormat, JwtVcCredential} from "./JwtVcCredential";
import {detectJwtVpFormat, JwtVcPresentation} from "./JwtVcPresentation";
import {
    ENVELOPED_CREDENTIAL_TYPE,
    ENVELOPED_JWT_PREFIX,
    VERIFIABLE_PRESENTATION_TYPE,
    W3C_CREDENTIALS_V1_CONTEXT,
    W3C_CREDENTIALS_V2_CONTEXT,
} from "./W3cDataModel";

function decodeJwtOrUndefined(raw: string) {
    if (!Jws.isCompactJws(raw)) return undefined;
    try {
        return Jws.decode(raw);
    } catch {
        return undefined;
    }
}

/**
 * W3C verifiable credentials secured by a JWT, in both profiles:
 * `jwt_vc_json` (VCDM 1.1) and `vc+jwt` (VCDM 2.0).
 */
export class JwtVcHandler implements CredentialFormatHandler {
    getFormats(): CredentialFormat[] {
        return [CredentialFormat.JWT_VC_JSON, CredentialFormat.VC_JWT];
    }

    getDcqlFormats(): string[] {
        return [CredentialFormat.JWT_VC_JSON];
    }

    isCredential(raw: string): boolean {
        const jws = decodeJwtOrUndefined(raw);
        return jws !== undefined && detectJwtVcFormat(jws) !== undefined;
    }

    isPresentation(raw: string): boolean {
        const jws = decodeJwtOrUndefined(raw);
        return jws !== undefined && detectJwtVpFormat(jws) !== undefined;
    }

    async parseCredential(raw: string): Promise<JwtVcCredential> {
        return JwtVcCredential.parse(raw);
    }

    async parsePresentation(raw: string): Promise<JwtVcPresentation> {
        return JwtVcPresentation.parse(raw);
    }

    async verifyCredential(credential: Credential, context: VerificationContext): Promise<VerificationResult> {
        const jwtCredential = this.asJwtCredential(credential);
        const errors = new VerificationErrors();
        const jws = jwtCredential.getJws();
        const issuer = jwtCredential.getIssuer();

        const bodyIssuer = jwtCredential.getCredentialIssuer();
        const jwtIssuer = jws.payload.iss;
        if (bodyIssuer && jwtIssuer && bodyIssuer !== jwtIssuer) {
            errors.add(VerificationFailureReason.MALFORMED, "The JWT iss does not match the credential issuer");
        }

        const verifier = await this.resolveKey(issuer, jws.header, context, errors, "issuer");
        if (verifier && !(await Jws.verify(jws, verifier))) {
            errors.add(VerificationFailureReason.INVALID_SIGNATURE, "Invalid issuer signature");
        }
        checkValidityPeriod(errors, context, jwtCredential.getValidFrom(), jwtCredential.getValidUntil(), "credential");
        await checkIssuerTrust(errors, context, jwtCredential, {header: jws.header, verifier});
        return errors.toResult();
    }

    async present(credential: Credential, request: PresentationRequest): Promise<JwtVcPresentation> {
        const jwtCredential = this.asJwtCredential(credential);
        if (!request.nonce || !request.audience) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "A nonce and an audience are required to present a credential");
        }
        const binding = jwtCredential.getHolderBinding();
        if (!binding) {
            throw new VcError(VcErrorCode.HOLDER_KEY_MISMATCH, "The credential is not bound to a holder (no subject id nor cnf)");
        }
        if (!(await isBoundTo(request.holder, binding))) {
            throw new VcError(VcErrorCode.HOLDER_KEY_MISMATCH, "The holder key is not the key the credential is bound to");
        }

        const holder = await request.holder.getIdentifier();
        const kid = await request.holder.getKeyId();
        const iat = toNumericDate(request.issuedAt ?? new Date());
        const id = `urn:uuid:${crypto.randomUUID()}`;
        let jwt: string;
        if (jwtCredential.getFormat() === CredentialFormat.JWT_VC_JSON) {
            jwt = await Jws.sign({typ: "JWT", ...(kid && {kid})}, {
                iss: holder,
                aud: request.audience,
                nonce: request.nonce,
                iat,
                nbf: iat,
                jti: id,
                vp: {
                    "@context": [W3C_CREDENTIALS_V1_CONTEXT],
                    type: [VERIFIABLE_PRESENTATION_TYPE],
                    holder,
                    verifiableCredential: [jwtCredential.serialize()],
                },
            }, request.holder);
        } else {
            jwt = await Jws.sign({typ: "vp+jwt", cty: "vp", ...(kid && {kid})}, {
                "@context": [W3C_CREDENTIALS_V2_CONTEXT],
                id,
                type: [VERIFIABLE_PRESENTATION_TYPE],
                holder,
                verifiableCredential: [{
                    "@context": W3C_CREDENTIALS_V2_CONTEXT,
                    id: `${ENVELOPED_JWT_PREFIX}${jwtCredential.serialize()}`,
                    type: ENVELOPED_CREDENTIAL_TYPE,
                }],
                aud: request.audience,
                nonce: request.nonce,
                iat,
            }, request.holder);
        }
        return JwtVcPresentation.parse(jwt);
    }

    async verifyPresentation(
        presentation: Presentation,
        context: PresentationVerificationContext,
    ): Promise<VerificationResult> {
        if (!(presentation instanceof JwtVcPresentation)) {
            throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, "Not a W3C JWT presentation");
        }
        const errors = new VerificationErrors();
        const jws = presentation.getJws();
        const holder = presentation.getHolder();

        let holderKey: SignatureVerifier | undefined;
        if (!holder) {
            errors.add(VerificationFailureReason.INVALID_HOLDER_BINDING, "The presentation does not name its holder");
        } else {
            holderKey = await this.resolveKey(holder, jws.header, context, errors, "holder");
            if (holderKey && !(await Jws.verify(jws, holderKey))) {
                errors.add(VerificationFailureReason.INVALID_SIGNATURE, "Invalid presentation signature");
            }
        }

        checkPresentationRequest(
            errors, context, presentation.getNonce(), presentation.getAudience(), presentation.getIssuedAt(),
        );
        checkValidityPeriod(errors, context, undefined, presentation.getValidUntil(), "presentation");

        const credentials = presentation.getCredentials();
        if (credentials.length === 0) {
            errors.add(VerificationFailureReason.MALFORMED, "The presentation embeds no credential");
        }
        for (const credential of credentials) {
            const result = await this.verifyCredential(credential, context);
            errors.addAll(result.errors);
            const binding = credential.getHolderBinding();
            if (!binding || !holder || !holderKey || !(await this.isHeldBy(binding, holder, holderKey))) {
                errors.add(
                    VerificationFailureReason.INVALID_HOLDER_BINDING,
                    "A presented credential is not bound to the holder of the presentation",
                );
            }
        }
        return errors.toResult();
    }

    private async isHeldBy(binding: HolderBinding, holder: string, holderKey: SignatureVerifier): Promise<boolean> {
        if ("kid" in binding) return binding.kid === holder || binding.kid.split("#")[0] === holder;
        return isSameKey(binding.jwk, await holderKey.getPublicJwk());
    }

    private asJwtCredential(credential: Credential): JwtVcCredential {
        if (!(credential instanceof JwtVcCredential)) {
            throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, `Not a W3C JWT credential: ${credential.getFormat()}`);
        }
        return credential;
    }

    private async resolveKey(
        identifier: string,
        header: JwsHeader,
        context: VerificationContext,
        errors: VerificationErrors,
        label: string,
    ): Promise<SignatureVerifier | undefined> {
        try {
            return await context.keyResolver.resolve(identifier, {kid: header.kid, header});
        } catch (error) {
            errors.add(VerificationFailureReason.UNRESOLVABLE_KEY, `Cannot resolve the ${label} key: ${(error as Error).message}`);
            return undefined;
        }
    }
}
