import {CredentialFormat} from "../../core/CredentialFormat";
import {VcError, VcErrorCode} from "../../core/errors";
import type {HolderBindingInput} from "../../core/HolderBinding";
import {holderIdentifierOf, toHolderBinding} from "../../resolver/holderBinding";
import {toNumericDate} from "../../core/time";
import type {Signer} from "../../crypto/Signer";
import {Jws} from "../../jose/Jws";
import {JwtVcCredential, type JwtVcFormat} from "./JwtVcCredential";
import {
    asArray,
    VERIFIABLE_CREDENTIAL_TYPE,
    W3C_CREDENTIALS_V1_CONTEXT,
    W3C_CREDENTIALS_V2_CONTEXT,
} from "./W3cDataModel";

export interface JwtVcIssueOptions<TClaims extends Record<string, unknown>> {
    /** Types added after `VerifiableCredential`. */
    type?: string | string[];
    /** Members of `credentialSubject`. */
    claims: TClaims;
    /**
     * The holder: its identifier becomes `credentialSubject.id`, and its
     * public key is put in `cnf` when known.
     */
    holder?: HolderBindingInput;
    /** `credentialSubject.id`, defaults to the holder identifier. */
    subject?: string;
    /** Identifier of the credential (`id` / `jti`). */
    id?: string;
    /** `@context` entries added after the base W3C context. */
    context?: (string | Record<string, unknown>)[];
    issuedAt?: Date;
    /** Start of validity, the issuance date by default. */
    validFrom?: Date;
    validUntil?: Date;
    credentialStatus?: { type: string; [member: string]: unknown };
    credentialSchema?: { id: string; type: string };
}

export interface JwtVcIssuerOptions {
    /**
     * `jwt_vc_json` (VCDM 1.1, the OID4VP `jwt_vc_json` format, default)
     * or `vc+jwt` (VCDM 2.0, VC-JOSE-COSE).
     */
    format?: JwtVcFormat;
}

/** Issues W3C verifiable credentials secured by a JWT. */
export class JwtVcIssuer {
    private readonly format: JwtVcFormat;

    constructor(private readonly signer: Signer, options: JwtVcIssuerOptions = {}) {
        this.format = options.format ?? CredentialFormat.JWT_VC_JSON;
        if (this.format !== CredentialFormat.JWT_VC_JSON && this.format !== CredentialFormat.VC_JWT) {
            throw new VcError(VcErrorCode.UNSUPPORTED_FORMAT, `Unsupported W3C JWT format: ${this.format}`);
        }
    }

    async issue<TClaims extends Record<string, unknown>>(
        options: JwtVcIssueOptions<TClaims>,
    ): Promise<JwtVcCredential<TClaims>> {
        const issuer = await this.signer.getIdentifier();
        const subject = options.subject ?? (options.holder ? await holderIdentifierOf(options.holder) : undefined);
        const binding = options.holder ? await toHolderBinding(options.holder) : undefined;
        const cnf = binding && "jwk" in binding ? {jwk: binding.jwk} : undefined;
        const issuedAt = options.issuedAt ?? new Date();
        const validFrom = options.validFrom ?? issuedAt;
        const types = [VERIFIABLE_CREDENTIAL_TYPE, ...asArray(options.type).filter((t) => t !== VERIFIABLE_CREDENTIAL_TYPE)];
        const credentialSubject = {...(subject !== undefined && {id: subject}), ...options.claims};
        const kid = await this.signer.getKeyId();
        const optionalMembers = {
            ...(options.credentialStatus && {credentialStatus: options.credentialStatus}),
            ...(options.credentialSchema && {credentialSchema: options.credentialSchema}),
        };

        let jwt: string;
        if (this.format === CredentialFormat.JWT_VC_JSON) {
            const payload = {
                iss: issuer,
                ...(subject !== undefined && {sub: subject}),
                iat: toNumericDate(issuedAt),
                nbf: toNumericDate(validFrom),
                ...(options.validUntil && {exp: toNumericDate(options.validUntil)}),
                ...(options.id && {jti: options.id}),
                ...(cnf && {cnf}),
                vc: {
                    "@context": [W3C_CREDENTIALS_V1_CONTEXT, ...(options.context ?? [])],
                    ...(options.id && {id: options.id}),
                    type: types,
                    issuer,
                    issuanceDate: validFrom.toISOString(),
                    ...(options.validUntil && {expirationDate: options.validUntil.toISOString()}),
                    credentialSubject,
                    ...optionalMembers,
                },
            };
            jwt = await Jws.sign({typ: "JWT", ...(kid && {kid})}, payload, this.signer);
        } else {
            const payload = {
                "@context": [W3C_CREDENTIALS_V2_CONTEXT, ...(options.context ?? [])],
                ...(options.id && {id: options.id}),
                type: types,
                issuer,
                validFrom: validFrom.toISOString(),
                ...(options.validUntil && {validUntil: options.validUntil.toISOString()}),
                credentialSubject,
                ...optionalMembers,
                iat: toNumericDate(issuedAt),
                ...(cnf && {cnf}),
            };
            jwt = await Jws.sign({typ: "vc+jwt", cty: "vc", ...(kid && {kid})}, payload, this.signer);
        }
        return JwtVcCredential.parse<TClaims>(jwt);
    }
}
