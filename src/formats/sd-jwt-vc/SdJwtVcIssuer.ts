import type {DisclosureFrame} from "@sd-jwt/core";
import {SDJwtVcInstance} from "@sd-jwt/sd-jwt-vc";
import {VcError, VcErrorCode} from "../../core/errors";
import type {HolderBindingInput} from "../../core/HolderBinding";
import {holderIdentifierOf, toHolderBinding} from "../../resolver/holderBinding";
import {toNumericDate} from "../../core/time";
import type {Signer} from "../../crypto/Signer";
import {sdJwtHasher, sdJwtSaltGenerator, toSdJwtSigner} from "./sdJwtAdapters";
import {SdJwtVcCredential} from "./SdJwtVcCredential";

export interface SdJwtVcIssueOptions<TClaims extends Record<string, unknown>> {
    /** Type of the credential (`vct`), e.g. `https://example.com/identity`. */
    vct: string;
    /** Claims about the subject. */
    claims: TClaims;
    /**
     * Which claims the holder may disclose or withhold. By default every
     * claim is selectively disclosable, members of nested objects
     * included: a claim the issuer forgets to classify stays private
     * rather than leaking.
     * Use `{}` to disclose every claim in the clear.
     */
    disclosureFrame?: DisclosureFrame<TClaims>;
    /**
     * Key of the holder (`cnf`), required to present the credential:
     * the holder's signer, or the key from the OID4VCI proof.
     */
    holder?: HolderBindingInput;
    /** `sub` claim. Defaults to the holder identifier when known. */
    subject?: string;
    issuedAt?: Date;
    validFrom?: Date;
    validUntil?: Date;
    /** Token Status List entry, for revocation. */
    status?: { idx: number; uri: string };
    /**
     * Certificate chain of the issuer key (`x5c` header): base64 DER
     * certificates, the leaf first (HAIP).
     */
    x5c?: string[];
    /**
     * `iss` claim. Defaults to the identifier of the signer (`did:jwk`
     * or Carmentis identity). Set it to an HTTPS URL for issuers whose
     * key is found through their `x5c` certificate (HAIP) or their
     * `/.well-known/jwt-vc-issuer` metadata.
     */
    issuer?: string;
    /**
     * `kid` header. Defaults to the key id of the signer when the issuer
     * is the signer identifier, and to none when `issuer` is given.
     */
    kid?: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Makes every member of the claims selectively disclosable, nested
 * objects included: `address.city` can then be disclosed without
 * `address.zip`. Array elements are disclosed as a whole.
 */
export function defaultDisclosureFrame(claims: Record<string, unknown>): Record<string, unknown> {
    const frame: Record<string, unknown> = {_sd: Object.keys(claims)};
    for (const [name, value] of Object.entries(claims)) {
        if (isPlainObject(value) && Object.keys(value).length > 0) frame[name] = defaultDisclosureFrame(value);
    }
    return frame;
}

/** Issues IETF SD-JWT VCs signed with the given key. */
export class SdJwtVcIssuer {
    constructor(private readonly signer: Signer) {
    }

    async issue<TClaims extends Record<string, unknown>>(
        options: SdJwtVcIssueOptions<TClaims>,
    ): Promise<SdJwtVcCredential<TClaims>> {
        if (!options.vct) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "The vct of the credential is required");
        }
        if (options.issuer !== undefined && options.issuer.length === 0) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "The issuer of the credential cannot be empty");
        }
        const issuer = options.issuer ?? await this.signer.getIdentifier();
        const subject = options.subject ?? (options.holder ? await holderIdentifierOf(options.holder) : undefined);
        const holderBinding = options.holder ? await toHolderBinding(options.holder) : undefined;
        const issuedAt = options.issuedAt ?? new Date();

        const payload = {
            ...options.claims,
            iss: issuer,
            vct: options.vct,
            iat: toNumericDate(issuedAt),
            ...(subject !== undefined && {sub: subject}),
            ...(options.validFrom && {nbf: toNumericDate(options.validFrom)}),
            ...(options.validUntil && {exp: toNumericDate(options.validUntil)}),
            ...(holderBinding && {cnf: holderBinding}),
            ...(options.status && {status: {status_list: options.status}}),
        };

        const disclosureFrame = options.disclosureFrame ??
            (defaultDisclosureFrame(options.claims) as DisclosureFrame<TClaims>);

        const instance = new SDJwtVcInstance({
            hasher: sdJwtHasher,
            hashAlg: "sha-256",
            saltGenerator: sdJwtSaltGenerator,
            signer: toSdJwtSigner(this.signer),
            signAlg: this.signer.getAlgorithm(),
        });
        const kid = options.kid ?? (options.issuer === undefined ? await this.signer.getKeyId() : undefined);
        let compact: string;
        try {
            compact = await instance.issue(
                payload,
                disclosureFrame as DisclosureFrame<typeof payload>,
                {header: {typ: "dc+sd-jwt", ...(kid && {kid}), ...(options.x5c && {x5c: [...options.x5c]})}},
            );
        } catch (cause) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, `Cannot issue the SD-JWT VC: ${(cause as Error).message}`, {cause});
        }
        return SdJwtVcCredential.parse<TClaims>(compact);
    }
}
