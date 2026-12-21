import {VcError, VcErrorCode} from "../core/errors";
import {isForbiddenAlgorithm} from "../crypto/algorithms";
import type {SignatureVerifier} from "../crypto/Signer";
import {createJwkVerifier} from "../crypto/WebCryptoKeys";
import type {JwsHeader} from "../jose/Jws";
import {X509Certificate} from "../x509/X509Certificate";
import type {KeyResolutionMethod, KeyResolutionOptions} from "./KeyResolver";

/** What an `X5cChainValidator` knows about the token carrying the chain. */
export interface X5cValidationContext {
    /** Identifier the key is resolved for (`iss` of the token, or of the credential). */
    identifier: string;
    /** JOSE header of the token. */
    header: JwsHeader;
}

/**
 * Decides whether an `x5c` certificate chain is acceptable: path
 * validation up to a trust anchor, validity dates, revocation, link
 * between the leaf and the identifier (SAN)... The SDK hard-codes no
 * trust anchor: this is the caller's policy.
 */
export interface X5cChainValidator {
    /**
     * @param chain the `x5c` header: base64 (not base64url) DER
     *     certificates, the leaf first
     */
    validate(chain: string[], context: X5cValidationContext): Promise<boolean>;
}

export type X5cChainValidationCallback = (chain: string[], context: X5cValidationContext) => boolean | Promise<boolean>;

/** Accepts the chains accepted by a callback. */
export class CallbackX5cChainValidator implements X5cChainValidator {
    constructor(private readonly callback: X5cChainValidationCallback) {
    }

    async validate(chain: string[], context: X5cValidationContext): Promise<boolean> {
        return this.callback(chain, context);
    }
}

export function toX5cChainValidator(
    validator: X5cChainValidator | X5cChainValidationCallback | undefined,
): X5cChainValidator | undefined {
    return typeof validator === "function" ? new CallbackX5cChainValidator(validator) : validator;
}

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

/** The `x5c` header of a token, `undefined` when absent or malformed. */
export function readX5c(header: JwsHeader | undefined): string[] | undefined {
    const x5c = header?.x5c;
    if (!Array.isArray(x5c) || x5c.length === 0) return undefined;
    return x5c.every((cert) => typeof cert === "string" && BASE64.test(cert)) ? [...x5c] as string[] : undefined;
}

/**
 * Resolves the key of a token signed with an X.509 certificate (`x5c`
 * header, e.g. HAIP issuers): the public key of the leaf certificate,
 * whatever its algorithm (EC including secp256k1, EdDSA, RSA, ML-DSA,
 * SLH-DSA).
 *
 * The chain itself is checked by the optional `X5cChainValidator`.
 * WITHOUT a validator, any certificate carried by the token is accepted:
 * anyone can then sign a token claiming any `iss`, and only a validator
 * binds the key to a trusted party. Use it without a validator only when
 * the identifier is checked by other means.
 */
export class X5cResolutionMethod implements KeyResolutionMethod {
    private readonly validator: X5cChainValidator | undefined;

    constructor(validator?: X5cChainValidator | X5cChainValidationCallback) {
        this.validator = toX5cChainValidator(validator);
    }

    isSupporting(_identifier: string, options?: KeyResolutionOptions): boolean {
        return readX5c(options?.header) !== undefined;
    }

    async resolve(identifier: string, options?: KeyResolutionOptions): Promise<SignatureVerifier> {
        const header = options?.header;
        const chain = readX5c(header);
        if (!header || !chain) {
            throw new VcError(VcErrorCode.UNRESOLVABLE_KEY, "The token has no valid x5c header");
        }
        if (isForbiddenAlgorithm(header.alg)) {
            throw new VcError(VcErrorCode.UNSUPPORTED_ALGORITHM, `Forbidden algorithm: ${header.alg}`);
        }
        if (this.validator && !(await this.validator.validate([...chain], {identifier, header: {...header}}))) {
            throw new VcError(VcErrorCode.UNRESOLVABLE_KEY, `The x5c certificate chain of ${identifier} is not trusted`);
        }
        let verifier: SignatureVerifier;
        try {
            const jwk = X509Certificate.parse(chain[0]).getPublicJwk();
            // an RSA key does not tell which RSA algorithm it signs with
            verifier = await createJwkVerifier(jwk.kty === "RSA" ? {...jwk, alg: header.alg} : jwk);
        } catch (cause) {
            throw new VcError(
                VcErrorCode.UNSUPPORTED_KEY,
                `Cannot import the x5c leaf certificate for ${header.alg}: ${(cause as Error).message}`,
                {cause},
            );
        }
        if (!verifier.isSupportingAlgorithm(header.alg)) {
            throw new VcError(
                VcErrorCode.UNSUPPORTED_KEY,
                `The x5c leaf certificate key cannot verify ${header.alg} signatures`,
            );
        }
        return verifier;
    }
}
