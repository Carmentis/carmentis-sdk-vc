import {VcError, VcErrorCode} from "../core/errors";
import {CarmentisSignatureVerifier, decodeCarmentisIdentity, isCarmentisIdentity} from "../crypto/CarmentisKeys";
import {decodeDidJwk, isDidJwk} from "../crypto/jwk";
import {createSignatureVerifier, type VerificationKey} from "../crypto/keys";
import type {SignatureVerifier} from "../crypto/Signer";
import {createJwkVerifier} from "../crypto/WebCryptoKeys";
import type {JwsHeader} from "../jose/Jws";

export interface KeyResolutionOptions {
    /** `kid` header of the signed token, when present. */
    kid?: string;
    /**
     * JOSE header of the signed token, when the key may be found in it
     * (`x5c`, see `X5cResolutionMethod`).
     */
    header?: JwsHeader;
}

/**
 * Finds the public key of an identifier (issuer `iss`, presentation
 * holder, `cnf.kid`...), so that verifiers never need to be handed keys
 * by the caller.
 */
export interface KeyResolver {
    resolve(identifier: string, options?: KeyResolutionOptions): Promise<SignatureVerifier>;
}

/** Resolves one kind of identifier (a DID method, an URL scheme...). */
export interface KeyResolutionMethod {
    /** Whether this method resolves the identifier, given the header of the signed token. */
    isSupporting(identifier: string, options?: KeyResolutionOptions): boolean;

    resolve(identifier: string, options?: KeyResolutionOptions): Promise<SignatureVerifier>;
}

/** `did:jwk`: the key is encoded in the identifier itself. */
export class DidJwkResolutionMethod implements KeyResolutionMethod {
    isSupporting(identifier: string): boolean {
        return isDidJwk(identifier);
    }

    resolve(identifier: string): Promise<SignatureVerifier> {
        return createJwkVerifier(decodeDidJwk(identifier));
    }
}

/** Carmentis identities (`sig:secp256k1:pk:...`): the key is encoded in the identity. */
export class CarmentisResolutionMethod implements KeyResolutionMethod {
    isSupporting(identifier: string): boolean {
        return isCarmentisIdentity(identifier);
    }

    async resolve(identifier: string): Promise<SignatureVerifier> {
        return new CarmentisSignatureVerifier(await decodeCarmentisIdentity(identifier));
    }
}

/** Fixed identifier → key associations, e.g. for issuers identified by an URL. */
export class StaticKeyResolutionMethod implements KeyResolutionMethod {
    private readonly keys: Map<string, VerificationKey>;

    constructor(keys: Record<string, VerificationKey> | Map<string, VerificationKey>) {
        this.keys = keys instanceof Map ? new Map(keys) : new Map(Object.entries(keys));
    }

    isSupporting(identifier: string): boolean {
        return this.keys.has(identifier);
    }

    resolve(identifier: string): Promise<SignatureVerifier> {
        const key = this.keys.get(identifier);
        if (!key) throw new VcError(VcErrorCode.UNRESOLVABLE_KEY, `No key registered for ${identifier}`);
        return createSignatureVerifier(key);
    }
}

/**
 * Resolver trying its methods in order. By default it knows `did:jwk`
 * and the Carmentis identities; methods given to the constructor are
 * tried first.
 */
export class DefaultKeyResolver implements KeyResolver {
    private readonly methods: KeyResolutionMethod[];

    constructor(methods: KeyResolutionMethod[] = []) {
        this.methods = [...methods, new DidJwkResolutionMethod(), new CarmentisResolutionMethod()];
    }

    /** A resolver that also knows the given method (tried first). */
    with(method: KeyResolutionMethod): DefaultKeyResolver {
        return new DefaultKeyResolver([method, ...this.methods.slice(0, -2)]);
    }

    async resolve(identifier: string, options?: KeyResolutionOptions): Promise<SignatureVerifier> {
        const method = this.methods.find((m) => m.isSupporting(identifier, options));
        if (!method) {
            throw new VcError(VcErrorCode.UNRESOLVABLE_KEY, `No key resolution method for identifier: ${identifier}`);
        }
        return method.resolve(identifier, options);
    }
}
