import type {JWK} from "jose";

/**
 * Decides whether an issuer is trusted. Verifying a signature only
 * proves who signed: without a trust policy, any well-formed credential
 * signed by anyone passes.
 */
export interface TrustPolicy {
    isTrustedIssuer(issuer: string, context: TrustContext): Promise<boolean>;
}

export interface TrustContext {
    /** Format of the credential being verified. */
    format: string;
    /** Types of the credential (`vct`, W3C `type`). */
    types: string[];
    /**
     * Certificate chain the credential is signed with (`x5c` header: base64
     * DER, the leaf first), when there is one: lets a policy trust the
     * issuers certified by a certification authority.
     */
    x5c?: string[];
    /**
     * Public key the issuer signature was verified with, when it could be
     * resolved: lets a policy pin the key of an issuer.
     */
    issuerKey?: JWK;
}

/** Trusts the issuers of a fixed list. */
export class AllowListTrustPolicy implements TrustPolicy {
    private readonly issuers: Set<string>;

    constructor(issuers: Iterable<string>) {
        this.issuers = new Set(issuers);
    }

    async isTrustedIssuer(issuer: string): Promise<boolean> {
        return this.issuers.has(issuer);
    }
}

/** Trusts the issuers accepted by a callback. */
export class CallbackTrustPolicy implements TrustPolicy {
    constructor(private readonly callback: (issuer: string, context: TrustContext) => boolean | Promise<boolean>) {
    }

    async isTrustedIssuer(issuer: string, context: TrustContext): Promise<boolean> {
        return this.callback(issuer, context);
    }
}
