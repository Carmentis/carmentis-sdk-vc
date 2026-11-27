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
