import type {DcqlCandidate} from "./DcqlQueryMatcher";
import {ICredential} from "../core/ICredential";
import {IPresentation} from "../core/IPresentation";
import {IPresentationRequest} from "../core/IPresentationRequest";
import {claimPathsToPresentationFrame} from "./DcqlClaimPaths";
import {SdJwtIetfCredential} from "../credential/sd-jwt-ietf/SdJwtIetfCredential";
import {SdJwtIetfPresenter} from "../credential/sd-jwt-ietf/SdJwtIetfPresenter";
import {JoseW3cCredential} from "../credential/jose-w3c/JoseW3cCredential";
import {JoseW3cPresenter} from "../credential/jose-w3c/JoseW3cPresenter";

export interface DcqlPresentationOptions extends IPresentationRequest {
    /**
     * Signers of the holder, keyed by the credential format
     * (`ICredential.getFormat()`: `vc+sd-jwt`, `jwt_vc_json`, ...).
     * Each format needs its own kind of signer.
     */
    holders: Record<string, unknown>;

    /**
     * Credential to present for a query when several match: its index
     * among `getCandidates(queryId)`, the credential itself, or a list
     * of them when the query accepts `multiple`. The first candidate by
     * default.
     */
    selection?: Record<string, number | ICredential | (number | ICredential)[]>;

    issuedAt?: Date;

    /** Presentation builders to use instead of the default ones. */
    presenter?: DcqlPresenter;
}

export interface DcqlPresentationRequest extends IPresentationRequest {
    holder: unknown;
    issuedAt?: Date;
}

/**
 * Builds the presentation of a matched credential, for one credential
 * format. Implement it to support a new format (e.g. mdoc).
 */
export interface IDcqlPresentationBuilder {
    supports(credentialFormat: string): boolean;
    present(candidate: DcqlCandidate, request: DcqlPresentationRequest): Promise<IPresentation<any>>;
}

export class SdJwtIetfDcqlBuilder implements IDcqlPresentationBuilder {
    supports(format: string): boolean {
        return format === 'vc+sd-jwt' || format === 'dc+sd-jwt';
    }

    async present(candidate: DcqlCandidate, request: DcqlPresentationRequest): Promise<IPresentation<any>> {
        const credential = candidate.credential as SdJwtIetfCredential;
        const claims = await credential.getClaims();
        return new SdJwtIetfPresenter().issuePresentation(credential, {
            holder: request.holder as any,
            nonce: request.nonce,
            audience: request.audience,
            issuedAt: request.issuedAt,
            disclosedClaims: claimPathsToPresentationFrame(candidate.claimPaths, claims) as any,
        });
    }
}

/** No selective disclosure: the whole credential is presented. */
export class JoseW3cDcqlBuilder implements IDcqlPresentationBuilder {
    supports(format: string): boolean {
        return format === 'jwt_vc_json';
    }

    async present(candidate: DcqlCandidate, request: DcqlPresentationRequest): Promise<IPresentation<any>> {
        return new JoseW3cPresenter().issuePresentation(candidate.credential as JoseW3cCredential, {
            holder: request.holder as any,
            nonce: request.nonce,
            audience: request.audience,
        });
    }
}

/** Dispatches a matched credential to the builder of its format. */
export class DcqlPresenter {
    private static defaultInstance: DcqlPresenter | undefined;

    static default(): DcqlPresenter {
        return DcqlPresenter.defaultInstance ??= new DcqlPresenter([
            new SdJwtIetfDcqlBuilder(),
            new JoseW3cDcqlBuilder(),
        ]);
    }

    constructor(private readonly builders: IDcqlPresentationBuilder[] = []) {
    }

    /** Returns a presenter that also knows the given builder (tried first). */
    with(builder: IDcqlPresentationBuilder): DcqlPresenter {
        return new DcqlPresenter([builder, ...this.builders]);
    }

    async present(candidate: DcqlCandidate, options: DcqlPresentationOptions): Promise<IPresentation<any>> {
        const format = candidate.getFormat();
        const builder = this.builders.find(b => b.supports(format));
        if (!builder) {
            throw new Error(`No presentation builder for credential format '${format}'`);
        }
        const holder = options.holders[format];
        if (!holder) {
            throw new Error(`No holder signer provided for credential format '${format}'`);
        }
        return builder.present(candidate, {
            holder,
            nonce: options.nonce,
            audience: options.audience,
            issuedAt: options.issuedAt,
        });
    }
}

/** Presentations answering a DCQL query, by credential query id. */
export class DcqlPresentations {
    constructor(private readonly byQuery: Map<string, IPresentation<any>[]>) {
    }

    queryIds(): string[] {
        return [...this.byQuery.keys()];
    }

    get(queryId: string): IPresentation<any>[] {
        return this.byQuery.get(queryId) ?? [];
    }

    entries(): [string, IPresentation<any>[]][] {
        return [...this.byQuery.entries()];
    }

    /**
     * The `vp_token` of an OpenID4VP response: for every query id the
     * serialized presentation(s).
     */
    toVpToken(): Record<string, string[]> {
        return Object.fromEntries(
            this.entries().map(([id, presentations]) => [id, presentations.map(p => p.serialize())])
        );
    }
}
