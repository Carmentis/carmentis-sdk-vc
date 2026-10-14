import {IPresentation} from "../core/IPresentation";
import {W3cVerifiablePresentation} from "../core/types/w3c/W3cVerifiablePresentation";
import {ClaimFilter} from "../core/ClaimFilter";
import {Claim} from "../core/Claim";
import {CredentialFormat} from "../core/CredentialFormat";
import {match, P} from "ts-pattern";

export abstract class AbstractW3cPresentation<TClaims> implements IPresentation<TClaims> {
    protected constructor(
        protected readonly vp: W3cVerifiablePresentation
    ) {
    }

    getAudience(): string[] {
        return []
    }

    abstract getClaims(): Promise<TClaims>;

    abstract getCredentialIssuedAt(): Date | undefined;

    abstract getCredentialIssuerIdentity(): string;

    abstract getCredentialSubjectIdentity(): string;

    abstract getCredentialValidUntil(): Date | undefined;

    abstract getFormat(): CredentialFormat;

    /** The holder, who signs the presentation. */
    getHolderIdentity(): string {
        return match(this.vp.holder)
            .with(P.string, (holder) => holder)
            .with(P.record('id'), (holder) => holder.id)
            .otherwise(() => {
                throw new Error("No holder provided")
            });
    }

    async getNonce(): Promise<string | undefined> {
        const proofs = this.vp.proof;
        if (!proofs) return undefined;
        if (Array.isArray(proofs)) {
            const proof = proofs[0];
            const challence = proof.challenge
            if (challence) return challence;
        } else if (!Array.isArray(proofs)){
            const challence = proofs.challenge
            if (challence) return challence;
        }
        return undefined
    }

    /** When the presentation was created, not when a credential was issued. */
    getPresentationIssuedAt(): Date | undefined {
        // no issued at field is defined in the W3C presentation spec
        return undefined;
    }


    getPresentationValidUntil(): Date | undefined {
        // no expiration field is defined in the W3C presentation spec
        return undefined;
    }


    abstract isSecured(): boolean;

    abstract serialize(): string;

}