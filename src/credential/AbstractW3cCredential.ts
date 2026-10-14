import {ICredential} from "../core/ICredential";
import {W3cCredentialSubject, W3cVerifiableCredential} from "../core/types/w3c/W3cVerifiableCredential";
import {ClaimFilter} from "../core/ClaimFilter";
import {CredentialFormat} from "../core/CredentialFormat";
import {Claim} from "../core/Claim";
import {match,P} from "ts-pattern";

export abstract class AbstractW3cCredential<TClaims extends W3cCredentialSubject> implements ICredential<TClaims> {
    protected constructor(
        protected readonly verifiableCredential: W3cVerifiableCredential
    ) {}

    abstract getClaims(): Promise<TClaims>;
    abstract getFormat(): CredentialFormat;


    getIssuerIdentity(): string {
        const issuer = this.verifiableCredential.issuer;
        return match(issuer)
            .with(P.string, (issuer) => issuer)
            .otherwise((issuer) => issuer.id)
    }


    getSubjectIdentity(): string {
        const credentialSubjects = this.verifiableCredential.credentialSubject;
        const foundSubjectIdentities = match(credentialSubjects)
            .with(P.array(), (subjects) => {
                return subjects.map((subject) => subject.id);
            })
            .otherwise((subject) => [subject.id]);

        // return the verifiable credential subject identity only if all matches, otherwise raise an exception
        if (foundSubjectIdentities.length === 0) {
            throw new Error("Invalid JWT format: expected single subject identity, found none");
        }
        const firstId = foundSubjectIdentities[0];
        for (const id of foundSubjectIdentities) {
            if (id !== firstId) throw new Error(`Invalid ids: expected single subject identity, found ${foundSubjectIdentities.length} identities: ${foundSubjectIdentities.join(", ")}`);
        }
        return firstId;
    }

    getValidFrom(): Date | undefined {
        const validFrom = this.verifiableCredential.validFrom
        return validFrom ?
            new Date(validFrom) :
            undefined;
    }

    getValidUntil(): Date | undefined {
        const validUntil = this.verifiableCredential.validUntil
        return validUntil ?
            new Date(validUntil) :
            undefined;
    }

    abstract isSecured(): boolean;

    abstract isSupportingSelectiveDisclosure(): boolean;

    abstract serialize(): string;
}