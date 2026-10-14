import {IPresentation} from "../../core/IPresentation";
import {CredentialFormat} from "../../core/CredentialFormat";
import {base64url} from "jose";
import {W3cVerifiablePresentation} from "../../core/types/w3c/W3cVerifiablePresentation";
import {SdJwtIetfCredential} from "./SdJwtIetfCredential";
import {SdJwtUtils} from "../../core/utils/SdJwtUtils";
import {SDJwtInstance} from "@sd-jwt/core";
import {digest} from "@sd-jwt/crypto-browser";

export class SdJwtIetfPresentation<TClaims> implements IPresentation<TClaims> {

    private static decodePayload(encoded: string): W3cVerifiablePresentation {
        const json = new TextDecoder().decode(base64url.decode(encoded));
        return JSON.parse(json);
    }


    static async fromCompact<TClaims>(jwt: string): Promise<SdJwtIetfPresentation<TClaims>> {
        return new SdJwtIetfPresentation(jwt);
    }

    private constructor(
        private readonly raw: string
    ) {
    }

    getCredentials(): SdJwtIetfCredential[] {
        return [
            SdJwtIetfCredential.fromCompact(this.raw),
        ]
    }


    getAudience(): string[] {
        return [];
    }

    async getClaims(): Promise<TClaims> {
        /*
        return SdJwtUtils.getDisclosures(this.raw) as TClaims;

         */
        const serialize = this.serialize();
        const sdJwtInstance = new SDJwtInstance({
            hasher: digest,
        })
        const claims = await sdJwtInstance.getClaims(serialize);
        return claims as TClaims;
    }

    getCredentialIssuedAt(): Date | undefined {
        return undefined;
    }

    /**
     * The issuer of the presented credential(s), not of the presentation
     * itself. Throws when the presentation embeds credentials from more
     * than one issuer, since a single identity cannot describe them.
     */
    getCredentialIssuerIdentity(): string {
        return this.singleCredentialIdentity(
            (cred) => cred.getIssuerIdentity(),
            "issuer"
        );
    }

    /**
     * The subject of the presented credential(s) — normally the holder,
     * but read from the credentials rather than assumed. Throws when the
     * embedded credentials are about more than one subject.
     */
    getCredentialSubjectIdentity(): string {
        return this.singleCredentialIdentity(
            (cred) => cred.getSubjectIdentity(),
            "subject"
        );
    }
    getCredentialValidUntil(): Date | undefined {
        return undefined;
    }

    getFormat(): CredentialFormat {
        return 'vc+sd-jwt';
    }

    getHolderIdentity(): string {
        return "";
    }

    async getNonce(): Promise<string | undefined> {
        const payload = await SdJwtUtils.decodeKeyBindingPayload(this.raw);
        return payload.nonce
    }

    getPresentationIssuedAt(): Date | undefined {
        // no issued at field is defined in the W3C presentation spec
        return undefined;
    }

    getPresentationValidUntil(): Date | undefined {
        return undefined;
    }

    isSecured(): boolean {
        return true;
    }

    serialize(): string {
        return this.raw;
    }

    private singleCredentialIdentity(
        read: (cred: SdJwtIetfCredential) => string,
        label: string
    ): string {
        const identities = Array.from(new Set(this.getCredentials().map(read)));

        if (identities.length === 0) {
            throw new Error(`No embedded credential to read a ${label} from`);
        }
        if (identities.length > 1) {
            throw new Error(
                `Ambiguous ${label}: presentation embeds credentials with ${identities.length} distinct ${label} identities`
            );
        }

        return identities[0];
    }


}