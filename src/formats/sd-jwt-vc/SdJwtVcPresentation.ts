import {CredentialFormat} from "../../core/CredentialFormat";
import {VcError, VcErrorCode} from "../../core/errors";
import type {Presentation} from "../../core/Presentation";
import {parseNumericDate} from "../../core/time";
import {encodeDidJwk} from "../../crypto/jwk";
import {type DecodedJws, Jws} from "../../jose/Jws";
import {SdJwtVcCredential, splitSdJwt} from "./SdJwtVcCredential";

export interface KeyBindingPayload {
    nonce?: string;
    aud?: string | string[];
    iat?: number;
    sd_hash?: string;

    [claim: string]: unknown;
}

/** An SD-JWT VC presentation: the credential, the disclosed claims and the key binding JWT. */
export class SdJwtVcPresentation implements Presentation {
    static async parse(compact: string): Promise<SdJwtVcPresentation> {
        const {kbJwt} = splitSdJwt(compact);
        const keyBinding = kbJwt ? Jws.decode<KeyBindingPayload>(kbJwt) : undefined;
        if (keyBinding && keyBinding.header.typ !== "kb+jwt") {
            throw new VcError(VcErrorCode.MALFORMED, "Invalid SD-JWT presentation: the key binding JWT typ must be kb+jwt");
        }
        return new SdJwtVcPresentation(compact, await SdJwtVcCredential.parse(compact), keyBinding);
    }

    private constructor(
        private readonly raw: string,
        private readonly credential: SdJwtVcCredential,
        private readonly keyBinding: DecodedJws<KeyBindingPayload> | undefined,
    ) {
    }

    getFormat(): CredentialFormat {
        return CredentialFormat.SD_JWT_VC;
    }

    getCredential(): SdJwtVcCredential {
        return this.credential;
    }

    getCredentials(): SdJwtVcCredential[] {
        return [this.credential];
    }

    /** Whether the presentation carries a key binding JWT. */
    hasKeyBinding(): boolean {
        return this.keyBinding !== undefined;
    }

    getKeyBinding(): DecodedJws<KeyBindingPayload> | undefined {
        return this.keyBinding;
    }

    /** The key the credential is bound to, as an identifier (`cnf.kid`, or the `did:jwk` of `cnf.jwk`). */
    getHolder(): string | undefined {
        const binding = this.credential.getHolderBinding();
        if (!binding) return undefined;
        return "kid" in binding ? binding.kid : encodeDidJwk(binding.jwk);
    }

    getNonce(): string | undefined {
        return this.keyBinding?.payload.nonce;
    }

    getAudience(): string[] {
        const aud = this.keyBinding?.payload.aud;
        if (aud === undefined) return [];
        return Array.isArray(aud) ? aud : [aud];
    }

    getIssuedAt(): Date | undefined {
        return parseNumericDate(this.keyBinding?.payload.iat);
    }

    serialize(): string {
        return this.raw;
    }
}
