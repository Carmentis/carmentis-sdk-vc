import {VcError, VcErrorCode} from "../core/errors";
import {toNumericDate} from "../core/time";
import type {Signer} from "../crypto/Signer";
import {Jws} from "../jose/Jws";
import type {StatusList} from "./StatusList";
import {STATUS_LIST_JWT_TYPE} from "./StatusListTokenVerifier";

export interface StatusListTokenIssueOptions {
    /** The list to publish. */
    list: StatusList;
    /** URI the token is served at (`sub`), as referenced by the credentials. */
    uri: string;
    /**
     * `iss` claim, e.g. the HTTPS identifier of the credential issuer.
     * Omitted by default: the key is then found through the `x5c` /
     * `kid` header, or is the key of the credential issuer.
     */
    issuer?: string;
    /** `kid` header. Defaults to the key id of the signer when no `x5c` is given. */
    kid?: string;
    /** Certificate chain of the key (`x5c` header): base64 DER, the leaf first. */
    x5c?: string[];
    issuedAt?: Date;
    /** `exp` claim: the token must not be used after this date. */
    expiresAt?: Date;
    /** `ttl` claim: how long, in seconds, the token may be cached. */
    ttlSeconds?: number;
}

/**
 * Issues status list tokens in their JWT form (`statuslist+jwt`, IETF
 * Token Status List), as verified by `StatusListTokenVerifier`.
 */
export class StatusListTokenIssuer {
    constructor(private readonly signer: Signer) {
    }

    async issue(options: StatusListTokenIssueOptions): Promise<string> {
        if (!options.uri) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "The URI of the status list is required");
        }
        if (options.ttlSeconds !== undefined && !(Number.isInteger(options.ttlSeconds) && options.ttlSeconds > 0)) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "The ttl must be a positive number of seconds");
        }
        const issuedAt = options.issuedAt ?? new Date();
        if (options.expiresAt && options.expiresAt.getTime() <= issuedAt.getTime()) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "The status list token must expire after it is issued");
        }
        const kid = options.kid ?? (options.x5c ? undefined : await this.signer.getKeyId());
        const header = {
            typ: STATUS_LIST_JWT_TYPE,
            ...(kid && {kid}),
            ...(options.x5c && {x5c: [...options.x5c]}),
        };
        const payload = {
            sub: options.uri,
            iat: toNumericDate(issuedAt),
            ...(options.issuer && {iss: options.issuer}),
            ...(options.expiresAt && {exp: toNumericDate(options.expiresAt)}),
            ...(options.ttlSeconds && {ttl: options.ttlSeconds}),
            status_list: await options.list.encode(),
        };
        return Jws.sign(header, payload, this.signer);
    }
}
