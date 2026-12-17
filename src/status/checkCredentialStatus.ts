import {VerificationErrors, VerificationFailureReason} from "../core/VerificationResult";
import type {SignatureVerifier} from "../crypto/Signer";
import type {VerificationContext} from "../formats/CredentialFormatHandler";
import {X5cResolutionMethod} from "../resolver/X5cResolutionMethod";
import {readStatusListReference, type StatusListReference, TokenStatus} from "./StatusList";
import {HttpStatusListFetcher} from "./StatusListFetcher";
import {StatusListTokenVerifier} from "./StatusListTokenVerifier";

function hex(status: number): string {
    return `0x${status.toString(16).padStart(2, "0")}`;
}

/**
 * Records the errors of the Token Status List check of a credential:
 * `REVOKED`, `SUSPENDED`, `UNKNOWN` (other status values) or
 * `STATUS_UNAVAILABLE` when the status cannot be established. Does
 * nothing when the check is disabled or the credential has no
 * `status.status_list` claim.
 *
 * @param status the `status` claim of the credential
 * @param issuer the issuer of the credential
 * @param issuerVerifier the key of the credential issuer, when resolved
 */
export async function checkCredentialStatus(
    errors: VerificationErrors,
    context: VerificationContext,
    status: unknown,
    issuer: string,
    issuerVerifier: SignatureVerifier | undefined,
): Promise<void> {
    if (context.checkStatus === false) return;
    let reference: StatusListReference | undefined;
    try {
        reference = readStatusListReference(status);
    } catch (error) {
        errors.add(VerificationFailureReason.MALFORMED, (error as Error).message);
        return;
    }
    if (!reference) return;

    let value: number;
    try {
        const fetcher = context.statusListFetcher ?? new HttpStatusListFetcher();
        const token = await fetcher.fetch(reference.uri);
        const list = await new StatusListTokenVerifier(new X5cResolutionMethod(context.x5cChainValidator)).verify(token, {
            uri: reference.uri,
            issuer,
            issuerVerifier,
            keyResolver: context.keyResolver,
            now: context.now,
            clockToleranceSeconds: context.clockToleranceSeconds,
        });
        value = list.getStatus(reference.idx);
    } catch (error) {
        errors.add(
            VerificationFailureReason.STATUS_UNAVAILABLE,
            `Cannot establish the status of the credential: ${(error as Error).message}`,
        );
        return;
    }

    const where = `status list ${reference.uri}, index ${reference.idx}`;
    switch (value) {
        case TokenStatus.VALID:
            return;
        case TokenStatus.INVALID:
            errors.add(VerificationFailureReason.REVOKED, `The credential is revoked (${where})`);
            return;
        case TokenStatus.SUSPENDED:
            errors.add(VerificationFailureReason.SUSPENDED, `The credential is suspended (${where})`);
            return;
        default:
            errors.add(VerificationFailureReason.UNKNOWN, `The credential has an unknown status ${hex(value)} (${where})`);
    }
}
