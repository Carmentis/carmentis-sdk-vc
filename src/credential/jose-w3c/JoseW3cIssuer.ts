
import { JoseW3cCredential } from "./JoseW3cCredential";
import { JoseW3cCredentialIssueOptions } from "../../core/types/w3c/jose/JoseW3cCredentialIssueOptions";
import { W3cVerifiableCredential } from "../../core/types/w3c/W3cVerifiableCredential";
import {ICredentialIssuer} from "../../core/ICredentialIssuer";
import {Claim} from "../../core/Claim";
import {ICredential} from "../../core/ICredential";
import {ICryptoCredentialSigner} from "../../core/ISigner";
import {setClaimAtPath} from "../../core/ClaimTree";

export class JoseW3cIssuer implements ICredentialIssuer<W3cVerifiableCredential, JoseW3cCredential, JoseW3cCredentialIssueOptions> {


  async issue(
      signer: ICryptoCredentialSigner<W3cVerifiableCredential, JoseW3cCredential>,
      claims: Claim[],
      options: JoseW3cCredentialIssueOptions
  ): Promise<ICredential> {

    const credentialSubject: Record<string, unknown> = {};
    for (const claim of claims) {
      setClaimAtPath(credentialSubject, claim.path, claim.claim);
    }

    const now = new Date();
    const validFrom = (options.issuanceDate ?? now).toISOString();
    const validUntil = options.expirationDate?.toISOString();

    const issuer = await signer.getIdentity();
    const vc: W3cVerifiableCredential = {
      "@context": options.context || [
        "https://www.w3.org/2018/credentials/v1",
      ],
      ...(options.id && { id: options.id }),
      type: options.type || "VerifiableCredential",
      issuer: issuer,
      validFrom: validFrom,
      ...(validUntil && { validUntil }),
      credentialSubject: {
        id: options.credentialSubjectId,
        ...credentialSubject,
      },
      ...(options.credentialStatus && { credentialStatus: options.credentialStatus }),
    };


    /*
    const payload: JwtW3cCredentialPayload = {
      iss: issuer,
      vc,
      iat: now,
      ...(options.issuanceDate && {
        iat: Math.floor(options.issuanceDate.getTime() / 1000),
      }),
      ...(options.expirationDate && {
        exp: Math.floor(options.expirationDate.getTime() / 1000),
      }),
      ...(options.credentialSubjectId && {
        sub: options.credentialSubjectId,
      }),
    };

     */

    return await signer.signCredential(vc)
  }
}
