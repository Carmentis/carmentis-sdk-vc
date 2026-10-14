
import { JoseW3cCredential } from "./JoseW3cCredential";
import { JoseW3cCredentialIssueOptions } from "../../core/types/w3c/jose/JoseW3cCredentialIssueOptions";
import { W3cVerifiableCredential } from "../../core/types/w3c/W3cVerifiableCredential";
import {ICredentialIssuer} from "../../core/ICredentialIssuer";
import {setClaimAtPath} from "../../core/ClaimTree";

export class JoseW3cIssuer implements ICredentialIssuer<JoseW3cCredentialIssueOptions> {


  async issueCredential(
      options: JoseW3cCredentialIssueOptions
  ): Promise<JoseW3cCredential> {

    const credentialSubject: Record<string, unknown> = {};
    for (const [entry, claim] of Object.entries(options.claims)) {
      setClaimAtPath(credentialSubject, entry, claim);
    }

    const now = new Date();
    const validFrom = (options.issuanceDate ?? now).toISOString();
    const validUntil = options.expirationDate?.toISOString();
    const signer = options.issuer;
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

    return await signer.signCredential(vc, {
      issuer: options.issuer
    })
  }
}
