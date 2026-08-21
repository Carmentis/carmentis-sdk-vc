import { ICredentialIssuer } from "../../core/ICredentialIssuer";
import { ICredential } from "../../core/ICredential";
import { Claim } from "../../core/Claim";
import { ICryptoCredentialSigner } from "../../core/ISigner";
import {
  resolveObjectAtPath,
  setClaimAtPath,
  splitClaimPath,
} from "../../core/ClaimTree";
import { W3cVerifiableCredential } from "../../core/types/w3c/W3cVerifiableCredential";
import { SdJwtW3cCredential } from "./SdJwtW3cCredential";
import { SdJwtW3cCredentialPayload } from "./types/SdJwtW3cCredentialPayload";
import { SdJwtW3cCredentialIssueOptions } from "./types/SdJwtW3cCredentialIssueOptions";
import { SdJwtW3cSigningInput } from "./types/SdJwtW3cSigningInput";
import { SdJwtDisclosure } from "./types/SdJwtDisclosure";
import { SdJwtDigestAlgorithm } from "./types/SdJwtDigestAlgorithm";
import { createDecoyDigest, createDisclosure } from "./SdJwtDisclosures";

/** Key holding the digests of the blinded members of an object. */
const SD_KEY = "_sd";

/**
 * Issues W3C verifiable credentials as SD-JWTs.
 *
 * Same credential as `JwtW3cIssuer` produces, except that claims are
 * blinded by default: each one is replaced in `credentialSubject` by a
 * digest listed in an `_sd` array, and the disclosure that reveals it
 * travels alongside the JWT. Only the paths named in
 * `options.alwaysDisclosedPaths` are written in the clear, so a claim
 * the issuer forgets to classify stays private rather than leaking.
 */
export class SdJwtW3cIssuer
  implements
    ICredentialIssuer<
      SdJwtW3cSigningInput,
      SdJwtW3cCredential,
      SdJwtW3cCredentialIssueOptions
    >
{
  async issue(
    signer: ICryptoCredentialSigner<SdJwtW3cSigningInput, SdJwtW3cCredential>,
    claims: Claim[],
    options: SdJwtW3cCredentialIssueOptions
  ): Promise<ICredential> {
    const alwaysDisclosed = new Set(
      (options.alwaysDisclosedPaths || []).map((path) =>
        splitClaimPath(path).join("/")
      )
    );

    const credentialSubject: Record<string, unknown> = {};
    const disclosures: SdJwtDisclosure[] = [];

    for (const claim of claims) {
      const parts = splitClaimPath(claim.path);

      if (alwaysDisclosed.has(parts.join("/"))) {
        setClaimAtPath(credentialSubject, claim.path, claim.claim);
        continue;
      }

      const disclosure = createDisclosure(
        parts[parts.length - 1],
        claim.claim
      );
      disclosures.push(disclosure);
      this.addDigest(credentialSubject, parts.slice(0, -1), disclosure.digest);
    }

    this.padAndSortDigests(credentialSubject, options.decoyDigests || 0);

    const issuer = await signer.getIdentity();
    const vc: W3cVerifiableCredential = {
      "@context": options.context || [
        "https://www.w3.org/2018/credentials/v1",
      ],
      type: options.type || "VerifiableCredential",
      issuer: issuer,
      issuanceDate: options.issuanceDate?.toISOString(),
      expirationDate: options.expirationDate?.toISOString(),
      credentialSubject: {
        ...credentialSubject,
        ...(options.credentialSubjectId && { id: options.credentialSubjectId }),
      },
      ...(options.credentialId && { id: options.credentialId }),
      ...(options.credentialStatus && {
        credentialStatus: options.credentialStatus,
      }),
    };

    const now = Math.floor(Date.now() / 1000);
    const payload: SdJwtW3cCredentialPayload = {
      iss: issuer,
      vc,
      iat: now,
      // Announced only when something is actually blinded, so that a
      // fully-disclosed credential carries no misleading claim.
      ...(disclosures.length > 0 && {
        _sd_alg: SdJwtDigestAlgorithm.SHA_256,
      }),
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

    return await signer.signCredential({ payload, disclosures });
  }

  /**
   * Appends a digest to the `_sd` array of the object at `parentPath`,
   * creating the intermediate objects on the way. The path itself
   * stays visible: only the leaf value is blinded.
   */
  private addDigest(
    subject: Record<string, unknown>,
    parentPath: string[],
    digest: string
  ): void {
    const current = resolveObjectAtPath(subject, parentPath);

    const digests = current[SD_KEY];
    if (Array.isArray(digests)) {
      digests.push(digest);
    } else {
      current[SD_KEY] = [digest];
    }
  }

  /**
   * Pads every `_sd` array with decoys and sorts it, so that neither
   * the number of blinded claims nor the order they were issued in is
   * readable from the payload.
   */
  private padAndSortDigests(
    node: Record<string, unknown>,
    decoyDigests: number
  ): void {
    const digests = node[SD_KEY];
    if (Array.isArray(digests)) {
      for (let i = 0; i < decoyDigests; i++) {
        digests.push(createDecoyDigest());
      }
      digests.sort();
    }

    Object.entries(node).forEach(([key, value]) => {
      if (key === SD_KEY) return;
      if (this.isPlainObject(value)) {
        this.padAndSortDigests(value, decoyDigests);
      }
    });
  }

  private isPlainObject(value: unknown): value is Record<string, unknown> {
    return (
      value !== null &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      !(value instanceof Date)
    );
  }
}
