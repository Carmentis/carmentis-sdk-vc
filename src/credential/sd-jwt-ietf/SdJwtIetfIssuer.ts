import { ICredentialIssuer } from "../../core/ICredentialIssuer";
import { ICredential } from "../../core/ICredential";
import { Claim } from "../../core/Claim";
import {IIdentity} from "../../core/ISigner";
import { SdJwtIetfCredential } from "./SdJwtIetfCredential";
import {Jwt} from "../../core/types/w3c/jose/Jwt";
import {DisclosureFrame, Extensible, SDJwtInstance} from "@sd-jwt/core";
import {ISdJwtCryptoSigner} from "./SdJwtIetfVerifier";
import {digest} from "@sd-jwt/crypto-browser";
import {base64url} from "jose";
import {SDJwtVcInstance} from "@sd-jwt/sd-jwt-vc";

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

export interface SdJwtIetfIssuerOptions<TClaims extends Record<string, unknown>> {
  issuer: IIdentity & ISdJwtCryptoSigner,
  issuanceDate?: Date;
  expirationDate?: Date;
  credentialSubjectId: string;
  type?: string | string[],
  credentialStatus?: {
    "id": string,
    "type": string,
    "statusPurpose": string,
    "statusListIndex": string,
    "statusListCredential": string,
  }
  claims: TClaims,
  disclosableClaims?: DisclosureFrame<TClaims>;
}

export class SdJwtIetfIssuer<TClaims extends Record<string, unknown> = Record<string, unknown>>
  implements
    ICredentialIssuer<
        SdJwtIetfIssuerOptions<TClaims>
    >
{
  async issueCredential(
    options: SdJwtIetfIssuerOptions<TClaims>
  ): Promise<SdJwtIetfCredential> {
    const now = new Date();
    const signer = options.issuer;
    const validFrom = (options.issuanceDate ?? now);
    const validUntil = options.expirationDate;
    const issuer = await signer.getIdentity();

    const jwt = {
      iss: issuer,
      sub: options.credentialSubjectId,
      iat: now.getTime(),
      vct: options.type || "VerifiableCredential",
      nbf: validFrom.getTime(),
      ...(validUntil && { exp: validUntil.getTime() }),
      ...options.claims,
    } satisfies Jwt

    const alg = await signer.getAlgorithm();
    const instance = new SDJwtVcInstance({
      hasher: digest,
      hashAlg: 'sha-256',
      signAlg: alg,
      signer: await signer.getSdJwtSigner(),
      saltGenerator: () => base64url.encode(crypto.getRandomValues(new Uint8Array(16)))
    });


    return SdJwtIetfCredential.fromCompact(
        await instance.issue(jwt, options.disclosableClaims)
    )
  }

}
