import { W3cVerifiableCredential } from "./W3cVerifiableCredential";
/*
export interface W3cVerifiablePresentation {
  "@context": string | (string | Record<string, unknown>)[];
  id?: string;
  type: string | string[];
  verifiableCredential?: (string | W3cVerifiableCredential)[];
  holder?: string;
  proof?: unknown;
  [key: string]: unknown;
}

 */
import * as v from 'valibot';

export const W3cEnvelopedVerifiableCredentialSchema = v.object({
  '@context': v.union([v.string(), v.array(v.string())]),
  id: v.string(),
  type: v.array(v.literal('EnvelopedVerifiableCredential')),
});

export type W3cEnvelopedVerifiableCredential = v.InferOutput<typeof W3cEnvelopedVerifiableCredentialSchema>

export const W3cProofSchema = v.looseObject({
  type: v.string(),
  created: v.optional(v.string()),
  verificationMethod: v.optional(v.string()),
  proofPurpose: v.optional(v.string()),
  proofValue: v.optional(v.string()),
  challenge: v.optional(v.string()),
  domain: v.optional(v.string()),
})
export type W3cProof = v.InferOutput<typeof W3cProofSchema>
export const W3cProofsSchema = v.union([v.array(W3cProofSchema), W3cProofSchema])
export type W3cProofs = v.InferOutput<typeof W3cProofsSchema>

export const W3cVerifiablePresentationVerifiableCredentialSchema = v.array(W3cEnvelopedVerifiableCredentialSchema);
export type W3cVerifiablePresentationVerifiableCredential = v.InferOutput<typeof W3cVerifiablePresentationVerifiableCredentialSchema>
export interface W3cVerifiablePresentation {
  /**
   * JSON-LD context.
   *
   * The first context should be:
   * https://www.w3.org/ns/credentials/v2
   */
  '@context': string | string[]

  /**
   * Optional unique identifier for the presentation.
   */
  id?: string

  /**
   * MUST contain "VerifiablePresentation".
   *
   * Additional application-specific types may be included.
   */
  type: string | string[]

  /**
   * One or more Verifiable Credentials.
   *
   * VCDM 2.0 requires these to be credential objects
   * or EnvelopedVerifiableCredential objects.
   */
  verifiableCredential: W3cVerifiablePresentationVerifiableCredential
  /*
  verifiableCredential?: (
      | W3cVerifiableCredential
      | W3cEnvelopedVerifiableCredential
      )[]

   */

  /**
   * Entity presenting the credentials.
   *
   * May be a URL or an object containing an id.
   */
  holder?: string | {
    id: string
  }

  /**
   * Proof securing the presentation.
   *
   * The concrete structure depends on the securing mechanism
   * (e.g. Data Integrity).
   */
  proof?: W3cProofs

  /**
   * Allow extension properties defined by application-specific
   * vocabularies.
   */
  [key: string]: unknown
}
