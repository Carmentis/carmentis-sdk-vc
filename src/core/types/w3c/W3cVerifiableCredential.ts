/*export interface W3cVerifiableCredential {
  "@context": string | (string | Record<string, unknown>)[];
  id?: string;
  type: string | string[];
  issuer: string | { id: string; [key: string]: unknown };
  issuanceDate?: string;
  expirationDate?: string;
  credentialSubject: Record<string, unknown> | Record<string, unknown>[];
  credentialStatus?: { id: string; type: string; [key: string]: unknown };
  proof?: unknown;
  [key: string]: unknown;
}*/
import * as v from 'valibot';

export const W3cCredentialSubjectSchema = v.union([
      v.looseObject({
        id: v.string(),
      }),
      v.array(v.looseObject({
        id: v.string(),
      })),
    ]);
export type W3cCredentialSubject = v.InferOutput<typeof W3cCredentialSubjectSchema>;
export const  W3cVerifiableCredentialSchema = v.looseObject({
  '@context': v.union([
    v.string(),
    v.record(v.string(), v.unknown()),
    v.array(v.union([
      v.string(),
      v.record(v.string(), v.unknown()),
    ])),
  ]),

  id: v.optional(v.string()),

  type: v.union([
    v.string(),
    v.array(v.string()),
  ]),

  name: v.optional(v.union([
      v.string(),
      v.array(v.string()),
      v.record(v.string(), v.unknown()),
  ])),
  description: v.optional(v.union([
    v.string(),
    v.array(v.string()),
    v.record(v.string(), v.unknown()),
  ])),

  issuer: v.union([
    v.string(),
    v.looseObject({
      id: v.string(),
    }),
  ]),

  credentialSubject: W3cCredentialSubjectSchema,

  validFrom: v.optional(v.string()),
  validUntil: v.optional(v.string()),

  credentialStatus: v.optional(v.union([
    v.looseObject({
      type: v.string(),
    }),
    v.array(v.looseObject({
      type: v.string(),
    })),
  ])),

  credentialSchema: v.optional(v.union([
    v.looseObject({
      id: v.string(),
      type: v.string(),
    }),
    v.array(v.looseObject({
      id: v.string(),
      type: v.string(),
    })),
  ])),

  refreshService: v.optional(v.union([
    v.looseObject({
      type: v.string(),
    }),
    v.array(v.looseObject({
      type: v.string(),
    })),
  ])),

  termsOfUse: v.optional(v.union([
    v.looseObject({
      type: v.string(),
    }),
    v.array(v.looseObject({
      type: v.string(),
    })),
  ])),

  evidence: v.optional(v.union([
    v.looseObject({
      type: v.string(),
    }),
    v.array(v.looseObject({
      type: v.string(),
    })),
  ])),

  renderMethod: v.optional(v.union([
    v.looseObject({
      type: v.string(),
    }),
    v.array(v.looseObject({
      type: v.string(),
    })),
  ])),

  proof: v.optional(v.union([
    v.looseObject({
      type: v.string(),
      created: v.optional(v.string()),
      verificationMethod: v.optional(v.string()),
      proofPurpose: v.optional(v.string()),
      proofValue: v.optional(v.string()),
      challenge: v.optional(v.string()),
      domain: v.optional(v.string()),
    }),
    v.array(v.looseObject({
      type: v.string(),
      created: v.optional(v.string()),
      verificationMethod: v.optional(v.string()),
      proofPurpose: v.optional(v.string()),
      proofValue: v.optional(v.string()),
      challenge: v.optional(v.string()),
      domain: v.optional(v.string()),
    })),
  ])),
})

export type W3cVerifiableCredential = v.InferOutput<typeof W3cVerifiableCredentialSchema>
