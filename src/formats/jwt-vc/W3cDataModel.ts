import * as v from "valibot";

export const W3C_CREDENTIALS_V1_CONTEXT = "https://www.w3.org/2018/credentials/v1";
export const W3C_CREDENTIALS_V2_CONTEXT = "https://www.w3.org/ns/credentials/v2";
export const VERIFIABLE_CREDENTIAL_TYPE = "VerifiableCredential";
export const VERIFIABLE_PRESENTATION_TYPE = "VerifiablePresentation";
export const ENVELOPED_CREDENTIAL_TYPE = "EnvelopedVerifiableCredential";
/** Prefix of the `id` of an enveloped VC-JOSE credential. */
export const ENVELOPED_JWT_PREFIX = "data:application/vc+jwt,";

const typedObject = v.looseObject({type: v.union([v.string(), v.array(v.string())])});
const oneOrMany = <T extends v.GenericSchema>(schema: T) => v.optional(v.union([schema, v.array(schema)]));

export const W3cCredentialSubjectSchema = v.looseObject({
    id: v.optional(v.string()),
});

/**
 * A W3C verifiable credential, VCDM 1.1 or 2.0. Loose: unknown members
 * are kept, only the members the SDK relies on are checked.
 */
export const W3cVerifiableCredentialSchema = v.looseObject({
    "@context": v.union([
        v.string(),
        v.array(v.union([v.string(), v.record(v.string(), v.unknown())])),
    ]),
    id: v.optional(v.string()),
    type: v.union([v.string(), v.array(v.string())]),
    issuer: v.optional(v.union([v.string(), v.looseObject({id: v.string()})])),
    credentialSubject: v.union([W3cCredentialSubjectSchema, v.array(W3cCredentialSubjectSchema)]),
    // VCDM 2.0
    validFrom: v.optional(v.string()),
    validUntil: v.optional(v.string()),
    // VCDM 1.1
    issuanceDate: v.optional(v.string()),
    expirationDate: v.optional(v.string()),
    credentialStatus: oneOrMany(typedObject),
    credentialSchema: oneOrMany(typedObject),
    evidence: oneOrMany(typedObject),
    termsOfUse: oneOrMany(typedObject),
    refreshService: oneOrMany(typedObject),
});

export type W3cCredentialSubject = v.InferOutput<typeof W3cCredentialSubjectSchema>;
export type W3cVerifiableCredential = v.InferOutput<typeof W3cVerifiableCredentialSchema>;

export const W3cEnvelopedCredentialSchema = v.looseObject({
    id: v.string(),
    type: v.union([v.string(), v.array(v.string())]),
});

export const W3cVerifiablePresentationSchema = v.looseObject({
    "@context": v.optional(v.union([
        v.string(),
        v.array(v.union([v.string(), v.record(v.string(), v.unknown())])),
    ])),
    id: v.optional(v.string()),
    type: v.union([v.string(), v.array(v.string())]),
    holder: v.optional(v.union([v.string(), v.looseObject({id: v.string()})])),
    verifiableCredential: v.optional(v.union([
        v.string(),
        W3cEnvelopedCredentialSchema,
        v.array(v.union([v.string(), W3cEnvelopedCredentialSchema])),
    ])),
});

export type W3cVerifiablePresentation = v.InferOutput<typeof W3cVerifiablePresentationSchema>;

export function asArray<T>(value: T | T[] | undefined): T[] {
    if (value === undefined) return [];
    return Array.isArray(value) ? value : [value];
}

/** Identifier of an issuer or holder given as a string or as `{id}`. */
export function idOf(value: string | { id: string } | undefined): string | undefined {
    if (value === undefined) return undefined;
    return typeof value === "string" ? value : value.id;
}
