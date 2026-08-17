/**
 * A single disclosed claim within a credential.
 *
 * `namespace` is used by namespaced formats (e.g. ISO mDoc docType namespaces).
 * Formats without namespacing (JWT VC, SD-JWT) omit it.
 *
 * `path` follows JSON Pointer syntax (RFC 6901), e.g. "/address/city".
 * This lets nested W3C credentialSubject structures be addressed
 * unambiguously without inventing a bespoke path grammar.
 */
export type Claim<TClaim = unknown> = {
  namespace?: string;
  path: string;
  claim: TClaim;
};
