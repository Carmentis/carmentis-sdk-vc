/**
 * Known credential format identifiers (aligned with OID4VCI/OID4VP
 * `format` values), left open for extension via the intersection with
 * `string & {}` so unsupported/future formats can still be represented.
 */
export type CredentialFormat =
  | "jwt_vc_json"
  | "vc+sd-jwt"
  | "dc+sd-jwt"
  | (string & {});
