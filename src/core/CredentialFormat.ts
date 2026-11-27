/**
 * Credential formats handled by the SDK.
 *
 * - `dc+sd-jwt`: IETF SD-JWT VC, selective disclosure (OID4VP `dc+sd-jwt`).
 * - `jwt_vc_json`: W3C VCDM 1.1 credential secured by a JWT, the claims
 *   being carried in the `vc` claim (OID4VP `jwt_vc_json`).
 * - `vc+jwt`: W3C VCDM 2.0 credential secured with JOSE (VC-JOSE-COSE),
 *   the JWT payload being the credential itself. OID4VP has no format
 *   identifier of its own for it: DCQL queries use `jwt_vc_json`.
 */
export const CredentialFormat = {
    SD_JWT_VC: "dc+sd-jwt",
    JWT_VC_JSON: "jwt_vc_json",
    VC_JWT: "vc+jwt",
} as const;

/** Open to formats added by custom handlers. */
export type CredentialFormat = (typeof CredentialFormat)[keyof typeof CredentialFormat] | (string & {});
