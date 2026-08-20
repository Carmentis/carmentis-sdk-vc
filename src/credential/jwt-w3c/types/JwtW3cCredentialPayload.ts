import { W3cVerifiableCredential } from "./W3cVerifiableCredential";

export interface JwtW3cCredentialPayload {
  iss: string;
  sub?: string;
  aud?: string | string[];
  iat?: number;
  exp?: number;
  nbf?: number;
  jti?: string;
  vc: W3cVerifiableCredential;
  [key: string]: unknown;
}
