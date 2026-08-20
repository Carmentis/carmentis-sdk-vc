import { W3cVerifiablePresentation } from "./W3cVerifiablePresentation";

export interface JwtW3cPresentationPayload {
  iss: string;
  aud: string | string[];
  iat?: number;
  exp?: number;
  nonce?: string;
  vp: W3cVerifiablePresentation;
  [key: string]: unknown;
}
