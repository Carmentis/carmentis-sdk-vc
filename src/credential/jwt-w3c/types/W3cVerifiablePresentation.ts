import { W3cVerifiableCredential } from "./W3cVerifiableCredential";

export interface W3cVerifiablePresentation {
  "@context": string | (string | Record<string, unknown>)[];
  id?: string;
  type: string | string[];
  verifiableCredential?: (string | W3cVerifiableCredential)[];
  holder?: string;
  proof?: unknown;
  [key: string]: unknown;
}
