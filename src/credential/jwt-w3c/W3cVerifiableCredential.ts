export interface W3cVerifiableCredential {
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
}
