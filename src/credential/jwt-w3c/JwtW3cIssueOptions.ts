export interface JwtW3cIssueOptions {
  issuer: string;
  issuanceDate?: Date;
  expirationDate?: Date;
  credentialSubjectId?: string;
  credentialId?: string;
  type?: string | string[];
  context?: string | (string | Record<string, unknown>)[];
}
