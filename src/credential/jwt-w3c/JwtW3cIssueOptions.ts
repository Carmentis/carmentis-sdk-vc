export interface JwtW3cIssueOptions {
  issuanceDate?: Date;
  expirationDate?: Date;
  credentialSubjectId?: string;
  credentialId?: string;
  type?: string | string[];
  context?: string | (string | Record<string, unknown>)[];
  credentialStatus?: {
    "id": string,
    "type": string,
    "statusPurpose": string,
    "statusListIndex": string,
    "statusListCredential": string,
  }
}
