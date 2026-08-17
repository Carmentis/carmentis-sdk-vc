import type { Credential } from "./Credential";
import type { IVerificationResult } from "./IVerificationResult";

export interface IVerifier<TInput extends Credential> {
  verify(input: TInput): Promise<IVerificationResult>;
}
