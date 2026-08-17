import type { Credential } from "./Credential";
import type { IPresentation } from "./IPresentation";

export interface IHolder<TCredential extends Credential, TPresenterOptions, TPresentation extends IPresentation> {
  present(credential: TCredential, options: TPresenterOptions): Promise<TPresentation>;
}
