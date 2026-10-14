import {ICredential} from "./ICredential";
import {IPresentation} from "./IPresentation";

export interface IIdentity {
    getIdentity(): Promise<string>;
}

