import {DcqlCredential} from "dcql";

export interface IDcqlCredential {
    getDcqlCredential() : Promise<DcqlCredential>
}
