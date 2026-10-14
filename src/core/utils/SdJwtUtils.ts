import {decodeSdJwt as SdJwtDecode, Disclosure} from "@sd-jwt/core";
import { digest } from '@sd-jwt/crypto-browser';
import {Jwt} from "../types/w3c/jose/Jwt";

export type SdJwtKeyBindingPayload = {
    nonce: string,
    iat: number,
    aud: string,
}
export class SdJwtUtils {
    static async getDisclosures(token: string) {
        const res = await SdJwtDecode(token, digest);
        return res.disclosures
    }

    static async decodeSdJwt(token: string) {
        const res = await SdJwtDecode(token, digest);
        return res.jwt.payload as Jwt
    }

    static async decodeKeyBindingPayload(token: string) {
        const res = await SdJwtDecode(token, digest);
        return res.kbJwt?.payload as SdJwtKeyBindingPayload
    }
}