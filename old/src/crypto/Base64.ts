export class Base64 {
    static readonly ALPHA  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    static readonly BASE64 = Base64.ALPHA + "+/=";
    static readonly URL    = Base64.ALPHA + "-_=";

    static encodeString(str: string, alphabet = Base64.BASE64, padding = false): string {
        const encoder = new TextEncoder();
        return this.encodeBinary(encoder.encode(str), alphabet, padding);
    }

    static decodeString(str: string, alphabet = Base64.BASE64): string {
        const decoder = new TextDecoder();
        return decoder.decode(this.decodeBinary(str, alphabet));
    }

    static encodeBinary(bin: Uint8Array, alphabet = Base64.BASE64, padding = false): string {
        const r = bin.length % 3;
        let acc = 0;
        let out = "";

        for(let i = 0; i < bin.length || i % 3;) {
            acc = acc << 8 | bin[i++];

            if(!(i % 3)) {
                for(let j = 4; j--;) {
                    out += alphabet[acc >> j * 6 & 0x3F];
                }
                acc = 0;
            }
        }
        return r ? out.slice(0, r - 3) + alphabet[0x40].repeat(padding ? 3 - r : 0) : out;
    }

    static decodeBinary(str: string, alphabet = Base64.BASE64): Uint8Array {
        let crop = 0;
        let acc = 0;
        let out = [];

        str += alphabet[0x40].repeat(-str.length & 3);

        for(let i = 0; i < str.length;) {
            const n = alphabet.indexOf(str[i++]);

            if(n == 0x40) {
                crop++;
            }
            acc = acc << 6 | n;

            if(!(i & 3)) {
                out.push(acc >> 16 & 0xFF, acc >> 8 & 0xFF, acc & 0xFF);
            }
        }
        return new Uint8Array(crop ? out.slice(0, -crop) : out);
    }
}
