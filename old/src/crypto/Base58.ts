export class Base58 {
  static readonly BITCOIN =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

  static decodeBinary(
    str: string,
    alphabet: string = Base58.BITCOIN
  ): Uint8Array {
    if (str.length === 0) {
      return new Uint8Array([]);
    }

    let decoded = 0n;
    for (let i = 0; i < str.length; i++) {
      decoded = decoded * 58n;
      const digit = alphabet.indexOf(str[i]);
      if (digit === -1) {
        throw new Error(`Invalid character in base58 string: ${str[i]}`);
      }
      decoded = decoded + BigInt(digit);
    }

    let hex = decoded === 0n ? "" : decoded.toString(16);
    if (hex.length % 2 !== 0) {
      hex = "0" + hex;
    }

    let leadingZeros = 0;
    for (let i = 0; i < str.length; i++) {
      if (str[i] === alphabet[0]) {
        leadingZeros++;
      } else {
        break;
      }
    }

    const bytes = new Uint8Array(leadingZeros + hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      bytes[leadingZeros + i / 2] = parseInt(hex.substr(i, 2), 16);
    }

    return bytes;
  }

  static encodeBinary(
    bin: Uint8Array,
    alphabet: string = Base58.BITCOIN
  ): string {
    if (bin.length === 0) {
      return "";
    }

    let decoded = 0n;
    for (let i = 0; i < bin.length; i++) {
      decoded = (decoded << 8n) | BigInt(bin[i]);
    }

    let encoded = "";
    while (decoded > 0n) {
      const remainder = Number(decoded % 58n);
      encoded = alphabet[remainder] + encoded;
      decoded = decoded / 58n;
    }

    for (let i = 0; i < bin.length; i++) {
      if (bin[i] === 0) {
        encoded = alphabet[0] + encoded;
      } else {
        break;
      }
    }

    return encoded;
  }
}
