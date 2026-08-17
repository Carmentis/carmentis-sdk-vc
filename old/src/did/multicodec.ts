export interface IMulticodecEntry {
  name: string;
  jwkKty: string;
  jwkCrv?: string;
}

export const MULTICODEC_PREFIX: Record<number, IMulticodecEntry> = {
  0xed: { name: "ed25519-pub", jwkKty: "OKP", jwkCrv: "Ed25519" },
  0xec: { name: "x25519-pub", jwkKty: "OKP", jwkCrv: "X25519" },
  0xe7: { name: "secp256k1-pub", jwkKty: "EC", jwkCrv: "secp256k1" },
  0x1200: { name: "p256-pub", jwkKty: "EC", jwkCrv: "P-256" },
};

export function readVarint(bytes: Uint8Array): { value: number; length: number } {
  let value = 0;
  let length = 0;

  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    value |= (byte & 0x7f) << (length * 7);
    length++;
    if ((byte & 0x80) === 0) {
      break;
    }
  }

  return { value, length };
}
