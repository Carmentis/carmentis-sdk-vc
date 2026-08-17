import { Base58 } from "../crypto/Base58";
import { MULTICODEC_PREFIX, readVarint } from "./multicodec";

export function resolve(methodSpecificId: string): Record<string, unknown> {
  if (!methodSpecificId.startsWith("z")) {
    throw new Error("did:key method-specific-id must start with 'z' (base58btc multibase prefix)");
  }

  const base58Part = methodSpecificId.slice(1);
  const decoded = Base58.decodeBinary(base58Part);

  const { value: multicodec, length: varintLen } = readVarint(decoded);
  const publicKeyBytes = decoded.slice(varintLen);

  const entry = MULTICODEC_PREFIX[multicodec];
  if (!entry) {
    throw new Error(`Unsupported multicodec in did:key: 0x${multicodec.toString(16)}`);
  }

  const jwk: Record<string, unknown> = {
    kty: entry.jwkKty,
    crv: entry.jwkCrv,
  };

  if (entry.jwkKty === "OKP") {
    if (entry.jwkCrv === "Ed25519") {
      jwk.x = encodeBase64Url(publicKeyBytes);
    } else if (entry.jwkCrv === "X25519") {
      jwk.x = encodeBase64Url(publicKeyBytes);
    }
  } else if (entry.jwkKty === "EC") {
    if (publicKeyBytes.length !== 65 && publicKeyBytes.length !== 33) {
      throw new Error(
        `Invalid EC public key length for ${entry.jwkCrv}: ${publicKeyBytes.length}`
      );
    }
    const isCompressed = publicKeyBytes[0] !== 0x04;
    let x: Uint8Array;
    let y: Uint8Array | undefined;

    if (isCompressed) {
      throw new Error(
        "Compressed EC public keys are not yet supported in did:key resolution"
      );
    } else {
      x = publicKeyBytes.slice(1, 33);
      y = publicKeyBytes.slice(33, 65);
    }

    jwk.x = encodeBase64Url(x);
    jwk.y = encodeBase64Url(y);
  }

  return jwk;
}

function encodeBase64Url(data: Uint8Array): string {
  const base64 = globalThis.btoa(String.fromCharCode(...data));
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}
