import { jwtVerify, SignJWT, importJWK, importPKCS8, exportSPKI } from "jose";
import type { ISigner, IVerifier } from "./ISigner";

/**
 * JWK-based signer using jose library.
 * Supports RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA, and others.
 */
export class JwkSigner implements ISigner {
  private readonly privateKey: Record<string, unknown>;
  private readonly algorithm: string;
  private readonly keyId?: string;

  constructor(
    privateKey: Record<string, unknown>,
    algorithm: string,
    keyId?: string
  ) {
    this.privateKey = privateKey;
    this.algorithm = algorithm;
    this.keyId = keyId;
  }

  async sign(data: Uint8Array): Promise<Uint8Array> {
    try {
      // Import the private key using jose
      const key = await importJWK(this.privateKey, this.algorithm);

      // Create a JWT with the data as payload
      const jwt = await new SignJWT({ data: Buffer.from(data).toString("base64") })
        .setProtectedHeader({ alg: this.algorithm, kid: this.keyId })
        .sign(key);

      // Extract the signature part from the JWT
      const parts = jwt.split(".");
      if (parts.length !== 3) {
        throw new Error("Invalid JWT structure");
      }

      return Buffer.from(parts[2], "base64url");
    } catch (error) {
      throw new Error(`Failed to sign data: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  async verify(data: Uint8Array, signature: Uint8Array): Promise<boolean> {
    try {
      // Import the private key to get public key
      const privateKey = await importJWK(this.privateKey, this.algorithm);

      // Reconstruct JWT from parts
      const header = Buffer.from(
        JSON.stringify({ alg: this.algorithm, kid: this.keyId }),
        "utf8"
      ).toString("base64url");

      const payload = Buffer.from(
        JSON.stringify({ data: Buffer.from(data).toString("base64") }),
        "utf8"
      ).toString("base64url");

      const sig = Buffer.from(signature).toString("base64url");
      const jwt = `${header}.${payload}.${sig}`;

      // Verify using the private key (which includes public key data)
      await jwtVerify(jwt, privateKey);
      return true;
    } catch {
      return false;
    }
  }

  getKeyId(): string | undefined {
    return this.keyId;
  }

  getAlgorithm(): string {
    return this.algorithm;
  }
}

/**
 * JWK-based verifier using jose library.
 * Verifies signatures created by JwkSigner or compatible implementations.
 */
export class JwkVerifier implements IVerifier {
  private readonly algorithm: string;

  constructor(algorithm: string) {
    this.algorithm = algorithm;
  }

  async verify(
    data: Uint8Array,
    signature: Uint8Array,
    publicKey: Record<string, unknown>
  ): Promise<boolean> {
    try {
      // Reconstruct JWT from parts for verification
      const header = Buffer.from(
        JSON.stringify({ alg: this.algorithm }),
        "utf8"
      ).toString("base64url");

      const payload = Buffer.from(
        JSON.stringify({ data: Buffer.from(data).toString("base64") }),
        "utf8"
      ).toString("base64url");

      const sig = Buffer.from(signature).toString("base64url");
      const jwt = `${header}.${payload}.${sig}`;

      // Verify the JWT
      await jwtVerify(jwt, publicKey as any);
      return true;
    } catch {
      return false;
    }
  }

  getAlgorithm(): string {
    return this.algorithm;
  }
}
