import { SignJWT, jwtVerify, importJWK } from "jose";
import type { ISigner } from "./ISigner";

/**
 * Simple HMAC/HS256 signer for testing purposes.
 * Uses jose library for JWT operations with symmetric keys.
 */
export class SimpleSigner implements ISigner {
  private readonly secret: Uint8Array;
  private readonly algorithm: string;
  private readonly keyId?: string;

  constructor(secret: Uint8Array, algorithm: string, keyId?: string) {
    this.secret = secret;
    this.algorithm = algorithm;
    this.keyId = keyId;
  }

  async sign(data: Uint8Array): Promise<Uint8Array> {
    try {
      // Create a JWT with the data as payload
      const jwt = await new SignJWT({
        data: Buffer.from(data).toString("base64"),
      })
        .setProtectedHeader({ alg: this.algorithm, kid: this.keyId })
        .sign(this.secret);

      // Extract the signature part from the JWT
      const parts = jwt.split(".");
      if (parts.length !== 3) {
        throw new Error("Invalid JWT structure");
      }

      return Buffer.from(parts[2], "base64url");
    } catch (error) {
      throw new Error(
        `Failed to sign data: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  }

  async verify(data: Uint8Array, signature: Uint8Array): Promise<boolean> {
    try {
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

      // Verify the JWT
      await jwtVerify(jwt, this.secret);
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
