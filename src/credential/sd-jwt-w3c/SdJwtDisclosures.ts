import { base64url } from "jose";
import { Hashes } from "@cmts-dev/carmentis-sdk-core";
import { SdJwtDisclosure } from "./types/SdJwtDisclosure";
import { SdJwtDigestAlgorithm } from "./types/SdJwtDigestAlgorithm";

/** Separator between the issuer-signed JWT and each disclosure. */
export const SD_JWT_SEPARATOR = "~";

/** Salt length in bytes. */
const SALT_BYTES = 16;

/**
 * Builds a disclosure for one claim, blinding it behind a fresh salt.
 *
 * The salt is what stops a verifier from confirming a guessed value by
 * hashing it, so it is drawn per claim and never reused.
 */
export function createDisclosure(
  claimName: string,
  claimValue: unknown
): SdJwtDisclosure {
  const salt = base64url.encode(randomBytes(SALT_BYTES));
  const encoded = encodeDisclosure(salt, claimName, claimValue);

  return {
    salt,
    claimName,
    claimValue,
    encoded,
    digest: computeDigest(encoded),
  };
}

/**
 * Parses a disclosure off the wire and recomputes its digest, which is
 * how it gets matched back to the `_sd` entry it stands for.
 */
export function decodeDisclosure(encoded: string): SdJwtDisclosure {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(base64url.decode(encoded)));
  } catch (e) {
    throw new Error("Invalid SD-JWT disclosure: not base64url-encoded JSON");
  }

  if (!Array.isArray(parsed) || parsed.length !== 3) {
    throw new Error(
      "Invalid SD-JWT disclosure: expected a [salt, claimName, claimValue] triple"
    );
  }

  const [salt, claimName, claimValue] = parsed;
  if (typeof salt !== "string" || typeof claimName !== "string") {
    throw new Error(
      "Invalid SD-JWT disclosure: salt and claim name must be strings"
    );
  }

  return {
    salt,
    claimName,
    claimValue,
    encoded,
    digest: computeDigest(encoded),
  };
}

/**
 * Digest of an encoded disclosure, as listed in an `_sd` array.
 *
 * Hashes the base64url *string* rather than the JSON it decodes to:
 * the digest has to be reproducible by a verifier that only ever sees
 * the wire form, and re-serializing the JSON would not be canonical.
 */
export function computeDigest(
  encodedDisclosure: string,
  algorithm: SdJwtDigestAlgorithm = SdJwtDigestAlgorithm.SHA_256
): string {
  if (algorithm !== SdJwtDigestAlgorithm.SHA_256) {
    throw new Error(`Unsupported SD-JWT digest algorithm: ${algorithm}`);
  }

  const bytes = new TextEncoder().encode(encodedDisclosure);
  return base64url.encode(Hashes.sha256AsBinary(bytes));
}

/**
 * A digest indistinguishable from a real one, used to pad `_sd` arrays
 * so their length does not reveal how many claims were blinded. Built
 * by hashing random bytes: no disclosure will ever match it.
 */
export function createDecoyDigest(): string {
  return computeDigest(base64url.encode(randomBytes(SALT_BYTES)));
}

function encodeDisclosure(
  salt: string,
  claimName: string,
  claimValue: unknown
): string {
  const json = JSON.stringify([salt, claimName, claimValue]);
  return base64url.encode(new TextEncoder().encode(json));
}

function randomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}
