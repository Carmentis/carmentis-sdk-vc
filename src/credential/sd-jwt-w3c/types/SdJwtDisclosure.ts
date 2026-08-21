/**
 * A single disclosure: the salted `[salt, claimName, claimValue]`
 * triple that reveals one claim blinded in the issuer-signed payload.
 *
 * Both the decoded members and the wire form are carried. `encoded` is
 * what gets appended to the compact serialization, and `digest` is
 * what appears in the `_sd` array of the object the claim belongs to —
 * keeping both means the digest is computed once, at creation or at
 * parse time, rather than on every claim lookup.
 */
export interface SdJwtDisclosure {
  /** Random salt, base64url. Prevents guessing the value from its digest. */
  salt: string;

  /** Name of the disclosed claim within its parent object. */
  claimName: string;

  claimValue: unknown;

  /** base64url of the UTF-8 JSON `[salt, claimName, claimValue]`. */
  encoded: string;

  /** base64url of the hash of `encoded`, as listed in the parent's `_sd`. */
  digest: string;
}
