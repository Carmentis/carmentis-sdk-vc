/**
 * Writes `value` into `tree` at `path`, creating the intermediate
 * objects the path implies.
 *
 * `path` is the slash-separated claim path used by `Claim.path`; a
 * leading slash is optional (`/address/city` and `address/city` write
 * to the same place).
 */
export function setClaimAtPath(
  tree: Record<string, unknown>,
  path: string,
  value: unknown
): void {
  const parts = splitClaimPath(path);
  const parent = resolveObjectAtPath(tree, parts.slice(0, -1));
  parent[parts[parts.length - 1]] = value;
}

/**
 * Descends `tree` along `parts`, creating the objects that are missing,
 * and returns the object the path points at. An empty path returns
 * `tree` itself.
 *
 * Throws when a segment is already held by something other than an
 * object: two claims whose paths disagree about the shape of the tree
 * (`address` as a string and `address/city` as a claim under it) would
 * otherwise fail far from the cause.
 */
export function resolveObjectAtPath(
  tree: Record<string, unknown>,
  parts: string[]
): Record<string, unknown> {
  let current = tree;

  parts.forEach((part, idx) => {
    const child = current[part];

    if (child === undefined) {
      current[part] = {};
    } else if (!isPlainObject(child)) {
      throw new Error(
        `Conflicting claim path: "${parts
          .slice(0, idx + 1)
          .join("/")}" is already a value, it cannot also hold claims`
      );
    }

    current = current[part] as Record<string, unknown>;
  });

  return current;
}

/**
 * Splits a claim path into its segments, rejecting an empty path: a
 * claim with no name cannot be placed anywhere.
 */
export function splitClaimPath(path: string): string[] {
  const parts = path.split("/").filter((part) => part);
  if (parts.length === 0) {
    throw new Error(`Invalid claim path: "${path}"`);
  }
  return parts;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    !(value instanceof Date)
  );
}
