/**
 * A DCQL claims path: strings select object members, non-negative
 * integers select array elements and `null` selects every element of
 * an array.
 */
export type DcqlClaimPath = (string | number | null)[];

/** Mirror of a claim tree, as expected by `SDJwtInstance.present()`. */
export type DisclosureTree = { [key: string]: DisclosureTree | boolean } | boolean;

/**
 * Human readable form of a claims path, e.g. `address/city` or
 * `degrees/*`. Display only: it is not meant to be parsed back.
 */
export function claimPathToString(path: DcqlClaimPath): string {
    return path.map(p => p === null ? '*' : String(p)).join('/');
}

/**
 * Builds the presentation frame disclosing exactly the given claim
 * paths. A path that targets an object or an array discloses
 * everything below it.
 *
 * `claims` is the credential's (fully disclosed) claim tree. It is
 * needed to expand `null` wildcards into the indexes of the actual
 * array; without it a wildcard discloses the whole array.
 */
export function claimPathsToPresentationFrame(
    paths: DcqlClaimPath[],
    claims?: unknown,
): Record<string, DisclosureTree> {
    const frame: Record<string, DisclosureTree> = {};
    for (const path of paths) {
        if (path.length === 0) continue;
        addPath(frame, path, claims);
    }
    return frame;
}

function addPath(node: Record<string, DisclosureTree>, path: DcqlClaimPath, claims: unknown): void {
    const [head, ...rest] = path;

    // a wildcard fans out over the elements of the array found in the claims
    if (head === null) {
        if (!Array.isArray(claims)) return;
        for (let i = 0; i < claims.length; i++) {
            addPath(node, [i, ...rest], claims);
        }
        return;
    }

    const key = String(head);
    const child = Array.isArray(claims) || (claims !== null && typeof claims === 'object')
        ? (claims as Record<string, unknown>)[key]
        : undefined;

    if (rest.length === 0) {
        node[key] = true;
        return;
    }

    const existing = node[key];
    // already fully disclosed: nothing more to add below
    if (existing === true) return;
    const next: Record<string, DisclosureTree> =
        existing && typeof existing === 'object' ? existing as Record<string, DisclosureTree> : {};
    node[key] = next;
    addPath(next, rest, child);
}
