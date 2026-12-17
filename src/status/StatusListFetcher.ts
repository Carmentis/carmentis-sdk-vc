import {VcError, VcErrorCode} from "../core/errors";

/** Media type of a status list token in its JWT form. */
export const STATUS_LIST_JWT_MEDIA_TYPE = "application/statuslist+jwt";

/** Default timeout of a status list download. */
export const DEFAULT_STATUS_LIST_TIMEOUT_MS = 10_000;

/**
 * Downloads the status list token referenced by a credential. Implement
 * it to route the requests through another HTTP stack (a proxy, the
 * Tauri HTTP plugin to avoid CORS in a webview...) or to add a cache.
 */
export interface StatusListFetcher {
    /** Returns the compact status list token (JWT) published at `uri`. */
    fetch(uri: string): Promise<string>;
}

/**
 * A `fetch` compatible function: the global `fetch`, or e.g. the one of
 * `@tauri-apps/plugin-http`.
 */
export type FetchFunction = (input: string, init?: RequestInit) => Promise<Response>;

export interface HttpStatusListFetcherOptions {
    /** 10 seconds by default. */
    timeoutMs?: number;
}

/** Media type of a `Content-Type` header, without its parameters. */
function mediaType(contentType: string | null): string | undefined {
    return contentType?.split(";")[0].trim().toLowerCase();
}

/**
 * Downloads status lists over HTTP(S) with a `fetch` function, the
 * global one by default. Requests `application/statuslist+jwt` and
 * rejects other content types, error statuses and slow servers.
 */
export class HttpStatusListFetcher implements StatusListFetcher {
    private readonly fetchFunction: FetchFunction;
    private readonly timeoutMs: number;

    constructor(fetchFunction?: FetchFunction, options: HttpStatusListFetcherOptions = {}) {
        // the global fetch is looked up on each call (and called unbound,
        // as browsers require), not captured when the SDK is created
        this.fetchFunction = fetchFunction ?? ((input, init) => globalThis.fetch(input, init));
        this.timeoutMs = options.timeoutMs ?? DEFAULT_STATUS_LIST_TIMEOUT_MS;
    }

    async fetch(uri: string): Promise<string> {
        let url: URL;
        try {
            url = new URL(uri);
        } catch {
            throw new VcError(VcErrorCode.STATUS_UNAVAILABLE, `Invalid status list URI: ${uri}`);
        }
        if (url.protocol !== "https:" && url.protocol !== "http:") {
            throw new VcError(VcErrorCode.STATUS_UNAVAILABLE, `Unsupported status list URI scheme: ${url.protocol}`);
        }

        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
        try {
            const response = await this.fetchFunction(uri, {
                method: "GET",
                headers: {Accept: STATUS_LIST_JWT_MEDIA_TYPE},
                signal: controller.signal,
            });
            if (!response.ok) {
                throw new VcError(
                    VcErrorCode.STATUS_UNAVAILABLE,
                    `Cannot fetch the status list ${uri}: HTTP ${response.status}`,
                );
            }
            const type = mediaType(response.headers.get("content-type"));
            if (type !== STATUS_LIST_JWT_MEDIA_TYPE) {
                throw new VcError(
                    VcErrorCode.STATUS_UNAVAILABLE,
                    `Unexpected content type for the status list ${uri}: ${type ?? "none"}`,
                );
            }
            return (await response.text()).trim();
        } catch (error) {
            if (error instanceof VcError) throw error;
            const reason = controller.signal.aborted ? `timeout after ${this.timeoutMs} ms` : (error as Error).message;
            throw new VcError(VcErrorCode.STATUS_UNAVAILABLE, `Cannot fetch the status list ${uri}: ${reason}`, {cause: error});
        } finally {
            clearTimeout(timeout);
        }
    }
}

/** Accepts a `StatusListFetcher` or a bare `fetch` function. */
export function toStatusListFetcher(fetcher?: StatusListFetcher | FetchFunction): StatusListFetcher {
    if (fetcher === undefined) return new HttpStatusListFetcher();
    return typeof fetcher === "function" ? new HttpStatusListFetcher(fetcher) : fetcher;
}
