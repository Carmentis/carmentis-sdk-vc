import {base64UrlDecode, base64UrlEncode, toArrayBuffer} from "../core/encoding";
import {VcError, VcErrorCode} from "../core/errors";

/** Status values defined by the IETF Token Status List. */
export const TokenStatus = {
    VALID: 0x00,
    INVALID: 0x01,
    SUSPENDED: 0x02,
} as const;

/** Number of bits per status. */
export type StatusListBits = 1 | 2 | 4 | 8;

const BITS: readonly number[] = [1, 2, 4, 8];

/** Decompressed lists larger than this are refused (protection against zip bombs). */
const MAX_LIST_BYTES = 16 * 1024 * 1024;

/** `status.status_list` claim of a referenced token. */
export interface StatusListReference {
    uri: string;
    idx: number;
}

/**
 * Reads the `status_list` member of a `status` claim. `undefined` when
 * the token does not use a status list.
 *
 * @throws VcError MALFORMED when the reference is present but invalid
 */
export function readStatusListReference(status: unknown): StatusListReference | undefined {
    if (status === undefined || status === null) return undefined;
    if (typeof status !== "object" || Array.isArray(status)) {
        throw new VcError(VcErrorCode.MALFORMED, "Invalid status claim: expected an object");
    }
    const list = (status as Record<string, unknown>).status_list;
    if (list === undefined) return undefined;
    const {uri, idx} = (list ?? {}) as Record<string, unknown>;
    if (typeof uri !== "string" || uri.length === 0 || typeof idx !== "number" || !Number.isSafeInteger(idx) || idx < 0) {
        throw new VcError(VcErrorCode.MALFORMED, "Invalid status_list claim: expected a uri and a non-negative integer idx");
    }
    return {uri, idx};
}

/** Runs bytes through a (de)compression stream, refusing outputs over `MAX_LIST_BYTES`. */
async function transform(bytes: Uint8Array, stream: CompressionStream | DecompressionStream): Promise<Uint8Array> {
    const reader = new Blob([toArrayBuffer(bytes)]).stream().pipeThrough(stream).getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (; ;) {
        const {done, value} = await reader.read();
        if (done) break;
        size += value.length;
        if (size > MAX_LIST_BYTES) {
            await reader.cancel();
            throw new VcError(VcErrorCode.MALFORMED, "The status list is too large");
        }
        chunks.push(value);
    }
    const result = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
        result.set(chunk, offset);
        offset += chunk.length;
    }
    return result;
}

/**
 * A Token Status List (`status_list` claim of a status list token):
 * statuses of `bits` bits, packed least significant bits first and
 * compressed with DEFLATE (ZLIB format). Uses the Compression Streams
 * API, available in browsers and Node.js.
 */
export class StatusList {
    private constructor(
        private readonly bits: StatusListBits,
        private readonly bytes: Uint8Array,
    ) {
    }

    /** Decodes a `status_list` claim (`{bits, lst}`). */
    static async decode(claim: unknown): Promise<StatusList> {
        const {bits, lst} = (claim ?? {}) as Record<string, unknown>;
        if (typeof bits !== "number" || !BITS.includes(bits)) {
            throw new VcError(VcErrorCode.MALFORMED, `Invalid status list: bits must be 1, 2, 4 or 8, got ${String(bits)}`);
        }
        if (typeof lst !== "string" || lst.length === 0) {
            throw new VcError(VcErrorCode.MALFORMED, "Invalid status list: missing lst");
        }
        let bytes: Uint8Array;
        try {
            bytes = await transform(base64UrlDecode(lst), new DecompressionStream("deflate"));
        } catch (cause) {
            if (cause instanceof VcError) throw cause;
            throw new VcError(VcErrorCode.MALFORMED, "Invalid status list: lst is not ZLIB compressed", {cause});
        }
        return new StatusList(bits as StatusListBits, bytes);
    }

    /** Builds a list from the statuses, e.g. to publish a status list token. */
    static create(statuses: readonly number[], bits: StatusListBits = 1): StatusList {
        if (!BITS.includes(bits)) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "bits must be 1, 2, 4 or 8");
        }
        const max = (1 << bits) - 1;
        const bytes = new Uint8Array(Math.ceil((statuses.length * bits) / 8));
        statuses.forEach((status, index) => {
            if (!Number.isInteger(status) || status < 0 || status > max) {
                throw new VcError(VcErrorCode.INVALID_ARGUMENT, `Status ${status} does not fit in ${bits} bits`);
            }
            const position = index * bits;
            bytes[position >> 3] |= status << (position & 7);
        });
        return new StatusList(bits, bytes);
    }

    /**
     * A list of `size` statuses, all `VALID`, to be filled with
     * `setStatus`. `size` is rounded up to fill the last byte.
     */
    static empty(size: number, bits: StatusListBits = 1): StatusList {
        if (!BITS.includes(bits)) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "bits must be 1, 2, 4 or 8");
        }
        if (!Number.isSafeInteger(size) || size <= 0) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, `Invalid status list size: ${size}`);
        }
        const length = Math.ceil((size * bits) / 8);
        if (length > MAX_LIST_BYTES) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "The status list is too large");
        }
        return new StatusList(bits, new Uint8Array(length));
    }

    /**
     * Restores a list saved with `toBytes`, e.g. from a database. The
     * bytes are copied.
     */
    static fromBytes(bytes: Uint8Array, bits: StatusListBits): StatusList {
        if (!BITS.includes(bits)) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "bits must be 1, 2, 4 or 8");
        }
        if (bytes.length === 0 || bytes.length > MAX_LIST_BYTES) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, "Invalid status list bytes");
        }
        return new StatusList(bits, Uint8Array.from(bytes));
    }

    /** The packed, uncompressed statuses (a copy), to persist the list. */
    toBytes(): Uint8Array {
        return Uint8Array.from(this.bytes);
    }

    /** Sets the status at `index`, e.g. to revoke or suspend a credential. */
    setStatus(index: number, status: number): void {
        if (!Number.isSafeInteger(index) || index < 0 || index >= this.getSize()) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, `Index ${index} is out of the status list (size ${this.getSize()})`);
        }
        const max = (1 << this.bits) - 1;
        if (!Number.isInteger(status) || status < 0 || status > max) {
            throw new VcError(VcErrorCode.INVALID_ARGUMENT, `Status ${status} does not fit in ${this.bits} bits`);
        }
        const position = index * this.bits;
        const shift = position & 7;
        const byte = position >> 3;
        this.bytes[byte] = (this.bytes[byte] & ~(max << shift)) | (status << shift);
    }

    /** Encodes the list as a `status_list` claim. */
    async encode(): Promise<{ bits: StatusListBits; lst: string }> {
        const compressed = await transform(this.bytes, new CompressionStream("deflate"));
        return {bits: this.bits, lst: base64UrlEncode(compressed)};
    }

    getBits(): StatusListBits {
        return this.bits;
    }

    /** Number of statuses the list holds. */
    getSize(): number {
        return (this.bytes.length * 8) / this.bits;
    }

    /** Status at `index`. */
    getStatus(index: number): number {
        if (!Number.isSafeInteger(index) || index < 0 || index >= this.getSize()) {
            throw new VcError(VcErrorCode.MALFORMED, `Index ${index} is out of the status list (size ${this.getSize()})`);
        }
        const position = index * this.bits;
        return (this.bytes[position >> 3] >> (position & 7)) & ((1 << this.bits) - 1);
    }
}
