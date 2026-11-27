/** Default tolerance applied to time checks, to absorb clock drift. */
export const DEFAULT_CLOCK_TOLERANCE_SECONDS = 60;

/** Converts a date to a JWT NumericDate (seconds since the epoch). */
export function toNumericDate(date: Date): number {
    return Math.floor(date.getTime() / 1000);
}

/** Converts a JWT NumericDate (seconds since the epoch) to a date. */
export function fromNumericDate(value: number): Date {
    return new Date(value * 1000);
}

/** Parses an optional ISO 8601 date, `undefined` when absent or invalid. */
export function parseIsoDate(value: unknown): Date | undefined {
    if (typeof value !== "string") return undefined;
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? undefined : date;
}

/** Parses an optional NumericDate claim, `undefined` when absent or invalid. */
export function parseNumericDate(value: unknown): Date | undefined {
    return typeof value === "number" && Number.isFinite(value) ? fromNumericDate(value) : undefined;
}
