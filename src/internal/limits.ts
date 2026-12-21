/**
 * Numeric bounds and checks shared by several modules. Web Standards only.
 * @internal Not exported from any public entry point.
 */

/** Whether an optional numeric option is unset or a finite number of at least 0. */
export const isOptionalNonNegative = (value: number | undefined): boolean =>
  value === undefined || (Number.isFinite(value) && value >= 0);

/** The longest timer Node honours is 2^31 - 1 ms; it reads a longer one as 1 ms, which would abort every request. */
export const MAX_TIMER_MS: number = 2 ** 31 - 1;

/**
 * 400 days: the longest cookie lifetime browsers honour (RFC 6265bis §5.5; Hono refuses longer). Also the cap of the
 * GNAP server's lifetimes in seconds, which become cookie `Max-Age`s and epoch-ms `Date`s.
 */
export const MAX_SECONDS = 34_560_000;

/** Largest uint64: an ILP amount, an OER `UInt64`, an Open Payments amount value. */
export const UINT64_MAX: bigint = (1n << 64n) - 1n;

/** Length in bytes of an ILP fulfillment (and of its SHA-256 condition). */
export const FULFILLMENT_LENGTH = 32;

/** Days in `month` (1–12) of the proleptic Gregorian `year`. */
export function daysInMonth(year: number, month: number): number {
  if (month === 2) return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28;

  return month === 4 || month === 6 || month === 9 || month === 11 ? 30 : 31;
}
