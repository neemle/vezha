/**
 * Session-refresh failure policy (VEZHA-212).
 *
 * Only an explicit "you are not authenticated" answer (401 / 403) may end the
 * local session. Everything else - 5xx, 429, 408, a network error, a timeout,
 * an unparseable body - is a *transient* failure of the backend or of the
 * path to it (a database outage answers 503, for example) and must leave the
 * session alone and be retried with bounded exponential backoff.
 */

/** What a refresh attempt (or a /api/auth/me call) taught us. */
export type StatusClass = 'denied' | 'transient' | 'other';

/** Result of a whole refresh cycle (all attempts). */
export type RefreshOutcome = 'ok' | 'denied' | 'unavailable' | 'cancelled';

/** Total tries per refresh cycle (first try + retries). */
export const REFRESH_MAX_ATTEMPTS = 6;
/** First retry delay before jitter. */
export const BACKOFF_BASE_MS = 1_000;
/** Ceiling for a single computed retry delay (before jitter). */
export const BACKOFF_CAP_MS = 10_000;
/** Ceiling for a server-supplied Retry-After; a hostile or buggy value must not park the SPA. */
export const RETRY_AFTER_CAP_MS = 60_000;
/** Floor for a server-supplied delay: `Retry-After: 0` or a past date must not turn a cycle into back-to-back requests. */
export const RETRY_MIN_DELAY_MS = 500;
/** Per-attempt wall-clock bound so a hung request cannot leave a refresh unsettled. */
export const REFRESH_ATTEMPT_TIMEOUT_MS = 15_000;

/** Map an HTTP status (0 = network error / no response) to a policy class. */
export function classifyStatus(status: number): StatusClass {
  if (status === 401 || status === 403) return 'denied';
  if (status === 0 || status === 408 || status === 429 || status >= 500) return 'transient';
  return 'other';
}

/**
 * Parse a Retry-After header value (delta-seconds or HTTP-date) into
 * milliseconds. Returns null when absent or unparseable. The result is
 * clamped to [0, RETRY_AFTER_CAP_MS].
 */
export function parseRetryAfterMs(
  value: string | null | undefined,
  now: number = Date.now(),
): number | null {
  if (value === null || value === undefined) return null;
  const trimmed = value.trim();
  if (trimmed === '') return null;
  let ms: number;
  if (/^\d+$/.test(trimmed)) {
    ms = Number(trimmed) * 1000;
  } else {
    // An HTTP-date always carries day/month names; V8's lenient Date.parse
    // would otherwise turn junk like "-5" or "1.5" into a (past) date.
    if (!/[a-z]/i.test(trimmed)) return null;
    const at = Date.parse(trimmed);
    if (Number.isNaN(at)) return null;
    ms = at - now;
  }
  return Math.min(RETRY_AFTER_CAP_MS, Math.max(0, ms));
}

/**
 * Delay before retry number `retryIndex` (1 = first retry).
 *
 * A Retry-After from the server wins (already capped above, floored at
 * `RETRY_MIN_DELAY_MS` here). Otherwise
 * exponential backoff `min(cap, base * 2^(n-1))` with "equal jitter":
 * uniformly in [delay/2, delay], so synchronised clients spread out without
 * ever retrying immediately. `random` is injectable for tests.
 */
export function retryDelayMs(
  retryIndex: number,
  retryAfterMs: number | null,
  random: () => number = Math.random,
): number {
  if (retryAfterMs !== null) return Math.max(RETRY_MIN_DELAY_MS, retryAfterMs);
  const exp = Math.min(BACKOFF_CAP_MS, BACKOFF_BASE_MS * Math.pow(2, Math.max(0, retryIndex - 1)));
  return Math.round(exp / 2 + random() * (exp / 2));
}
