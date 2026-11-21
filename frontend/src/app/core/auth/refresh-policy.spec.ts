import {
  BACKOFF_BASE_MS,
  BACKOFF_CAP_MS,
  RETRY_AFTER_CAP_MS,
  classifyStatus,
  parseRetryAfterMs,
  retryDelayMs,
} from './refresh-policy';

describe('refresh-policy', () => {
  describe('classifyStatus', () => {
    it.each([401, 403])('%i is an authentication verdict (denied)', (status) => {
      expect(classifyStatus(status)).toBe('denied');
    });

    it.each([0, 408, 429, 500, 502, 503, 504, 599])('%i is transient (never clears the session)', (status) => {
      expect(classifyStatus(status)).toBe('transient');
    });

    it.each([400, 404, 409, 422])('%i is neither denied nor retried', (status) => {
      expect(classifyStatus(status)).toBe('other');
    });
  });

  describe('parseRetryAfterMs', () => {
    it('parses delta-seconds', () => {
      expect(parseRetryAfterMs('7')).toBe(7_000);
      expect(parseRetryAfterMs(' 0 ')).toBe(0);
    });

    it('parses an HTTP-date relative to now', () => {
      const now = Date.parse('2026-01-01T00:00:00Z');
      expect(parseRetryAfterMs('Thu, 01 Jan 2026 00:00:12 GMT', now)).toBe(12_000);
    });

    it('treats a date in the past as zero', () => {
      const now = Date.parse('2026-01-01T00:01:00Z');
      expect(parseRetryAfterMs('Thu, 01 Jan 2026 00:00:00 GMT', now)).toBe(0);
    });

    it('clamps absurd values to the cap', () => {
      expect(parseRetryAfterMs('999999')).toBe(RETRY_AFTER_CAP_MS);
    });

    it.each([null, undefined, '', '   ', 'soon', '-5', '1.5'])('returns null for %j', (value) => {
      expect(parseRetryAfterMs(value as string | null | undefined)).toBeNull();
    });
  });

  describe('retryDelayMs', () => {
    it('doubles per retry and is capped', () => {
      // random()=1 gives the top of the jitter band, i.e. the plain exponential value.
      const top = (n: number) => retryDelayMs(n, null, () => 1);
      expect(top(1)).toBe(BACKOFF_BASE_MS);
      expect(top(2)).toBe(2 * BACKOFF_BASE_MS);
      expect(top(3)).toBe(4 * BACKOFF_BASE_MS);
      expect(top(4)).toBe(8 * BACKOFF_BASE_MS);
      expect(top(5)).toBe(BACKOFF_CAP_MS);
      expect(top(50)).toBe(BACKOFF_CAP_MS);
    });

    it('jitters within [delay/2, delay] and never returns an immediate retry', () => {
      expect(retryDelayMs(3, null, () => 0)).toBe(2 * BACKOFF_BASE_MS);
      expect(retryDelayMs(3, null, () => 1)).toBe(4 * BACKOFF_BASE_MS);
      for (let i = 0; i < 50; i++) {
        const d = retryDelayMs(3, null);
        expect(d).toBeGreaterThanOrEqual(2 * BACKOFF_BASE_MS);
        expect(d).toBeLessThanOrEqual(4 * BACKOFF_BASE_MS);
      }
    });

    it('a Retry-After value replaces the computed delay', () => {
      expect(retryDelayMs(1, 7_000, () => 1)).toBe(7_000);
      expect(retryDelayMs(5, 500, () => 1)).toBe(500);
    });
  });
});
