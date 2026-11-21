import { JwtPayload } from '../models/auth.model';

export function getApiErrorMessage(
  errorBody: unknown,
  fallback: string,
): string {
  if (typeof errorBody !== 'object' || errorBody === null) {
    return fallback;
  }

  const body = errorBody as Record<string, unknown>;

  if ('error' in body && typeof body['error'] === 'string') {
    return body['error'];
  }

  if ('errors' in body && typeof body['errors'] === 'object' && body['errors'] !== null) {
    const errors = body['errors'] as Record<string, unknown>;
    const messages: string[] = [];
    for (const field of Object.keys(errors)) {
      const fieldErrors = errors[field];
      if (Array.isArray(fieldErrors)) {
        for (const msg of fieldErrors) {
          if (typeof msg === 'string') {
            messages.push(msg);
          }
        }
      }
    }
    if (messages.length > 0) {
      return messages.join(' ');
    }
  }

  if ('title' in body && typeof body['title'] === 'string') {
    return body['title'];
  }

  return fallback;
}

const MAX_ERROR_CODE_LENGTH = 32;

/** A wait longer than this (one year) is not a retry time: the header is read as absent. */
const MAX_RETRY_AFTER_SECONDS = 365 * 24 * 60 * 60;

/**
 * The backend's error code from an error body `{ error, code }`, e.g.
 * `"0x0006001B"` (always `0x` plus eight upper-case hex digits). Returns
 * null when the body carries no string `code`. The hex digits are returned
 * upper-cased (`0x` stays lower-case), so another spelling is read the same.
 */
export function getApiErrorCode(errorBody: unknown): string | null {
  if (typeof errorBody !== 'object' || errorBody === null) {
    return null;
  }
  const code = (errorBody as Record<string, unknown>)['code'];
  // A real code is ten characters; anything longer is not one (and is never echoed).
  if (typeof code !== 'string' || code === '' || code.length > MAX_ERROR_CODE_LENGTH) {
    return null;
  }
  return /^0x/i.test(code) ? '0x' + code.slice(2).toUpperCase() : code.toUpperCase();
}

/**
 * Seconds to wait from a `Retry-After` response header, or null when the
 * response carries none or it cannot be read. Both header forms are read: a
 * non-negative integer (delta-seconds) and an HTTP-date. Zero or a date in the
 * past is "no usable wait", and so is one beyond a year: null, callers then show no retry time.
 */
export function parseRetryAfterSeconds(
  header: string | null | undefined,
  nowMs: number = Date.now(),
): number | null {
  if (typeof header !== 'string') {
    return null;
  }
  const value = header.trim();
  if (value === '') {
    return null;
  }
  if (/^\d+$/.test(value)) {
    const seconds = Number(value);
    return seconds > 0 && seconds <= MAX_RETRY_AFTER_SECONDS ? seconds : null;
  }
  const at = Date.parse(value);
  if (Number.isNaN(at)) {
    return null;
  }
  const seconds = Math.ceil((at - nowMs) / 1000);
  return seconds > 0 && seconds <= MAX_RETRY_AFTER_SECONDS ? seconds : null;
}

export function parseJwtPayload(encoded: string): JwtPayload | null {
  try {
    const parsed: unknown = JSON.parse(atob(encoded));
    if (typeof parsed !== 'object' || parsed === null) {
      return null;
    }

    const record = parsed as Record<string, unknown>;
    const sub = record['sub'];
    const email = record['email'];
    const exp = record['exp'];
    const iat = record['iat'];
    const isPlatformAdmin = record['is_platform_admin'];
    const tokenType = record['token_type'];

    if (
      typeof sub !== 'string' ||
      typeof email !== 'string' ||
      typeof exp !== 'number'
    ) {
      return null;
    }

    return {
      sub,
      email,
      is_platform_admin: typeof isPlatformAdmin === 'string' ? isPlatformAdmin : '',
      exp,
      iat: typeof iat === 'number' ? iat : 0,
      token_type: typeof tokenType === 'string' ? tokenType : '',
    };
  } catch {
    return null;
  }
}
