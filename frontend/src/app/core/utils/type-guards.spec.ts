import {
  getApiErrorCode,
  getApiErrorMessage,
  parseJwtPayload,
  parseRetryAfterSeconds,
} from './type-guards';

describe('getApiErrorCode', () => {
  it('reads the code string; the hex digits are upper-cased', () => {
    expect(getApiErrorCode({ error: 'x', code: '0x0006001B' })).toBe('0x0006001B');
    expect(getApiErrorCode({ code: '0x0006001b' })).toBe('0x0006001B');
    expect(getApiErrorCode({ code: '0X0006001b' })).toBe('0x0006001B');
  });

  it('is null for a body without a usable string code', () => {
    expect(getApiErrorCode({ error: 'x' })).toBeNull();
    expect(getApiErrorCode({ code: 25 })).toBeNull();
    expect(getApiErrorCode({ code: '' })).toBeNull();
    expect(getApiErrorCode(null)).toBeNull();
    expect(getApiErrorCode('0x0006001B')).toBeNull();
    expect(getApiErrorCode(undefined)).toBeNull();
  });
});

describe('getApiErrorCode hostile values (VEZHA-237 QA)', () => {
  it('ignores a code that is not a string', () => {
    for (const code of [{}, [], ['0x0006001B'], true, 0, NaN, null, () => '0x0006001B']) {
      expect(getApiErrorCode({ code })).toBeNull();
    }
    expect(getApiErrorCode([])).toBeNull();
    expect(getApiErrorCode(42)).toBeNull();
  });

  it('ignores an oversized code instead of passing it on', () => {
    expect(getApiErrorCode({ code: '0x' + 'A'.repeat(1_000_000) })).toBeNull();
    expect(getApiErrorCode({ code: '0x0006001B' + ' '.repeat(40) })).toBeNull();
    // the limit is not tight on a real code
    expect(getApiErrorCode({ code: '0x0006001B' })).toBe('0x0006001B');
  });

  it('returns markup unchanged as a plain string (it is only ever a lookup key)', () => {
    expect(getApiErrorCode({ code: '<img src=x onerror=alert(1)>' })).toBe(
      '<IMG SRC=X ONERROR=ALERT(1)>',
    );
  });
});

describe('parseRetryAfterSeconds edge cases (VEZHA-237 QA)', () => {
  const NOW = Date.parse('2026-11-21T10:00:00Z');
  const YEAR = 365 * 24 * 3600;

  it('trims whitespace around either form, tabs and newlines included', () => {
    expect(parseRetryAfterSeconds('\t 90 \r\n', NOW)).toBe(90);
    expect(parseRetryAfterSeconds('  Sat, 21 Nov 2026 10:01:00 GMT ', NOW)).toBe(60);
    expect(parseRetryAfterSeconds(' \t ', NOW)).toBeNull();
  });

  it('rejects signs, exponents, hex, separators and non-ASCII digits as seconds', () => {
    for (const bad of ['+5', '-0', '1e3', '0x10', '1_000', '1,5', '٣٠', '5s', 'Infinity', 'NaN']) {
      expect(parseRetryAfterSeconds(bad, NOW), bad).toBeNull();
    }
  });

  it('reads leading zeros as decimal seconds', () => {
    expect(parseRetryAfterSeconds('0030', NOW)).toBe(30);
    expect(parseRetryAfterSeconds('000', NOW)).toBeNull();
  });

  it('a comma-joined list of seconds is not read (the first value would be a guess)', () => {
    expect(parseRetryAfterSeconds('120, 60', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('60,120', NOW)).toBeNull();
  });

  it('a date exactly now or one second ahead', () => {
    expect(parseRetryAfterSeconds('Sat, 21 Nov 2026 10:00:00 GMT', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('Sat, 21 Nov 2026 10:00:01 GMT', NOW)).toBe(1);
  });

  it('a wait beyond a year is no retry time (safe integers and far dates alike)', () => {
    expect(parseRetryAfterSeconds(String(YEAR), NOW)).toBe(YEAR);
    expect(parseRetryAfterSeconds(String(YEAR + 1), NOW)).toBeNull();
    // safe integer, but now + wait is not a valid Date
    expect(parseRetryAfterSeconds('9007199254740991', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('9999999999', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('Sat, 13 Sep 275760 00:00:00 GMT', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('Wed, 21 Oct 2099 07:28:00 GMT', NOW)).toBeNull();
  });
});

describe('parseRetryAfterSeconds', () => {
  const NOW = Date.parse('2026-11-21T10:00:00Z');

  it('reads delta-seconds', () => {
    expect(parseRetryAfterSeconds('120', NOW)).toBe(120);
    expect(parseRetryAfterSeconds(' 86400 ', NOW)).toBe(86400);
  });

  it('reads an HTTP date in the future, rounded up to whole seconds', () => {
    expect(parseRetryAfterSeconds('Sat, 21 Nov 2026 10:01:00 GMT', NOW)).toBe(60);
    expect(parseRetryAfterSeconds('Sat, 21 Nov 2026 10:00:00 GMT', NOW - 500)).toBe(1);
  });

  it('is null when there is nothing usable to show', () => {
    expect(parseRetryAfterSeconds(null, NOW)).toBeNull();
    expect(parseRetryAfterSeconds(undefined, NOW)).toBeNull();
    expect(parseRetryAfterSeconds('', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('0', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('-5', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('1.5', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('soon', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('Sat, 21 Nov 2026 09:59:00 GMT', NOW)).toBeNull();
    expect(parseRetryAfterSeconds('99999999999999999999', NOW)).toBeNull();
  });
});

describe('getApiErrorMessage', () => {
  it('should return error string from object with error property', () => {
    const errorBody = { error: 'Something went wrong' };
    expect(getApiErrorMessage(errorBody, 'fallback')).toBe('Something went wrong');
  });

  it('should return fallback when error property is not a string', () => {
    const errorBody = { error: 123 };
    expect(getApiErrorMessage(errorBody, 'fallback')).toBe('fallback');
  });

  it('should return fallback when errorBody has no error property', () => {
    const errorBody = { message: 'test' };
    expect(getApiErrorMessage(errorBody, 'fallback')).toBe('fallback');
  });

  it('should return fallback when errorBody is null', () => {
    expect(getApiErrorMessage(null, 'fallback')).toBe('fallback');
  });

  it('should return fallback when errorBody is undefined', () => {
    expect(getApiErrorMessage(undefined, 'fallback')).toBe('fallback');
  });

  it('should return fallback when errorBody is a string', () => {
    expect(getApiErrorMessage('error', 'fallback')).toBe('fallback');
  });

  it('should return fallback when errorBody is a number', () => {
    expect(getApiErrorMessage(42, 'fallback')).toBe('fallback');
  });

  it('should return fallback when errorBody is an empty object', () => {
    expect(getApiErrorMessage({}, 'fallback')).toBe('fallback');
  });

  it('should return error from object with additional properties', () => {
    const errorBody = { error: 'Bad request', status: 400 };
    expect(getApiErrorMessage(errorBody, 'fallback')).toBe('Bad request');
  });

  it('should extract messages from ValidationProblemDetails errors', () => {
    const errorBody = {
      type: 'https://tools.ietf.org/html/rfc9110#section-15.5.1',
      title: 'One or more validation errors occurred.',
      status: 400,
      errors: {
        Email: ['The Email field is not a valid e-mail address.'],
        Password: [
          "The field Password must be a string or array type with a minimum length of '8'.",
        ],
      },
    };
    const result = getApiErrorMessage(errorBody, 'fallback');
    expect(result).toContain('The Email field is not a valid e-mail address.');
    expect(result).toContain('minimum length');
  });

  it('should extract single validation error', () => {
    const errorBody = {
      errors: { Email: ['The Email field is not a valid e-mail address.'] },
    };
    expect(getApiErrorMessage(errorBody, 'fallback')).toBe(
      'The Email field is not a valid e-mail address.',
    );
  });

  it('should fall back to title when errors object is empty', () => {
    const errorBody = {
      title: 'One or more validation errors occurred.',
      errors: {},
    };
    expect(getApiErrorMessage(errorBody, 'fallback')).toBe(
      'One or more validation errors occurred.',
    );
  });

  it('should prefer error property over errors object', () => {
    const errorBody = {
      error: 'Custom error',
      errors: { Email: ['Validation error'] },
    };
    expect(getApiErrorMessage(errorBody, 'fallback')).toBe('Custom error');
  });

  it('should return fallback when errors contains non-array values', () => {
    const errorBody = { errors: { Email: 'not an array' } };
    expect(getApiErrorMessage(errorBody, 'fallback')).toBe('fallback');
  });
});

describe('parseJwtPayload', () => {
  function encodePayload(payload: Record<string, unknown>): string {
    return btoa(JSON.stringify(payload));
  }

  it('should parse a valid JWT payload', () => {
    const payload = {
      sub: 'user-123',
      email: 'test@example.com',
      is_platform_admin: 'True',
      exp: Math.floor(Date.now() / 1000) + 3600,
      iat: Math.floor(Date.now() / 1000),
      token_type: 'access',
    };
    const result = parseJwtPayload(encodePayload(payload));
    expect(result).toBeTruthy();
    expect(result!.sub).toBe('user-123');
    expect(result!.email).toBe('test@example.com');
    expect(result!.is_platform_admin).toBe('True');
    expect(result!.exp).toBe(payload.exp);
    expect(result!.iat).toBe(payload.iat);
    expect(result!.token_type).toBe('access');
  });

  it('should return null for invalid base64', () => {
    expect(parseJwtPayload('not-valid-base64!!!')).toBeNull();
  });

  it('should return null for non-JSON content', () => {
    expect(parseJwtPayload(btoa('not json'))).toBeNull();
  });

  it('should return null for non-object JSON', () => {
    expect(parseJwtPayload(btoa('"just a string"'))).toBeNull();
  });

  it('should return null for JSON null', () => {
    expect(parseJwtPayload(btoa('null'))).toBeNull();
  });

  it('should return null when sub is missing', () => {
    const payload = {
      email: 'test@example.com',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };
    expect(parseJwtPayload(encodePayload(payload))).toBeNull();
  });

  it('should return null when email is missing', () => {
    const payload = {
      sub: 'user-123',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };
    expect(parseJwtPayload(encodePayload(payload))).toBeNull();
  });

  it('should return null when exp is missing', () => {
    const payload = {
      sub: 'user-123',
      email: 'test@example.com',
    };
    expect(parseJwtPayload(encodePayload(payload))).toBeNull();
  });

  it('should return null when sub is not a string', () => {
    const payload = {
      sub: 123,
      email: 'test@example.com',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };
    expect(parseJwtPayload(encodePayload(payload))).toBeNull();
  });

  it('should return null when email is not a string', () => {
    const payload = {
      sub: 'user-123',
      email: 123,
      exp: Math.floor(Date.now() / 1000) + 3600,
    };
    expect(parseJwtPayload(encodePayload(payload))).toBeNull();
  });

  it('should return null when exp is not a number', () => {
    const payload = {
      sub: 'user-123',
      email: 'test@example.com',
      exp: 'not-a-number',
    };
    expect(parseJwtPayload(encodePayload(payload))).toBeNull();
  });

  it('should default is_platform_admin to empty string when not provided', () => {
    const payload = {
      sub: 'user-123',
      email: 'test@example.com',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };
    const result = parseJwtPayload(encodePayload(payload));
    expect(result).toBeTruthy();
    expect(result!.is_platform_admin).toBe('');
  });

  it('should default is_platform_admin to empty string when not a string', () => {
    const payload = {
      sub: 'user-123',
      email: 'test@example.com',
      exp: Math.floor(Date.now() / 1000) + 3600,
      is_platform_admin: true,
    };
    const result = parseJwtPayload(encodePayload(payload));
    expect(result).toBeTruthy();
    expect(result!.is_platform_admin).toBe('');
  });

  it('should default iat to 0 when not provided', () => {
    const payload = {
      sub: 'user-123',
      email: 'test@example.com',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };
    const result = parseJwtPayload(encodePayload(payload));
    expect(result).toBeTruthy();
    expect(result!.iat).toBe(0);
  });

  it('should default iat to 0 when not a number', () => {
    const payload = {
      sub: 'user-123',
      email: 'test@example.com',
      exp: Math.floor(Date.now() / 1000) + 3600,
      iat: 'not-a-number',
    };
    const result = parseJwtPayload(encodePayload(payload));
    expect(result).toBeTruthy();
    expect(result!.iat).toBe(0);
  });

  it('should default token_type to empty string when not provided', () => {
    const payload = {
      sub: 'user-123',
      email: 'test@example.com',
      exp: Math.floor(Date.now() / 1000) + 3600,
    };
    const result = parseJwtPayload(encodePayload(payload));
    expect(result).toBeTruthy();
    expect(result!.token_type).toBe('');
  });

  it('should default token_type to empty string when not a string', () => {
    const payload = {
      sub: 'user-123',
      email: 'test@example.com',
      exp: Math.floor(Date.now() / 1000) + 3600,
      token_type: 42,
    };
    const result = parseJwtPayload(encodePayload(payload));
    expect(result).toBeTruthy();
    expect(result!.token_type).toBe('');
  });

  it('should return null for JSON array', () => {
    expect(parseJwtPayload(btoa('[1,2,3]'))).toBeNull();
  });
});
