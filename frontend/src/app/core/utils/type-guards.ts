import { JwtPayload } from '../models/auth.model';

export function getApiErrorMessage(
  errorBody: unknown,
  fallback: string,
): string {
  if (
    typeof errorBody === 'object' &&
    errorBody !== null &&
    'error' in errorBody
  ) {
    const errorValue = (errorBody as Record<string, unknown>)['error'];
    if (typeof errorValue === 'string') {
      return errorValue;
    }
  }
  return fallback;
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
