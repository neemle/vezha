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
