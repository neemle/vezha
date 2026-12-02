import { HttpErrorResponse } from '@angular/common/http';
import { getApiErrorCode, parseRetryAfterSeconds } from './type-guards';

/**
 * VEZHA-208 S7c: what the notification channel routes answer when they refuse, and what the page
 * says about it. The BACKEND's text is never shown: it is English, and although the channel
 * routes promise that a detail names a field and never a value, the page does not depend on that
 * promise (a refusal that echoed a value would put a secret on the screen). The page reads the
 * status, the code (`{ error, code }` body) and, from a 400, the NAME of the field the detail
 * starts with, and says it in its own words (`channels.error.*` in en.json).
 *
 * Source: the one error table of rust-backend/TESTING.md `## VEZHA-208 S7b-2` section 5
 * (`channel_error`). `channel-kind-catalog.spec.ts` pins this table against a literal copy of it.
 */
export type ChannelErrorKind =
  | 'roleRefused' // 403 0x00110002: below Manager, or not a member
  | 'notCreator' // 403 0x00110016: a Manager who did not create the channel
  | 'clusterNotFound' // 404 0x00110001
  | 'unknownKind' // 400 0x00110010
  | 'invalid' // 400 0x00110011 (names a field)
  | 'badRequest' // 400/413/415 0x00110003
  | 'notFound' // 404 0x00110012
  | 'versionConflict' // 409 0x00110013
  | 'limitReached' // 409 0x00110014
  | 'rateLimited' // 429 0x00110015 (+ Retry-After)
  | 'cipherNotConfigured' // 503 0x00110017 (no Retry-After: an operator must configure the keys)
  | 'secretsUnreadable' // 409 0x00110018
  | 'secretsFailed' // 500 0x00110019
  | 'unavailable' // 503 0x00090001 (+ Retry-After), or any other 503
  | 'server' // 500 and the rest of 5xx
  | 'unauthorized' // 401
  | 'network' // status 0
  | 'unknown';

/** code -> (HTTP status, kind): the frontend's copy of the server's error table. */
export const CHANNEL_ERROR_TABLE: readonly { code: string; status: number; kind: ChannelErrorKind }[] = [
  { code: '0x00110001', status: 404, kind: 'clusterNotFound' },
  { code: '0x00110002', status: 403, kind: 'roleRefused' },
  { code: '0x00110003', status: 400, kind: 'badRequest' },
  { code: '0x00110010', status: 400, kind: 'unknownKind' },
  { code: '0x00110011', status: 400, kind: 'invalid' },
  { code: '0x00110012', status: 404, kind: 'notFound' },
  { code: '0x00110013', status: 409, kind: 'versionConflict' },
  { code: '0x00110014', status: 409, kind: 'limitReached' },
  { code: '0x00110015', status: 429, kind: 'rateLimited' },
  { code: '0x00110016', status: 403, kind: 'notCreator' },
  { code: '0x00110017', status: 503, kind: 'cipherNotConfigured' },
  { code: '0x00110018', status: 409, kind: 'secretsUnreadable' },
  { code: '0x00110019', status: 500, kind: 'secretsFailed' },
  { code: '0x00090001', status: 503, kind: 'unavailable' },
];

export interface ChannelErrorInfo {
  kind: ChannelErrorKind;
  /** The i18n key of what the page says. */
  messageKey: string;
  /** Seconds from `Retry-After`, when the answer carries a usable one. */
  retryAfterSeconds: number | null;
  /** Fields a 400 implicates: config field names, or `displayName` / `retry` / `config`. */
  fields: string[];
  /** The secrets the server says must be entered again (the destination changed). */
  retypeFields: string[];
}

const MESSAGE_KEYS: Readonly<Record<ChannelErrorKind, string>> = {
  roleRefused: 'channels.error.roleRefused',
  notCreator: 'channels.error.notCreator',
  clusterNotFound: 'channels.error.clusterNotFound',
  unknownKind: 'channels.error.unknownKind',
  invalid: 'channels.error.invalid',
  badRequest: 'channels.error.badRequest',
  notFound: 'channels.error.notFound',
  versionConflict: 'channels.error.versionConflict',
  limitReached: 'channels.error.limitReached',
  rateLimited: 'channels.error.rateLimited',
  cipherNotConfigured: 'channels.error.cipherNotConfigured',
  secretsUnreadable: 'channels.error.secretsUnreadable',
  secretsFailed: 'channels.error.secretsFailed',
  unavailable: 'channels.error.unavailable',
  server: 'channels.error.server',
  unauthorized: 'channels.error.unauthorized',
  network: 'channels.error.network',
  unknown: 'channels.error.unknown',
};

const INVALID_PREFIX = 'invalid notification channel: ';
const RETYPE_MARKER = 'config: the destination changed, enter again:';

/**
 * Reads a failed request of the channel routes. `knownFields` are the config field names of the
 * kind in the form: a 400 detail is mapped onto a field only when its first word is one of them
 * (or `name`, `retry`, `config`), so no other server text ever becomes a field name.
 */
export function classifyChannelError(
  err: unknown,
  knownFields: readonly string[] = [],
): ChannelErrorInfo {
  const info = (
    kind: ChannelErrorKind,
    extra: Partial<Pick<ChannelErrorInfo, 'retryAfterSeconds' | 'fields' | 'retypeFields'>> = {},
  ): ChannelErrorInfo => ({
    kind,
    messageKey: MESSAGE_KEYS[kind],
    retryAfterSeconds: null,
    fields: [],
    retypeFields: [],
    ...extra,
  });

  if (!(err instanceof HttpErrorResponse)) {
    return info('unknown');
  }
  const retryAfter = parseRetryAfterSeconds(err.headers?.get('Retry-After'));
  if (err.status === 0) {
    return info('network');
  }
  const code = getApiErrorCode(err.error);
  const row = code === null ? undefined : CHANNEL_ERROR_TABLE.find((r) => r.code === code);
  if (row) {
    switch (row.kind) {
      case 'invalid':
        return { ...info('invalid'), ...invalidDetail(err.error, knownFields) };
      case 'rateLimited':
      case 'unavailable':
        return info(row.kind, { retryAfterSeconds: retryAfter });
      default:
        return info(row.kind);
    }
  }
  // No code of this table: the status says what it can.
  switch (err.status) {
    case 401:
      return info('unauthorized');
    case 403:
      return info('roleRefused');
    case 404:
      return info('notFound');
    case 413:
    case 415:
      return info('badRequest');
    case 429:
      return info('rateLimited', { retryAfterSeconds: retryAfter });
    case 503:
      return info('unavailable', { retryAfterSeconds: retryAfter });
    default:
      return err.status >= 500 ? info('server') : info('unknown');
  }
}

/** The field a 400 `0x00110011` names, and the secrets to enter again. Reads field NAMES only. */
function invalidDetail(
  body: unknown,
  knownFields: readonly string[],
): Pick<ChannelErrorInfo, 'fields' | 'retypeFields'> {
  const none = { fields: [], retypeFields: [] };
  const text =
    typeof body === 'object' && body !== null && typeof (body as Record<string, unknown>)['error'] === 'string'
      ? ((body as Record<string, unknown>)['error'] as string)
      : '';
  if (!text.startsWith(INVALID_PREFIX)) return none;
  const detail = text.slice(INVALID_PREFIX.length);
  if (detail.startsWith(RETYPE_MARKER)) {
    const names = detail
      .slice(RETYPE_MARKER.length)
      .split(',')
      .map((n) => n.trim())
      .filter((n) => knownFields.includes(n));
    return { fields: ['config'], retypeFields: [...new Set(names)] };
  }
  const first = /^[a-z_]+/.exec(detail)?.[0] ?? '';
  if (first === 'name') return { fields: ['displayName'], retypeFields: [] };
  if (first === 'retry' || first === 'config') return { fields: [first], retypeFields: [] };
  return knownFields.includes(first) ? { fields: [first], retypeFields: [] } : none;
}
