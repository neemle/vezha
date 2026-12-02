import { HttpErrorResponse, HttpHeaders } from '@angular/common/http';
import en from '../../../../public/assets/i18n/en.json';
import { CHANNEL_ERROR_TABLE, ChannelErrorKind, classifyChannelError } from './channel-errors';

/**
 * VEZHA-208 S7c: how a refusal of the channel routes is read. The table of codes is pinned to the
 * contract text in `channel-kind-catalog.spec.ts`; this file pins the READING: kind, retry time,
 * the field a 400 names, and that no server text or value ever becomes page text.
 */
function failure(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): HttpErrorResponse {
  return new HttpErrorResponse({ status, error: body, headers: new HttpHeaders(headers) });
}

const FIELDS = ['url', 'secret', 'bearer_token', 'body_template'];
const PREFIX = 'invalid notification channel: ';

describe('classifyChannelError', () => {
  describe('by code (the one error table)', () => {
    for (const row of CHANNEL_ERROR_TABLE) {
      it(`${row.status} ${row.code} is ${row.kind}`, () => {
        const info = classifyChannelError(failure(row.status, { error: 'x', code: row.code }));
        expect(info.kind).toBe(row.kind);
      });
    }

    it('reads the code with an upper-case prefix the same way (the code helper normalises the spelling)', () => {
      expect(classifyChannelError(failure(503, { error: 'x', code: '0x00110017' })).kind).toBe('cipherNotConfigured');
      expect(classifyChannelError(failure(503, { error: 'x', code: '0X00110017' })).kind).toBe('cipherNotConfigured');
    });

    it('tells the three 409s apart by CODE, not by status', () => {
      expect(classifyChannelError(failure(409, { error: 'x', code: '0x00110013' })).kind).toBe('versionConflict');
      expect(classifyChannelError(failure(409, { error: 'x', code: '0x00110014' })).kind).toBe('limitReached');
      expect(classifyChannelError(failure(409, { error: 'x', code: '0x00110018' })).kind).toBe('secretsUnreadable');
    });

    it('tells the two 403s and the two 404s apart by code', () => {
      expect(classifyChannelError(failure(403, { error: 'x', code: '0x00110002' })).kind).toBe('roleRefused');
      expect(classifyChannelError(failure(403, { error: 'x', code: '0x00110016' })).kind).toBe('notCreator');
      expect(classifyChannelError(failure(404, { error: 'x', code: '0x00110001' })).kind).toBe('clusterNotFound');
      expect(classifyChannelError(failure(404, { error: 'x', code: '0x00110012' })).kind).toBe('notFound');
    });
  });

  describe('Retry-After', () => {
    it('is read on a 429 (the test-send limit)', () => {
      const info = classifyChannelError(failure(429, { error: 'x', code: '0x00110015' }, { 'Retry-After': '17' }));
      expect(info.kind).toBe('rateLimited');
      expect(info.retryAfterSeconds).toBe(17);
    });

    it('is read on a 503 0x00090001 (a busy pool)', () => {
      const info = classifyChannelError(failure(503, { error: 'x', code: '0x00090001' }, { 'Retry-After': '5' }));
      expect(info.kind).toBe('unavailable');
      expect(info.retryAfterSeconds).toBe(5);
    });

    it('is NOT offered for 503 0x00110017: an operator must configure the keys, a retry cannot help', () => {
      const info = classifyChannelError(failure(503, { error: 'x', code: '0x00110017' }, { 'Retry-After': '5' }));
      expect(info.kind).toBe('cipherNotConfigured');
      expect(info.retryAfterSeconds).toBeNull();
    });

    it('is null when the header is absent, zero, negative, garbage or beyond a year', () => {
      for (const value of [undefined, '0', '-3', 'soon', '99999999999']) {
        const headers: Record<string, string> = value === undefined ? {} : { 'Retry-After': value };
        expect(classifyChannelError(failure(429, { code: '0x00110015' }, headers)).retryAfterSeconds, String(value)).toBeNull();
      }
    });

    it('is read on a bare 429 or 503 with no code (a proxy answered)', () => {
      expect(classifyChannelError(failure(429, 'slow down', { 'Retry-After': '9' }))).toMatchObject({
        kind: 'rateLimited',
        retryAfterSeconds: 9,
      });
      expect(classifyChannelError(failure(503, null, { 'Retry-After': '3' }))).toMatchObject({
        kind: 'unavailable',
        retryAfterSeconds: 3,
      });
    });
  });

  describe('without a code of the table the status says what it can', () => {
    const cases: [number, ChannelErrorKind][] = [
      [401, 'unauthorized'],
      [403, 'roleRefused'],
      [404, 'notFound'],
      [413, 'badRequest'],
      [415, 'badRequest'],
      [429, 'rateLimited'],
      [500, 'server'],
      [502, 'server'],
      [503, 'unavailable'],
      [418, 'unknown'],
      [400, 'unknown'],
    ];
    for (const [status, kind] of cases) {
      it(`${status} is ${kind}`, () => {
        expect(classifyChannelError(failure(status, null)).kind).toBe(kind);
      });
    }

    it('status 0 is a network failure', () => {
      expect(classifyChannelError(failure(0, null)).kind).toBe('network');
    });

    it('an unknown code is read by its status (a newer server must not break the page)', () => {
      expect(classifyChannelError(failure(500, { error: 'x', code: '0x00110099' })).kind).toBe('server');
    });

    it('anything that is not an HttpErrorResponse is unknown', () => {
      expect(classifyChannelError(new Error('boom')).kind).toBe('unknown');
      expect(classifyChannelError(null).kind).toBe('unknown');
      expect(classifyChannelError('x').kind).toBe('unknown');
    });
  });

  describe('a 400 0x00110011 names a field, and the page maps it by NAME only', () => {
    const invalid = (detail: string) => failure(400, { error: PREFIX + detail, code: '0x00110011' });

    it('maps "<field> is ..." and "<field>: ..." onto a known field', () => {
      expect(classifyChannelError(invalid('url is not an https address'), FIELDS).fields).toEqual(['url']);
      expect(classifyChannelError(invalid('secret: too short'), FIELDS).fields).toEqual(['secret']);
    });

    it('maps name, retry and config onto the form parts', () => {
      expect(classifyChannelError(invalid('name: too long'), FIELDS).fields).toEqual(['displayName']);
      expect(classifyChannelError(invalid('name: has a control character'), FIELDS).fields).toEqual(['displayName']);
      expect(classifyChannelError(invalid('retry: out of range'), FIELDS).fields).toEqual(['retry']);
      expect(classifyChannelError(invalid('config: too many fields'), FIELDS).fields).toEqual(['config']);
    });

    it('ignores a first word that is not a field of the kind (a server word never becomes a field name)', () => {
      expect(classifyChannelError(invalid('account_sid is not an account SID'), FIELDS).fields).toEqual([]);
      expect(classifyChannelError(invalid('<script>alert(1)</script>'), FIELDS).fields).toEqual([]);
      expect(classifyChannelError(invalid(''), FIELDS).fields).toEqual([]);
    });

    it('reads the "destination changed, enter again" refusal and lists the secrets to retype', () => {
      const info = classifyChannelError(
        invalid('config: the destination changed, enter again: secret, bearer_token'),
        FIELDS,
      );
      expect(info.kind).toBe('invalid');
      expect(info.retypeFields).toEqual(['secret', 'bearer_token']);
      expect(info.fields).toEqual(['config']);
    });

    it('lists only fields of the kind in the form, once each', () => {
      const info = classifyChannelError(
        invalid('config: the destination changed, enter again: secret, secret, nope, url'),
        FIELDS,
      );
      expect(info.retypeFields).toEqual(['secret', 'url']);
    });

    it('does not read a body that does not start with the known prefix', () => {
      const info = classifyChannelError(failure(400, { error: 'url is bad', code: '0x00110011' }), FIELDS);
      expect(info.fields).toEqual([]);
      expect(info.retypeFields).toEqual([]);
    });

    it('survives a body that is not an object, or whose error is not text', () => {
      for (const body of [null, 'oops', 42, [], { error: 7, code: '0x00110011' }, { code: '0x00110011' }]) {
        const info = classifyChannelError(failure(400, body), FIELDS);
        if (typeof body === 'object' && body !== null && !Array.isArray(body) && (body as { code?: string }).code) {
          expect(info.kind).toBe('invalid');
        }
        expect(info.fields).toEqual([]);
      }
    });
  });

  describe('the page says its own words (rule: no server text, no value)', () => {
    const CANARY = 'CANARY-SECRET-b7d41c';

    it('puts nothing of the server\'s body into the result, whatever it says', () => {
      for (const row of CHANNEL_ERROR_TABLE) {
        const info = classifyChannelError(
          failure(row.status, { error: `${PREFIX}url: ${CANARY}`, code: row.code, detail: CANARY }, { 'X-Echo': CANARY }),
          FIELDS,
        );
        expect(JSON.stringify(info), row.code).not.toContain(CANARY);
      }
      const bare = classifyChannelError(failure(500, { error: CANARY }));
      expect(JSON.stringify(bare)).not.toContain(CANARY);
    });

    it('has an en.json text for every kind it can return', () => {
      const kinds = new Set<ChannelErrorKind>([
        ...CHANNEL_ERROR_TABLE.map((r) => r.kind),
        'server', 'unauthorized', 'network', 'unknown',
      ]);
      const texts = (en as { channels: { error: Record<string, string> } }).channels.error;
      for (const kind of kinds) {
        const info = classifyChannelError(
          kind === 'server' ? failure(500, null)
            : kind === 'unauthorized' ? failure(401, null)
            : kind === 'network' ? failure(0, null)
            : kind === 'unknown' ? new Error('x')
            : failure(CHANNEL_ERROR_TABLE.find((r) => r.kind === kind)!.status, {
                code: CHANNEL_ERROR_TABLE.find((r) => r.kind === kind)!.code,
              }),
        );
        expect(info.kind).toBe(kind);
        const key = info.messageKey.replace('channels.error.', '');
        expect(typeof texts[key], info.messageKey).toBe('string');
        expect(texts[key].length).toBeGreaterThan(5);
      }
    });
  });
});
