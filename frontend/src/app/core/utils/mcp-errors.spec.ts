import { HttpErrorResponse } from '@angular/common/http';
import { TranslateService } from '@ngx-translate/core';
import {
  MCP_A4_CODES,
  MCP_ERROR_KEYS,
  MCP_ROLE_REFUSAL_CODES,
  isMcpDisabledError,
  mcpErrorKey,
  mcpErrorPlain,
} from './mcp-errors';
import { escapeHtml } from './escape-html';
import en from '../../../../public/assets/i18n/en.json';
import uk from '../../../../public/assets/i18n/uk.json';

function lookup(tree: unknown, path: string): unknown {
  return path
    .split('.')
    .reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], tree);
}

function err(status: number, code?: string, text = 'backend text'): HttpErrorResponse {
  return new HttpErrorResponse({ status, error: code ? { error: text, code } : { error: text } });
}

/**
 * VEZHA-25 A6: the error codes of the contract (rust-backend/TESTING.md, slice A4: "Codes the UI
 * maps") and the text each one has in English and Ukrainian.
 */
describe('MCP error codes', () => {
  /** The codes of the contract, written out (not derived from the table under test). */
  const CONTRACT_CODES = [
    '0x00100017', '0x00100018', '0x00100019', '0x0010001A', '0x0010001B', '0x0010001C',
    '0x0010001D', '0x0010001E', '0x0010001F', '0x00100020', '0x00100021', '0x00100022',
    '0x00100023', // the thirteen of A4
    '0x0010000F', '0x00100007', '0x00100010', '0x00100015', '0x00100014', '0x000D0011', '0x00FF0006',
  ];

  it('maps every code of the contract', () => {
    for (const code of CONTRACT_CODES) {
      expect(MCP_ERROR_KEYS[code], `code ${code} has no key`).toBeTruthy();
    }
  });

  it('the thirteen A4 codes (0x00100017 to 0x00100023) are exactly the generated range', () => {
    expect(MCP_A4_CODES).toHaveLength(13);
    expect(MCP_A4_CODES[0]).toBe('0x00100017');
    expect(MCP_A4_CODES[12]).toBe('0x00100023');
    for (const code of MCP_A4_CODES) {
      expect(CONTRACT_CODES).toContain(code);
    }
  });

  it('the table has no code the contract does not name (a typo would map nothing)', () => {
    for (const code of Object.keys(MCP_ERROR_KEYS)) {
      expect(CONTRACT_CODES, `${code} is not in the contract`).toContain(code);
    }
  });

  it('every key of the table has a text in en.json AND uk.json', () => {
    for (const [code, key] of Object.entries(MCP_ERROR_KEYS)) {
      for (const [lang, tree] of [['en', en], ['uk', uk]] as const) {
        const text = lookup(tree, key);
        expect(typeof text, `${lang}: ${key} (code ${code}) is missing`).toBe('string');
        expect((text as string).length).toBeGreaterThan(3);
      }
    }
  });

  it('the fallback and status keys used by mcpErrorKey have a text in both languages', () => {
    for (const key of ['mcp.error.rateLimited', 'mcp.error.agentUnreachable', 'mcp.error.network']) {
      expect(typeof lookup(en, key), `en ${key}`).toBe('string');
      expect(typeof lookup(uk, key), `uk ${key}`).toBe('string');
    }
  });

  it('a code decides the key, whatever the status', () => {
    for (const [code, key] of Object.entries(MCP_ERROR_KEYS)) {
      expect(mcpErrorKey(err(400, code))).toBe(key);
      expect(mcpErrorKey(err(409, code))).toBe(key);
    }
  });

  it('reads the code case-insensitively in its hex digits (the shared reader upper-cases them)', () => {
    expect(mcpErrorKey(err(403, '0x0010001a'))).toBe(MCP_ERROR_KEYS['0x0010001A']);
  });

  it('the three 403 role refusals each have their own text (not one shared line)', () => {
    const keys = MCP_ROLE_REFUSAL_CODES.map((c) => MCP_ERROR_KEYS[c]);
    expect(new Set(keys).size).toBe(3);
  });

  it('maps by status when the code is unknown', () => {
    expect(mcpErrorKey(err(429, '0x00990001'))).toBe('mcp.error.rateLimited');
    expect(mcpErrorKey(err(429))).toBe('mcp.error.rateLimited');
    expect(mcpErrorKey(err(502))).toBe('mcp.error.agentUnreachable');
    expect(mcpErrorKey(err(504))).toBe('mcp.error.agentUnreachable');
    expect(mcpErrorKey(err(0))).toBe('mcp.error.network');
  });

  it('maps an unknown code by its status class (QA-A6-F05: never the backend text), and no non-HTTP error', () => {
    expect(mcpErrorKey(err(400, '0x00990001'))).toBe('mcp.error.badRequest');
    expect(mcpErrorKey(err(401))).toBe('mcp.error.unauthorized');
    expect(mcpErrorKey(err(403))).toBe('mcp.error.forbidden');
    expect(mcpErrorKey(err(404))).toBe('mcp.error.notFound');
    expect(mcpErrorKey(err(409))).toBe('mcp.error.conflict');
    expect(mcpErrorKey(err(500))).toBe('mcp.error.serverError');
    expect(mcpErrorKey(err(503, '0x00990001'))).toBe('mcp.error.serverError');
    expect(mcpErrorKey(err(418))).toBe('mcp.error.requestFailed');
    expect(mcpErrorKey(new Error('x'))).toBeNull();
    expect(mcpErrorKey(null)).toBeNull();
    // a prototype member is no code
    expect(mcpErrorKey(err(400, 'constructor'))).toBe('mcp.error.badRequest');
  });

  it('every status-class text exists in en AND uk and is not the same sentence as another', () => {
    const keys = ['badRequest', 'unauthorized', 'forbidden', 'notFound', 'conflict', 'serverError', 'requestFailed'];
    for (const tree of [en, uk]) {
      const texts = keys.map((k) => (tree.mcp.error as Record<string, string>)[k]);
      for (const t of texts) expect(typeof t === 'string' && t.length > 0).toBe(true);
      expect(new Set(texts).size).toBe(keys.length);
    }
  });

  it('recognises the 404 that says MCP is off, and only that', () => {
    expect(isMcpDisabledError(err(404, '0x0010000F'))).toBe(true);
    expect(isMcpDisabledError(err(404, '0x00100007'))).toBe(false);
    expect(isMcpDisabledError(err(403, '0x0010000F'))).toBe(false);
    expect(isMcpDisabledError('x')).toBe(false);
  });

  describe('mcpErrorPlain', () => {
    const translate = {
      instant: (key: string) => `T(${key})`,
    } as unknown as TranslateService;

    it('a mapped error is OUR text, with no backend value in it', () => {
      const text = mcpErrorPlain(err(409, '0x0010001B', '<img src=x onerror=alert(1)>'), translate, 'fb');
      expect(text).toBe('T(mcp.error.tokenCap)');
    });

    it('an unmapped error is OUR status-class text, never the backend text (QA-A6-F05), whatever the status', () => {
      const raw = '<img src=x onerror=alert(1)> & "q" internal detail';
      for (const status of [400, 401, 403, 404, 409, 418, 500, 503]) {
        const text = mcpErrorPlain(err(status, '0x00990001', raw), translate, 'fb');
        expect(text, String(status)).toMatch(/^T\(mcp\.error\.[a-zA-Z]+\)$/);
        expect(text, String(status)).not.toContain('internal detail');
        // a toast's escapeHtml leaves our text as it is
        expect(escapeHtml(text)).toBe(text);
      }
    });

    it('an HTTP error without a body shows the status-class text', () => {
      expect(mcpErrorPlain(new HttpErrorResponse({ status: 500 }), translate, 'fb')).toBe('T(mcp.error.serverError)');
    });

    it('an error that is no HTTP error shows the fallback', () => {
      expect(mcpErrorPlain(new Error('boom'), translate, 'fb')).toBe('T(fb)');
    });
  });
});
