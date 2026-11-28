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

  it('maps nothing it does not know (the caller shows the backend text, escaped)', () => {
    expect(mcpErrorKey(err(400, '0x00990001'))).toBeNull();
    expect(mcpErrorKey(err(500))).toBeNull();
    expect(mcpErrorKey(new Error('x'))).toBeNull();
    expect(mcpErrorKey(null)).toBeNull();
    // a prototype member is no code
    expect(mcpErrorKey(err(400, 'constructor'))).toBeNull();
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

    it('an unmapped error is the backend text as it is (the caller escapes it for a toast)', () => {
      const raw = '<img src=x onerror=alert(1)> & "q"';
      expect(mcpErrorPlain(err(500, undefined, raw), translate, 'fb')).toBe(raw);
      // ...and what a toast shows after the caller's escapeHtml is inert
      expect(escapeHtml(mcpErrorPlain(err(500, undefined, raw), translate, 'fb'))).not.toContain('<');
    });

    it('an HTTP error without a text shows the fallback', () => {
      expect(mcpErrorPlain(new HttpErrorResponse({ status: 500 }), translate, 'fb')).toBe('T(fb)');
    });

    it('an error that is no HTTP error shows the fallback', () => {
      expect(mcpErrorPlain(new Error('boom'), translate, 'fb')).toBe('T(fb)');
    });
  });
});
