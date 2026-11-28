import {
  MCP_TTL_OPTIONS,
  hasUnsafeChar,
  normaliseRoot,
  parseRoots,
  validateGrantServers,
  validateRoot,
  validateTimeBox,
  validateTokenName,
  validateTtl,
} from './mcp-validation';

/** The input rules, mirrored from `mcp/admin.rs` (validate_name, normalise_roots, validate_servers, validate_ttl). */
describe('MCP input validation', () => {
  const char = (cp: number) => String.fromCodePoint(cp);

  describe('token name', () => {
    it('accepts 1 to 64 characters, trimmed', () => {
      expect(validateTokenName('ci')).toBeNull();
      expect(validateTokenName('  ci  ')).toBeNull();
      expect(validateTokenName('x'.repeat(64))).toBeNull();
    });

    it('refuses an empty or blank name and one over 64 characters', () => {
      expect(validateTokenName('')).toBe('mcp.validation.nameRequired');
      expect(validateTokenName('   ')).toBe('mcp.validation.nameRequired');
      expect(validateTokenName('x'.repeat(65))).toBe('mcp.validation.nameInvalid');
    });

    it('counts characters, not UTF-16 units (64 emoji are 64 characters)', () => {
      expect(validateTokenName(char(0x1f600).repeat(64))).toBeNull();
      expect(validateTokenName(char(0x1f600).repeat(65))).toBe('mcp.validation.nameInvalid');
    });

    it('refuses control and invisible characters (the code points of the backend list)', () => {
      const bad = [
        0x00, 0x09, 0x0a, 0x7f, 0x85, 0x00ad, 0x061c, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
        0x2028, 0x2029, 0x202a, 0x202e, 0x2060, 0x2064, 0x2066, 0x2069, 0x206f, 0xfeff, 0xfff9, 0xfffb,
      ];
      for (const cp of bad) {
        expect(validateTokenName(`a${char(cp)}b`), `U+${cp.toString(16)}`).toBe('mcp.validation.nameInvalid');
        expect(hasUnsafeChar(char(cp))).toBe(true);
      }
    });

    it('accepts ordinary non-ASCII text', () => {
      expect(validateTokenName('Токен для CI')).toBeNull();
      expect(hasUnsafeChar('plain text 123')).toBe(false);
    });
  });

  describe('roots', () => {
    it('accepts an absolute path', () => {
      expect(validateRoot('/var/www')).toBeNull();
      expect(validateRoot('/')).toBeNull();
    });

    it('refuses a relative path, "..", a NUL, a control or invisible character and a backslash', () => {
      expect(validateRoot('var/www')).toBe('mcp.validation.rootNotAbsolute');
      expect(validateRoot('')).toBe('mcp.validation.rootNotAbsolute');
      expect(validateRoot('/a/../b')).toBe('mcp.validation.rootDotDot');
      expect(validateRoot('/..')).toBe('mcp.validation.rootDotDot');
      expect(validateRoot('/a\u0000b')).toBe('mcp.validation.rootBadChar');
      expect(validateRoot('/a\nb')).toBe('mcp.validation.rootBadChar');
      expect(validateRoot(`/a${char(0x202e)}b`)).toBe('mcp.validation.rootBadChar');
      expect(validateRoot('/a\\b')).toBe('mcp.validation.rootBadChar');
    });

    it('a name that merely contains dots is no ".."', () => {
      expect(validateRoot('/a/..b')).toBeNull();
      expect(validateRoot('/a/b..')).toBeNull();
      expect(validateRoot('/a/.../b')).toBeNull();
    });

    it('caps a root at 4096 BYTES (UTF-8), not characters', () => {
      expect(validateRoot('/' + 'a'.repeat(4095))).toBeNull();
      expect(validateRoot('/' + 'a'.repeat(4096))).toBe('mcp.validation.rootTooLong');
      // 2-byte characters: the slash and 2047 of them are 4095 bytes, 2048 are 4097
      expect(validateRoot('/' + 'é'.repeat(2048))).toBe('mcp.validation.rootTooLong');
      expect(validateRoot('/' + 'é'.repeat(2047))).toBeNull();
    });

    it('normalises the way the backend does: // and /./ collapse, a trailing / goes', () => {
      expect(normaliseRoot('/a//b/./c/')).toBe('/a/b/c');
      expect(normaliseRoot('//')).toBe('/');
      expect(normaliseRoot('/./')).toBe('/');
    });

    it('parses one root per line, ignores blank lines, drops repeats, keeps the order', () => {
      const r = parseRoots('/b\n\n/a/\n/b\r\n  /c  \n');
      expect(r.error).toBeNull();
      expect(r.roots).toEqual(['/b', '/a', '/c']);
    });

    it('an empty text is an empty list (no file access)', () => {
      expect(parseRoots('')).toEqual({ roots: [], error: null });
      expect(parseRoots('\n \n')).toEqual({ roots: [], error: null });
    });

    it('reports the first bad line', () => {
      const r = parseRoots('/ok\nbad\n/../x');
      expect(r.error).toEqual({ key: 'mcp.validation.rootNotAbsolute', line: 2 });
    });

    it('allows 64 roots and refuses 65 (counted before the repeats are dropped, like the backend)', () => {
      const lines = (n: number) => Array.from({ length: n }, (_, i) => `/r${i}`).join('\n');
      expect(parseRoots(lines(64)).error).toBeNull();
      expect(parseRoots(lines(65)).error).toEqual({ key: 'mcp.validation.tooManyRoots' });
      expect(parseRoots(Array.from({ length: 65 }, () => '/same').join('\n')).error).toEqual({
        key: 'mcp.validation.tooManyRoots',
      });
    });
  });

  describe('lifetime', () => {
    it('accepts 60 seconds to 30 days', () => {
      expect(validateTtl(60)).toBeNull();
      expect(validateTtl(604800)).toBeNull();
      expect(validateTtl(2592000)).toBeNull();
    });

    it('refuses outside it (above is refused, not shortened) and a non-integer', () => {
      expect(validateTtl(59)).toBe('mcp.validation.ttlInvalid');
      expect(validateTtl(2592001)).toBe('mcp.validation.ttlInvalid');
      expect(validateTtl(1.5 + 60)).toBe('mcp.validation.ttlInvalid');
      expect(validateTtl(Number.NaN)).toBe('mcp.validation.ttlInvalid');
    });

    it('every lifetime the dialog offers passes', () => {
      for (const o of MCP_TTL_OPTIONS) expect(validateTtl(o.seconds)).toBeNull();
    });
  });

  describe('servers of a grant', () => {
    it('needs 1 to 100, each once', () => {
      expect(validateGrantServers([])).toBe('mcp.validation.serversRequired');
      expect(validateGrantServers(['a'])).toBeNull();
      expect(validateGrantServers(['a', 'a'])).toBe('mcp.validation.serversInvalid');
      const many = Array.from({ length: 101 }, (_, i) => `s${i}`);
      expect(validateGrantServers(many.slice(0, 100))).toBeNull();
      expect(validateGrantServers(many)).toBe('mcp.validation.serversInvalid');
    });
  });

  describe('time box of mode full', () => {
    it('is 1 to 480 minutes', () => {
      expect(validateTimeBox(1)).toBeNull();
      expect(validateTimeBox(480)).toBeNull();
      expect(validateTimeBox(0)).toBe('mcp.validation.timeBoxInvalid');
      expect(validateTimeBox(481)).toBe('mcp.validation.timeBoxInvalid');
      expect(validateTimeBox(2.5)).toBe('mcp.validation.timeBoxInvalid');
    });
  });
});
