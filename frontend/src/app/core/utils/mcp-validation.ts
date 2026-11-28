/**
 * VEZHA-25 wave A (A6): the input rules of the MCP administration, mirrored from the backend
 * (`mcp/admin.rs`: `validate_name`, `normalise_roots`, `validate_servers`, `validate_ttl`) so the
 * UI refuses what the backend would refuse. The backend stays the authority: a value that passes
 * here can still be refused (and its 400 code is mapped by `mcp-errors.ts`), and a value refused
 * here is never sent.
 */

export const MCP_NAME_MAX_CHARS = 64;
export const MCP_MAX_ROOTS = 64;
export const MCP_MAX_ROOT_BYTES = 4096;
export const MCP_MAX_GRANT_SERVERS = 100;
export const MCP_MAX_ACTIVE_TOKENS = 20;
export const MCP_TTL_MIN_SECONDS = 60;
export const MCP_TTL_MAX_SECONDS = 30 * 24 * 60 * 60;
export const MCP_TTL_DEFAULT_SECONDS = 7 * 24 * 60 * 60;
export const MCP_FULL_DEFAULT_MINUTES = 60;
export const MCP_FULL_MAX_MINUTES = 480;

/**
 * A control character, and the invisible ones that reorder or hide text (the union of the
 * backend's two lists: `token::is_unsafe_char` and `admin::is_unsafe_char`). The ranges are code
 * points (not characters in the source), so this file holds no invisible character itself.
 */
const UNSAFE_RANGES: readonly (readonly [number, number])[] = [
  [0x00ad, 0x00ad], // soft hyphen
  [0x061c, 0x061c], // Arabic letter mark
  [0x180e, 0x180e], // Mongolian vowel separator
  [0x200b, 0x200f], // zero-width and bidi marks
  [0x2028, 0x202e], // line / paragraph separators, bidi embeddings and overrides
  [0x2060, 0x206f], // word joiner, invisible operators, bidi isolates
  [0xfeff, 0xfeff], // byte order mark
  [0xfff9, 0xfffb], // interlinear annotation
];

/**
 * A UTF-16 surrogate with no partner (a high one not followed by a low one, or a low one not
 * preceded by a high one). It is not text: `JSON.stringify` writes it as a `\ud800` escape and the
 * backend's JSON parser refuses the whole body with a generic 400 (the body reaches the backend as
 * UTF-8, where a lone surrogate cannot be written). Refused here with the other bad characters.
 */
export function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) i++;
      else return true;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function hasUnsafeChar(text: string): boolean {
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if (/\p{Cc}/u.test(ch) || UNSAFE_RANGES.some(([lo, hi]) => cp >= lo && cp <= hi)) {
      return true;
    }
  }
  return false;
}

/** The reason a value is refused: an i18n key, or null when it passes. */
export type McpValidation = string | null;

/** The name of a token: trimmed, 1 to 64 characters, no control or invisible character. */
export function validateTokenName(raw: string): McpValidation {
  const name = raw.trim();
  // by code point, as the backend counts (`chars().count()` in `token::valid_name`), never by UTF-16 unit
  const length = Array.from(name).length;
  if (length === 0) return 'mcp.validation.nameRequired';
  if (length > MCP_NAME_MAX_CHARS || hasUnsafeChar(name) || hasLoneSurrogate(name)) {
    return 'mcp.validation.nameInvalid';
  }
  return null;
}

/** The byte length of a text as UTF-8 (what the backend caps at 4096 for a root). */
function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

/**
 * One cloud root: an absolute path with no `..`, no NUL, control or invisible character and no
 * backslash, at most 4096 bytes.
 */
export function validateRoot(root: string): McpValidation {
  if (utf8Bytes(root) > MCP_MAX_ROOT_BYTES) return 'mcp.validation.rootTooLong';
  if (!root.startsWith('/')) return 'mcp.validation.rootNotAbsolute';
  if (hasUnsafeChar(root) || hasLoneSurrogate(root) || root.includes('\\')) return 'mcp.validation.rootBadChar';
  if (root.split('/').includes('..')) return 'mcp.validation.rootDotDot';
  return null;
}

/** The root as the backend stores it: `//` and `/./` collapse, a trailing `/` goes. */
export function normaliseRoot(root: string): string {
  const parts = root.split('/').filter((part) => part !== '' && part !== '.');
  return parts.length === 0 ? '/' : '/' + parts.join('/');
}

export interface RootsParse {
  /** The normalised roots without repeats, in the order typed. */
  roots: string[];
  /** The first refusal (an i18n key and, for a root, the line it came from), or null. */
  error: { key: string; line?: number } | null;
}

/**
 * The text of the roots editor (one root per line; blank lines are ignored) as the list the
 * backend takes. An empty text is an empty list: no file access.
 */
export function parseRoots(text: string): RootsParse {
  const lines = text.split(/\r?\n/);
  const roots: string[] = [];
  let count = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line === '') continue;
    count++;
    const refused = validateRoot(line);
    if (refused !== null) return { roots, error: { key: refused, line: i + 1 } };
    const normal = normaliseRoot(line);
    if (!roots.includes(normal)) roots.push(normal);
  }
  if (count > MCP_MAX_ROOTS) return { roots, error: { key: 'mcp.validation.tooManyRoots' } };
  return { roots, error: null };
}

/** The lifetimes the create dialog offers, in seconds (all inside 60..2592000). */
export const MCP_TTL_OPTIONS: readonly { seconds: number; key: string }[] = [
  { seconds: 3600, key: 'mcp.ttl.hour1' },
  { seconds: 24 * 3600, key: 'mcp.ttl.day1' },
  { seconds: 7 * 24 * 3600, key: 'mcp.ttl.day7' },
  { seconds: 30 * 24 * 3600, key: 'mcp.ttl.day30' },
];

export function validateTtl(seconds: number): McpValidation {
  return Number.isInteger(seconds) && seconds >= MCP_TTL_MIN_SECONDS && seconds <= MCP_TTL_MAX_SECONDS
    ? null
    : 'mcp.validation.ttlInvalid';
}

export function validateGrantServers(ids: readonly string[]): McpValidation {
  if (ids.length === 0) return 'mcp.validation.serversRequired';
  if (ids.length > MCP_MAX_GRANT_SERVERS || new Set(ids).size !== ids.length) {
    return 'mcp.validation.serversInvalid';
  }
  return null;
}

/** The time box of mode `full` in minutes (1..480). */
export function validateTimeBox(minutes: number): McpValidation {
  return Number.isInteger(minutes) && minutes >= 1 && minutes <= MCP_FULL_MAX_MINUTES
    ? null
    : 'mcp.validation.timeBoxInvalid';
}
