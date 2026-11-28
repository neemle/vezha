import { HttpErrorResponse } from '@angular/common/http';
import { TranslateService } from '@ngx-translate/core';
import { getApiErrorCode } from './type-guards';

/**
 * VEZHA-25 wave A (A6): the backend error codes of the MCP administration and the i18n key that
 * says each one to a person (en.json and uk.json hold every key; `mcp-errors.spec.ts` fails when a
 * code of this table has no text in either language).
 *
 * Source of truth: rust-backend/TESTING.md `## VEZHA-25 wave A slice A4`, "Codes the UI maps", and
 * `swagger.json`. The thirteen codes `0x00100017` to `0x00100023` are the A4 ones; the others are
 * answers the same routes share with the rest of the API.
 */
export const MCP_ERROR_KEYS: Readonly<Record<string, string>> = {
  // 403: role refusals (expected even for a role that was shown a button)
  '0x00100017': 'mcp.error.roleBelowAdmin',
  '0x00100018': 'mcp.error.notExplicitMember',
  '0x00100019': 'mcp.error.fullNeedsOwner',
  // 404
  '0x0010000F': 'mcp.error.mcpOff',
  '0x00100007': 'mcp.error.noSuchServer',
  '0x0010001A': 'mcp.error.noSuchToken',
  // 409
  '0x0010001B': 'mcp.error.tokenCap',
  '0x00100010': 'mcp.error.agentTooOld',
  // 400
  '0x0010001C': 'mcp.error.typeServerName',
  '0x0010001D': 'mcp.error.invalidName',
  '0x0010001E': 'mcp.error.invalidLifetime',
  '0x0010001F': 'mcp.error.invalidRoots',
  '0x00100020': 'mcp.error.invalidMode',
  '0x00100021': 'mcp.error.invalidLevel',
  '0x00100022': 'mcp.error.invalidServers',
  '0x00100023': 'mcp.error.invalidTimeBox',
  '0x00FF0006': 'mcp.error.invalidId',
  // 503
  '0x00100015': 'mcp.error.auditNotWritten',
  '0x00100014': 'mcp.error.tokenNotGenerated',
  // 502 (the agent routes: the probe)
  '0x000D0011': 'mcp.error.agentOffline',
};

/** The thirteen codes A4 added (0x00100017 to 0x00100023), the ones the UI must always map. */
export const MCP_A4_CODES: readonly string[] = Array.from({ length: 13 }, (_, i) =>
  '0x' + (0x00100017 + i).toString(16).toUpperCase().padStart(8, '0'),
);

/** The answer of `404 0x0010000F`: MCP is not enabled on this deployment (the SPA hides the MCP UI). */
export const MCP_DISABLED_CODE = '0x0010000F';

/** The 403 codes: a refusal of the caller's role. */
export const MCP_ROLE_REFUSAL_CODES: readonly string[] = ['0x00100017', '0x00100018', '0x00100019'];

/** True when the error is the 404 that says MCP is switched off on this deployment. */
export function isMcpDisabledError(err: unknown): boolean {
  return (
    err instanceof HttpErrorResponse &&
    err.status === 404 &&
    getApiErrorCode(err.error) === MCP_DISABLED_CODE
  );
}

/**
 * The i18n key for an API error of the MCP routes, or null when nothing maps it. A code decides
 * first; without a mapped code the HTTP status says what it can (429 rate limit, 502 / 504 the
 * agent, 403 / 401 the session or the role).
 */
export function mcpErrorKey(err: unknown): string | null {
  if (!(err instanceof HttpErrorResponse)) {
    return null;
  }
  const code = getApiErrorCode(err.error);
  if (code !== null && Object.prototype.hasOwnProperty.call(MCP_ERROR_KEYS, code)) {
    return MCP_ERROR_KEYS[code];
  }
  // No mapped code: the status class says what it can, in OUR words (QA-A6-F05: the backend's own
  // English sentence is never shown, whatever the status)
  switch (err.status) {
    case 429:
      return 'mcp.error.rateLimited';
    case 502:
    case 504:
      return 'mcp.error.agentUnreachable';
    case 0:
      return 'mcp.error.network';
    case 400:
      return 'mcp.error.badRequest';
    case 401:
      return 'mcp.error.unauthorized';
    case 403:
      return 'mcp.error.forbidden';
    case 404:
      return 'mcp.error.notFound';
    case 409:
      return 'mcp.error.conflict';
    default:
      return err.status >= 500 ? 'mcp.error.serverError' : 'mcp.error.requestFailed';
  }
}

/**
 * The PLAIN text of an MCP API error: ALWAYS OUR text, a translated string with no backend value
 * in it. A mapped code or a status class has its own text (see mcpErrorKey above); anything else (an error
 * that is not an HTTP answer at all) reads `fallbackKey`'s. The backend's own message is never
 * shown (it is English, unlocalised and may name internals).
 *
 * Plain means NOT escaped: an inline message (`{{ text }}`, which Angular escapes) shows it as it
 * is, and a toast or a dialog (ng-zorro binds a string as HTML) must pass it through `escapeHtml`
 * (`this.message.error(escapeHtml(mcpErrorPlain(...)))`; the toast guard `xss-sinks-qa.spec.ts`
 * accepts only that shape). Escaping here would show `&lt;` in the inline message.
 */
export function mcpErrorPlain(err: unknown, translate: TranslateService, fallbackKey: string): string {
  return translate.instant(mcpErrorKey(err) ?? fallbackKey);
}
