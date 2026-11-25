import { getApiErrorMessage } from './type-guards';

/**
 * Escapes the five characters that matter when text is placed inside an HTML string.
 *
 * ng-zorro renders a STRING `nzContent` of `modal.confirm` as HTML (it is bound with
 * `[innerHTML]`), so every server-, cluster-, user- or agent-supplied value interpolated into such
 * a template literal must go through this function first (VEZHA-169): a server named
 * `<img src=x onerror=...>` by an agent hello is otherwise a stored XSS. Interpolation in a
 * component template (`{{ value }}`) is escaped by Angular and does not need it.
 *
 * `null` and `undefined` give an empty string.
 */
export function escapeHtml(text: string | null | undefined): string {
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * The text of an API error body, ready for an ng-zorro `message.*` / `notification.*` toast or a
 * `modal.*` string (VEZHA-23 N-F4 / QA-2).
 *
 * Those services bind a string with `[innerHTML]` (after Angular's sanitizer, which strips script
 * and event handlers but leaves markup, links and forms), and the backend's `error` text can echo
 * a value another user controls (a cluster, server or channel name). So backend text shown through
 * them goes through THIS function, never `getApiErrorMessage` alone. `getApiErrorMessage` itself
 * stays raw on purpose: it also feeds `{{ }}` bindings (cluster-detail, audit-list, the logs
 * viewer), which Angular escapes itself and which would show `&lt;` if the text were pre-escaped.
 *
 * `xss-sinks.spec.ts` fails the suite when a toast or modal call takes a raw `getApiErrorMessage`.
 */
export function escapedApiError(errorBody: unknown, fallback: string): string {
  return escapeHtml(getApiErrorMessage(errorBody, fallback));
}
