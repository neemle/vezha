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
