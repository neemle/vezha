import { DELIVERY_OUTCOMES } from '../../core/models/notification-channel.model';

/**
 * VEZHA-208 S7c: how a delivery outcome word (the delivery log's `outcome`, a test send's
 * `outcome`) is shown. The word is a fixed vocabulary of the server; an unknown one (a newer
 * server) is shown as "Other" and its text is not displayed, so nothing the server puts there can
 * become page text.
 */
export function isKnownOutcome(word: string): boolean {
  return Object.prototype.hasOwnProperty.call(DELIVERY_OUTCOMES, word);
}

/** The i18n key of an outcome word. */
export function outcomeKey(word: string): string {
  return isKnownOutcome(word) ? `channels.outcome.${word}` : 'channels.outcome.other';
}

/** Whether a later attempt can succeed (`ChannelErrorKind::row`); false for an unknown word. */
export function outcomeRetryable(word: string): boolean {
  return isKnownOutcome(word) && DELIVERY_OUTCOMES[word].retryable;
}

/** A colour name for the outcome tag (colour is never the only signal: the tag has its text). */
export function outcomeColor(word: string): 'green' | 'red' | 'orange' | 'default' {
  if (word === 'delivered') return 'green';
  if (word.startsWith('skipped_')) return 'default';
  if (!isKnownOutcome(word)) return 'default';
  return DELIVERY_OUTCOMES[word].retryable ? 'orange' : 'red';
}

/** `2xx`, `4xx`, ... for a status class 1..5, else null. */
export function statusClassText(value: number | null | undefined): string | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 5
    ? `${value}xx`
    : null;
}

/**
 * Bidirectional formatting characters (the marks, embeddings, OVERRIDES and isolates): a destination's text that
 * holds a right-to-left override would show `txt.exe` as `exe.txt` or reorder what follows it. They carry no
 * meaning in a status text, so they are dropped (S7c QA).
 */
const BIDI_CONTROLS = /^[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]$/;

/**
 * Text from the server for display: control characters become spaces and the length is bounded
 * (the destination's own words reach the page in `errorText`). Interpolation escapes markup; this
 * keeps a long or odd text from breaking the layout. Never used for anything but a text node.
 */
export function plainServerText(text: string | null | undefined, max = 200): string {
  if (typeof text !== 'string') return '';
  return Array.from(text)
    .map((c) => (/[\u0000-\u001f\u007f-\u009f]/.test(c) ? ' ' : c))
    .filter((c) => !BIDI_CONTROLS.test(c))
    .slice(0, max)
    .join('')
    .trim();
}
