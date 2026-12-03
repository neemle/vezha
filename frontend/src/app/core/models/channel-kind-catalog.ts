import { KINDS_WITH_HELP, hasHint, kindIcon, patternHintKey } from './channel-kind-presentation';
import { ChannelMinSeverity, KNOWN_MIN_SEVERITIES } from './notification-channel.model';

/**
 * VEZHA-208 S7c-2: the typed catalog of the notification channel kinds, READ FROM THE SERVER
 * (`GET /api/clusters/{cluster}/notification-channel-kinds`, rust-backend/TESTING.md
 * `## VEZHA-208 S7d-1`). The create / edit dialog is GENERATED from it; this module holds no table
 * of kinds, fields or limits (S7c had a copy; the catalog route replaced it).
 *
 * The server is the authority: it validates every field and answers 400 naming the field. The
 * rules decoded here are hints that spare a round trip.
 *
 * The decoder reads an untrusted document: anything it does not recognise is dropped or
 * normalised toward the safe side (a secret field is ALWAYS a masked input, whatever `input` the
 * answer says; a documentation link must be an https URL; a default is never taken for a secret
 * field; a `pattern` is kept as PLAIN TEXT to display and is NEVER executed (S7c-5: no `new RegExp`, no `pattern`
 * attribute: three review rounds kept finding catastrophic-backtracking shapes in any client-side screen, so the server
 * alone judges the value and the page shows its answer at the field; display texts lose bidi controls), and a document
 * whose frame is wrong is refused whole (`null`), so the page says the catalog could not be read instead of drawing a
 * half form.
 *
 * What stays in the frontend is presentation (`channel-kind-presentation.ts`): an icon, which fields
 * have a hint text, which i18n key explains a pattern. The label and the hint of a FIELD are i18n
 * keys (`channels.field.<name>`, `channels.hint.<kind>.<name>`), the help of a kind is
 * `channels.kind.<kind>.help`. The labels of the kinds are brand names and come from the server.
 */

/** A check of one field value. `max`, when a field has one, is also the `maxlength` of the input. */
export type FieldRule =
  /** Length in characters (UTF-16 units, as `maxlength` counts). */
  | { readonly type: 'length'; readonly min?: number; readonly max?: number }
  /** Visible ASCII only (0x21 to 0x7E): a token or a signing secret has no space and no accent. */
  | { readonly type: 'visibleAscii' }
  /** An https URL (the server refuses every other scheme in production). */
  | { readonly type: 'https' }
  /** An https URL on one of these hosts, optionally with a path prefix. */
  | { readonly type: 'host'; readonly hosts: readonly string[]; readonly pathPrefix?: string }
  /**
   * No `?` and no `#` anywhere: a PLAIN address field (Matrix `homeserver`, ntfy and Gotify `server`)
   * is stored unsealed and shown back, so a token pasted into its query would sit in clear (S7b-2 QA F-2;
   * the Gotify documentation's own form is `https://host/message?token=...`). The server answers
   * `<name> must not hold a query or a fragment (a token goes in its own secret field)`.
   */
  | { readonly type: 'noQueryFragment' };

/**
 * The `pattern` of a field as the server states it: TEXT for the person filling the form, never an expression the page
 * runs (S7c-5). `text` is bounded and free of control and bidi characters; `hintKey` is the page's own words for the
 * known fields (null: the text itself is shown).
 */
export interface FieldPatternHint {
  readonly text: string;
  readonly hintKey: string | null;
}

export type FieldInput = 'text' | 'url' | 'password' | 'textarea' | 'select';

export interface ChannelFieldSpec {
  /** The key in the API's `config` object. */
  readonly name: string;
  /** A secret is sealed at rest and never shown again: the form masks it. */
  readonly secret: boolean;
  readonly required: boolean;
  readonly input: FieldInput;
  /**
   * An ADDRESS field: its value is a URL (the destination). Changing the destination while a
   * stored secret is kept is refused by the server (a kept secret would be sent to an address the
   * caller chose), so the form asks for the secrets again.
   */
  readonly address?: boolean;
  readonly rules?: readonly FieldRule[];
  /** What the server says the value looks like: shown as help text only, never executed (S7c-5). */
  readonly pattern?: FieldPatternHint;
  /** For `select`. */
  readonly options?: readonly string[];
  /**
   * The value the server uses when the field is absent. Shown as a placeholder (or as the default
   * option of a select), NEVER submitted: an absent field is what keeps the server's default (and
   * an address that appeared out of nowhere would count as a changed destination).
   */
  readonly defaultValue?: string;
  /** A format example (not a value to submit); language-neutral. */
  readonly placeholder?: string;
  /** Whether a per-kind hint text exists: `channels.hint.<kind>.<name>`. */
  readonly hint?: boolean;
}

export interface ChannelKindSpec {
  /** The kind id the API uses (`slack`, `webhook`, ...). */
  readonly kind: string;
  /** The service's own name (the server's label; not translated). */
  readonly label: string;
  /** An ng-zorro icon type (registered in `app.config.ts`). */
  readonly icon: string;
  /** The PUBLIC documentation page of the service (https; null: nothing public to point at). */
  readonly docsUrl: string | null;
  /** A test send raises a REAL incident at the destination: the page warns first. */
  readonly raisesIncident?: boolean;
  /** Whether the page has a help paragraph for this kind (`channels.kind.<kind>.help`). */
  readonly help: boolean;
  readonly fields: readonly ChannelFieldSpec[];
  /** At most one of these plain fields may be set. */
  readonly atMostOneOf?: readonly string[];
}

export interface ChannelBounds {
  readonly min: number;
  readonly max: number;
  readonly default: number;
}

/** The numbers the server enforces, read from the catalog (never copied into the page). */
export interface ChannelLimits {
  /** Most channels per cluster. */
  readonly maxChannels: number;
  /** Most characters of a display name. */
  readonly nameMaxLength: number;
  readonly maxAttempts: ChannelBounds;
  readonly backoffSeconds: ChannelBounds;
  /** The minimum severities the page can offer, in the server's order. */
  readonly minSeverities: readonly ChannelMinSeverity[];
  readonly defaultMinSeverity: ChannelMinSeverity;
}

export interface ChannelCatalog {
  /** `catalogVersion` of the answer. */
  readonly version: number;
  /** False: the server holds no secret key, so no channel can be saved until an administrator provisions one. */
  readonly secretStorageAvailable: boolean;
  readonly limits: ChannelLimits;
  readonly kinds: readonly ChannelKindSpec[];
}

// ---- decoding the answer ----

type Json = Record<string, unknown>;

const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;
const NAME = /^[a-z][a-z0-9_]{0,63}$/;
const HOST = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/;
/**
 * Bidirectional formatting characters (the marks, embeddings, OVERRIDES and isolates) and the zero-width ones that
 * carry no meaning in a label: a label holding an unterminated right-to-left override would reorder what is drawn
 * after it (S7c-2 QA N-2). A DISPLAY text has them stripped; a text that is compared or sent (an option, a host, a
 * path prefix, a name) is refused when it holds one.
 */
const BIDI = /[\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g;
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/;
const INPUTS: readonly FieldInput[] = ['text', 'url', 'password', 'textarea', 'select'];
/** The server has 14 kinds of at most 8 fields; a document past these is not this server's catalog (QA-3). */
const MAX_KINDS = 256;
const MAX_FIELDS_PER_KIND = 64;
/** The longest `pattern` text shown (the longest the server sends is 41 characters). */
const MAX_PATTERN_TEXT = 256;

/** A short display string without control characters, or null. */
function text(v: unknown, max: number): string | null {
  return typeof v === 'string' && v.length > 0 && v.length <= max && !CONTROL.test(v) ? v : null;
}

/** A short text for DISPLAY: bidi controls stripped first, then as `text` (null when nothing usable is left). */
function displayText(v: unknown, max: number): string | null {
  return typeof v === 'string' ? text(v.replace(BIDI, ''), max) : null;
}

/**
 * An https URL without user name or password, as the server sent it, or null: a link is never anything else. The HOST is
 * deliberately not checked (S7c-2 QA N-3, left as is in S7c-3): the catalog is the server's own document, the link is
 * drawn with `rel="noopener noreferrer"` and `target="_blank"`, and a host list here would be a second copy of the
 * server's registry that goes stale with every new kind.
 */
function httpsLink(v: unknown): string | null {
  if (typeof v !== 'string' || v.length > 512 || CONTROL.test(v)) return null;
  try {
    const url = new URL(v);
    return url.protocol === 'https:' && url.username === '' && url.password === '' && url.hostname !== '' ? v : null;
  } catch {
    return null;
  }
}

function bounds(v: unknown): ChannelBounds | null {
  if (!isObject(v) || !isCount(v['min']) || !isCount(v['max']) || !isCount(v['default'])) return null;
  const { min, max } = { min: v['min'], max: v['max'] };
  const def = v['default'];
  return min >= 1 && min <= def && def <= max && max <= 1_000_000 ? { min, max, default: def } : null;
}

function decodeLimits(v: unknown): ChannelLimits | null {
  if (!isObject(v) || !isObject(v['retry']) || !isObject(v['minSeverity'])) return null;
  const maxChannels = v['maxChannelsPerCluster'];
  const nameMax = v['displayNameMaxLength'];
  const maxAttempts = bounds(v['retry']['maxAttempts']);
  const backoffSeconds = bounds(v['retry']['backoffSeconds']);
  const severityValues = v['minSeverity']['values'];
  if (
    !isCount(maxChannels) || maxChannels < 1 ||
    !isCount(nameMax) || nameMax < 1 ||
    !maxAttempts || !backoffSeconds ||
    !Array.isArray(severityValues)
  ) {
    return null;
  }
  const minSeverities = KNOWN_MIN_SEVERITIES.filter((s) => severityValues.includes(s));
  const def = v['minSeverity']['default'];
  if (minSeverities.length === 0 || !minSeverities.includes(def as ChannelMinSeverity)) return null;
  return {
    maxChannels,
    nameMaxLength: nameMax,
    maxAttempts,
    backoffSeconds,
    minSeverities,
    defaultMinSeverity: def as ChannelMinSeverity,
  };
}

function strings(v: unknown, count: number, each: number): string[] | null {
  if (!Array.isArray(v) || v.length > count) return null;
  const out: string[] = [];
  for (const item of v) {
    const t = text(item, each);
    if (t === null) return null;
    out.push(t);
  }
  return out;
}

function decodeField(v: unknown, kind: string): ChannelFieldSpec | null {
  if (!isObject(v)) return null;
  const name = v['name'];
  // `constructor` passes the name rule and is a member of every object: the form's value, mode and issue tables are
  // plain objects indexed by the field name, so such a name would read an inherited function (QA-1)
  if (typeof name !== 'string' || !NAME.test(name) || name in Object.prototype) return null;
  if (typeof v['secret'] !== 'boolean' || typeof v['required'] !== 'boolean') return null;
  const secret = v['secret'];

  const minLength = v['minLength'];
  const maxLength = v['maxLength'];
  if ((minLength !== undefined && !isCount(minLength)) || (maxLength !== undefined && !isCount(maxLength))) return null;

  // a secret is ALWAYS a masked input, whatever the answer says; a plain field is never masked
  let input: FieldInput = 'text';
  if (secret) {
    input = 'password';
  } else if (typeof v['input'] === 'string' && (INPUTS as readonly string[]).includes(v['input']) && v['input'] !== 'password') {
    input = v['input'] as FieldInput;
  }

  let options: string[] | undefined;
  if (input === 'select') {
    options = strings(v['options'], 32, 64) ?? undefined;
    if (!options || options.length === 0) input = 'text';
  }

  const hosts = v['hosts'] === undefined ? [] : strings(v['hosts'], 32, 253);
  if (hosts === null || hosts.some((h) => !HOST.test(h))) return null;
  const pathPrefix = typeof v['pathPrefix'] === 'string' && v['pathPrefix'].startsWith('/') ? text(v['pathPrefix'], 200) : null;

  const rules: FieldRule[] = [];
  if (hosts.length > 0) rules.push(pathPrefix ? { type: 'host', hosts, pathPrefix } : { type: 'host', hosts });
  else if (v['https'] === true) rules.push({ type: 'https' });
  if (v['noQueryFragment'] === true) rules.push({ type: 'noQueryFragment' });
  if (minLength !== undefined || maxLength !== undefined) {
    rules.push({ type: 'length', ...(minLength !== undefined ? { min: minLength } : {}), ...(maxLength !== undefined ? { max: maxLength } : {}) });
  }
  if (v['visibleAscii'] === true) rules.push({ type: 'visibleAscii' });
  // the server's pattern is TEXT here (S7c-5): bounded, control and bidi characters refused, never compiled or run
  const patternText = v['pattern'] === undefined ? null : text(v['pattern'], MAX_PATTERN_TEXT);

  const placeholder = v['placeholder'] === undefined ? null : displayText(v['placeholder'], 200);
  // a default exists for a plain field only: a secret that carried one is read without it
  const defaultValue = secret || v['defaultValue'] === undefined ? null : displayText(v['defaultValue'], 2048);

  return {
    name,
    secret,
    required: v['required'] as boolean,
    input,
    ...(v['address'] === true ? { address: true } : {}),
    ...(rules.length > 0 ? { rules } : {}),
    ...(patternText !== null ? { pattern: { text: patternText, hintKey: patternHintKey(kind, name) } } : {}),
    ...(options ? { options } : {}),
    ...(defaultValue !== null ? { defaultValue } : {}),
    ...(placeholder !== null ? { placeholder } : {}),
    ...(hasHint(kind, name) ? { hint: true } : {}),
  };
}

function decodeKind(v: unknown): ChannelKindSpec | null {
  if (!isObject(v)) return null;
  const kind = v['kind'];
  const label = displayText(v['label'], 64);
  if (typeof kind !== 'string' || !NAME.test(kind) || label === null || !Array.isArray(v['fields'])) return null;
  // a kind with more fields than a form can show is not a kind of this server; bounded before the loop (QA-3)
  if (v['fields'].length > MAX_FIELDS_PER_KIND) return null;
  const fields: ChannelFieldSpec[] = [];
  const seen = new Set<string>();
  for (const raw of v['fields']) {
    const field = decodeField(raw, kind);
    // one field the page cannot draw safely, or a repeated name: the kind is not offered (the server still knows it)
    if (field === null || seen.has(field.name)) return null;
    seen.add(field.name);
    fields.push(field);
  }
  if (fields.length === 0) return null;
  const group = v['atMostOneOf'] === undefined ? undefined : strings(v['atMostOneOf'], 16, 64);
  if (group === null || (group && !group.every((n) => fields.some((f) => f.name === n && !f.secret)))) return null;
  return {
    kind,
    label,
    icon: kindIcon(kind),
    docsUrl: httpsLink(v['docsUrl']),
    // only an explicit `false` says the kind raises no incident: a missing or odd member is read as "may raise one", so the
    // page asks before a test send and shows the warning (S7c-3 QA3-2; the server sends the boolean for every kind)
    raisesIncident: v['raisesIncident'] !== false,
    help: KINDS_WITH_HELP.includes(kind),
    fields,
    ...(group && group.length > 0 ? { atMostOneOf: group } : {}),
  };
}

/**
 * Reads the answer of the catalog route. Null when its frame is wrong (not an object, no version, no
 * `secretStorage.available` boolean, unusable limits, no usable kind); a kind or field the page cannot
 * draw safely is left out, the rest is kept (the order of the server is kept).
 */
export function decodeChannelCatalog(raw: unknown): ChannelCatalog | null {
  if (!isObject(raw)) return null;
  const version = raw['catalogVersion'];
  const storage = raw['secretStorage'];
  if (!isCount(version) || version < 1 || !isObject(storage) || typeof storage['available'] !== 'boolean') return null;
  const limits = decodeLimits(raw['limits']);
  if (!limits || !Array.isArray(raw['kinds']) || raw['kinds'].length > MAX_KINDS) return null;
  const kinds: ChannelKindSpec[] = [];
  const seen = new Set<string>();
  for (const k of raw['kinds']) {
    const kind = decodeKind(k);
    if (kind && !seen.has(kind.kind)) {
      seen.add(kind.kind);
      kinds.push(kind);
    }
  }
  if (kinds.length === 0) return null;
  return { version, secretStorageAvailable: storage['available'], limits, kinds };
}

/** The kind with this id in the catalog, or null (no catalog yet, an unknown or a not drawable kind). */
export function findKind(catalog: ChannelCatalog | null, id: string): ChannelKindSpec | null {
  return catalog?.kinds.find((k) => k.kind === id) ?? null;
}

export function secretFieldNames(kind: ChannelKindSpec): string[] {
  return kind.fields.filter((f) => f.secret).map((f) => f.name);
}

export function plainFieldNames(kind: ChannelKindSpec): string[] {
  return kind.fields.filter((f) => !f.secret).map((f) => f.name);
}

/** i18n keys of a field: its label, and its hint when it has one. */
export function fieldLabelKey(field: ChannelFieldSpec): string {
  return `channels.field.${field.name}`;
}
export function fieldHintKey(kind: ChannelKindSpec, field: ChannelFieldSpec): string | null {
  return field.hint ? `channels.hint.${kind.kind}.${field.name}` : null;
}
export function kindHelpKey(kind: ChannelKindSpec): string | null {
  return kind.help ? `channels.kind.${kind.kind}.help` : null;
}

/** The input's `maxlength` for a field: its length rule's `max`, else null. */
export function fieldMaxLength(field: ChannelFieldSpec): number | null {
  const rule = (field.rules ?? []).find((r) => r.type === 'length');
  return rule && rule.type === 'length' && rule.max !== undefined ? rule.max : null;
}

/** What a failed check says: an i18n key and its parameters. */
export interface FieldIssue {
  readonly key: string;
  readonly params?: Record<string, string | number>;
}

/**
 * The first rule `value` breaks, or null. An empty value is `channels.error.required` for a
 * required field and fine for an optional one. Never puts the value into the issue.
 */
export function checkField(field: ChannelFieldSpec, value: string): FieldIssue | null {
  if (value === '') {
    return field.required ? { key: 'channels.error.required' } : null;
  }
  for (const rule of field.rules ?? []) {
    const issue = checkRule(rule, value);
    if (issue) return issue;
  }
  return null;
}

function checkRule(rule: FieldRule, value: string): FieldIssue | null {
  switch (rule.type) {
    case 'length':
      if (rule.min !== undefined && value.length < rule.min) {
        return { key: 'channels.rule.tooShort', params: { min: rule.min } };
      }
      if (rule.max !== undefined && value.length > rule.max) {
        return { key: 'channels.rule.tooLong', params: { max: rule.max } };
      }
      return null;
    case 'visibleAscii':
      return /^[\x21-\x7e]+$/.test(value) ? null : { key: 'channels.rule.visibleAscii' };
    case 'https':
      return parseHttps(value) ? null : { key: 'channels.rule.https' };
    case 'host': {
      const parsed = parseHttps(value);
      if (!parsed) return { key: 'channels.rule.https' };
      if (!rule.hosts.includes(parsed.hostname)) {
        return { key: 'channels.rule.host', params: { hosts: rule.hosts.join(', ') } };
      }
      if (rule.pathPrefix && !parsed.pathname.startsWith(rule.pathPrefix)) {
        return { key: 'channels.rule.path', params: { prefix: rule.pathPrefix } };
      }
      return null;
    }
    case 'noQueryFragment':
      // the server's test is `Url::query().is_some() || fragment().is_some()`: an empty `?` or `#` counts, so the raw text is read
      return /[?#]/.test(value) ? { key: 'channels.rule.noQueryFragment' } : null;
  }
}

/** A parsed https URL without userinfo, or null. */
function parseHttps(value: string): URL | null {
  if (!/^https:\/\//i.test(value)) return null;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '') return null;
    return parsed.hostname === '' ? null : parsed;
  } catch {
    return null;
  }
}

export const CHANNEL_SEVERITY_LABEL_KEYS: Readonly<Record<ChannelMinSeverity, string>> = {
  warning: 'channels.severity.warning',
  critical: 'channels.severity.critical',
};
