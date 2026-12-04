/**
 * VEZHA-208 S7c-2: what the page adds to the server's channel catalog, keyed by `kind` and field
 * `name`: PRESENTATION only (an icon, which fields have a hint text, which i18n key explains a
 * pattern). Nothing here is a rule of the contract: the kinds, their fields, the limits and the
 * rules of every value come from `GET .../notification-channel-kinds`
 * (`decodeChannelCatalog`, `channel-kind-catalog.ts`).
 *
 * A kind or a field of a newer server that is not listed here still works: a generic icon, no hint
 * text, the generic pattern message, the field name as its label, no help paragraph.
 * `channel-kind-catalog.spec.ts` pins these tables to en.json and to the recorded catalog answer.
 */

/** An ng-zorro icon type (registered in `app.config.ts`) for a kind. */
export const KIND_ICONS: Readonly<Record<string, string>> = {
  webhook: 'api',
  slack: 'message',
  teams: 'team',
  discord: 'comment',
  mattermost: 'message',
  rocketchat: 'comment',
  matrix: 'cluster',
  ntfy: 'notification',
  pushover: 'mobile',
  gotify: 'notification',
  pushbullet: 'mobile',
  pagerduty: 'alert',
  opsgenie: 'alert',
  twilio: 'phone',
};

export const DEFAULT_KIND_ICON = 'notification';

/** The icon of a kind id (any string a server may send: only an own key of the table counts). */
export function kindIcon(kind: string): string {
  return Object.prototype.hasOwnProperty.call(KIND_ICONS, kind) ? KIND_ICONS[kind] : DEFAULT_KIND_ICON;
}

/** The kinds that have a help paragraph `channels.kind.<kind>.help` in en.json. */
export const KINDS_WITH_HELP: readonly string[] = Object.keys(KIND_ICONS);

/** The fields that have a hint text `channels.hint.<kind>.<name>` in en.json. */
export const HINTED_FIELDS: Readonly<Record<string, readonly string[]>> = {
  webhook: ['url', 'secret', 'bearer_token', 'body_template'],
  slack: ['url'],
  teams: ['url'],
  discord: ['url'],
  mattermost: ['url', 'channel'],
  rocketchat: ['url'],
  matrix: ['homeserver', 'room_id', 'access_token'],
  ntfy: ['server', 'topic', 'token'],
  gotify: ['server'],
  pagerduty: ['routing_key'],
  twilio: ['auth_token', 'api_key_sid', 'from'],
};

/** The i18n key that says in words what a field's `pattern` expects, by `<kind>.<name>` (a help text, not a check). */
export const PATTERN_HINT_KEYS: Readonly<Record<string, string>> = {
  'matrix.room_id': 'channels.rule.matrixRoomId',
  'ntfy.topic': 'channels.rule.ntfyTopic',
  'pushover.app_token': 'channels.rule.pushoverKey',
  'pushover.user_key': 'channels.rule.pushoverKey',
  'pushover.device': 'channels.rule.pushoverDevice',
  'pushover.sound': 'channels.rule.pushoverSound',
  'pagerduty.routing_key': 'channels.rule.pagerdutyKey',
  'twilio.account_sid': 'channels.rule.twilioAccountSid',
  'twilio.api_key_sid': 'channels.rule.twilioKeySid',
  'twilio.from': 'channels.rule.twilioFrom',
  'twilio.to': 'channels.rule.e164',
};

const own = (table: object, key: string): boolean => Object.prototype.hasOwnProperty.call(table, key);

/**
 * Whether a field has a hint text. A kind id and a field name come from the server: only an own key of the table counts
 * (a kind called `constructor` is a valid name and must not find `Object.prototype.constructor`).
 */
export function hasHint(kind: string, field: string): boolean {
  return own(HINTED_FIELDS, kind) && HINTED_FIELDS[kind].includes(field);
}

/**
 * The i18n key of the page's own words for what the pattern of `<kind>.<field>` expects, or null for a field the page
 * has no words for (the form then shows the server's pattern text, as text). The pattern is never executed (S7c-5).
 */
export function patternHintKey(kind: string, field: string): string | null {
  const pair = `${kind}.${field}`;
  return own(PATTERN_HINT_KEYS, pair) ? PATTERN_HINT_KEYS[pair] : null;
}
