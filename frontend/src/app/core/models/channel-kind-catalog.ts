import { ChannelMinSeverity } from './notification-channel.model';

/**
 * VEZHA-208 S7c: the typed catalog of the fourteen notification channel kinds, the frontend's copy
 * of the backend's "kinds and their fields" table (rust-backend/TESTING.md `## VEZHA-208 S7b-2`,
 * section 5; the server has no catalog route yet). The create / edit dialog is GENERATED from it.
 *
 * The server is the authority: it validates every field and answers 400 naming the field. The
 * rules here are hints that spare a round trip, read from the adapters' own documentation
 * (`vezha-adapter-notify-http/src/channels/*.rs`); a rule the adapters do not state is not here.
 *
 * `channel-kind-catalog.spec.ts` holds a literal copy of the contract text
 * (`channel-kind-contract.testing.ts`) and fails when the kinds, or the secret fields of any kind,
 * differ from it.
 *
 * The labels of the kinds are brand names and stay as they are; the label and the hint of a FIELD
 * are i18n keys (`channels.field.<name>`, `channels.hint.<kind>.<name>`), the help of a kind is
 * `channels.kind.<kind>.help`.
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
  | { readonly type: 'noQueryFragment' }
  /** Must match; `hintKey` is the i18n key of what is expected. */
  | { readonly type: 'pattern'; readonly pattern: RegExp; readonly hintKey: string };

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

export type ChannelKindId =
  | 'webhook'
  | 'slack'
  | 'teams'
  | 'discord'
  | 'mattermost'
  | 'rocketchat'
  | 'matrix'
  | 'ntfy'
  | 'pushover'
  | 'gotify'
  | 'pushbullet'
  | 'pagerduty'
  | 'opsgenie'
  | 'twilio';

export interface ChannelKindSpec {
  readonly kind: ChannelKindId;
  /** The service's own name (not translated). */
  readonly label: string;
  /** An ng-zorro icon type (registered in `app.config.ts`). */
  readonly icon: string;
  /** The PUBLIC documentation page of the service (https; null: nothing public to point at). */
  readonly docsUrl: string | null;
  /** A test send raises a REAL incident at the destination: the page warns first. */
  readonly raisesIncident?: boolean;
  readonly fields: readonly ChannelFieldSpec[];
  /** At most one of these plain fields may be set. */
  readonly atMostOneOf?: readonly string[];
}

const https = { type: 'https' } as const;
const ascii = { type: 'visibleAscii' } as const;
const len = (min: number | undefined, max: number): FieldRule => ({ type: 'length', min, max });
/** The longest URL the server takes (`MAX_URL_CHARS` of the adapters' config reader). */
const urlMax = len(undefined, 2048);
const noQueryFragment = { type: 'noQueryFragment' } as const;

/** E.164: `+`, 7 to 15 digits, the first not 0 (the Twilio adapter's rule). */
const E164 = /^\+[1-9][0-9]{6,14}$/;

const url = (extra: Partial<ChannelFieldSpec> = {}): ChannelFieldSpec => ({
  name: 'url',
  secret: true,
  required: true,
  input: 'password',
  address: true,
  rules: [https, urlMax],
  placeholder: 'https://',
  ...extra,
});

const secretToken = (
  name: string,
  rules: readonly FieldRule[],
  extra: Partial<ChannelFieldSpec> = {},
): ChannelFieldSpec => ({
  name,
  secret: true,
  required: true,
  input: 'password',
  rules,
  ...extra,
});

const plain = (name: string, extra: Partial<ChannelFieldSpec> = {}): ChannelFieldSpec => ({
  name,
  secret: false,
  required: false,
  input: 'text',
  ...extra,
});

/**
 * The fourteen kinds, in the order the contract lists them. A kind that is not here is not
 * offered (the server answers 400 `0x00110010` for an unknown kind).
 */
export const CHANNEL_KINDS: readonly ChannelKindSpec[] = [
  {
    kind: 'webhook',
    label: 'Webhook',
    icon: 'api',
    docsUrl: null,
    fields: [
      url({ hint: true }),
      secretToken('secret', [len(16, 256), ascii], { required: false, hint: true }),
      secretToken('bearer_token', [len(8, 512), ascii], { required: false, hint: true }),
      plain('body_template', { input: 'textarea', hint: true }),
    ],
  },
  {
    kind: 'slack',
    label: 'Slack',
    icon: 'message',
    docsUrl: 'https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks',
    fields: [
      url({
        rules: [{ type: 'host', hosts: ['hooks.slack.com', 'hooks.slack-gov.com'], pathPrefix: '/services/' }, urlMax],
        placeholder: 'https://hooks.slack.com/services/…',
        hint: true,
      }),
    ],
  },
  {
    kind: 'teams',
    label: 'Microsoft Teams',
    icon: 'team',
    docsUrl:
      'https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook',
    fields: [url({ hint: true })],
  },
  {
    kind: 'discord',
    label: 'Discord',
    icon: 'comment',
    docsUrl: 'https://docs.discord.com/developers/resources/webhook',
    fields: [
      url({
        rules: [
          {
            type: 'host',
            hosts: ['discord.com', 'discordapp.com', 'ptb.discord.com', 'canary.discord.com'],
            pathPrefix: '/api/webhooks/',
          },
          urlMax,
        ],
        placeholder: 'https://discord.com/api/webhooks/…',
        hint: true,
      }),
      plain('username', { rules: [len(undefined, 80)] }),
    ],
  },
  {
    kind: 'mattermost',
    label: 'Mattermost',
    icon: 'message',
    docsUrl: 'https://docs.mattermost.com/developers/integrate/webhooks/incoming',
    fields: [
      url({ hint: true }),
      plain('channel', { hint: true, rules: [len(undefined, 64)] }),
      plain('username', { rules: [len(undefined, 64)] }),
    ],
  },
  {
    kind: 'rocketchat',
    label: 'Rocket.Chat',
    icon: 'comment',
    docsUrl: 'https://docs.rocket.chat/docs/integrations',
    fields: [url({ hint: true }), plain('alias', { rules: [len(undefined, 64)] })],
  },
  {
    kind: 'matrix',
    label: 'Matrix',
    icon: 'cluster',
    docsUrl: 'https://spec.matrix.org/latest/client-server-api/',
    fields: [
      plain('homeserver', {
        required: true,
        input: 'url',
        address: true,
        rules: [https, noQueryFragment, urlMax],
        placeholder: 'https://matrix.example.org',
        hint: true,
      }),
      plain('room_id', {
        required: true,
        placeholder: '!opaque:example.org',
        // the server's own shape: starts with `!`, holds a `:`, no white space and none of / ? # \ (at most 255 characters)
        rules: [
          { type: 'pattern', pattern: /^!(?=[^:]*:)[^\s/?#\\]*$/, hintKey: 'channels.rule.matrixRoomId' },
          len(undefined, 255),
        ],
        hint: true,
      }),
      secretToken('access_token', [len(8, 512), ascii], { hint: true }),
    ],
  },
  {
    kind: 'ntfy',
    label: 'ntfy',
    icon: 'notification',
    docsUrl: 'https://docs.ntfy.sh/publish/',
    fields: [
      plain('server', {
        input: 'url',
        address: true,
        rules: [https, noQueryFragment, urlMax],
        defaultValue: 'https://ntfy.sh',
        placeholder: 'https://ntfy.sh',
        hint: true,
      }),
      secretToken('topic', [{ type: 'pattern', pattern: /^[A-Za-z0-9_-]{1,64}$/, hintKey: 'channels.rule.ntfyTopic' }], {
        hint: true,
      }),
      secretToken('token', [len(8, 512), ascii], { required: false, hint: true }),
    ],
  },
  {
    kind: 'pushover',
    label: 'Pushover',
    icon: 'mobile',
    docsUrl: 'https://pushover.net/api',
    fields: [
      secretToken('app_token', [{ type: 'pattern', pattern: /^[A-Za-z0-9]{20,40}$/, hintKey: 'channels.rule.pushoverKey' }]),
      secretToken('user_key', [{ type: 'pattern', pattern: /^[A-Za-z0-9]{20,40}$/, hintKey: 'channels.rule.pushoverKey' }]),
      plain('device', {
        rules: [{ type: 'pattern', pattern: /^[A-Za-z0-9_-]{1,100}$/, hintKey: 'channels.rule.pushoverDevice' }],
      }),
      plain('sound', {
        rules: [{ type: 'pattern', pattern: /^[a-z_]+$/, hintKey: 'channels.rule.pushoverSound' }],
      }),
    ],
  },
  {
    kind: 'gotify',
    label: 'Gotify',
    icon: 'notification',
    docsUrl: 'https://gotify.net/docs/pushmsg',
    fields: [
      plain('server', {
        required: true,
        input: 'url',
        address: true,
        rules: [https, noQueryFragment, urlMax],
        placeholder: 'https://gotify.example.org',
        hint: true,
      }),
      secretToken('app_token', [len(8, 128), ascii]),
    ],
  },
  {
    kind: 'pushbullet',
    label: 'Pushbullet',
    icon: 'mobile',
    docsUrl: 'https://docs.pushbullet.com/',
    atMostOneOf: ['device_iden', 'channel_tag', 'email'],
    fields: [
      secretToken('access_token', [len(8, 128), ascii]),
      plain('device_iden', { rules: [len(undefined, 254)] }),
      plain('channel_tag', { rules: [len(undefined, 254)] }),
      plain('email', { input: 'text', rules: [len(undefined, 254)] }),
    ],
  },
  {
    kind: 'pagerduty',
    label: 'PagerDuty',
    icon: 'alert',
    docsUrl: 'https://docs.pagerduty.com/developer/send-alert-event',
    raisesIncident: true,
    fields: [
      secretToken('routing_key', [{ type: 'pattern', pattern: /^[A-Za-z0-9]{32}$/, hintKey: 'channels.rule.pagerdutyKey' }], {
        hint: true,
      }),
      plain('source', { rules: [len(undefined, 255)], defaultValue: 'vezha' }),
    ],
  },
  {
    kind: 'opsgenie',
    label: 'Opsgenie',
    icon: 'alert',
    docsUrl: 'https://docs.opsgenie.com/docs/alert-api',
    raisesIncident: true,
    fields: [
      secretToken('api_key', [len(8, 128), ascii]),
      plain('region', { input: 'select', options: ['us', 'eu'], defaultValue: 'us' }),
    ],
  },
  {
    kind: 'twilio',
    label: 'Twilio SMS',
    icon: 'phone',
    docsUrl: 'https://www.twilio.com/docs/messaging/api/message-resource',
    fields: [
      secretToken('account_sid', [{ type: 'pattern', pattern: /^AC[0-9a-fA-F]{32}$/, hintKey: 'channels.rule.twilioAccountSid' }]),
      secretToken('auth_token', [len(8, 128), ascii], { hint: true }),
      secretToken(
        'api_key_sid',
        [{ type: 'pattern', pattern: /^SK[0-9a-fA-F]{32}$/, hintKey: 'channels.rule.twilioKeySid' }],
        { required: false, hint: true },
      ),
      plain('from', {
        required: true,
        rules: [
          { type: 'pattern', pattern: /^(\+[1-9][0-9]{6,14}|MG[0-9a-fA-F]{32})$/, hintKey: 'channels.rule.twilioFrom' },
        ],
        placeholder: '+15550100',
        hint: true,
      }),
      secretToken('to', [{ type: 'pattern', pattern: E164, hintKey: 'channels.rule.e164' }], {
        placeholder: '+15550100',
      }),
    ],
  },
];

/** The kind ids, in order. */
export const CHANNEL_KIND_IDS: readonly ChannelKindId[] = CHANNEL_KINDS.map((k) => k.kind);

export function channelKind(kind: string): ChannelKindSpec | null {
  return CHANNEL_KINDS.find((k) => k.kind === kind) ?? null;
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
export function kindHelpKey(kind: ChannelKindSpec): string {
  return `channels.kind.${kind.kind}.help`;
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
    case 'pattern':
      return rule.pattern.test(value) ? null : { key: rule.hintKey };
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
