import en from '../../../../public/assets/i18n/en.json';
import {
  CHANNEL_KINDS,
  CHANNEL_KIND_IDS,
  ChannelFieldSpec,
  ChannelKindSpec,
  channelKind,
  checkField,
  fieldHintKey,
  fieldLabelKey,
  fieldMaxLength,
  kindHelpKey,
  plainFieldNames,
  secretFieldNames,
} from './channel-kind-catalog';
import {
  CONTRACT_BODY_ERRORS,
  CONTRACT_ERROR_TABLE,
  CONTRACT_KINDS_PARAGRAPH,
  CONTRACT_ROLE_INTRO,
  CONTRACT_ROLE_PARAGRAPH,
  CONTRACT_ROLE_TABLE,
  CONTRACT_ROUTES,
} from './channel-kind-contract.testing';
import {
  CHANNEL_MAX_PER_CLUSTER,
  CHANNEL_RETRY_LIMITS,
  DELIVERIES_DEFAULT_LIMIT,
  DELIVERIES_MAX_LIMIT,
  REDACTED_SECRET,
} from './notification-channel.model';
import { CHANNEL_ERROR_TABLE } from '../utils/channel-errors';
import { mayModifyChannel, mayUseChannels } from '../utils/channel-roles';

/**
 * VEZHA-208 S7c: the frontend's copy of the backend's route contract is PINNED to a literal copy of
 * the contract text (`channel-kind-contract.testing.ts`, from rust-backend/TESTING.md `## VEZHA-208
 * S7b-2` section 5). These cases fail when the kinds, the secret fields of a kind, the error codes
 * or the role rules of the frontend diverge from it.
 *
 * Planted failures (each turns a case red): rename a kind in `CHANNEL_KINDS`, drop one, mark a
 * secret field plain (or the reverse), add a plain field the contract does not list without
 * listing it in EXTRA_PLAIN_FIELDS, change a status or code in `CHANNEL_ERROR_TABLE`, let a
 * Manager change a channel it did not create.
 */

interface ContractKind {
  kind: string;
  secret: string[];
  plain: string[];
}

/** The tokens in backticks that are field names (lower case words with `_`); values like `us` are not. */
const NOT_A_FIELD = new Set(['us', 'eu']);

function names(text: string): string[] {
  return [...text.matchAll(/`([a-z][a-z_]*)`/g)].map((m) => m[1]).filter((n) => !NOT_A_FIELD.has(n));
}

/** Reads "`kind` (secret ...; plain ...)" entries of the contract paragraph. */
function parseContractKinds(paragraph: string): ContractKind[] {
  const out: ContractKind[] = [];
  for (const m of paragraph.matchAll(/`([a-z]+)` \(([^)]*)\)/g)) {
    const [secretPart, plainPart = ''] = m[2].split(';');
    out.push({ kind: m[1], secret: names(secretPart), plain: names(plainPart) });
  }
  return out;
}

/**
 * Plain fields the catalog carries that the contract's table does NOT list. They come from the
 * adapters' own documentation (vezha-adapter-notify-http/src/channels/*.rs), which the contract
 * points at ("plain: the sender fields in channels/twilio.rs"); the table itself is shorter. Adding
 * a field here is a decision that needs its adapter line.
 */
const EXTRA_PLAIN_FIELDS: Record<string, string[]> = {
  discord: ['username'], // discord.rs: `username` (optional, at most 80 characters)
  pushover: ['sound'], // pushover.rs: `sound` (optional, lowercase letters and `_`)
  twilio: ['from'], // twilio.rs: `from` (an E.164 number, or a messaging service SID)
};

describe('the kinds table is pinned to the backend contract', () => {
  const contract = parseContractKinds(CONTRACT_KINDS_PARAGRAPH);

  it('reads fourteen kinds out of the contract text (the parser is not looking at nothing)', () => {
    expect(contract.length).toBe(14);
    expect(contract.map((k) => k.kind)).toEqual([
      'webhook', 'slack', 'teams', 'discord', 'mattermost', 'rocketchat', 'matrix',
      'ntfy', 'pushover', 'gotify', 'pushbullet', 'pagerduty', 'opsgenie', 'twilio',
    ]);
    expect(contract.find((k) => k.kind === 'webhook')).toEqual({
      kind: 'webhook',
      secret: ['url', 'secret', 'bearer_token'],
      plain: ['body_template'],
    });
    expect(contract.find((k) => k.kind === 'opsgenie')).toEqual({
      kind: 'opsgenie',
      secret: ['api_key'],
      plain: ['region'],
    });
  });

  it('has exactly the kinds of the contract, in its order', () => {
    expect([...CHANNEL_KIND_IDS]).toEqual(contract.map((k) => k.kind));
    expect(CHANNEL_KINDS.length).toBe(14);
  });

  for (const row of parseContractKinds(CONTRACT_KINDS_PARAGRAPH)) {
    describe(row.kind, () => {
      const spec = channelKind(row.kind)!;

      it('has the same SECRET fields as the contract (a plain field would be stored and shown unsealed)', () => {
        expect(spec).not.toBeNull();
        expect(new Set(secretFieldNames(spec))).toEqual(new Set(row.secret));
        expect(secretFieldNames(spec).length).toBe(row.secret.length);
      });

      it('has every plain field of the contract, and no other than the documented extras', () => {
        const plain = new Set(plainFieldNames(spec));
        for (const name of row.plain) expect(plain.has(name)).toBe(true);
        const extras = [...plain].filter((n) => !row.plain.includes(n)).sort();
        expect(extras).toEqual((EXTRA_PLAIN_FIELDS[row.kind] ?? []).sort());
      });
    });
  }

  it('every kind has a secret field (the contract: 503 0x00110017 for all fourteen)', () => {
    for (const kind of CHANNEL_KINDS) expect(secretFieldNames(kind).length).toBeGreaterThan(0);
    expect(CONTRACT_KINDS_PARAGRAPH).toContain('every one of the fourteen has');
  });

  it('keeps pushbullet\'s "at most one of" group as the contract states it', () => {
    expect(CONTRACT_KINDS_PARAGRAPH).toContain('plain at most one of `device_iden`, `channel_tag`, `email`');
    expect(channelKind('pushbullet')!.atMostOneOf).toEqual(['device_iden', 'channel_tag', 'email']);
    for (const other of CHANNEL_KINDS.filter((k) => k.kind !== 'pushbullet')) {
      expect(other.atMostOneOf).toBeUndefined();
    }
  });

  it('keeps the address rules the contract names for Slack and Discord', () => {
    const slack = channelKind('slack')!.fields[0];
    expect(checkField(slack, 'https://hooks.slack.com/services/T0/B0/xyz')).toBeNull();
    expect(checkField(slack, 'https://example.com/services/T0/B0/xyz')).not.toBeNull();
    expect(checkField(slack, 'https://hooks.slack.com/other/path')).not.toBeNull();
    const discord = channelKind('discord')!.fields[0];
    expect(checkField(discord, 'https://discord.com/api/webhooks/1/abc')).toBeNull();
    expect(checkField(discord, 'https://discord.com/other')).not.toBeNull();
    expect(CONTRACT_KINDS_PARAGRAPH).toContain('host `hooks.slack.com`, path `/services/..`');
    expect(CONTRACT_KINDS_PARAGRAPH).toContain('`discord.com` `/api/webhooks/..`');
  });

  it('keeps the visible-ASCII length rules the contract states for the webhook secrets', () => {
    const webhook = channelKind('webhook')!;
    const secret = webhook.fields.find((f) => f.name === 'secret')!;
    const bearer = webhook.fields.find((f) => f.name === 'bearer_token')!;
    expect(CONTRACT_KINDS_PARAGRAPH).toContain('`secret` 16-256 visible ASCII');
    expect(CONTRACT_KINDS_PARAGRAPH).toContain('`bearer_token` 8-512');
    expect(checkField(secret, 'a'.repeat(15))).not.toBeNull();
    expect(checkField(secret, 'a'.repeat(16))).toBeNull();
    expect(checkField(secret, 'a'.repeat(256))).toBeNull();
    expect(checkField(secret, 'a'.repeat(257))).not.toBeNull();
    expect(checkField(secret, 'a b'.repeat(8))).not.toBeNull();
    expect(checkField(bearer, 'a'.repeat(7))).not.toBeNull();
    expect(checkField(bearer, 'a'.repeat(8))).toBeNull();
    expect(checkField(bearer, 'a'.repeat(512))).toBeNull();
    expect(checkField(bearer, 'a'.repeat(513))).not.toBeNull();
  });
});

describe('the error table is pinned to the backend contract', () => {
  /** (status, code) pairs of the contract's table rows, plus the two sentences that name the other codes. */
  function contractPairs(): { status: number; code: string }[] {
    const pairs: { status: number; code: string }[] = [];
    for (const row of CONTRACT_ERROR_TABLE) {
      // `| ... | 400 | `0x00110010` | ... |`
      const plain = /\| (\d{3}) \| `(0x[0-9A-F]{8})` \|/.exec(row);
      if (plain) pairs.push({ status: Number(plain[1]), code: plain[2] });
      // the repo_api_error row: "503 `0x00090001` + `Retry-After: 5` ..."
      const repo = /\| `repo_api_error`: (\d{3}) `(0x[0-9A-F]{8})`/.exec(row);
      if (repo) pairs.push({ status: Number(repo[1]), code: repo[2] });
    }
    const role = [...CONTRACT_ROLE_PARAGRAPH.matchAll(/(\d{3}) `(0x[0-9A-F]{8})`/g)];
    for (const m of role) pairs.push({ status: Number(m[1]), code: m[2] });
    const body = /400 \/ 413 \/ 415 `(0x[0-9A-F]{8})`/.exec(CONTRACT_BODY_ERRORS);
    if (body) pairs.push({ status: 400, code: body[1] });
    return pairs;
  }

  it('reads the codes out of the contract text', () => {
    const codes = contractPairs().map((p) => p.code);
    expect(codes).toContain('0x00110010');
    expect(codes).toContain('0x00110019');
    expect(codes).toContain('0x00090001');
    expect(codes).toContain('0x00110002');
    expect(codes).toContain('0x00110016');
    expect(codes).toContain('0x00110003');
  });

  it('has one row in CHANNEL_ERROR_TABLE for every code of the contract, with its status', () => {
    for (const pair of contractPairs()) {
      const row = CHANNEL_ERROR_TABLE.find((r) => r.code === pair.code);
      expect(row, `no row for ${pair.code}`).toBeDefined();
      expect(row!.status).toBe(pair.status);
    }
  });

  it('has no row the contract does not name (the generic 0x00FF0002 is not mapped by code)', () => {
    const named = new Set(contractPairs().map((p) => p.code));
    for (const row of CHANNEL_ERROR_TABLE) expect(named.has(row.code), row.code).toBe(true);
    expect(CHANNEL_ERROR_TABLE.length).toBe(named.size);
  });

  it('keeps the two refusals that carry no Retry-After apart from the ones that do', () => {
    // 503 0x00110017 is an operator action, not a retry: the page never offers "try again in N s" for it
    const notConfigured = CONTRACT_ERROR_TABLE.find((r) => r.includes('0x00110017'))!;
    expect(notConfigured).toContain('NO `Retry-After`');
  });
});

describe('the role rules are pinned to the backend contract', () => {
  /** role -> [list, create, modify] as the contract's table says it ("yes" / "no" / the creator rule). */
  function contractRoles(): Record<string, [string, string, string]> {
    const out: Record<string, [string, string, string]> = {};
    for (const row of CONTRACT_ROLE_TABLE.slice(2)) {
      const cells = row.split('|').map((c) => c.trim()).filter((c) => c !== '');
      out[cells[0]] = [cells[1], cells[2], cells[3]];
    }
    return out;
  }

  it('reads the table', () => {
    expect(contractRoles()['Manager']).toEqual(['yes', 'yes', 'only a channel it created']);
    expect(contractRoles()['Viewer']).toEqual(['no', 'no', 'no']);
  });

  const me = (role: string | null, isPlatformAdmin = false) => ({ role, isPlatformAdmin });

  it('Owner and Admin: list, create, update, delete, test send', () => {
    const t = contractRoles()['Owner, Admin'];
    expect(t).toEqual(['yes', 'yes', 'yes']);
    for (const role of ['Owner', 'Admin']) {
      expect(mayUseChannels(me(role))).toBe(true);
      expect(mayModifyChannel(me(role), false, 'someone-else', 'me')).toBe(true);
      expect(mayModifyChannel(me(role), false, null, 'me')).toBe(true);
    }
  });

  it('Manager: list and create, change only a channel it created (a null creator is an Admin\'s)', () => {
    expect(mayUseChannels(me('Manager'))).toBe(true);
    expect(mayModifyChannel(me('Manager'), false, 'me', 'me')).toBe(true);
    expect(mayModifyChannel(me('Manager'), false, 'other', 'me')).toBe(false);
    expect(mayModifyChannel(me('Manager'), false, null, 'me')).toBe(false);
    expect(mayModifyChannel(me('Manager'), false, 'me', null)).toBe(false);
    // nobody is nobody: a channel with no creator is not "created by" a caller with no id
    expect(mayModifyChannel(me('Manager'), false, null, null)).toBe(false);
    expect(CONTRACT_ROLE_PARAGRAPH).toContain('a channel whose creator\'s account is gone (`createdBy` null) is changed by an Admin or above only');
  });

  it('Viewer and a non-member: nothing, even a channel the Viewer created', () => {
    for (const row of ['Viewer', 'not a member']) expect(contractRoles()[row]).toEqual(['no', 'no', 'no']);
    expect(mayUseChannels(me('Viewer'))).toBe(false);
    expect(mayModifyChannel(me('Viewer'), false, 'me', 'me')).toBe(false);
    expect(mayUseChannels(null)).toBe(false);
    expect(mayModifyChannel(null, false, 'me', 'me')).toBe(false);
    expect(CONTRACT_ROLE_PARAGRAPH).toContain('a creator who was lowered to Viewer cannot modify');
  });

  it('a platform admin, a legacy grant holder and the cluster owner rank as Owner', () => {
    expect(CONTRACT_ROLE_INTRO).toContain('A platform admin, the cluster owner and a grant holder rank as Owner');
    expect(mayUseChannels(me(null, true))).toBe(true);
    expect(mayModifyChannel(me(null, true), false, 'other', 'me')).toBe(true);
    expect(mayUseChannels(null, true)).toBe(true);
    expect(mayModifyChannel(null, true, 'other', 'me')).toBe(true);
  });
});

describe('the route contract numbers the page relies on', () => {
  const text = CONTRACT_ROUTES.join('\n');

  it('the placeholder of a redacted secret', () => {
    expect(text).toContain('`********`');
    expect(REDACTED_SECRET).toBe('********');
  });

  it('retry bounds and defaults', () => {
    expect(text).toContain('retry? {maxAttempts (1..10; 5), backoffSeconds (1..3600; 30)}');
    expect(CHANNEL_RETRY_LIMITS.maxAttempts).toEqual({ min: 1, max: 10, default: 5 });
    expect(CHANNEL_RETRY_LIMITS.backoffSeconds).toEqual({ min: 1, max: 3600, default: 30 });
  });

  it('the delivery log limit', () => {
    expect(text).toContain('`limit` 1..200 (50), `beforeId` >= 1');
    expect(DELIVERIES_MAX_LIMIT).toBe(200);
    expect(DELIVERIES_DEFAULT_LIMIT).toBe(50);
  });

  it('50 channels per cluster', () => {
    expect(CONTRACT_ERROR_TABLE.join('\n')).toContain('50 channels per cluster');
    expect(CHANNEL_MAX_PER_CLUSTER).toBe(50);
  });

  it('the update semantics the form is built on', () => {
    expect(text).toContain('a secret sent as `********` or left out keeps its stored value, `""` clears it, anything else replaces it');
    expect(text).toContain('an update that changes an address field while it keeps a stored secret is refused (400): retype the secrets');
    expect(text).toContain('`displayName: null` clears the name');
    expect(text).toContain('`config` an object of STRING values');
  });
});

describe('the catalog is well formed', () => {
  it('has unique kinds, unique field names per kind, a label and an icon for each', () => {
    expect(new Set(CHANNEL_KIND_IDS).size).toBe(CHANNEL_KIND_IDS.length);
    for (const kind of CHANNEL_KINDS) {
      const fieldNames = kind.fields.map((f) => f.name);
      expect(new Set(fieldNames).size, kind.kind).toBe(fieldNames.length);
      expect(kind.label.length).toBeGreaterThan(0);
      expect(kind.icon.length).toBeGreaterThan(0);
    }
  });

  it('masks every secret input and never a plain one', () => {
    for (const kind of CHANNEL_KINDS) {
      for (const f of kind.fields) {
        if (f.secret) expect(f.input, `${kind.kind}.${f.name}`).toBe('password');
        else expect(f.input, `${kind.kind}.${f.name}`).not.toBe('password');
      }
    }
  });

  it('marks every address field (the destination), and only fields that hold a URL', () => {
    const addresses = CHANNEL_KINDS.flatMap((k) =>
      k.fields.filter((f) => f.address).map((f) => `${k.kind}.${f.name}`),
    );
    expect(addresses.sort()).toEqual(
      [
        'webhook.url', 'slack.url', 'teams.url', 'discord.url', 'mattermost.url', 'rocketchat.url',
        'matrix.homeserver', 'ntfy.server', 'gotify.server',
      ].sort(),
    );
    // the server's rule is "a value that contains ://": every address field is https-only here
    for (const kind of CHANNEL_KINDS) {
      for (const f of kind.fields.filter((x) => x.address)) {
        expect(checkField(f, 'ftp://example.org/x'), `${kind.kind}.${f.name}`).not.toBeNull();
        expect(checkField(f, 'http://example.org/x'), `${kind.kind}.${f.name}`).not.toBeNull();
      }
    }
  });

  it('never carries a default value for a secret, and defaults only where the server has one', () => {
    for (const kind of CHANNEL_KINDS) {
      for (const f of kind.fields) if (f.secret) expect(f.defaultValue).toBeUndefined();
    }
    const withDefault = CHANNEL_KINDS.flatMap((k) =>
      k.fields.filter((f) => f.defaultValue !== undefined).map((f) => `${k.kind}.${f.name}=${f.defaultValue}`),
    );
    expect(withDefault.sort()).toEqual(['ntfy.server=https://ntfy.sh', 'opsgenie.region=us', 'pagerduty.source=vezha']);
  });

  it('points at the PUBLIC documentation page of the service (https, a known host), or at none', () => {
    const hosts: Record<string, string> = {
      slack: 'docs.slack.dev',
      teams: 'learn.microsoft.com',
      discord: 'docs.discord.com',
      mattermost: 'docs.mattermost.com',
      rocketchat: 'docs.rocket.chat',
      matrix: 'spec.matrix.org',
      ntfy: 'docs.ntfy.sh',
      pushover: 'pushover.net',
      gotify: 'gotify.net',
      pushbullet: 'docs.pushbullet.com',
      pagerduty: 'docs.pagerduty.com',
      opsgenie: 'docs.opsgenie.com',
      twilio: 'www.twilio.com',
    };
    for (const kind of CHANNEL_KINDS) {
      if (kind.kind === 'webhook') {
        expect(kind.docsUrl).toBeNull();
        continue;
      }
      const url = new URL(kind.docsUrl!);
      expect(url.protocol, kind.kind).toBe('https:');
      expect(url.hostname, kind.kind).toBe(hosts[kind.kind]);
      expect(url.username + url.password).toBe('');
    }
  });

  it('warns about a real incident for exactly PagerDuty and Opsgenie (the contract says so)', () => {
    expect(CONTRACT_ROUTES.join('\n')).toContain('a test to PagerDuty or Opsgenie raises a REAL incident there');
    expect(CHANNEL_KINDS.filter((k) => k.raisesIncident).map((k) => k.kind)).toEqual(['pagerduty', 'opsgenie']);
  });

  it('looks a kind up by id and answers null for an unknown one', () => {
    expect(channelKind('slack')?.label).toBe('Slack');
    expect(channelKind('')).toBeNull();
    expect(channelKind('carrier-pigeon')).toBeNull();
    expect(channelKind('__proto__')).toBeNull();
  });

  it('uses a length rule as the input\'s maxlength', () => {
    const webhook = channelKind('webhook')!;
    expect(fieldMaxLength(webhook.fields.find((f) => f.name === 'secret')!)).toBe(256);
    expect(fieldMaxLength(webhook.fields.find((f) => f.name === 'url')!)).toBeNull();
  });
});

describe('the catalog texts exist in en.json', () => {
  function lookup(path: string): unknown {
    return path.split('.').reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], en);
  }
  const isText = (key: string): boolean => typeof lookup(key) === 'string' && (lookup(key) as string).length > 0;

  const rulesKeys = (kind: ChannelKindSpec): string[] =>
    kind.fields.flatMap((f) =>
      (f.rules ?? []).flatMap((r) => (r.type === 'pattern' ? [r.hintKey] : [])),
    );

  it('has a label for every field, a hint for every field that declares one, and a help text per kind', () => {
    for (const kind of CHANNEL_KINDS) {
      expect(isText(kindHelpKey(kind)), kindHelpKey(kind)).toBe(true);
      for (const f of kind.fields) {
        expect(isText(fieldLabelKey(f)), fieldLabelKey(f)).toBe(true);
        const hint = fieldHintKey(kind, f);
        if (hint) expect(isText(hint), hint).toBe(true);
      }
      for (const key of rulesKeys(kind)) expect(isText(key), key).toBe(true);
    }
  });

  it('has no hint, help or field label in en.json that the catalog does not use', () => {
    const fieldNames = new Set(CHANNEL_KINDS.flatMap((k) => k.fields.map((f) => f.name)));
    const labels = Object.keys((en as { channels: { field: Record<string, string> } }).channels.field);
    expect(labels.sort()).toEqual([...fieldNames].sort());

    const hints = (en as { channels: { hint: Record<string, Record<string, string>> } }).channels.hint;
    const declared = new Set(
      CHANNEL_KINDS.flatMap((k) => k.fields.filter((f) => f.hint).map((f) => `${k.kind}.${f.name}`)),
    );
    const present = new Set(Object.entries(hints).flatMap(([kind, fields]) => Object.keys(fields).map((n) => `${kind}.${n}`)));
    expect([...present].sort()).toEqual([...declared].sort());

    const helps = Object.keys((en as { channels: { kind: Record<string, unknown> } }).channels.kind);
    expect(helps.sort()).toEqual([...CHANNEL_KIND_IDS].sort());
  });
});

describe('checkField (the hints that spare a round trip; the server stays the authority)', () => {
  const field = (kind: string, name: string): ChannelFieldSpec =>
    channelKind(kind)!.fields.find((f) => f.name === name)!;

  const cases: [string, string, string, boolean][] = [
    // kind, field, value, ok
    ['webhook', 'url', 'https://hooks.example.org/in', true],
    ['webhook', 'url', 'http://hooks.example.org/in', false],
    ['webhook', 'url', 'https://user:pw@hooks.example.org/in', false],
    ['webhook', 'url', 'hooks.example.org', false],
    ['webhook', 'url', 'https://', false],
    ['matrix', 'homeserver', 'https://matrix.example.org', true],
    ['matrix', 'room_id', '!abc:example.org', true],
    ['matrix', 'room_id', '#alias:example.org', false],
    ['matrix', 'room_id', '!abc', false],
    ['ntfy', 'topic', 'my-alerts_01', true],
    ['ntfy', 'topic', 'a'.repeat(64), true],
    ['ntfy', 'topic', 'a'.repeat(65), false],
    ['ntfy', 'topic', 'has space', false],
    ['pushover', 'app_token', 'a'.repeat(20), true],
    ['pushover', 'app_token', 'a'.repeat(19), false],
    ['pushover', 'app_token', 'a'.repeat(41), false],
    ['pushover', 'device', 'phone-1', true],
    ['pushover', 'device', 'my phone', false],
    ['pushover', 'sound', 'pushover', true],
    ['pushover', 'sound', 'Loud', false],
    ['gotify', 'app_token', 'a'.repeat(8), true],
    ['gotify', 'app_token', 'a'.repeat(7), false],
    ['pagerduty', 'routing_key', 'r'.repeat(32), true],
    ['pagerduty', 'routing_key', 'r'.repeat(31), false],
    ['opsgenie', 'api_key', 'k'.repeat(8), true],
    ['opsgenie', 'api_key', 'k'.repeat(129), false],
    ['twilio', 'account_sid', 'AC' + '0a'.repeat(16), true],
    ['twilio', 'account_sid', 'AC' + '0g'.repeat(16), false],
    ['twilio', 'account_sid', 'SK' + '0a'.repeat(16), false],
    ['twilio', 'api_key_sid', 'SK' + '0A'.repeat(16), true],
    ['twilio', 'from', '+15550100', true],
    ['twilio', 'from', 'MG' + '1f'.repeat(16), true],
    ['twilio', 'from', '15550100', false],
    ['twilio', 'to', '+15550100', true],
    ['twilio', 'to', '+0555010', false],
    ['twilio', 'to', '+123456', false],
    ['twilio', 'to', '+' + '1'.repeat(16), false],
    ['discord', 'username', 'u'.repeat(80), true],
    ['discord', 'username', 'u'.repeat(81), false],
    ['rocketchat', 'alias', 'a'.repeat(65), false],
  ];
  for (const [kind, name, value, ok] of cases) {
    const shown = value.length > 24 ? `${value.slice(0, 12)}…(${value.length})` : value;
    it(`${kind}.${name} ${ok ? 'accepts' : 'refuses'} ${shown}`, () => {
      expect(checkField(field(kind, name), value) === null).toBe(ok);
    });
  }

  it('an empty value is "required" for a required field and fine for an optional one', () => {
    expect(checkField(field('slack', 'url'), '')).toEqual({ key: 'channels.error.required' });
    expect(checkField(field('webhook', 'secret'), '')).toBeNull();
    expect(checkField(field('mattermost', 'channel'), '')).toBeNull();
  });

  it('never puts the value into the issue it returns (a refused secret is not echoed)', () => {
    const canary = 'CANARY-secret-value-9f3a';
    for (const kind of CHANNEL_KINDS) {
      for (const f of kind.fields) {
        const issue = checkField(f, canary);
        expect(JSON.stringify(issue ?? {})).not.toContain(canary);
      }
    }
  });
});
