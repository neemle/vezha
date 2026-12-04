import en from '../../../../public/assets/i18n/en.json';
import {
  ChannelFieldSpec,
  ChannelKindSpec,
  checkField,
  fieldHintKey,
  fieldLabelKey,
  fieldMaxLength,
  kindHelpKey,
  plainFieldNames,
  secretFieldNames,
} from './channel-kind-catalog';
import { GOLDEN_CATALOG_WIRE, TEST_CATALOG, catalogKind } from '../../features/notification-channels/testing/channel-fixtures.testing';
import {
  CONTRACT_BODY_ERRORS,
  CONTRACT_ERROR_TABLE,
  CONTRACT_FIELD_TABLE,
  CONTRACT_FIELD_TABLE_INTRO,
  CONTRACT_PLAIN_URL_REFUSAL,
  CONTRACT_KINDS_PARAGRAPH,
  CONTRACT_ROLE_INTRO,
  CONTRACT_ROLE_PARAGRAPH,
  CONTRACT_ROLE_TABLE,
  CONTRACT_ROUTES,
} from './channel-kind-contract.testing';
import { DELIVERIES_DEFAULT_LIMIT, DELIVERIES_MAX_LIMIT } from './notification-channel.model';
import { CHANNEL_ERROR_TABLE } from '../utils/channel-errors';
import { mayModifyChannel, mayUseChannels } from '../utils/channel-roles';

/**
 * VEZHA-208 S7c / S7c-2: the frontend is PINNED to a literal copy of the contract text
 * (`channel-kind-contract.testing.ts`, from rust-backend/TESTING.md `## VEZHA-208 S7b-2` section 5). Since S7c-2 the
 * kinds are not a table of the frontend any more: the specs read the RECORDED answer of the catalog route (the
 * backend's golden file, decoded as the page decodes it) and compare THAT with the contract text, so a change of the
 * catalog (or of the decoder) that diverges from the contract fails here. The error table and the role rules are
 * still the frontend's own code. These cases fail when the kinds, the secret fields of a kind, the error codes or the
 * role rules diverge.
 *
 * Planted failures (each turns a case red): rename a kind in the golden copy, drop one, mark a secret field plain
 * (or the reverse), add a plain field the contract does not list, change a status or code in
 * `CHANNEL_ERROR_TABLE`, let a Manager change a channel it did not create.
 */

const CHANNEL_KIND_IDS: readonly string[] = TEST_CATALOG.kinds.map((k) => k.kind);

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

/**
 * Reads the rows of the QA tip's corrected field table: "| kind[, kind] | `secret`, ... | `plain`, ... |".
 * A row naming two kinds ("slack, teams") gives one entry per kind.
 */
function parseContractKinds(table: readonly string[]): ContractKind[] {
  const out: ContractKind[] = [];
  for (const line of table.slice(2)) {
    const cells = line.split('|').map((c) => c.trim()).filter((c) => c !== '');
    for (const kind of cells[0].split(',').map((k) => k.trim())) {
      out.push({ kind, secret: names(cells[1]), plain: cells[2] === 'none' ? [] : names(cells[2]) });
    }
  }
  return out;
}

describe('the kinds table is pinned to the backend contract', () => {
  const contract = parseContractKinds(CONTRACT_FIELD_TABLE);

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
    expect(TEST_CATALOG.kinds.length).toBe(14);
  });

  it('reads the table of the QA tip (its own words), not a stale copy', () => {
    expect(CONTRACT_FIELD_TABLE_INTRO).toContain('400 `config.<name>: unknown field`');
    expect(CONTRACT_FIELD_TABLE.length).toBe(15);
    // the three fields S7b-2's QA added to the author's table
    expect(contract.find((k) => k.kind === 'discord')!.plain).toEqual(['username']);
    expect(contract.find((k) => k.kind === 'pushover')!.plain).toEqual(['device', 'sound']);
    expect(contract.find((k) => k.kind === 'twilio')!.plain).toEqual(['from']);
  });

  for (const row of parseContractKinds(CONTRACT_FIELD_TABLE)) {
    describe(row.kind, () => {
      const spec = catalogKind(row.kind)!;

      it('has the same SECRET fields as the contract (a plain field would be stored and shown unsealed)', () => {
        expect(spec).not.toBeNull();
        expect(new Set(secretFieldNames(spec))).toEqual(new Set(row.secret));
        expect(secretFieldNames(spec).length).toBe(row.secret.length);
      });

      it('has EXACTLY the plain fields of the contract (the server refuses any other name with a 400, and drops none)', () => {
        expect(plainFieldNames(spec).slice().sort()).toEqual(row.plain.slice().sort());
      });
    });
  }

  describe('a query or a fragment on a PLAIN address field (S7b-2 QA F-2)', () => {
    const cases: [string, string][] = [
      ['matrix', 'homeserver'],
      ['ntfy', 'server'],
      ['gotify', 'server'],
    ];
    it('the contract names exactly these three fields', () => {
      const marked = CONTRACT_FIELD_TABLE.filter((l) => l.includes('(no query, no fragment)'));
      expect(marked.length).toBe(3);
      for (const [kind, field] of cases) {
        expect(marked.some((l) => l.startsWith(`| ${kind} |`) && l.includes(`\`${field}\` (no query, no fragment)`))).toBe(true);
      }
    });
    for (const [kind, field] of cases) {
      it(`${kind}.${field} refuses ?, #, an empty ? and an empty # with the server's message`, () => {
        const spec = catalogKind(kind)!.fields.find((f) => f.name === field)!;
        expect(spec.secret).toBe(false);
        const refused = { key: 'channels.rule.noQueryFragment' };
        expect(checkField(spec, 'https://host.example/?token=CANARYQ')).toEqual(refused);
        expect(checkField(spec, 'https://host.example/message?token=CANARYQ')).toEqual(refused);
        expect(checkField(spec, 'https://host.example/#frag')).toEqual(refused);
        expect(checkField(spec, 'https://host.example/?')).toEqual(refused);
        expect(checkField(spec, 'https://host.example/#')).toEqual(refused);
        expect(checkField(spec, 'https://host.example')).toBeNull();
        expect(checkField(spec, 'https://host.example/base/path')).toBeNull();
      });
    }
    it('the refusal says what the server says (the words of CONTRACT_PLAIN_URL_REFUSAL, minus the field name)', () => {
      const tail = CONTRACT_PLAIN_URL_REFUSAL.replace('{name} must not hold a query or a fragment ', '');
      expect(tail).toBe('(a token goes in its own secret field)');
      const text = (en as unknown as { channels: { rule: Record<string, string> } }).channels.rule['noQueryFragment'];
      expect(text).toContain('query or a fragment');
      expect(text).toContain('A token goes in its own secret field');
    });
    it('the secret URL fields keep their query (a webhook may carry ?key=, and it is sealed whole)', () => {
      const webhookUrl = catalogKind('webhook')!.fields.find((f) => f.name === 'url')!;
      expect(webhookUrl.secret).toBe(true);
      expect(checkField(webhookUrl, 'https://hooks.example/path?key=abc#x')).toBeNull();
    });
  });

  it('every kind has a secret field (the contract: 503 0x00110017 for all fourteen)', () => {
    for (const kind of TEST_CATALOG.kinds) expect(secretFieldNames(kind).length).toBeGreaterThan(0);
    expect(CONTRACT_KINDS_PARAGRAPH).toContain('every one of the fourteen has');
  });

  it('keeps pushbullet\'s "at most one of" group as the contract states it', () => {
    expect(CONTRACT_KINDS_PARAGRAPH).toContain('plain at most one of `device_iden`, `channel_tag`, `email`');
    expect(catalogKind('pushbullet')!.atMostOneOf).toEqual(['device_iden', 'channel_tag', 'email']);
    for (const other of TEST_CATALOG.kinds.filter((k) => k.kind !== 'pushbullet')) {
      expect(other.atMostOneOf).toBeUndefined();
    }
  });

  it('keeps the address rules the contract names for Slack and Discord', () => {
    const slack = catalogKind('slack')!.fields[0];
    expect(checkField(slack, 'https://hooks.slack.com/services/T0/B0/xyz')).toBeNull();
    expect(checkField(slack, 'https://example.com/services/T0/B0/xyz')).not.toBeNull();
    expect(checkField(slack, 'https://hooks.slack.com/other/path')).not.toBeNull();
    const discord = catalogKind('discord')!.fields[0];
    expect(checkField(discord, 'https://discord.com/api/webhooks/1/abc')).toBeNull();
    expect(checkField(discord, 'https://discord.com/other')).not.toBeNull();
    expect(CONTRACT_KINDS_PARAGRAPH).toContain('host `hooks.slack.com`, path `/services/..`');
    expect(CONTRACT_KINDS_PARAGRAPH).toContain('`discord.com` `/api/webhooks/..`');
  });

  it('keeps the visible-ASCII length rules the contract states for the webhook secrets', () => {
    const webhook = catalogKind('webhook')!;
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

  // the numbers below are no longer constants of the page: the decoded catalog answer must carry the contract's

  it('the placeholder of a redacted secret', () => {
    expect(text).toContain('`********`');
    expect(GOLDEN_CATALOG_WIRE.limits.secretPlaceholder).toBe('********');
  });

  it('retry bounds and defaults', () => {
    expect(text).toContain('retry? {maxAttempts (1..10; 5), backoffSeconds (1..3600; 30)}');
    expect(TEST_CATALOG.limits.maxAttempts).toEqual({ min: 1, max: 10, default: 5 });
    expect(TEST_CATALOG.limits.backoffSeconds).toEqual({ min: 1, max: 3600, default: 30 });
  });

  it('the delivery log limit of the per-channel route (the page keeps the bounds of the history route)', () => {
    expect(text).toContain('`limit` 1..200 (50), `beforeId` >= 1');
    expect(DELIVERIES_MAX_LIMIT).toBe(200);
    expect(DELIVERIES_DEFAULT_LIMIT).toBe(50);
  });

  it('50 channels per cluster', () => {
    expect(CONTRACT_ERROR_TABLE.join('\n')).toContain('50 channels per cluster');
    expect(TEST_CATALOG.limits.maxChannels).toBe(50);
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
    for (const kind of TEST_CATALOG.kinds) {
      const fieldNames = kind.fields.map((f) => f.name);
      expect(new Set(fieldNames).size, kind.kind).toBe(fieldNames.length);
      expect(kind.label.length).toBeGreaterThan(0);
      expect(kind.icon.length).toBeGreaterThan(0);
    }
  });

  it('masks every secret input and never a plain one', () => {
    for (const kind of TEST_CATALOG.kinds) {
      for (const f of kind.fields) {
        if (f.secret) expect(f.input, `${kind.kind}.${f.name}`).toBe('password');
        else expect(f.input, `${kind.kind}.${f.name}`).not.toBe('password');
      }
    }
  });

  it('marks every address field (the destination), and only fields that hold a URL', () => {
    const addresses = TEST_CATALOG.kinds.flatMap((k) =>
      k.fields.filter((f) => f.address).map((f) => `${k.kind}.${f.name}`),
    );
    expect(addresses.sort()).toEqual(
      [
        'webhook.url', 'slack.url', 'teams.url', 'discord.url', 'mattermost.url', 'rocketchat.url',
        'matrix.homeserver', 'ntfy.server', 'gotify.server',
      ].sort(),
    );
    // the server's rule is "a value that contains ://": every address field is https-only here
    for (const kind of TEST_CATALOG.kinds) {
      for (const f of kind.fields.filter((x) => x.address)) {
        expect(checkField(f, 'ftp://example.org/x'), `${kind.kind}.${f.name}`).not.toBeNull();
        expect(checkField(f, 'http://example.org/x'), `${kind.kind}.${f.name}`).not.toBeNull();
      }
    }
  });

  it('never carries a default value for a secret, and defaults only where the server has one', () => {
    for (const kind of TEST_CATALOG.kinds) {
      for (const f of kind.fields) if (f.secret) expect(f.defaultValue).toBeUndefined();
    }
    const withDefault = TEST_CATALOG.kinds.flatMap((k) =>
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
    for (const kind of TEST_CATALOG.kinds) {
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
    expect(TEST_CATALOG.kinds.filter((k) => k.raisesIncident).map((k) => k.kind)).toEqual(['pagerduty', 'opsgenie']);
  });

  it('looks a kind up by id and answers null for an unknown one', () => {
    expect(catalogKind('slack')?.label).toBe('Slack');
    expect(catalogKind('')).toBeNull();
    expect(catalogKind('carrier-pigeon')).toBeNull();
    expect(catalogKind('__proto__')).toBeNull();
  });

  it('uses a length rule as the input\'s maxlength', () => {
    const webhook = catalogKind('webhook')!;
    expect(fieldMaxLength(webhook.fields.find((f) => f.name === 'secret')!)).toBe(256);
    // S7c QA: every URL field carries the server's 2048-character limit (the adapters' MAX_URL_CHARS)
    expect(fieldMaxLength(webhook.fields.find((f) => f.name === 'url')!)).toBe(2048);
    // S7d-1: the catalog states the template limit the S7c copy left out
    expect(fieldMaxLength(webhook.fields.find((f) => f.name === 'body_template')!)).toBe(4096);
    expect(fieldMaxLength(catalogKind('opsgenie')!.fields.find((f) => f.name === 'region')!)).toBeNull();
    for (const [kind, name] of [['slack', 'url'], ['discord', 'url'], ['matrix', 'homeserver'], ['ntfy', 'server'], ['gotify', 'server']]) {
      expect(fieldMaxLength(catalogKind(kind)!.fields.find((f) => f.name === name)!), `${kind}.${name}`).toBe(2048);
    }
  });
});

describe('the catalog texts exist in en.json', () => {
  function lookup(path: string): unknown {
    return path.split('.').reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], en);
  }
  const isText = (key: string): boolean => typeof lookup(key) === 'string' && (lookup(key) as string).length > 0;

  const rulesKeys = (kind: ChannelKindSpec): string[] =>
    kind.fields.flatMap((f) => (f.pattern?.hintKey ? [f.pattern.hintKey] : []));

  it('has a label for every field, a hint for every field that declares one, and a help text per kind', () => {
    for (const kind of TEST_CATALOG.kinds) {
      const help = kindHelpKey(kind);
      expect(help, kind.kind).not.toBeNull();
      expect(isText(help!), help!).toBe(true);
      for (const f of kind.fields) {
        expect(isText(fieldLabelKey(f)), fieldLabelKey(f)).toBe(true);
        const hint = fieldHintKey(kind, f);
        if (hint) expect(isText(hint), hint).toBe(true);
      }
      for (const key of rulesKeys(kind)) expect(isText(key), key).toBe(true);
    }
  });

  it('has no hint, help or field label in en.json that the catalog does not use', () => {
    const fieldNames = new Set(TEST_CATALOG.kinds.flatMap((k) => k.fields.map((f) => f.name)));
    const labels = Object.keys((en as { channels: { field: Record<string, string> } }).channels.field);
    expect(labels.sort()).toEqual([...fieldNames].sort());

    const hints = (en as { channels: { hint: Record<string, Record<string, string>> } }).channels.hint;
    const declared = new Set(
      TEST_CATALOG.kinds.flatMap((k) => k.fields.filter((f) => f.hint).map((f) => `${k.kind}.${f.name}`)),
    );
    const present = new Set(Object.entries(hints).flatMap(([kind, fields]) => Object.keys(fields).map((n) => `${kind}.${n}`)));
    expect([...present].sort()).toEqual([...declared].sort());

    const helps = Object.keys((en as { channels: { kind: Record<string, unknown> } }).channels.kind);
    expect(helps.sort()).toEqual([...CHANNEL_KIND_IDS].sort());
  });
});

describe('checkField (the hints that spare a round trip; the server stays the authority)', () => {
  const field = (kind: string, name: string): ChannelFieldSpec =>
    catalogKind(kind)!.fields.find((f) => f.name === name)!;

  /**
   * `true`: the page takes it; `false`: a rule of the page refuses it (length, visible ASCII, https, host, no query);
   * `'text'` (S7c-5): only the server's PATTERN refuses it, and the pattern is text the page shows, not a check it runs,
   * so the page takes the value and the server answers 400 at the field (the refusal rows of S7c-2 to S7c-4, kept as
   * cases that the page does NOT judge).
   */
  const cases: [string, string, string, boolean | 'text'][] = [
    // kind, field, value, ok
    ['webhook', 'url', 'https://hooks.example.org/in', true],
    ['webhook', 'url', 'http://hooks.example.org/in', false],
    ['webhook', 'url', 'https://user:pw@hooks.example.org/in', false],
    ['webhook', 'url', 'hooks.example.org', false],
    ['webhook', 'url', 'https://', false],
    ['matrix', 'homeserver', 'https://matrix.example.org', true],
    ['matrix', 'room_id', '!abc:example.org', true],
    ['matrix', 'room_id', '#alias:example.org', 'text'],
    ['matrix', 'room_id', '!abc', 'text'],
    // S7c QA: the adapters' own validators (matrix.rs room_id, config.rs token / opt_token, pagerduty.rs is_alnum)
    ['matrix', 'room_id', '!abc/def:example.org', 'text'],
    ['matrix', 'room_id', '!abc:example.org?x', 'text'],
    ['matrix', 'room_id', '!abc:example.org#x', 'text'],
    ['matrix', 'room_id', '!abc\\def:example.org', 'text'],
    ['matrix', 'room_id', '!abc def:example.org', 'text'],
    ['matrix', 'room_id', '!:example.org', true], // the server only needs "!" and a ":"
    ['matrix', 'room_id', '!' + 'a'.repeat(253) + ':b', false], // 255 characters at most (this one has 256)
    ['matrix', 'access_token', 'a'.repeat(7), false],
    ['matrix', 'access_token', 'a'.repeat(8), true],
    ['matrix', 'access_token', 'a'.repeat(512), true],
    ['matrix', 'access_token', 'a'.repeat(513), false],
    ['matrix', 'access_token', 'tok en12345', false],
    ['ntfy', 'token', 'a'.repeat(7), false],
    ['ntfy', 'token', 'a'.repeat(8), true],
    ['ntfy', 'token', 'tk_' + 'a'.repeat(512), false],
    ['mattermost', 'channel', 'c'.repeat(64), true],
    ['mattermost', 'channel', 'c'.repeat(65), false],
    ['mattermost', 'username', 'u'.repeat(65), false],
    ['pushbullet', 'email', 'e'.repeat(255), false],
    ['pushbullet', 'device_iden', 'd'.repeat(254), true],
    ['pagerduty', 'routing_key', 'r'.repeat(31) + '!', 'text'], // 32 characters but not letters and digits
    ['pagerduty', 'routing_key', 'R0'.repeat(16), true],
    ['webhook', 'url', 'https://h.example/' + 'a'.repeat(2031), false], // 2049 characters
    ['ntfy', 'topic', 'my-alerts_01', true],
    ['ntfy', 'topic', 'a'.repeat(64), true],
    ['ntfy', 'topic', 'a'.repeat(65), false],
    ['ntfy', 'topic', 'has space', 'text'],
    ['pushover', 'app_token', 'a'.repeat(20), true],
    ['pushover', 'app_token', 'a'.repeat(19), false],
    ['pushover', 'app_token', 'a'.repeat(41), false],
    ['pushover', 'device', 'phone-1', true],
    ['pushover', 'device', 'my phone', 'text'],
    ['pushover', 'sound', 'pushover', true],
    ['pushover', 'sound', 'Loud', 'text'],
    ['gotify', 'app_token', 'a'.repeat(8), true],
    ['gotify', 'app_token', 'a'.repeat(7), false],
    ['pagerduty', 'routing_key', 'r'.repeat(32), true],
    ['pagerduty', 'routing_key', 'r'.repeat(31), false],
    ['opsgenie', 'api_key', 'k'.repeat(8), true],
    ['opsgenie', 'api_key', 'k'.repeat(129), false],
    ['twilio', 'account_sid', 'AC' + '0a'.repeat(16), true],
    ['twilio', 'account_sid', 'AC' + '0g'.repeat(16), 'text'],
    ['twilio', 'account_sid', 'SK' + '0a'.repeat(16), 'text'],
    ['twilio', 'api_key_sid', 'SK' + '0A'.repeat(16), true],
    ['twilio', 'from', '+15550100', true],
    ['twilio', 'from', 'MG' + '1f'.repeat(16), true],
    ['twilio', 'from', '15550100', 'text'],
    ['twilio', 'to', '+15550100', true],
    ['twilio', 'to', '+0555010', 'text'],
    ['twilio', 'to', '+123456', 'text'],
    ['twilio', 'to', '+' + '1'.repeat(16), 'text'],
    ['discord', 'username', 'u'.repeat(80), true],
    ['discord', 'username', 'u'.repeat(81), false],
    ['rocketchat', 'alias', 'a'.repeat(65), false],
  ];
  for (const [kind, name, value, ok] of cases) {
    const shown = value.length > 24 ? `${value.slice(0, 12)}…(${value.length})` : value;
    it(`${kind}.${name} ${ok === 'text' ? 'leaves to the server (pattern text only)' : ok ? 'accepts' : 'refuses'} ${shown}`, () => {
      expect(checkField(field(kind, name), value) === null).toBe(ok !== false);
    });
  }

  it('an empty value is "required" for a required field and fine for an optional one', () => {
    expect(checkField(field('slack', 'url'), '')).toEqual({ key: 'channels.error.required' });
    expect(checkField(field('webhook', 'secret'), '')).toBeNull();
    expect(checkField(field('mattermost', 'channel'), '')).toBeNull();
  });

  it('never puts the value into the issue it returns (a refused secret is not echoed)', () => {
    const canary = 'CANARY-secret-value-9f3a';
    for (const kind of TEST_CATALOG.kinds) {
      for (const f of kind.fields) {
        const issue = checkField(f, canary);
        expect(JSON.stringify(issue ?? {})).not.toContain(canary);
      }
    }
  });
});
