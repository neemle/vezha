import en from '../../../../public/assets/i18n/en.json';
import {
  ChannelFieldSpec,
  checkField,
  decodeChannelCatalog,
  fieldHintKey,
  findKind,
  kindHelpKey,
} from './channel-kind-catalog';
import {
  DEFAULT_KIND_ICON,
  HINTED_FIELDS,
  KINDS_WITH_HELP,
  KIND_ICONS,
  PATTERN_HINT_KEYS,
  kindIcon,
} from './channel-kind-presentation';
import { ChannelCatalogWire, ChannelFieldWire, ChannelKindWire } from './notification-channel.model';
import {
  GOLDEN_CATALOG_WIRE,
  TEST_CATALOG,
  catalogKind,
  catalogWire,
} from '../../features/notification-channels/testing/channel-fixtures.testing';

/**
 * VEZHA-208 S7c-2: the decoder of the catalog answer (`decodeChannelCatalog`) and the presentation tables
 * (`channel-kind-presentation.ts`). The answer is an untrusted document: these cases pin what is kept, what is
 * dropped and what is made safe, with the recorded golden answer of the backend as the base.
 *
 * Planted failures (each turns a case red): let a secret field keep the `input` the answer names, take a default
 * for a secret field, accept a `javascript:` documentation link, skip the check of the frame (`secretStorage`
 * boolean, limits bounds), keep a kind with a repeated field name, let an invalid pattern throw, accept an
 * `atMostOneOf` that names a secret field, drop the `hint` flag, change an icon, rename a pattern key.
 */

interface NodeFs {
  existsSync(path: string): boolean;
  readFileSync(path: string, encoding: 'utf8'): string;
}

async function loadFs(): Promise<NodeFs> {
  return (await import(/* @vite-ignore */ ['node', 'fs'].join(':'))) as NodeFs;
}

function cwd(): string {
  return (globalThis as unknown as { process: { cwd(): string } }).process.cwd();
}

/** A catalog with one kind changed by `edit` (the other kinds stay as recorded). */
function withKind(kind: string, edit: (k: ChannelKindWire) => void): ChannelCatalogWire {
  const wire = catalogWire();
  edit(wire.kinds.find((k) => k.kind === kind)!);
  return wire;
}

function withField(kind: string, field: string, edit: (f: ChannelFieldWire) => void): ChannelCatalogWire {
  return withKind(kind, (k) => edit(k.fields.find((f) => f.name === field)!));
}

const kindIds = (wire: unknown): string[] => (decodeChannelCatalog(wire)?.kinds ?? []).map((k) => k.kind);

describe('the recorded catalog answer', () => {
  it('is the answer of the production registry: fourteen kinds in the server\'s order, the limits, the cipher fact', () => {
    expect(TEST_CATALOG.kinds.map((k) => k.kind)).toEqual([
      'webhook', 'slack', 'teams', 'discord', 'mattermost', 'rocketchat', 'matrix',
      'ntfy', 'pushover', 'gotify', 'pushbullet', 'pagerduty', 'opsgenie', 'twilio',
    ]);
    expect(TEST_CATALOG.version).toBe(1);
    expect(TEST_CATALOG.secretStorageAvailable).toBe(true);
    expect(TEST_CATALOG.limits).toEqual({
      maxChannels: 50,
      nameMaxLength: 100,
      maxAttempts: { min: 1, max: 10, default: 5 },
      backoffSeconds: { min: 1, max: 3600, default: 30 },
      minSeverities: ['warning', 'critical'],
      defaultMinSeverity: 'warning',
    });
  });

  it('decodes every field the server sent, with its name, secret flag and required flag as sent', () => {
    for (const wireKind of GOLDEN_CATALOG_WIRE.kinds) {
      const kind = catalogKind(wireKind.kind)!;
      expect(kind.label).toBe(wireKind.label);
      expect(kind.docsUrl).toBe(wireKind.docsUrl);
      expect(kind.raisesIncident).toBe(wireKind.raisesIncident);
      expect(kind.fields.map((f) => [f.name, f.secret, f.required])).toEqual(
        wireKind.fields.map((f) => [f.name, f.secret, f.required]),
      );
    }
  });

  it('turns the rules into checks that agree with what the server says (a sample per rule family)', () => {
    const field = (kind: string, name: string): ChannelFieldSpec => catalogKind(kind)!.fields.find((f) => f.name === name)!;
    // hosts + path prefix + https
    expect(checkField(field('slack', 'url'), 'https://hooks.slack.com/services/T/B/x')).toBeNull();
    expect(checkField(field('slack', 'url'), 'https://hooks.slack-gov.com/services/T/B/x')).toBeNull();
    expect(checkField(field('slack', 'url'), 'https://hooks.slack.com/other')?.key).toBe('channels.rule.path');
    expect(checkField(field('slack', 'url'), 'https://example.com/services/x')?.key).toBe('channels.rule.host');
    expect(checkField(field('slack', 'url'), 'http://hooks.slack.com/services/x')?.key).toBe('channels.rule.https');
    // no query or fragment
    expect(checkField(field('gotify', 'server'), 'https://g.example/message?token=x')?.key).toBe('channels.rule.noQueryFragment');
    // length + visible ASCII
    expect(checkField(field('webhook', 'secret'), 'a'.repeat(15))?.key).toBe('channels.rule.tooShort');
    expect(checkField(field('webhook', 'secret'), 'a b '.repeat(5))?.key).toBe('channels.rule.visibleAscii');
    // S7c-5: a pattern is TEXT for the form (the page's own words for the kinds it knows), never a check: the page does not
    // refuse a value for it (the server does), so these three values pass the page's own rules
    expect(checkField(field('matrix', 'room_id'), 'room')).toBeNull();
    expect(field('matrix', 'room_id').pattern?.hintKey).toBe('channels.rule.matrixRoomId');
    expect(checkField(field('twilio', 'account_sid'), 'AC12')?.key).toBe('channels.rule.tooShort');
    expect(checkField(field('twilio', 'to'), '12345678')).toBeNull();
    expect(field('twilio', 'to').pattern?.hintKey).toBe('channels.rule.e164');
  });
});

describe('decodeChannelCatalog: a frame that is wrong is refused whole', () => {
  it('refuses what is not an object', () => {
    for (const raw of [null, undefined, 3, 'catalog', [], [GOLDEN_CATALOG_WIRE], true]) {
      expect(decodeChannelCatalog(raw), String(raw)).toBeNull();
    }
  });

  it('needs a catalogVersion that is a whole number of at least 1', () => {
    for (const version of [undefined, 0, -1, 1.5, '1', null, Number.NaN]) {
      const wire = catalogWire() as unknown as Record<string, unknown>;
      wire['catalogVersion'] = version;
      expect(decodeChannelCatalog(wire), String(version)).toBeNull();
    }
  });

  it('needs secretStorage.available to be a boolean (an unreadable fact is not "false": no false alarm)', () => {
    for (const storage of [undefined, null, {}, { available: 'yes' }, { available: 1 }, { available: null }, []]) {
      const wire = catalogWire() as unknown as Record<string, unknown>;
      wire['secretStorage'] = storage;
      expect(decodeChannelCatalog(wire), JSON.stringify(storage)).toBeNull();
    }
  });

  it('reads secretStorage.available = false as the cipher fact, and keeps the kinds', () => {
    const wire = catalogWire();
    wire.secretStorage.available = false;
    const catalog = decodeChannelCatalog(wire)!;
    expect(catalog.secretStorageAvailable).toBe(false);
    expect(catalog.kinds.length).toBe(14);
  });

  it('refuses unusable limits', () => {
    const edits: [string, (l: ChannelCatalogWire['limits']) => void][] = [
      ['no limits at all', () => undefined],
      ['maxChannelsPerCluster 0', (l) => { l.maxChannelsPerCluster = 0; }],
      ['maxChannelsPerCluster fractional', (l) => { l.maxChannelsPerCluster = 2.5; }],
      ['displayNameMaxLength 0', (l) => { l.displayNameMaxLength = 0; }],
      ['retry bounds: default below min', (l) => { l.retry.maxAttempts.default = 0; }],
      ['retry bounds: default above max', (l) => { l.retry.backoffSeconds.default = 3601; }],
      ['retry bounds: min above max', (l) => { l.retry.maxAttempts.min = 11; l.retry.maxAttempts.default = 11; }],
      ['retry bounds: a string', (l) => { (l.retry.maxAttempts as unknown as Record<string, unknown>)['max'] = '10'; }],
      ['retry bounds: min 0 (a zero retry bound would let the form send 0)', (l) => { l.retry.maxAttempts.min = 0; }],
      ['no retry block', (l) => { (l as unknown as Record<string, unknown>)['retry'] = null; }],
      ['no minSeverity values the page knows', (l) => { l.minSeverity.values = ['info']; }],
      ['default severity not among the values', (l) => { l.minSeverity.default = 'critical'; l.minSeverity.values = ['warning']; }],
      ['default severity unknown', (l) => { l.minSeverity.default = 'info'; }],
    ];
    for (const [name, edit] of edits) {
      const wire = catalogWire();
      if (name === 'no limits at all') (wire as unknown as Record<string, unknown>)['limits'] = undefined;
      else edit(wire.limits);
      expect(decodeChannelCatalog(wire), name).toBeNull();
    }
  });

  it('keeps the severities the page has a text for, in the server\'s order, and drops the others', () => {
    const wire = catalogWire();
    wire.limits.minSeverity.values = ['critical', 'info', 'warning'];
    expect(decodeChannelCatalog(wire)!.limits.minSeverities).toEqual(['warning', 'critical']);
    wire.limits.minSeverity.values = ['critical', 'info'];
    wire.limits.minSeverity.default = 'critical';
    expect(decodeChannelCatalog(wire)!.limits.minSeverities).toEqual(['critical']);
  });

  it('refuses an answer with no usable kind', () => {
    for (const kinds of [undefined, null, 'x', {}, [], [null], [{}], [{ kind: 'x' }]]) {
      const wire = catalogWire() as unknown as Record<string, unknown>;
      wire['kinds'] = kinds;
      expect(decodeChannelCatalog(wire), JSON.stringify(kinds)).toBeNull();
    }
  });

  it('does not change the document it reads', () => {
    const wire = catalogWire();
    const before = JSON.stringify(wire);
    const deepFreeze = (o: unknown): void => {
      if (typeof o === 'object' && o !== null) {
        Object.values(o).forEach(deepFreeze);
        Object.freeze(o);
      }
    };
    deepFreeze(wire);
    expect(decodeChannelCatalog(wire)).not.toBeNull();
    expect(JSON.stringify(wire)).toBe(before);
  });
});

describe('decodeChannelCatalog: a kind or a field the page cannot draw safely is left out, the rest stays', () => {
  it('drops a kind whose id is not a plain lower-case name (including the prototype keys)', () => {
    for (const id of ['', 'Slack', '__proto__', 'a b', 'slack!', 'x'.repeat(65), '1slack']) {
      const wire = catalogWire();
      wire.kinds[1].kind = id;
      const ids = kindIds(wire);
      expect(ids.length, id).toBe(13);
      expect(ids, id).not.toContain(id);
    }
  });

  it('reads a kind or a field that is NAMED like a property of Object (constructor, toString) as any other: generic presentation, no crash', () => {
    const wire = catalogWire();
    wire.kinds.push({
      kind: 'constructor',
      label: 'Odd',
      docsUrl: null,
      raisesIncident: false,
      fields: [
        // (a FIELD named `constructor` is refused since the S7c-2 QA: channel-kind-decode.qa.spec.ts, QA-1)
        { name: 'constr', secret: true, required: true, input: 'password', pattern: '^[a-z]+$' },
        { name: 'tostring', secret: false, required: false, input: 'text' },
      ],
    });
    wire.kinds.push({ kind: 'valueof', label: 'Odd 2', docsUrl: null, raisesIncident: false, fields: [{ name: 'hasownproperty', secret: false, required: false, input: 'text' }] });
    const catalog = decodeChannelCatalog(wire)!;
    const odd = findKind(catalog, 'constructor')!;
    expect(odd.icon).toBe(DEFAULT_KIND_ICON);
    expect(odd.help).toBe(false);
    expect(odd.fields[0].hint).toBeUndefined();
    expect(odd.fields[0].pattern).toEqual({ text: '^[a-z]+$', hintKey: null });
    expect(findKind(catalog, 'valueof')).not.toBeNull();
    expect(catalog.kinds.length).toBe(16);
  });

  it('drops a kind with no usable label (empty, too long, control characters, not a string)', () => {
    for (const label of ['', 'x'.repeat(65), 'Sl\u0000ack', 'Sl\nack', 42 as unknown as string]) {
      const wire = withKind('slack', (k) => { k.label = label; });
      expect(kindIds(wire), String(label)).not.toContain('slack');
      expect(kindIds(wire).length).toBe(13);
    }
  });

  it('keeps the first of two kinds with one id', () => {
    const wire = catalogWire();
    wire.kinds.push({ ...wire.kinds[1], label: 'Slack again' });
    const catalog = decodeChannelCatalog(wire)!;
    expect(catalog.kinds.length).toBe(14);
    expect(findKind(catalog, 'slack')!.label).toBe('Slack');
  });

  it('drops a kind with no fields, or with a field list that is not a list', () => {
    expect(kindIds(withKind('slack', (k) => { k.fields = []; }))).not.toContain('slack');
    expect(kindIds(withKind('slack', (k) => { (k as unknown as Record<string, unknown>)['fields'] = 'url'; }))).not.toContain('slack');
  });

  it('drops a kind that holds a field it cannot draw (a bad name, a repeated name, no secret flag)', () => {
    expect(kindIds(withField('discord', 'username', (f) => { f.name = 'User Name'; }))).not.toContain('discord');
    expect(kindIds(withField('discord', 'username', (f) => { f.name = 'url'; }))).not.toContain('discord');
    expect(kindIds(withField('discord', 'username', (f) => { (f as unknown as Record<string, unknown>)['secret'] = 'no'; }))).not.toContain('discord');
    expect(kindIds(withField('discord', 'username', (f) => { (f as unknown as Record<string, unknown>)['required'] = undefined; }))).not.toContain('discord');
    expect(kindIds(withField('discord', 'username', (f) => { f.maxLength = -1; }))).not.toContain('discord');
    expect(kindIds(withField('discord', 'username', (f) => { f.minLength = 1.5; }))).not.toContain('discord');
    // the other thirteen stay in each case
    expect(kindIds(withField('discord', 'username', (f) => { f.name = 'url'; })).length).toBe(13);
  });

  it('drops a kind with a host that is not a plain host name (a rule that would match nothing real)', () => {
    expect(kindIds(withField('slack', 'url', (f) => { f.hosts = ['hooks.slack.com/evil']; }))).not.toContain('slack');
    expect(kindIds(withField('slack', 'url', (f) => { f.hosts = ['HOOKS']; }))).not.toContain('slack');
    expect(kindIds(withField('slack', 'url', (f) => { f.hosts = [3 as unknown as string]; }))).not.toContain('slack');
  });

  it('drops a kind whose "at most one of" names a field that is not a plain field of the kind', () => {
    expect(kindIds(withKind('pushbullet', (k) => { k.atMostOneOf = ['device_iden', 'nope']; }))).not.toContain('pushbullet');
    // a SECRET field cannot be in the group: the group is a rule about the plain target fields
    expect(kindIds(withKind('pushbullet', (k) => { k.atMostOneOf = ['access_token', 'email']; }))).not.toContain('pushbullet');
    expect(catalogKind('pushbullet')!.atMostOneOf).toEqual(['device_iden', 'channel_tag', 'email']);
    expect(catalogKind('slack')!.atMostOneOf).toBeUndefined();
  });

  it('is not moved by a prototype key in the document', () => {
    const text = JSON.stringify(catalogWire()).replace('"name":"url"', '"__proto__":{"polluted":true},"name":"url"');
    const wire = JSON.parse(text) as unknown;
    const catalog = decodeChannelCatalog(wire);
    expect(catalog).not.toBeNull();
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
    expect(catalog!.kinds.length).toBe(14);
  });
});

describe('decodeChannelCatalog: the safe side', () => {
  it('draws EVERY secret field as a masked input, whatever input the answer names', () => {
    for (const input of ['text', 'textarea', 'url', 'select', 'password', 'checkbox', '', undefined]) {
      const wire = withField('slack', 'url', (f) => { (f as unknown as Record<string, unknown>)['input'] = input; });
      expect(findKind(decodeChannelCatalog(wire), 'slack')!.fields[0].input, String(input)).toBe('password');
    }
  });

  it('never masks a plain field (it is shown back by the API) and falls back to text for an input it does not know', () => {
    const wire = withField('discord', 'username', (f) => { f.input = 'password'; });
    expect(findKind(decodeChannelCatalog(wire), 'discord')!.fields[1].input).toBe('text');
    expect(findKind(decodeChannelCatalog(withField('discord', 'username', (f) => { f.input = 'color'; })), 'discord')!.fields[1].input).toBe('text');
    expect(catalogKind('matrix')!.fields[0].input).toBe('url');
    expect(catalogKind('webhook')!.fields[3].input).toBe('textarea');
  });

  it('takes no default value for a secret field (a secret never shows one)', () => {
    const wire = withField('slack', 'url', (f) => { f.defaultValue = 'https://hooks.slack.com/services/LEAK'; });
    const field = findKind(decodeChannelCatalog(wire), 'slack')!.fields[0];
    expect(field.secret).toBe(true);
    expect(field.defaultValue).toBeUndefined();
    expect(JSON.stringify(decodeChannelCatalog(wire))).not.toContain('LEAK');
  });

  it('keeps the default of a plain field, and drops a default or a placeholder with control characters', () => {
    expect(catalogKind('ntfy')!.fields[0].defaultValue).toBe('https://ntfy.sh');
    const wire = withField('ntfy', 'server', (f) => { f.defaultValue = 'https://ntfy.sh\u0000'; f.placeholder = 'a\nb'; });
    const field = findKind(decodeChannelCatalog(wire), 'ntfy')!.fields[0];
    expect(field.defaultValue).toBeUndefined();
    expect(field.placeholder).toBeUndefined();
  });

  it('links to documentation only through an https address (no javascript:, data:, http:, user name, or a long text)', () => {
    const bad = [
      'javascript:alert(1)', 'data:text/html,<b>x</b>', 'http://docs.slack.dev/x', 'ftp://x.example/y',
      'https://user:pw@docs.slack.dev/x', 'https://', '//docs.slack.dev/x', 'docs.slack.dev', 'https://a.example/' + 'x'.repeat(520),
      'https://a.example/\u0000', 12 as unknown as string,
    ];
    for (const url of bad) {
      const wire = withKind('slack', (k) => { k.docsUrl = url; });
      expect(findKind(decodeChannelCatalog(wire), 'slack')!.docsUrl, String(url).slice(0, 30)).toBeNull();
    }
    const ok = withKind('slack', (k) => { k.docsUrl = 'https://docs.slack.dev/x'; });
    expect(findKind(decodeChannelCatalog(ok), 'slack')!.docsUrl).toBe('https://docs.slack.dev/x');
  });

  it('keeps a pattern as TEXT whatever it is (S7c-5): an expression this browser could not build is no problem, the field and its other rules stay, and no value is refused for it', () => {
    const wire = withField('ntfy', 'topic', (f) => { f.pattern = '^(unclosed'; });
    const field = findKind(decodeChannelCatalog(wire), 'ntfy')!.fields[1];
    expect(field.pattern?.text).toBe('^(unclosed');
    expect(field.rules?.some((r) => (r.type as string) === 'pattern')).toBeFalsy();
    expect(field.secret).toBe(true);
    expect(checkField(field, 'any topic at all')).toBeNull();
    // an over-long pattern text is not kept (it would only be drawn), the field stays
    const long = withField('ntfy', 'topic', (f) => { f.pattern = '^' + 'a'.repeat(600) + '$'; });
    expect(findKind(decodeChannelCatalog(long), 'ntfy')!.fields[1].pattern).toBeUndefined();
  });

  it('says what a pattern expects in the page\'s own words for the kinds it knows, and shows the text itself for the others', () => {
    expect(catalogKind('ntfy')!.fields[1].pattern?.hintKey).toBe('channels.rule.ntfyTopic');
    const wire = withField('pagerduty', 'source', (f) => { f.pattern = '^[a-z]+$'; });
    const source = findKind(decodeChannelCatalog(wire), 'pagerduty')!.fields[1];
    expect(source.pattern).toEqual({ text: '^[a-z]+$', hintKey: null });
    // text only: UPPER does not match the pattern and the page does not care
    expect(checkField(source, 'UPPER')).toBeNull();
  });

  it('draws a select only when it has options', () => {
    expect(catalogKind('opsgenie')!.fields[1].input).toBe('select');
    expect(catalogKind('opsgenie')!.fields[1].options).toEqual(['us', 'eu']);
    const empty = withField('opsgenie', 'region', (f) => { f.options = []; });
    expect(findKind(decodeChannelCatalog(empty), 'opsgenie')!.fields[1].input).toBe('text');
    const missing = withField('opsgenie', 'region', (f) => { delete f.options; });
    expect(findKind(decodeChannelCatalog(missing), 'opsgenie')!.fields[1].input).toBe('text');
  });

  it('keeps a kind id and a field name the page has no presentation for (a newer server), with generic presentation', () => {
    const wire = catalogWire();
    wire.kinds.push({
      kind: 'signal',
      label: 'Signal',
      docsUrl: null,
      raisesIncident: false,
      fields: [{ name: 'api_url', secret: true, required: true, input: 'password', address: true, https: true }],
    });
    const kind = findKind(decodeChannelCatalog(wire), 'signal')!;
    expect(kind.icon).toBe(DEFAULT_KIND_ICON);
    expect(kind.help).toBe(false);
    expect(kindHelpKey(kind)).toBeNull();
    expect(fieldHintKey(kind, kind.fields[0])).toBeNull();
    expect(kind.fields[0].address).toBe(true);
    expect(checkField(kind.fields[0], 'http://x.example')?.key).toBe('channels.rule.https');
  });
});

describe('the presentation tables', () => {
  const kindsOfCatalog = TEST_CATALOG.kinds.map((k) => k.kind);
  const text = (path: string): unknown => path.split('.').reduce<unknown>((n, p) => (n as Record<string, unknown> | undefined)?.[p], en);

  it('give every kind of the recorded catalog an icon, and no icon to a kind it does not have', () => {
    expect(Object.keys(KIND_ICONS).sort()).toEqual([...kindsOfCatalog].sort());
    for (const kind of TEST_CATALOG.kinds) expect(kind.icon).toBe(KIND_ICONS[kind.kind]);
  });

  it('give an unknown kind, and the prototype keys, the generic icon', () => {
    for (const id of ['signal', '', '__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
      expect(kindIcon(id), id).toBe(DEFAULT_KIND_ICON);
    }
    expect(kindIcon('slack')).toBe('message');
  });

  it('list a help text for exactly the kinds that have one in en.json, all of them kinds of the catalog', () => {
    const helps = Object.keys((en as { channels: { kind: Record<string, unknown> } }).channels.kind);
    expect([...KINDS_WITH_HELP].sort()).toEqual(helps.sort());
    for (const id of KINDS_WITH_HELP) expect(kindsOfCatalog, id).toContain(id);
  });

  it('list a hint for exactly the (kind, field) pairs that have one in en.json, all of them fields of the catalog', () => {
    const hints = (en as { channels: { hint: Record<string, Record<string, string>> } }).channels.hint;
    const inEn = Object.entries(hints).flatMap(([kind, fields]) => Object.keys(fields).map((f) => `${kind}.${f}`));
    const inTable = Object.entries(HINTED_FIELDS).flatMap(([kind, fields]) => fields.map((f) => `${kind}.${f}`));
    expect(inTable.sort()).toEqual(inEn.sort());
    for (const pair of inTable) {
      const [kind, name] = pair.split('.');
      expect(catalogKind(kind)?.fields.some((f) => f.name === name), pair).toBe(true);
    }
  });

  it('name a text in en.json for every pattern key, and an entry for every pattern field of the catalog', () => {
    for (const [pair, key] of Object.entries(PATTERN_HINT_KEYS)) {
      expect(typeof text(key), key).toBe('string');
      const [kind, name] = pair.split('.');
      const field = catalogKind(kind)?.fields.find((f) => f.name === name);
      expect(field?.pattern, pair).toBeDefined();
    }
    // every pattern field of the catalog has the page's words, and the others none
    for (const kind of TEST_CATALOG.kinds) {
      for (const f of kind.fields) {
        if (f.pattern) {
          expect(f.pattern.hintKey, `${kind.kind}.${f.name}`).toBe(PATTERN_HINT_KEYS[`${kind.kind}.${f.name}`] ?? null);
        }
      }
    }
  });

  it('read every pattern of the recorded backend catalog as text, equal to the server\'s own string and never as an expression (replaces the grammar drift guard of S7c-3)', () => {
    let seen = 0;
    for (const wireKind of GOLDEN_CATALOG_WIRE.kinds) {
      for (const wireField of wireKind.fields) {
        if (wireField.pattern === undefined) continue;
        seen++;
        expect(catalogKind(wireKind.kind)!.fields.find((f) => f.name === wireField.name)!.pattern?.text, `${wireKind.kind}.${wireField.name}`).toBe(wireField.pattern);
      }
    }
    expect(seen, 'the golden catalog has 11 patterns').toBe(11);
  });
});

describe('the copy of the backend golden', () => {
  it('equals rust-backend/.../notification_channel_kinds.golden.json when the backend tree is present (the drift guard)', async () => {
    const fs = await loadFs();
    // `ng test` runs in frontend/: the backend tree is a sibling
    const path = `${cwd()}/../rust-backend/crates/vezha-backend/src/notification_channel_kinds.golden.json`;
    if (!fs.existsSync(path)) {
      // a checkout without the backend tree (the public export): nothing to compare; the recorded copy is what the specs use
      expect(GOLDEN_CATALOG_WIRE.catalogVersion).toBeGreaterThanOrEqual(1);
      return;
    }
    const backend = JSON.parse(fs.readFileSync(path, 'utf8')) as unknown;
    expect(GOLDEN_CATALOG_WIRE).toEqual(backend);
  });
});
