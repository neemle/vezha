import { ChannelKindSpec } from '../models/channel-kind-catalog';
import { ClusterChannel } from '../models/notification-channel.model';
import { REDACTED_SECRET, TEST_CATALOG, apiChannel as fixtureChannel, catalogKind } from '../../features/notification-channels/testing/channel-fixtures.testing';
import {
  ChannelFormValues,
  buildConfig,
  buildCreateDto,
  buildUpdateDto,
  destinationChanged,
  initialFormValues,
  keptSecrets,
  mustRetype,
  validateForm,
} from './channel-form';

/** The limits the form reads from the catalog (the recorded answer of the server). */
const LIMITS = TEST_CATALOG.limits;

/**
 * VEZHA-208 S7c: the pure rules of the channel form.
 *
 * The central property is checked against an INDEPENDENT port of the server's update rule
 * (`ChannelService::update` and `destination_changed`, rust-backend/crates/vezha-application/src/
 * channels.rs, S7b-2): for every kind and every edit of the sweep below, the form blocks the save
 * exactly when the server would refuse it with "the destination changed, enter again". A form that
 * let such a save through would earn a 400; a form that blocked a save the server accepts would
 * stop a user for nothing.
 */

// ---------------------------------------------------------------------------------------------
// valid sample values, one per field (every value satisfies the catalog's own rules)
// ---------------------------------------------------------------------------------------------

const SAMPLE: Record<string, string> = {
  secret: 's'.repeat(16),
  bearer_token: 'b'.repeat(8),
  body_template: '{"text":"x"}',
  username: 'bot',
  channel: '#ops',
  alias: 'vezha',
  homeserver: 'https://matrix.example.org',
  room_id: '!abc:example.org',
  access_token: 'tok-12345678',
  topic: 'alerts',
  token: 'tok-12345678',
  user_key: 'U'.repeat(20),
  device: 'phone',
  sound: 'pushover',
  device_iden: 'abc',
  channel_tag: 'tag',
  email: 'a@example.org',
  routing_key: 'r'.repeat(32),
  source: 'vezha',
  api_key: 'k'.repeat(8),
  region: 'eu',
  account_sid: 'AC' + '0'.repeat(32),
  auth_token: 't'.repeat(8),
  api_key_sid: 'SK' + '0'.repeat(32),
  from: '+15550100',
  to: '+15550101',
};

function sample(kind: ChannelKindSpec, name: string): string {
  if (name === 'url') {
    if (kind.kind === 'slack') return 'https://hooks.slack.com/services/T0/B0/abc';
    if (kind.kind === 'discord') return 'https://discord.com/api/webhooks/1/abc';
    return 'https://hooks.example.org/in';
  }
  if (name === 'server') return 'https://server.example.org';
  if (name === 'app_token') return kind.kind === 'pushover' ? 'A'.repeat(20) : 'g'.repeat(8);
  return SAMPLE[name];
}

/** Another valid address for the same field. */
function otherAddress(kind: ChannelKindSpec, name: string): string {
  if (kind.kind === 'slack') return 'https://hooks.slack.com/services/T9/B9/zzz';
  if (kind.kind === 'discord') return 'https://discord.com/api/webhooks/9/zzz';
  return `https://other.example.org/${name}`;
}

/** The stored copy of a channel of `kind` with every field set (pushbullet: one target). */
function storedConfig(kind: ChannelKindSpec): Record<string, string> {
  const config: Record<string, string> = {};
  for (const f of kind.fields) {
    if (kind.atMostOneOf && f.name !== kind.atMostOneOf[0] && kind.atMostOneOf.includes(f.name)) continue;
    config[f.name] = sample(kind, f.name);
  }
  return config;
}

/** What the API shows: the secrets that are set are the placeholder. */
function apiChannel(kind: ChannelKindSpec, stored: Record<string, string>): ClusterChannel {
  const config: Record<string, string> = {};
  for (const f of kind.fields) {
    if (!(f.name in stored)) continue;
    config[f.name] = f.secret ? REDACTED_SECRET : stored[f.name];
  }
  return {
    id: 'c1',
    clusterId: 'k1',
    kind: kind.kind,
    displayName: 'ops',
    config,
    enabled: true,
    minSeverity: 'warning',
    retry: { maxAttempts: 5, backoffSeconds: 30 },
    createdBy: 'u1',
    updatedBy: null,
    createdAt: '2030-01-01T00:00:00Z',
    updatedAt: null,
    version: 4,
  };
}

// ---------------------------------------------------------------------------------------------
// the server's update rule, ported from the Rust source (independent of channel-form.ts)
// ---------------------------------------------------------------------------------------------

type ServerAnswer = { ok: true; config: Record<string, string> } | { ok: false; why: string };

function serverUpdate(
  stored: Record<string, string>,
  body: Record<string, string>,
  secrets: readonly string[],
): ServerAnswer {
  const config: Record<string, string> = {};
  const kept: string[] = [];
  for (const [name, value] of Object.entries(body)) {
    if (secrets.includes(name)) {
      if (value === REDACTED_SECRET) {
        if (name in stored) {
          config[name] = stored[name];
          kept.push(name);
        }
      } else if (value !== '') {
        config[name] = value;
      }
    } else {
      config[name] = value;
    }
  }
  for (const name of secrets) {
    if (!(name in body) && name in stored) {
      config[name] = stored[name];
      kept.push(name);
    }
  }
  const isAddress = (v: string | undefined): boolean => v !== undefined && v.includes('://');
  const changed = [...new Set([...Object.keys(stored), ...Object.keys(config)])].some(
    (name) => stored[name] !== config[name] && (isAddress(stored[name]) || isAddress(config[name])),
  );
  if (kept.length > 0 && changed) return { ok: false, why: 'the destination changed' };
  return { ok: true, config };
}

// ---------------------------------------------------------------------------------------------

function formFor(kind: ChannelKindSpec, existing: ClusterChannel | null): ChannelFormValues {
  return initialFormValues(kind, existing, LIMITS);
}

describe('initialFormValues', () => {
  const slack = catalogKind('slack')!;
  const ntfy = catalogKind('ntfy')!;

  it('starts a new channel with the server defaults and no secret', () => {
    const form = formFor(ntfy, null);
    expect(form.enabled).toBe(true);
    expect(form.minSeverity).toBe('warning');
    expect(form.maxAttempts).toBe(5);
    expect(form.backoffSeconds).toBe(30);
    expect(form.displayName).toBe('');
    for (const f of ntfy.fields) {
      expect(form.values[f.name]).toBe('');
      if (f.secret) expect(form.secretModes[f.name]).toBe('unset');
    }
  });

  it('does not fill a default into a field (an absent field is what keeps the server\'s default)', () => {
    const form = formFor(ntfy, null);
    expect(form.values['server']).toBe('');
    expect(catalogKind('opsgenie') && formFor(catalogKind('opsgenie')!, null).values['region']).toBe('');
  });

  it('shows the stored plain fields, and marks a secret that is set as "kept" with NO text', () => {
    const stored = storedConfig(ntfy);
    const form = formFor(ntfy, apiChannel(ntfy, stored));
    expect(form.values['server']).toBe(stored['server']);
    expect(form.secretModes['topic']).toBe('kept');
    expect(form.secretModes['token']).toBe('kept');
    expect(form.values['topic']).toBe('');
    expect(form.values['token']).toBe('');
    expect(form.displayName).toBe('ops');
  });

  it('marks an optional secret that is absent in the answer as "unset"', () => {
    const channel = apiChannel(ntfy, { topic: 'x', server: 'https://s.example.org' });
    const form = formFor(ntfy, channel);
    expect(form.secretModes['topic']).toBe('kept');
    expect(form.secretModes['token']).toBe('unset');
  });

  it('never copies what the server sent for a secret field, even if it is a real value (a misbehaving answer)', () => {
    const channel = apiChannel(slack, storedConfig(slack));
    channel.config['url'] = 'https://hooks.slack.com/services/LEAKED/LEAKED/LEAKED';
    const form = formFor(slack, channel);
    expect(JSON.stringify(form)).not.toContain('LEAKED');
    expect(form.secretModes['url']).toBe('kept');
  });
});

describe('buildConfig', () => {
  const webhook = catalogKind('webhook')!;

  it('create: sends the plain fields with a value and the secrets that were typed, nothing else', () => {
    const form = formFor(webhook, null);
    form.values['url'] = '  https://hooks.example.org/in  ';
    form.values['secret'] = 'x'.repeat(16);
    expect(buildConfig(webhook, form, true)).toEqual({
      url: 'https://hooks.example.org/in',
      secret: 'x'.repeat(16),
    });
  });

  it('create: a plain field left empty is left out, never sent as ""', () => {
    const form = formFor(webhook, null);
    form.values['url'] = 'https://hooks.example.org/in';
    form.values['body_template'] = '   ';
    const config = buildConfig(webhook, form, true);
    expect('body_template' in config).toBe(false);
    expect('secret' in config).toBe(false);
  });

  it('update: a kept secret is left out (the server keeps it), the placeholder is never sent', () => {
    const form = formFor(webhook, apiChannel(webhook, storedConfig(webhook)));
    const config = buildConfig(webhook, form, false);
    expect(Object.keys(config).sort()).toEqual(['body_template']);
    expect(JSON.stringify(config)).not.toContain(REDACTED_SECRET);
  });

  it('update: a replaced secret sends its new value, a cleared one sends ""', () => {
    const channel = apiChannel(webhook, storedConfig(webhook));
    const form = formFor(webhook, channel);
    form.secretModes['secret'] = 'replace';
    form.values['secret'] = 'n'.repeat(16);
    form.secretModes['bearer_token'] = 'cleared';
    const config = buildConfig(webhook, form, false);
    expect(config['secret']).toBe('n'.repeat(16));
    expect(config['bearer_token']).toBe('');
    expect('url' in config).toBe(false);
  });

  it('update: a plain field cleared in the form is left out (that removes it on the server)', () => {
    const channel = apiChannel(webhook, storedConfig(webhook));
    const form = formFor(webhook, channel);
    form.values['body_template'] = '';
    expect('body_template' in buildConfig(webhook, form, false)).toBe(false);
  });
});

describe('buildCreateDto and buildUpdateDto', () => {
  const slack = catalogKind('slack')!;

  it('create: kind, config, enabled, minSeverity, retry; the name only when it is not blank', () => {
    const form = formFor(slack, null);
    form.values['url'] = sample(slack, 'url');
    form.minSeverity = 'critical';
    form.enabled = false;
    form.maxAttempts = 3;
    form.backoffSeconds = 90;
    expect(buildCreateDto(slack, form, LIMITS)).toEqual({
      kind: 'slack',
      config: { url: sample(slack, 'url') },
      enabled: false,
      minSeverity: 'critical',
      retry: { maxAttempts: 3, backoffSeconds: 90 },
    });
    form.displayName = '  ops  ';
    expect(buildCreateDto(slack, form, LIMITS).displayName).toBe('ops');
  });

  it('update: expectedVersion is the version that was read; a blank name clears it (null)', () => {
    const channel = apiChannel(slack, storedConfig(slack));
    const form = formFor(slack, channel);
    form.displayName = '   ';
    const dto = buildUpdateDto(slack, channel, form, LIMITS);
    expect(dto.expectedVersion).toBe(4);
    expect(dto.displayName).toBeNull();
    expect(dto.config).toEqual({});
    form.displayName = 'new';
    expect(buildUpdateDto(slack, channel, form, LIMITS).displayName).toBe('new');
  });
});

describe('validateForm', () => {
  const webhook = catalogKind('webhook')!;
  const pushbullet = catalogKind('pushbullet')!;

  it('requires the required fields on create, and only those', () => {
    const issues = validateForm(webhook, null, formFor(webhook, null), LIMITS);
    expect(Object.keys(issues.fields)).toEqual(['url']);
    expect(issues.blocking).toBe(true);
  });

  it('accepts a complete form', () => {
    const form = formFor(webhook, null);
    form.values['url'] = sample(webhook, 'url');
    expect(validateForm(webhook, null, form, LIMITS).blocking).toBe(false);
  });

  it('a kept secret needs nothing; a replaced one is checked; replacing with nothing is refused', () => {
    const channel = apiChannel(webhook, storedConfig(webhook));
    const form = formFor(webhook, channel);
    expect(validateForm(webhook, channel, form, LIMITS).blocking).toBe(false);
    form.secretModes['secret'] = 'replace';
    form.values['secret'] = 'short';
    expect(validateForm(webhook, channel, form, LIMITS).fields['secret']?.key).toBe('channels.rule.tooShort');
    form.values['secret'] = '';
    expect(validateForm(webhook, channel, form, LIMITS).fields['secret']?.key).toBe('channels.error.enterOrCancel');
  });

  it('a required secret cannot be cleared', () => {
    const slack = catalogKind('slack')!;
    const channel = apiChannel(slack, storedConfig(slack));
    const form = formFor(slack, channel);
    form.secretModes['url'] = 'cleared';
    expect(validateForm(slack, channel, form, LIMITS).fields['url']?.key).toBe('channels.error.required');
  });

  it('checks the display name length (100) and control characters', () => {
    const form = formFor(webhook, null);
    form.values['url'] = sample(webhook, 'url');
    form.displayName = 'n'.repeat(101);
    expect(validateForm(webhook, null, form, LIMITS).displayName?.key).toBe('channels.rule.tooLong');
    form.displayName = 'n'.repeat(100);
    expect(validateForm(webhook, null, form, LIMITS).displayName).toBeNull();
    form.displayName = 'a\nb';
    expect(validateForm(webhook, null, form, LIMITS).displayName?.key).toBe('channels.error.controlChars');
  });

  it('checks the retry bounds 1..10 and 1..3600 and refuses an empty or fractional box', () => {
    const form = formFor(webhook, null);
    form.values['url'] = sample(webhook, 'url');
    for (const [attempts, ok] of [[0, false], [1, true], [10, true], [11, false], [2.5, false], [null, false]] as const) {
      form.maxAttempts = attempts;
      expect(validateForm(webhook, null, form, LIMITS).maxAttempts === null, `attempts ${attempts}`).toBe(ok);
    }
    form.maxAttempts = 5;
    for (const [seconds, ok] of [[0, false], [1, true], [3600, true], [3601, false], [null, false]] as const) {
      form.backoffSeconds = seconds;
      expect(validateForm(webhook, null, form, LIMITS).backoffSeconds === null, `backoff ${seconds}`).toBe(ok);
    }
  });

  it('pushbullet: at most one target', () => {
    const form = formFor(pushbullet, null);
    form.values['access_token'] = 'tok-12345678';
    form.values['device_iden'] = 'abc';
    expect(validateForm(pushbullet, null, form, LIMITS).atMostOne).toBeNull();
    form.values['email'] = 'a@example.org';
    expect(validateForm(pushbullet, null, form, LIMITS).atMostOne).not.toBeNull();
    expect(validateForm(pushbullet, null, form, LIMITS).blocking).toBe(true);
    form.values['email'] = '   ';
    expect(validateForm(pushbullet, null, form, LIMITS).atMostOne).toBeNull();
  });
});

describe('the destination rule (the form against the server\'s update rule)', () => {
  /** An edit of a form that is otherwise unchanged. */
  type Edit = { label: string; apply: (kind: ChannelKindSpec, form: ChannelFormValues) => void };

  const edits: Edit[] = [
    { label: 'nothing changed', apply: () => undefined },
    { label: 'the name changed', apply: (_k, f) => void (f.displayName = 'renamed') },
    { label: 'the severity and retry changed', apply: (_k, f) => void ((f.minSeverity = 'critical'), (f.maxAttempts = 2)) },
    {
      label: 'every address changed, every secret kept',
      apply: (k, f) => {
        for (const field of k.fields.filter((x) => x.address)) {
          if (field.secret) {
            f.secretModes[field.name] = 'replace';
            f.values[field.name] = otherAddress(k, field.name);
          } else {
            f.values[field.name] = otherAddress(k, field.name);
          }
        }
      },
    },
    {
      label: 'every address changed and every secret typed again',
      apply: (k, f) => {
        for (const field of k.fields) {
          if (field.address && !field.secret) f.values[field.name] = otherAddress(k, field.name);
          if (field.secret) {
            f.secretModes[field.name] = 'replace';
            f.values[field.name] = field.address ? otherAddress(k, field.name) : sample(k, field.name);
          }
        }
      },
    },
    {
      label: 'every plain address cleared',
      apply: (k, f) => {
        for (const field of k.fields.filter((x) => x.address && !x.secret)) f.values[field.name] = '';
      },
    },
    {
      label: 'every secret replaced, no address changed',
      apply: (k, f) => {
        for (const field of k.fields.filter((x) => x.secret && !x.address)) {
          f.secretModes[field.name] = 'replace';
          f.values[field.name] = sample(k, field.name);
        }
      },
    },
    {
      label: 'every optional secret removed',
      apply: (k, f) => {
        for (const field of k.fields.filter((x) => x.secret && !x.required)) f.secretModes[field.name] = 'cleared';
      },
    },
    {
      label: 'a plain non-address field changed',
      apply: (k, f) => {
        const field = k.fields.find((x) => !x.secret && !x.address && !(k.atMostOneOf ?? []).includes(x.name));
        if (field) f.values[field.name] = field.name === 'region' ? 'us' : sample(k, field.name) + '2';
      },
    },
  ];

  for (const kind of TEST_CATALOG.kinds) {
    describe(kind.kind, () => {
      for (const edit of edits) {
        it(`${edit.label}: the form blocks exactly when the server refuses`, () => {
          const stored = storedConfig(kind);
          const channel = apiChannel(kind, stored);
          const form = formFor(kind, channel);
          edit.apply(kind, form);
          // keep the sample valid for the client's own rules: a plain "2" suffix may break a pattern
          const issues = validateForm(kind, channel, form, LIMITS);
          const ownRuleIssues = Object.keys(issues.fields).filter(
            (n) => issues.fields[n].key !== 'channels.error.retype',
          );
          if (ownRuleIssues.length > 0) return; // an edit that is invalid for another reason proves nothing here
          const body = buildConfig(kind, form, false);
          const server = serverUpdate(stored, body, kind.fields.filter((f) => f.secret).map((f) => f.name));
          const blockedByRetype = issues.retype.length > 0;
          expect(blockedByRetype, `${kind.kind} / ${edit.label}`).toBe(!server.ok);
          if (blockedByRetype) {
            // the secrets the form names are the secrets the server would have kept
            expect(issues.retype.map((f) => f.name).sort()).toEqual(keptSecrets(kind, form).map((f) => f.name).sort());
          }
        });
      }

      it('typing the kept secrets again clears the block, and the server then accepts', () => {
        const stored = storedConfig(kind);
        const channel = apiChannel(kind, stored);
        const form = formFor(kind, channel);
        for (const field of kind.fields.filter((x) => x.address)) {
          form.values[field.name] = otherAddress(kind, field.name);
          if (field.secret) form.secretModes[field.name] = 'replace';
        }
        if (!kind.fields.some((x) => x.address)) return;
        for (const field of kind.fields.filter((x) => x.secret && form.secretModes[x.name] === 'kept')) {
          form.secretModes[field.name] = 'replace';
          form.values[field.name] = sample(kind, field.name);
        }
        const issues = validateForm(kind, channel, form, LIMITS);
        expect(issues.retype).toEqual([]);
        const server = serverUpdate(stored, buildConfig(kind, form, false), kind.fields.filter((f) => f.secret).map((f) => f.name));
        expect(server.ok).toBe(true);
        expect(issues.blocking).toBe(false);
      });
    });
  }

  it('mirrors the server\'s sharp edge: a default written out explicitly IS a destination change (ntfy)', () => {
    const ntfy = catalogKind('ntfy')!;
    const stored = { topic: 'alerts', token: 'tok-12345678' }; // the server stored no `server` (default)
    const channel = apiChannel(ntfy, stored);
    const form = formFor(ntfy, channel);
    form.values['server'] = 'https://ntfy.sh';
    expect(destinationChanged(ntfy, channel, form)).toBe(true);
    expect(serverUpdate(stored, buildConfig(ntfy, form, false), ['topic', 'token']).ok).toBe(false);
    expect(mustRetype(ntfy, channel, form).map((f) => f.name).sort()).toEqual(['token', 'topic']);
    // left empty it is not: the form never writes the default out by itself
    form.values['server'] = '';
    expect(destinationChanged(ntfy, channel, form)).toBe(false);
  });

  it('creating a channel is never a destination change', () => {
    for (const kind of TEST_CATALOG.kinds) {
      const form = formFor(kind, null);
      for (const f of kind.fields) form.values[f.name] = sample(kind, f.name);
      expect(destinationChanged(kind, null, form)).toBe(false);
      expect(mustRetype(kind, null, form)).toEqual([]);
    }
  });

  it('the server port refuses what the rule says (the port itself is checked, not trusted)', () => {
    const matrix = catalogKind('matrix')!;
    const stored = storedConfig(matrix);
    // changing the homeserver while access_token is kept
    expect(serverUpdate(stored, { homeserver: 'https://x.example.org', room_id: stored['room_id'] }, ['access_token']).ok).toBe(false);
    // the same with the token retyped
    expect(
      serverUpdate(stored, { homeserver: 'https://x.example.org', room_id: stored['room_id'], access_token: 'new-token-1' }, ['access_token']).ok,
    ).toBe(true);
    // the room changing is not an address
    expect(serverUpdate(stored, { homeserver: stored['homeserver'], room_id: '!new:example.org' }, ['access_token']).ok).toBe(true);
  });
});

describe('the limits come from the catalog (S7c-2), not from the page', () => {
  const other = { ...LIMITS, nameMaxLength: 5, maxAttempts: { min: 2, max: 4, default: 3 }, backoffSeconds: { min: 10, max: 20, default: 15 }, defaultMinSeverity: 'critical' as const };
  const slack = catalogKind('slack')!;

  it('starts a new channel with the severity and the retry defaults the server says', () => {
    const form = initialFormValues(slack, null, other);
    expect(form.minSeverity).toBe('critical');
    expect(form.maxAttempts).toBe(3);
    expect(form.backoffSeconds).toBe(15);
  });

  it('keeps the values of an existing channel over the defaults', () => {
    const form = initialFormValues(slack, fixtureChannel('slack', { minSeverity: 'warning', retry: { maxAttempts: 4, backoffSeconds: 20 } }), other);
    expect(form.minSeverity).toBe('warning');
    expect([form.maxAttempts, form.backoffSeconds]).toEqual([4, 20]);
  });

  it('checks the name length and the retry bounds against them', () => {
    const form = initialFormValues(slack, null, other);
    form.values['url'] = 'https://hooks.slack.com/services/T/B/x';
    expect(validateForm(slack, null, form, other).blocking).toBe(false);
    form.displayName = 'abcdef';
    expect(validateForm(slack, null, form, other).displayName).toEqual({ key: 'channels.rule.tooLong', params: { max: 5 } });
    expect(validateForm(slack, null, form, LIMITS).displayName).toBeNull(); // the recorded catalog allows 100
    form.displayName = '';
    form.maxAttempts = 5;
    expect(validateForm(slack, null, form, other).maxAttempts).toEqual({ key: 'channels.rule.range', params: { min: 2, max: 4 } });
    form.maxAttempts = 1;
    expect(validateForm(slack, null, form, other).maxAttempts).not.toBeNull();
    form.maxAttempts = 4;
    form.backoffSeconds = 9;
    expect(validateForm(slack, null, form, other).backoffSeconds).toEqual({ key: 'channels.rule.range', params: { min: 10, max: 20 } });
    form.backoffSeconds = 20;
    expect(validateForm(slack, null, form, other).blocking).toBe(false);
  });

  it('fills an empty retry field of a request with the server default, not a number of the page', () => {
    const form = initialFormValues(slack, null, other);
    form.values['url'] = 'https://hooks.slack.com/services/T/B/x';
    form.maxAttempts = null;
    form.backoffSeconds = null;
    expect(buildCreateDto(slack, form, other).retry).toEqual({ maxAttempts: 3, backoffSeconds: 15 });
    expect(buildUpdateDto(slack, fixtureChannel('slack'), form, other).retry).toEqual({ maxAttempts: 3, backoffSeconds: 15 });
  });
});
