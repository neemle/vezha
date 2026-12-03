import {
  ChannelCatalog,
  ChannelKindSpec,
  decodeChannelCatalog,
  findKind,
} from '../../../core/models/channel-kind-catalog';
import {
  ChannelCatalogWire,
  ChannelDelivery,
  ChannelLastDelivery,
  ClusterChannel,
} from '../../../core/models/notification-channel.model';
import golden from './channel-kinds.golden.json';

/**
 * VEZHA-208 S7c / S7c-2: shared builders of the channel specs. No vitest global here (the application
 * type-check includes every non-spec file). One module on purpose: the specs of a worker share the
 * module registry (isolate: false), and these are plain functions with no state of their own.
 *
 * `GOLDEN_CATALOG_WIRE` is the RECORDED answer of the server's catalog route: a byte copy of
 * `rust-backend/crates/vezha-backend/src/notification_channel_kinds.golden.json` (the golden file the backend's
 * own tests pin the production registry to; `channel-kind-catalog.spec.ts` compares the copy with it when the
 * backend tree is present). Every spec reads kinds and limits from it, as the page reads them from the server.
 *
 * `CANARY` is a recognisable secret value: a spec that types it (or builds a server answer that
 * echoes it) can search every place it must never reach.
 */
export const CANARY = 'CANARY-7f3a91c4-do-not-show';

/** What the API shows in place of a secret field that is set (the catalog's `limits.secretPlaceholder`). */
export const REDACTED_SECRET = '********';

/** The recorded catalog answer, as the wire carries it. */
export const GOLDEN_CATALOG_WIRE: ChannelCatalogWire = golden as unknown as ChannelCatalogWire;

/** A fresh deep copy of the recorded answer (a spec may change it without touching the next one). */
export function catalogWire(): ChannelCatalogWire {
  return JSON.parse(JSON.stringify(GOLDEN_CATALOG_WIRE)) as ChannelCatalogWire;
}

/** The recorded answer, decoded the way the page decodes it. */
export const TEST_CATALOG: ChannelCatalog = decodeChannelCatalog(catalogWire())!;

/** The decoded kind with this id (null when the catalog has none). */
export function catalogKind(id: string): ChannelKindSpec | null {
  return findKind(TEST_CATALOG, id);
}

/** A valid value for each field name (every value satisfies the catalog's own rules). */
const VALID: Record<string, string> = {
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

export function validValue(kind: ChannelKindSpec | string, name: string): string {
  const id = typeof kind === 'string' ? kind : kind.kind;
  if (name === 'url') {
    if (id === 'slack') return 'https://hooks.slack.com/services/T0/B0/abc';
    if (id === 'discord') return 'https://discord.com/api/webhooks/1/abc';
    return 'https://hooks.example.org/in';
  }
  if (name === 'server') return 'https://server.example.org';
  if (name === 'app_token') return id === 'pushover' ? 'A'.repeat(20) : 'g'.repeat(8);
  return VALID[name];
}

/** The minimum a user must type to create a channel of `kind`: every required field. */
export function requiredValues(kind: ChannelKindSpec): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of kind.fields) if (f.required) out[f.name] = validValue(kind, f.name);
  return out;
}

/** What the API answers for a channel: every secret that is set is the placeholder. */
export function apiChannel(kindId: string, over: Partial<ClusterChannel> = {}): ClusterChannel {
  const kind = catalogKind(kindId);
  const config: Record<string, string> = {};
  for (const f of kind?.fields ?? []) {
    if (kind!.atMostOneOf && kind!.atMostOneOf.includes(f.name) && f.name !== kind!.atMostOneOf[0]) continue;
    config[f.name] = f.secret ? REDACTED_SECRET : validValue(kind!, f.name);
  }
  return {
    id: `chan-${kindId}`,
    clusterId: 'cluster-1',
    kind: kindId,
    displayName: `${kindId} channel`,
    config,
    enabled: true,
    minSeverity: 'warning',
    retry: { maxAttempts: 5, backoffSeconds: 30 },
    createdBy: 'user-1',
    updatedBy: null,
    createdAt: '2030-01-01T10:00:00Z',
    updatedAt: null,
    version: 3,
    ...over,
  };
}

/** The `lastDelivery` summary of a channel as the list route shows it (no error text, no actor). */
export function lastDelivery(over: Partial<ChannelLastDelivery> = {}): ChannelLastDelivery {
  return {
    at: '2030-01-02T10:00:00Z',
    outcome: 'delivered',
    severity: 'critical',
    origin: 'alert',
    latencyMs: 87,
    httpClass: null,
    ...over,
  };
}

export function delivery(over: Partial<ChannelDelivery> = {}): ChannelDelivery {
  return {
    id: 100,
    channelId: 'chan-slack',
    messageId: 'm-1',
    dedupeKey: 'k-1',
    severity: 'critical',
    origin: 'alert',
    actorId: null,
    attempt: 1,
    outcome: 'delivered',
    retryable: false,
    retryAfterSeconds: null,
    httpStatusClass: 2,
    latencyMs: 87,
    errorText: null,
    createdAt: '2030-01-02T10:00:00Z',
    ...over,
  };
}

export const ALL_KIND_IDS: readonly string[] = TEST_CATALOG.kinds.map((k) => k.kind);
