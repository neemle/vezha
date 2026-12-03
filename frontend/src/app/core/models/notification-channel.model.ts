/**
 * VEZHA-208 S7c / S7c-2: the wire types of the cluster notification channel routes
 * (`/api/clusters/{cluster}/notification-channels`, slices S7b-2 and S7d-1; the route contracts are
 * section 5 of `rust-backend/TESTING.md` `## VEZHA-208 S7b-2` and section 2 of `## VEZHA-208 S7d-1`).
 * JSON, camelCase. Not to be confused with the legacy per-user channels of `notification.model.ts`
 * (email / Telegram, unchanged).
 *
 * Since S7c-2 the page carries NO copy of the server's numbers (kinds, fields, limits): they arrive
 * in the catalog answer (`ChannelCatalogWire`) and are read through `decodeChannelCatalog`
 * (`channel-kind-catalog.ts`).
 */

export type ChannelMinSeverity = 'warning' | 'critical';

/** The minimum severities the page has a text for; a value of a newer server outside this list is dropped. */
export const KNOWN_MIN_SEVERITIES: readonly ChannelMinSeverity[] = ['warning', 'critical'];

export interface ChannelRetry {
  maxAttempts: number;
  backoffSeconds: number;
}

export type DeliveryOrigin = 'alert' | 'test';

/**
 * The newest attempt through a channel, as the channel LIST shows it (S7d-1): no error text, no actor, no
 * dedupe key. `httpClass` is the first digit of the HTTP status of a failure, else null.
 */
export interface ChannelLastDelivery {
  at: string;
  outcome: string;
  severity: string;
  origin: DeliveryOrigin;
  latencyMs: number;
  httpClass: number | null;
}

/**
 * A channel. In `config` every SECRET field that is set shows the server's placeholder and one that
 * is not set is ABSENT; a secret value never comes back from the server.
 *
 * `lastDelivery` is a field of the LIST answer only: `null` when nothing was ever sent through the
 * channel. A single read, a create and an update do not carry it (it is then `undefined`).
 */
export interface ClusterChannel {
  id: string;
  clusterId: string | null;
  kind: string;
  displayName: string | null;
  config: Record<string, string>;
  enabled: boolean;
  minSeverity: ChannelMinSeverity;
  retry: ChannelRetry;
  /** Null when the creator's account is gone (then only an Admin or above may change the channel). */
  createdBy: string | null;
  updatedBy: string | null;
  createdAt: string;
  updatedAt: string | null;
  version: number;
  lastDelivery?: ChannelLastDelivery | null;
}

/** POST body: `kind` and `config` are required; a field left out takes the server default. */
export interface CreateClusterChannelDto {
  kind: string;
  config: Record<string, string>;
  displayName?: string;
  enabled?: boolean;
  minSeverity?: ChannelMinSeverity;
  retry?: ChannelRetry;
}

/**
 * PUT body: `config` and `expectedVersion` are required. A field left out keeps its stored value
 * (`displayName: null` clears the name). In `config`: a PLAIN field left out is removed; a SECRET
 * left out keeps its stored value, `""` clears it, anything else replaces it. An update that
 * changes an address field while it keeps a stored secret is refused.
 */
export interface UpdateClusterChannelDto {
  expectedVersion: number;
  config: Record<string, string>;
  displayName?: string | null;
  enabled?: boolean;
  minSeverity?: ChannelMinSeverity;
  retry?: ChannelRetry;
}

/** The answer of `POST .../{channel}/test`: a destination's refusal is DATA here, not an error. */
export interface ChannelTestResult {
  delivered: boolean;
  /** `delivered` or a failure word (see `DELIVERY_OUTCOMES`). */
  outcome: string;
  errorText?: string | null;
  httpStatusClass?: number | null;
  latencyMs: number;
  remoteId?: string | null;
  /** Whether the attempt was written to the delivery log. */
  logged: boolean;
}

/** One row of the delivery log (`GET .../notification-deliveries`), newest first. */
export interface ChannelDelivery {
  id: number;
  channelId: string;
  messageId: string;
  dedupeKey: string;
  severity: string;
  origin: DeliveryOrigin;
  actorId?: string | null;
  attempt: number;
  outcome: string;
  retryable: boolean;
  retryAfterSeconds?: number | null;
  httpStatusClass?: number | null;
  latencyMs: number;
  errorText?: string | null;
  createdAt: string;
}

/**
 * The query of the cluster-wide delivery history (S7d-1): `limit` 1..200 (server default 50), `channel` a channel of
 * THIS cluster, `before` = the id of the last row of the page before (Older), `after` = the id of the first row of
 * the page after (Newer; 0 is the oldest page). `before` and `after` are never sent together.
 */
export interface ClusterDeliveryQuery {
  channel?: string;
  before?: number;
  after?: number;
  limit?: number;
}

export const DELIVERIES_DEFAULT_LIMIT = 50;
export const DELIVERIES_MAX_LIMIT = 200;

/**
 * The outcome words of a delivery (the server's `OUTCOME_*` constants and the failure classes of
 * `ChannelErrorKind::as_str`). `retryable` mirrors `ChannelErrorKind::row`: a test send carries
 * no `retryable` field, so the page derives it from the word.
 */
export const DELIVERY_OUTCOMES: Readonly<Record<string, { retryable: boolean }>> = {
  delivered: { retryable: false },
  skipped_disabled: { retryable: false },
  skipped_severity: { retryable: false },
  skipped_missing: { retryable: false },
  invalid_config: { retryable: false },
  blocked: { retryable: false },
  unauthorized: { retryable: false },
  rejected: { retryable: false },
  redirected: { retryable: false },
  response_too_large: { retryable: false },
  rate_limited: { retryable: true },
  unavailable: { retryable: true },
  network: { retryable: true },
  timeout: { retryable: true },
  not_wired: { retryable: false },
};

// ---- the catalog answer (`GET .../notification-channel-kinds`, S7d-1) ----

export interface ChannelBoundsWire {
  min: number;
  max: number;
  default: number;
}

/** One field of a kind, as the server sends it; every rule is present only when the field has it. */
export interface ChannelFieldWire {
  name: string;
  secret: boolean;
  required: boolean;
  input: string;
  address?: boolean;
  minLength?: number;
  maxLength?: number;
  visibleAscii?: boolean;
  https?: boolean;
  hosts?: string[];
  pathPrefix?: string;
  noQueryFragment?: boolean;
  pattern?: string;
  options?: string[];
  defaultValue?: string;
  placeholder?: string;
}

export interface ChannelKindWire {
  kind: string;
  label: string;
  docsUrl: string | null;
  raisesIncident: boolean;
  atMostOneOf?: string[];
  fields: ChannelFieldWire[];
}

export interface ChannelCatalogWire {
  catalogVersion: number;
  /** `available: false`: the server holds no secret key, so no channel (every kind has a secret field) can be saved. */
  secretStorage: { available: boolean };
  limits: {
    maxChannelsPerCluster: number;
    displayNameMaxLength: number;
    retry: { maxAttempts: ChannelBoundsWire; backoffSeconds: ChannelBoundsWire };
    minSeverity: { values: string[]; default: string };
    secretPlaceholder: string;
    testSend: { perChannel: number; perCluster: number; windowSeconds: number };
  };
  kinds: ChannelKindWire[];
}
