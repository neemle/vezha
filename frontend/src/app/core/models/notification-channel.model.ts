/**
 * VEZHA-208 S7c: the wire types of the cluster notification channel routes
 * (`/api/clusters/{cluster}/notification-channels`, slice S7b-2; the route contract is section 5 of
 * `rust-backend/TESTING.md` `## VEZHA-208 S7b-2`). JSON, camelCase. Not to be confused with the
 * legacy per-user channels of `notification.model.ts` (email / Telegram, unchanged).
 */

/** What an API answer shows in place of a secret field that is set (the server's `REDACTED_SECRET`). */
export const REDACTED_SECRET = '********';

export type ChannelMinSeverity = 'warning' | 'critical';

export const CHANNEL_MIN_SEVERITIES: readonly ChannelMinSeverity[] = ['warning', 'critical'];

export interface ChannelRetry {
  /** 1..10 (server default 5). */
  maxAttempts: number;
  /** 1..3600 (server default 30). */
  backoffSeconds: number;
}

export const CHANNEL_RETRY_LIMITS = {
  maxAttempts: { min: 1, max: 10, default: 5 },
  backoffSeconds: { min: 1, max: 3600, default: 30 },
} as const;

/** Most characters of a display name (`MAX_DISPLAY_NAME_CHARACTERS`). */
export const CHANNEL_NAME_MAX_CHARS = 100;

/** Most channels per cluster (`MAX_CHANNELS_PER_CLUSTER`). */
export const CHANNEL_MAX_PER_CLUSTER = 50;

/**
 * A channel. In `config` every SECRET field that is set shows `REDACTED_SECRET` and one that is
 * not set is ABSENT; a secret value never comes back from the server.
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
 * sent as `REDACTED_SECRET` or left out keeps its stored value, `""` clears it, anything else
 * replaces it. An update that changes an address field while it keeps a stored secret is refused.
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

export type DeliveryOrigin = 'alert' | 'test';

/** One row of the delivery log (`GET .../{channel}/deliveries`), newest first. */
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

/** The query of the delivery log: `limit` 1..200 (default 50), `beforeId` >= 1. */
export interface DeliveryQuery {
  limit?: number;
  beforeId?: number;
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
