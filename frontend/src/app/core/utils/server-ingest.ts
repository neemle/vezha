import type { Server } from '../models/server.model';

/**
 * VEZHA-208 E-UX1 (e2e finding 6): what a server is really doing with its agent's telemetry. The row
 * of a server that holds no licence says `ingestMode: Active` and the server is online, yet its agent
 * is told to ignore the stream and sends nothing; a page that draws "Active" and "Running" for it lies.
 * One rule for every page: the explicit reason of the backend (`ingestBlockedReason`) first, then the
 * pause flag, then the row's own mode.
 *
 * E-UX2: two more states the backend now tells, so a page never draws a green "Ingesting" for them:
 * `ownerBlocked` (the owner's account is blocked, deleted or paused: the agent is refused, F-6) and
 * `unknown` (the licence lookup failed: it is not known, F-11).
 */
export type IngestKind =
  | 'ingesting'
  | 'ownerBlocked'
  | 'licenceRequired'
  | 'unknown'
  | 'platformPaused'
  | 'ignored';

export type IngestStateInput = Pick<Server, 'ingestMode' | 'platformPaused' | 'ingestBlockedReason'>;

/** Sort order of the kinds: the healthy one first, the one that needs the operator's action last. */
export const INGEST_KIND_RANK: Readonly<Record<IngestKind, number>> = {
  ingesting: 0,
  platformPaused: 1,
  ignored: 2,
  unknown: 3,
  licenceRequired: 4,
  ownerBlocked: 5,
};

export function ingestKindOf(server: IngestStateInput): IngestKind {
  // the order of the backend's decision: the owner's standing (the agent is refused at its hello),
  // then, as the agent's policy does, no licence, the pause, and the row's own Ignore
  if (server.ingestBlockedReason === 'ownerBlocked') return 'ownerBlocked';
  if (server.ingestBlockedReason === 'licenceRequired') return 'licenceRequired';
  if (server.ingestBlockedReason === 'platformPaused' || server.platformPaused) return 'platformPaused';
  if (server.ingestBlockedReason === 'ignoreMode' || server.ingestMode !== 'Active') return 'ignored';
  if (server.ingestBlockedReason === 'licenceUnknown') return 'unknown';
  return 'ingesting';
}

/** True while the server's telemetry is stored and live: the only state in which live charts have data. */
export function isIngesting(server: IngestStateInput): boolean {
  return ingestKindOf(server) === 'ingesting';
}
