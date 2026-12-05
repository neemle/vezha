import type { Server } from '../models/server.model';

/**
 * VEZHA-208 E-UX1 (e2e finding 6): what a server is really doing with its agent's telemetry. The row
 * of a server that holds no licence says `ingestMode: Active` and the server is online, yet its agent
 * is told to ignore the stream and sends nothing; a page that draws "Active" and "Running" for it lies.
 * One rule for every page: the explicit reason of the backend (`ingestBlockedReason`) first, then the
 * pause flag, then the row's own mode.
 */
export type IngestKind = 'ingesting' | 'licenceRequired' | 'platformPaused' | 'ignored';

export type IngestStateInput = Pick<Server, 'ingestMode' | 'platformPaused' | 'ingestBlockedReason'>;

/** Sort order of the kinds: the healthy one first, the one that needs the operator's action last. */
export const INGEST_KIND_RANK: Readonly<Record<IngestKind, number>> = {
  ingesting: 0,
  platformPaused: 1,
  ignored: 2,
  licenceRequired: 3,
};

export function ingestKindOf(server: IngestStateInput): IngestKind {
  // the order of the agent's policy: no licence, then the pause, then the row's own Ignore
  if (server.ingestBlockedReason === 'licenceRequired') return 'licenceRequired';
  if (server.ingestBlockedReason === 'platformPaused' || server.platformPaused) return 'platformPaused';
  if (server.ingestBlockedReason === 'ignoreMode' || server.ingestMode !== 'Active') return 'ignored';
  return 'ingesting';
}

/** True while the server's telemetry is stored and live: the only state in which live charts have data. */
export function isIngesting(server: IngestStateInput): boolean {
  return ingestKindOf(server) === 'ingesting';
}
