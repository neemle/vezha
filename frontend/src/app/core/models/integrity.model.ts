// ────────────────────────────────────────────────────────────────────
// Directory integrity (Total plan, AIDE-style).
// ────────────────────────────────────────────────────────────────────

export interface IntegrityWatchStatus {
  configured: boolean;
  path?: string;
  createdAt?: string;       // ISO-8601
  lastResetAt?: string | null;
  baselineAt?: string | null;
  fileCount?: number;       // files in baseline; 0 when we can't cheaply count
  sizeBytes?: number;       // on-disk compressed size of baseline
  error?: string;
}

export interface IntegritySnapshot {
  /** "baseline" or ISO-8601 basic UTC, e.g. "20260422T040000Z" */
  timestamp: string;
  isBaseline: boolean;
  fileCount: number;
  /** Compressed on-disk size in bytes. */
  sizeBytes: number;
}

export interface IntegritySnapshotListResponse {
  snapshots: IntegritySnapshot[];
  error?: string;
}

export interface IntegrityDiffStartResponse {
  reportId: string;
  error?: string;
}

export interface IntegrityDiffStatusResponse {
  reportId: string;
  status: 'running' | 'done' | 'error' | 'unknown';
  sizeBytes?: number;
  error?: string;
}

export interface IntegrityDiffFetchChunk {
  offset: number;
  bytesRead: number;
  totalBytes: number;
  eof: boolean;
  /** Base64-encoded slice of the JSON document. */
  data: string;
}

// ── Decoded diff payload (the JSON the agent serialises) ──

export interface IntegrityAddedFile {
  path: string;
  size: number;
  hash: string;
}

export interface IntegrityDeletedFile {
  path: string;
  size: number;
  hash: string;
}

export interface IntegrityChangedFile {
  path: string;
  oldSize: number;
  newSize: number;
  oldHash: string;
  newHash: string;
}

export interface IntegrityDiffReport {
  from: string; // "baseline" or timestamp
  to: string;
  addedCount: number;
  changedCount: number;
  deletedCount: number;
  added: IntegrityAddedFile[];
  changed: IntegrityChangedFile[];
  deleted: IntegrityDeletedFile[];
}
