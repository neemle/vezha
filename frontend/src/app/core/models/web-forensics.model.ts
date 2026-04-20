// ────────────────────────────────────────────────────────────────────────
// Web-log forensic report (Total plan, background-scan + chunked fetch).
// ────────────────────────────────────────────────────────────────────────

/** Response from POST /web-stats/forensic-report. */
export interface ForensicStartResponse {
  reportId: string;
}

export interface ForensicProgress {
  phase: 'pending' | 'pass1' | 'pass2' | 'finalize' | string;
  filesDone: number;
  filesTotal: number;
  linesScanned: number;
  offenderCount: number;
}

/** Response from GET /web-stats/forensic-report/{id}. */
export interface ForensicStatusResponse {
  reportId: string;
  status: 'running' | 'done' | 'error' | 'unknown';
  progress?: ForensicProgress;
  sizeBytes?: number;
  error?: string;
}

/** Response from GET /web-stats/forensic-report/{id}/chunk. */
export interface ForensicFetchChunk {
  offset: number;
  bytesRead: number;
  totalBytes: number;
  eof: boolean;
  /** Base64-encoded slice of the JSON document. */
  data: string;
}

// ── Decoded report payload (matches the JSON the agent serialises) ──

export interface WebErrorIpEntry {
  ip: string;
  total: number;
  count4xx: number;
  count5xx: number;
  firstSeen: string | null;
  lastSeen: string | null;
  topStatuses: { status: number; count: number }[];
}

export interface WebIpEndpointRow {
  method: string;
  path: string;
  count: number;
  topStatus: number;
  statuses: { status: number; count: number }[];
  firstSeen: string | null;
  lastSeen: string | null;
}

export interface WebIpReport {
  ip: string;
  totalRequests: number;
  endpoints: WebIpEndpointRow[];
}

export interface WebForensicReport {
  days: number;
  cutoff: string;
  scannedLines: number;
  errorLines: number;
  matchedLines?: number;
  ips: WebErrorIpEntry[];
  reports: WebIpReport[];
  filesScanned: string[];
}
