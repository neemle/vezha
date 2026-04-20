export interface WebErrorIpEntry {
  ip: string;
  total: number;
  count4xx: number;
  count5xx: number;
  firstSeen: string | null;
  lastSeen: string | null;
  topStatuses: { status: number; count: number }[];
}

export interface WebErrorScanResult {
  days: number;
  cutoff: string;
  fileIndex: number;
  totalFiles: number;
  done: boolean;
  filePath: string | null;
  scannedLines: number;
  errorLines: number;
  ips: WebErrorIpEntry[];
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

export interface WebIpEndpointsScanResult {
  days: number;
  cutoff: string;
  fileIndex: number;
  totalFiles: number;
  done: boolean;
  filePath: string | null;
  scannedLines: number;
  matchedLines: number;
  reports: WebIpReport[];
}
