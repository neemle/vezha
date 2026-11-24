export interface UserLicense {
  id: string;
  email: string;
  name: string;
  isPlatformAdmin: boolean;
  licenseLevel: string;
  licenseExpiresAt: string | null;
  platformPaused: boolean;
  ipMismatchPolicy: string;
  createdAt: string;
  isInGracePeriod: boolean;
  effectiveLicenseLevel: string;
}

export interface LicenseResponse {
  id: string;
  customerId: string;
  level: string;
  startDate: string;
  durationMonths: number;
  endDate: string;
  pausedAt: string | null;
  pauseReason: string | null;
  createdByUserId: string;
  createdAt: string;
  isActive: boolean;
  cancelledAt: string | null;
  cancelReason: string | null;
  cancelComment: string | null;
  deletedAt: string | null;
}

export interface CreateLicenseDto {
  customerId: string;
  level: string;
  durationMonths: number;
  startDate?: string;
}

export interface PauseLicenseDto {
  reason: string;
}

export interface AdminClusterDetail {
  id: string;
  name: string;
  ownerId: string;
  ownerEmail: string;
  customerId: string;
  customerName: string;
  createdAt: string;
  servers: AdminServerSummary[];
  selectedCharts: string[];
  serverCount: number;
  activeLicenseCount: number;
  alertCount: number;
  lastIncidentTitle: string | null;
  lastIncidentStartedAt: string | null;
  lastIncidentEndedAt: string | null;
}

export interface AdminServerSummary {
  id: string;
  name: string;
  hostname: string | null;
  os: string | null;
  lastSeenAt: string | null;
  activeLicenseLevel: string | null;
  activeLicenseId: string | null;
}

export interface IssueLicenseToServerDto {
  level: string;
  startDate: string;
  endDate: string;
}

export interface ServerLicenseAssignment {
  id: string;
  serverId: string;
  licenseId: string;
  activatesAt: string;
  deactivatedAt: string | null;
  isPending: boolean;
  level: string;
  durationMonths: number;
  endDate: string;
}

export interface DailyLicenseLog {
  id: string;
  serverId: string;
  serverName: string;
  licenseId: string | null;
  date: string;
  level: string;
}

/** Server-side sort keys of GET /api/platform-admin/servers (`sort=`); the default order is by name. */
export type AdminServerSortKey = 'customer' | 'cluster' | 'name';
/** Direction of GET /api/platform-admin/servers (`order=`). */
export type AdminServerSortOrder = 'asc' | 'desc';

export interface AdminServerRow {
  id: string;
  name: string;
  alias: string | null;
  hostname: string | null;
  os: string | null;
  clusterId: string;
  clusterName: string;
  ownerId: string;
  ownerEmail: string;
  platformPaused: boolean;
  /** `true` (default) = the server MAY change its address (not enforced); `false` = it must stay on `pinnedIp`. */
  ipStickMode: boolean;
  /** The address the server is pinned to (`null` = nothing pinned yet). */
  pinnedIp: string | null;
  /** Live: the hub currently ignores this server's stream because it connects from another address than `pinnedIp`. */
  ipMismatchIgnored: boolean;
  ingestMode: string;
  activeLicenseLevel: string | null;
  activeLicenseId: string | null;
  licenseDaysRemaining: number | null;
  activeSshSession: boolean;
  activeVncSession: boolean;
  createdAt: string;
}

export interface ServerDiskUsage {
  serverId: string;
  rowCount: number;
  actualBytes: number;
  estimatedBytes: number;
  oldestRecord: string | null;
  newestRecord: string | null;
  retentionDays: number;
}

export interface CancelLicenseDto {
  reason?: string;
  comment?: string;
}

export interface CustomerRow {
  id: string;
  email: string;
  name: string;
  isPlatformAdmin: boolean;
  createdAt: string;
  clusterCount: number;
  serverCount: number;
  licenseCount: number;
  activeSshSessions: number;
  activeVncSessions: number;
  blockedAt: string | null;
  deletedAt: string | null;
}

export interface CustomerListResponse {
  total: number;
  page: number;
  pageSize: number;
  items: CustomerRow[];
}
