export interface Incident {
  id: string;
  clusterId: string;
  serverId: string | null;
  serverName: string | null;
  type: string;
  severity: string;
  isGlobal: boolean;
  startedAt: string;
  endedAt: string | null;
  metadataJson: string | null;
  acknowledgedAt: string | null;
  acknowledgedBy: string | null;
  createdAt: string;
}

export interface IncidentEvent {
  id: string;
  eventType: string;
  message: string;
  createdAt: string;
}

export interface IncidentListResponse {
  total: number;
  page: number;
  pageSize: number;
  items: Incident[];
}

export interface IncidentMetricSnapshot {
  metricKey: string;
  labelsJson: string | null;
  metricValue: number;
  recordedAt: string;
}

export interface ClusterStats {
  totalServers: number;
  onlineServers: number;
  unacknowledgedIncidents: number;
  activeIncidents: number;
}
