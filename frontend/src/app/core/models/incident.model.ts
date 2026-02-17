export interface Incident {
  id: string;
  clusterId: string;
  serverId: string | null;
  type: string;
  severity: string;
  isGlobal: boolean;
  startedAt: string;
  endedAt: string | null;
  metadataJson: string | null;
}

export interface IncidentEvent {
  id: string;
  eventType: string;
  message: string;
  createdAt: string;
}
