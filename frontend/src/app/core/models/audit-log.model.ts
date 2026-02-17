export interface AuditLog {
  id: string;
  clusterId: string;
  actorType: string;
  actorId: string;
  action: string;
  resourceType: string;
  resourceId: string;
  metadataJson: string | null;
  ip: string | null;
  createdAt: string;
}

export interface AuditLogPage {
  total: number;
  page: number;
  pageSize: number;
  items: AuditLog[];
}
