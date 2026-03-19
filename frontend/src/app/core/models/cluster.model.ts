export interface Cluster {
  id: string;
  ownerId: string;
  name: string;
  offlineThresholdSeconds: number;
  createdAt: string;
  selectedCharts: string[] | null;
  enabledCollectors: string[] | null;
}

export interface CreateClusterDto {
  name: string;
  offlineThresholdSeconds?: number;
}

export interface UpdateClusterDto {
  name?: string;
  offlineThresholdSeconds?: number;
  metricWindowConfigJson?: string;
  selectedCharts?: string[];
  enabledCollectors?: string[];
}

export interface ClusterMember {
  userId: string;
  email: string;
  name: string;
  role: string;
  createdAt: string;
}

export interface ClusterInvitation {
  id: string;
  clusterId: string;
  email: string;
  role: string;
  invitedByUserId: string;
  createdAt: string;
}

export interface AddClusterMemberDto {
  email: string;
  role: string;
}

export interface UpdateClusterInvitationDto {
  role: string;
}

export interface UpdateClusterMemberDto {
  role: string;
}
