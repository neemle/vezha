export interface AlertRule {
  id: string;
  userId: string;
  clusterId: string;
  metricKey: string;
  dimensionFilterJson: string | null;
  comparator: string;
  warnEnabled: boolean;
  warnThreshold: number | null;
  critEnabled: boolean;
  critThreshold: number | null;
  cooldownSeconds: number;
  channelsJson: string | null;
  createdAt: string;
  targetUserId?: string | null;
  groupId?: string | null;
}

export interface CreateAlertRuleDto {
  clusterId: string;
  metricKey: string;
  dimensionFilterJson?: string;
  comparator: string;
  warnEnabled: boolean;
  warnThreshold?: number;
  critEnabled: boolean;
  critThreshold?: number;
  cooldownSeconds?: number;
  channelsJson?: string;
  groupId?: string;
  targetUserId?: string;
}

export interface UpdateAlertRuleDto {
  metricKey?: string;
  dimensionFilterJson?: string;
  comparator?: string;
  warnEnabled?: boolean;
  warnThreshold?: number;
  critEnabled?: boolean;
  critThreshold?: number;
  cooldownSeconds?: number;
  // On an update an absent field keeps the stored value and an explicit null clears it (VEZHA-119).
  channelsJson?: string | null;
  groupId?: string | null;
}

export interface AlertRuleGroup {
  id: string;
  userId: string;
  clusterId: string;
  name: string;
  cooldownSeconds: number;
  channelsJson: string | null;
  createdAt: string;
  rules: AlertRule[];
}

export interface CreateAlertRuleGroupDto {
  clusterId: string;
  name: string;
  cooldownSeconds?: number;
  channelsJson?: string;
}

export interface UpdateAlertRuleGroupDto {
  name?: string;
  cooldownSeconds?: number;
  channelsJson?: string | null;
}

export interface ProcessFavorite {
  id: string;
  userId: string;
  clusterId: string;
  cmdlinePattern: string;
  displayName: string;
  createdAt: string;
}

export interface CreateProcessFavoriteDto {
  clusterId: string;
  cmdlinePattern: string;
  displayName: string;
}
