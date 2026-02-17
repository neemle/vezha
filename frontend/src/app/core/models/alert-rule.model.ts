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
  channelsJson?: string;
}
