export interface HistoricalHostMetricDto {
  bucket: string;
  metricKey: string;
  value: number;
}

export interface HistoricalProcessMetricDto {
  bucket: string;
  groupKind: string;
  groupId: string;
  metricKey: string;
  value: number;
}

export interface HistoricalMetricsResponse {
  from: string;
  to: string;
  intervalMinutes: number;
  hostMetrics: HistoricalHostMetricDto[];
  processMetrics: HistoricalProcessMetricDto[] | null;
}
