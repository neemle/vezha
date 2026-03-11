export interface HistoricalHostMetricDto {
  bucket: string;
  metricKey: string;
  avg: number;
  min: number;
  max: number;
}

export interface HistoricalProcessMetricDto {
  bucket: string;
  groupKind: string;
  groupId: string;
  metricKey: string;
  avg: number;
  min: number;
  max: number;
}

export interface HistoricalMetricsResponse {
  from: string;
  to: string;
  intervalMinutes: number;
  hostMetrics: HistoricalHostMetricDto[];
  processMetrics: HistoricalProcessMetricDto[] | null;
}

export interface MetricsRangeResponse {
  earliest: string | null;
  latest: string | null;
}
