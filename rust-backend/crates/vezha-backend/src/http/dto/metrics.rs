// VEZHA-37: the metrics request / response structs (slice H1).

use crate::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HistoricalMetricsQuery {
    pub(crate) from: Option<String>,
    pub(crate) to: Option<String>,
    #[serde(default = "default_interval_minutes")]
    pub(crate) interval_minutes: i32,
}

pub(crate) fn default_interval_minutes() -> i32 {
    5
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HistoricalMetricsStreamQuery {
    pub(crate) token: Option<String>,
    /// VEZHA-20: the first and the last instant the stream carries (RFC 3339, or a UTC time
    /// without an offset, the formats of `historical-metrics`); absent or empty = the whole
    /// available range, one outside the range is clamped to it.
    pub(crate) from: Option<String>,
    pub(crate) to: Option<String>,
    #[serde(default = "default_interval_minutes")]
    pub(crate) interval_minutes: i32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HistoricalMetricsStreamChunk {
    pub(crate) chunk: usize,
    pub(crate) total_chunks: usize,
    pub(crate) metrics: Vec<MetricBucket>,
    pub(crate) done: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HistoricalMetricsResponse {
    pub(crate) interval_minutes: i32,
    pub(crate) host_metrics: Vec<MetricBucket>,
    pub(crate) process_metrics: Vec<ProcessMetricBucket>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MetricBucket {
    pub(crate) bucket: String,
    pub(crate) metric_key: String,
    pub(crate) avg: f64,
    pub(crate) min: f64,
    pub(crate) max: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProcessMetricBucket {
    pub(crate) bucket: String,
    pub(crate) group_kind: String,
    pub(crate) group_id: String,
    pub(crate) metric_key: String,
    pub(crate) value: f64,
}
