
CREATE TABLE IF NOT EXISTS metric_samples (
    server_id TEXT NOT NULL,
    metric_key TEXT NOT NULL,
    metric_value DOUBLE PRECISION NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    labels_json TEXT NOT NULL DEFAULT ''
) PARTITION BY RANGE (recorded_at);

CREATE INDEX IF NOT EXISTS idx_metric_samples_recorded_at_brin
    ON metric_samples USING BRIN (recorded_at);

CREATE TABLE IF NOT EXISTS metric_samples_1m (
    bucket TIMESTAMPTZ NOT NULL,
    server_id TEXT NOT NULL,
    metric_key TEXT NOT NULL,
    labels_json TEXT NOT NULL DEFAULT '',
    avg_val DOUBLE PRECISION NOT NULL,
    min_val DOUBLE PRECISION NOT NULL,
    max_val DOUBLE PRECISION NOT NULL,
    sample_count BIGINT NOT NULL,
    labels_key TEXT GENERATED ALWAYS AS (encode(sha256(replace(labels_json, chr(92), chr(92) || chr(92))::bytea), 'hex')) STORED NOT NULL,
    PRIMARY KEY (server_id, bucket, metric_key, labels_key)
) PARTITION BY RANGE (bucket);

CREATE TABLE IF NOT EXISTS metric_maintenance_state (
    name TEXT PRIMARY KEY,
    watermark TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
