//! QA E-INC-8 (qaei8): the ORACLE of the differential, the legacy-incident statement of E-INC-4 .. E-INC-7 exactly as `alert_eval.rs` held it
//! at commit `008d4f64` (the text was extracted mechanically from that commit, not retyped). Raw SQL in TEST code: informational for the arch gate.
#![allow(dead_code)]

pub const LEGACY_INCIDENT_SQL: &str = "WITH cand AS MATERIALIZED (SELECT id, severity, acknowledged_at, \
         metadata_json, COALESCE(started_at, created_at) AS t FROM incidents \
         WHERE cluster_id = $1 AND server_id = $2 AND ended_at IS NULL AND alert_key IS NULL \
           AND type = 'MetricAlert' AND split_part($3, ':', 1) IN ('rule', 'group') \
           AND metadata_json ILIKE '%' || split_part($3, ':', 2) || '%' \
           AND (split_part($3, ':', 3) IN ('', 'default') OR split_part($3, ':', 3) !~ '^[ -~]+$' \
                OR translate(split_part($3, ':', 3), '\"' || chr(92), '') <> split_part($3, ':', 3) \
                OR metadata_json ILIKE '%\"' || split_part($3, ':', 3) || '\"%') \
           AND (split_part($3, ':', 1) <> 'rule' \
                OR metadata_json !~ '\"group_id\"\\s*:\\s*\"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\"') \
         ORDER BY t, id LIMIT $4) \
     SELECT c.id, c.severity, c.acknowledged_at IS NOT NULL AS acked, true AS legacy, \
         0::DOUBLE PRECISION AS since_notice \
     FROM cand c CROSS JOIN LATERAL (SELECT CASE WHEN pg_input_is_valid(c.metadata_json, 'jsonb') \
          THEN c.metadata_json::JSONB END AS meta) m \
     WHERE CASE split_part($3, ':', 1) \
         WHEN 'group' THEN lower(m.meta ->> 'group_id') = split_part($3, ':', 2) \
         WHEN 'rule' THEN lower(m.meta ->> 'rule_id') = split_part($3, ':', 2) \
              AND COALESCE(m.meta ->> 'group_id', '') !~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' \
              AND CASE WHEN jsonb_typeof(m.meta -> 'dim_hash') = 'string' THEN m.meta ->> 'dim_hash' \
                       ELSE 'default' END = split_part($3, ':', 3) AND char_length(split_part($3, ':', 3)) <= 64 \
         ELSE false END \
     ORDER BY c.t, c.id LIMIT 1";
