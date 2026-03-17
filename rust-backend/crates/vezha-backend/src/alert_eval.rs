//! Alert evaluation worker.
//!
//! Subscribes to `vezha.telemetry.accepted` on NATS, evaluates alert rules
//! against windowed metric averages, and fires incidents when thresholds
//! are breached.

use std::collections::HashMap;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio_postgres::Client as PgClient;
use tracing::{error, info, warn};
use uuid::Uuid;

/// Telemetry payload published by Ingress after accepting agent data.
#[derive(Deserialize, Clone)]
pub struct TelemetryAccepted {
    pub server_id: Uuid,
    #[serde(default)]
    pub cluster_id: Option<Uuid>,
    pub session_id: String,
    pub seq: u64,
    pub metrics: Vec<MetricPoint>,
}

#[derive(Deserialize, Clone)]
pub struct MetricPoint {
    pub metric_key: String,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    pub value: f64,
}

#[derive(Clone)]
struct AlertRule {
    id: Uuid,
    user_id: Uuid,
    cluster_id: Uuid,
    metric_key: String,
    dimension_filter_json: Option<String>,
    comparator: String,
    warn_enabled: bool,
    warn_threshold: i32,
    crit_enabled: bool,
    crit_threshold: i32,
    cooldown_seconds: i32,
    channels_json: Option<String>,
    group_id: Option<Uuid>,
}

#[derive(Clone)]
struct AlertRuleGroup {
    id: Uuid,
    user_id: Uuid,
    name: String,
    cooldown_seconds: i32,
    channels_json: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Severity {
    Warn,
    Crit,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Warn => write!(f, "Warning"),
            Severity::Crit => write!(f, "Critical"),
        }
    }
}

struct RuleTrigger {
    rule: AlertRule,
    severity: Severity,
    avg_value: f64,
}

#[derive(Serialize)]
struct IncidentMetadata {
    rule_id: String,
    metric_key: String,
    avg_value: f64,
    threshold: i32,
}

/// Main entry point — runs forever, processing telemetry from NATS.
pub async fn run(
    business_db: PgClient,
    metrics_db: PgClient,
    mut redis: redis::aio::MultiplexedConnection,
    nats: async_nats::Client,
) {
    info!("AlertEvaluator worker starting");

    let sub = match nats.subscribe("vezha.telemetry.accepted").await {
        Ok(s) => s,
        Err(e) => {
            error!(%e, "failed to subscribe to telemetry subject");
            return;
        }
    };

    let mut sub = sub;
    let mut rule_cache: Option<(Uuid, DateTime<Utc>, Vec<AlertRule>)> = None;
    let mut server_cluster_cache: HashMap<Uuid, Uuid> = HashMap::new();

    while let Some(msg) = sub.next().await {
        let mut telemetry: TelemetryAccepted = match serde_json::from_slice(&msg.payload) {
            Ok(t) => t,
            Err(e) => {
                warn!(%e, "failed to deserialize telemetry");
                continue;
            }
        };

        // Resolve cluster_id from server_id if not provided
        if telemetry.cluster_id.is_none() {
            let cid = if let Some(cached) = server_cluster_cache.get(&telemetry.server_id) {
                Some(*cached)
            } else {
                resolve_server_cluster(&business_db, telemetry.server_id).await
            };
            if let Some(cid) = cid {
                server_cluster_cache.insert(telemetry.server_id, cid);
                telemetry.cluster_id = Some(cid);
            } else {
                continue;
            }
        }
        let cluster_id = telemetry.cluster_id.unwrap();

        // Write metrics to metrics DB
        if let Err(e) = write_metrics(&metrics_db, &telemetry).await {
            warn!(%e, "failed to write metrics");
        }

        // Load alert rules (cached for 30s per cluster)
        let rules = load_rules_cached(
            &business_db,
            cluster_id,
            &mut rule_cache,
        )
        .await;

        if rules.is_empty() {
            continue;
        }

        // Evaluate
        if let Err(e) = evaluate(
            &business_db,
            &mut redis,
            &nats,
            &telemetry,
            &rules,
        )
        .await
        {
            warn!(%e, "alert evaluation failed");
        }
    }

    info!("AlertEvaluator NATS subscription ended");
}

async fn resolve_server_cluster(
    db: &PgClient,
    server_id: Uuid,
) -> Option<Uuid> {
    let row = db
        .query_opt(
            "SELECT cluster_id FROM servers WHERE id = $1",
            &[&server_id],
        )
        .await
        .ok()??;
    Some(row.get("cluster_id"))
}

async fn write_metrics(
    db: &PgClient,
    telemetry: &TelemetryAccepted,
) -> Result<(), tokio_postgres::Error> {
    for m in &telemetry.metrics {
        db.execute(
            "INSERT INTO metric_samples (server_id, metric_key, metric_value) \
             VALUES ($1, $2, $3)",
            &[
                &telemetry.server_id.to_string(),
                &m.metric_key,
                &m.value,
            ],
        )
        .await?;
    }
    Ok(())
}

async fn load_rules_cached(
    db: &PgClient,
    cluster_id: Uuid,
    cache: &mut Option<(Uuid, DateTime<Utc>, Vec<AlertRule>)>,
) -> Vec<AlertRule> {
    if let Some((cached_id, fetched_at, rules)) = cache.as_ref() {
        if *cached_id == cluster_id
            && Utc::now() - *fetched_at < chrono::Duration::seconds(30)
        {
            return rules.clone();
        }
    }

    match load_rules(db, cluster_id).await {
        Ok(rules) => {
            *cache = Some((cluster_id, Utc::now(), rules.clone()));
            rules
        }
        Err(e) => {
            warn!(%e, "failed to load alert rules");
            Vec::new()
        }
    }
}

async fn load_rules(
    db: &PgClient,
    cluster_id: Uuid,
) -> Result<Vec<AlertRule>, tokio_postgres::Error> {
    let rows = db
        .query(
            "SELECT id, user_id, cluster_id, metric_key, \
                    dimension_filter_json, comparator, \
                    warn_enabled, warn_threshold, \
                    crit_enabled, crit_threshold, \
                    cooldown_seconds, channels_json, \
                    group_id \
             FROM alert_rules WHERE cluster_id = $1",
            &[&cluster_id],
        )
        .await?;

    Ok(rows
        .iter()
        .map(|r| AlertRule {
            id: r.get("id"),
            user_id: r.get("user_id"),
            cluster_id: r.get("cluster_id"),
            metric_key: r.get("metric_key"),
            dimension_filter_json: r.try_get("dimension_filter_json").ok().flatten(),
            comparator: r.get("comparator"),
            warn_enabled: r.get("warn_enabled"),
            warn_threshold: r.get("warn_threshold"),
            crit_enabled: r.get("crit_enabled"),
            crit_threshold: r.get("crit_threshold"),
            cooldown_seconds: r.try_get("cooldown_seconds").unwrap_or(300),
            channels_json: r.try_get("channels_json").ok().flatten(),
            group_id: r.try_get("group_id").ok().flatten(),
        })
        .collect())
}

async fn evaluate(
    db: &PgClient,
    redis: &mut redis::aio::MultiplexedConnection,
    nats: &async_nats::Client,
    telemetry: &TelemetryAccepted,
    rules: &[AlertRule],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut triggers: HashMap<Uuid, RuleTrigger> = HashMap::new();
    let default_window = 10;

    for metric in &telemetry.metrics {
        let dim_hash = compute_dim_hash(&metric.labels);
        let win_key = format!(
            "win:{}:{}:{}:{}",
            telemetry.cluster_id.unwrap_or_default(), telemetry.server_id,
            metric.metric_key, dim_hash
        );

        let avg = update_window_and_get_avg(
            redis,
            &win_key,
            metric.value,
            default_window,
            &telemetry.session_id,
            telemetry.seq,
        )
        .await?;

        let Some(avg) = avg else { continue };

        for rule in rules {
            if rule.metric_key != metric.metric_key {
                continue;
            }
            if !matches_dimension_filter(
                rule.dimension_filter_json.as_deref(),
                &metric.labels,
            ) {
                continue;
            }
            if let Some(severity) = evaluate_threshold(rule, avg) {
                triggers.insert(
                    rule.id,
                    RuleTrigger {
                        rule: rule.clone(),
                        severity,
                        avg_value: avg,
                    },
                );
            }
        }
    }

    // Fire standalone rule incidents
    for trigger in triggers.values() {
        if trigger.rule.group_id.is_some() {
            continue;
        }
        let cid = telemetry.cluster_id.unwrap_or_default();
        fire_incident(
            db,
            nats,
            &trigger.rule,
            telemetry.server_id,
            cid,
            trigger.severity,
            trigger.avg_value,
        )
        .await;
    }

    // AND-group logic
    evaluate_groups(db, nats, rules, &triggers, telemetry).await;

    Ok(())
}

async fn update_window_and_get_avg(
    redis: &mut redis::aio::MultiplexedConnection,
    key: &str,
    value: f64,
    window_size: usize,
    session_id: &str,
    seq: u64,
) -> Result<Option<f64>, Box<dyn std::error::Error + Send + Sync>> {
    // Read current state
    let vals: Vec<Option<String>> = redis::cmd("HMGET")
        .arg(key)
        .arg("sum")
        .arg("count")
        .arg("idx")
        .arg("ring")
        .arg("last_session_id")
        .arg("last_seq")
        .query_async(redis)
        .await?;

    let stored_session = vals[4].as_deref().unwrap_or("");
    let stored_seq: u64 = vals[5]
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    // Reset if session changed or sequence gap
    let mut sum: f64 = vals[0]
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    let mut count: usize = vals[1]
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut idx: usize = vals[2]
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut ring: Vec<f64> = vals[3]
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let need_reset = stored_session != session_id
        || (stored_seq > 0 && seq != stored_seq + 1);

    if need_reset || ring.len() != window_size {
        ring = vec![0.0; window_size];
        idx = 0;
        count = 0;
        sum = 0.0;
    }

    // Update ring buffer
    if count >= window_size {
        sum -= ring[idx];
    } else {
        count += 1;
    }
    ring[idx] = value;
    sum += value;
    idx = (idx + 1) % window_size;

    // Write back
    let ring_json = serde_json::to_string(&ring)?;
    redis::cmd("HSET")
        .arg(key)
        .arg("sum")
        .arg(format!("{sum:.17}"))
        .arg("count")
        .arg(count.to_string())
        .arg("idx")
        .arg(idx.to_string())
        .arg("ring")
        .arg(&ring_json)
        .arg("last_session_id")
        .arg(session_id)
        .arg("last_seq")
        .arg(seq.to_string())
        .query_async::<()>(redis)
        .await?;
    redis::cmd("EXPIRE")
        .arg(key)
        .arg(600_u32)
        .query_async::<()>(redis)
        .await?;

    // Warmup: require at least 3 samples
    let warmup = window_size.min(3);
    if count < warmup {
        return Ok(None);
    }

    Ok(Some(sum / count as f64))
}

fn evaluate_threshold(rule: &AlertRule, avg: f64) -> Option<Severity> {
    match rule.comparator.as_str() {
        "Above" | "above" => {
            if rule.crit_enabled && avg >= rule.crit_threshold as f64 {
                Some(Severity::Crit)
            } else if rule.warn_enabled && avg >= rule.warn_threshold as f64 {
                Some(Severity::Warn)
            } else {
                None
            }
        }
        "Below" | "below" => {
            if rule.crit_enabled && avg <= rule.crit_threshold as f64 {
                Some(Severity::Crit)
            } else if rule.warn_enabled && avg <= rule.warn_threshold as f64 {
                Some(Severity::Warn)
            } else {
                None
            }
        }
        _ => None,
    }
}

async fn fire_incident(
    db: &PgClient,
    nats: &async_nats::Client,
    rule: &AlertRule,
    server_id: Uuid,
    cluster_id: Uuid,
    severity: Severity,
    avg_value: f64,
) {
    // Cooldown check
    let cooldown_secs = rule.cooldown_seconds.max(60);
    let recent = db
        .query_opt(
            "SELECT 1 FROM incidents \
             WHERE cluster_id = $1 AND server_id = $2 \
             AND type = 'MetricAlert' \
             AND started_at > NOW() - ($3 || ' seconds')::INTERVAL \
             LIMIT 1",
            &[&cluster_id, &server_id, &cooldown_secs.to_string()],
        )
        .await;
    if recent.as_ref().map(|r| r.is_some()).unwrap_or(false) {
        return;
    }

    let incident_id = Uuid::new_v4();
    let threshold = if severity == Severity::Crit {
        rule.crit_threshold
    } else {
        rule.warn_threshold
    };

    let metadata = serde_json::to_string(&IncidentMetadata {
        rule_id: rule.id.to_string(),
        metric_key: rule.metric_key.clone(),
        avg_value,
        threshold,
    })
    .unwrap_or_default();

    let severity_str = severity.to_string();
    let result = db
        .execute(
            "INSERT INTO incidents \
             (id, cluster_id, server_id, title, type, severity, \
              is_global, started_at, metadata_json) \
             VALUES ($1, $2, $3, $4, 'MetricAlert', $5, false, NOW(), $6)",
            &[
                &incident_id,
                &cluster_id,
                &server_id,
                &format!("{} {} threshold breached", rule.metric_key, severity_str),
                &severity_str,
                &metadata,
            ],
        )
        .await;

    if let Err(e) = result {
        error!(%e, "failed to create incident");
        return;
    }

    // Create incident event
    let event_id = Uuid::new_v4();
    let event_msg = format!(
        "Metric {} {} threshold breached: avg={:.2}, threshold={}",
        rule.metric_key, severity_str, avg_value, threshold
    );
    let _ = db
        .execute(
            "INSERT INTO incident_events (id, incident_id, event_type, message) \
             VALUES ($1, $2, 'AlertTriggered', $3)",
            &[&event_id, &incident_id, &event_msg],
        )
        .await;

    info!(
        %incident_id, %cluster_id, %server_id,
        metric = %rule.metric_key, %severity_str, %avg_value,
        "incident created"
    );

    // Publish to NATS for notification dispatch
    let event = serde_json::json!({
        "incident_id": incident_id,
        "cluster_id": cluster_id,
        "server_id": server_id,
        "user_id": rule.user_id,
        "metric_key": rule.metric_key,
        "severity": severity_str,
        "avg_value": avg_value,
        "threshold": threshold,
    });
    let _ = nats
        .publish(
            "vezha.incident.started",
            serde_json::to_vec(&event).unwrap_or_default().into(),
        )
        .await;

    // Request notifications for all user's verified channels
    send_notification_requests(
        db,
        nats,
        rule.user_id,
        &format!("Alert: {} {} threshold", rule.metric_key, severity_str),
        &format!(
            "Server {}: {} avg={:.2}, threshold={}",
            server_id, rule.metric_key, avg_value, threshold
        ),
    )
    .await;
}

async fn evaluate_groups(
    db: &PgClient,
    nats: &async_nats::Client,
    all_rules: &[AlertRule],
    triggers: &HashMap<Uuid, RuleTrigger>,
    telemetry: &TelemetryAccepted,
) {
    // Group rules by group_id
    let mut groups: HashMap<Uuid, Vec<&AlertRule>> = HashMap::new();
    for rule in all_rules {
        if let Some(gid) = rule.group_id {
            groups.entry(gid).or_default().push(rule);
        }
    }

    for (group_id, rules_in_group) in &groups {
        // ALL rules must have triggered
        let all_triggered = rules_in_group
            .iter()
            .all(|r| triggers.contains_key(&r.id));
        if !all_triggered {
            continue;
        }

        // Load group entity
        let group = match load_rule_group(db, *group_id).await {
            Some(g) => g,
            None => continue,
        };

        let worst = rules_in_group
            .iter()
            .filter_map(|r| triggers.get(&r.id))
            .map(|t| t.severity)
            .max_by_key(|s| match s {
                Severity::Warn => 0,
                Severity::Crit => 1,
            })
            .unwrap_or(Severity::Warn);

        let cid = telemetry.cluster_id.unwrap_or_default();
        fire_group_incident(
            db,
            nats,
            &group,
            telemetry.server_id,
            cid,
            worst,
        )
        .await;
    }
}

async fn load_rule_group(
    db: &PgClient,
    group_id: Uuid,
) -> Option<AlertRuleGroup> {
    let row = db
        .query_opt(
            "SELECT id, user_id, name, cooldown_seconds, channels_json \
             FROM alert_rule_groups WHERE id = $1",
            &[&group_id],
        )
        .await
        .ok()??;
    Some(AlertRuleGroup {
        id: row.get("id"),
        user_id: row.get("user_id"),
        name: row.get("name"),
        cooldown_seconds: row.get("cooldown_seconds"),
        channels_json: row.try_get("channels_json").ok().flatten(),
    })
}

async fn fire_group_incident(
    db: &PgClient,
    nats: &async_nats::Client,
    group: &AlertRuleGroup,
    server_id: Uuid,
    cluster_id: Uuid,
    severity: Severity,
) {
    let cooldown_secs = group.cooldown_seconds.max(60);
    let recent = db
        .query_opt(
            "SELECT 1 FROM incidents \
             WHERE cluster_id = $1 AND server_id = $2 \
             AND type = 'MetricAlert' \
             AND started_at > NOW() - ($3 || ' seconds')::INTERVAL \
             LIMIT 1",
            &[&cluster_id, &server_id, &cooldown_secs.to_string()],
        )
        .await;
    if recent.as_ref().map(|r| r.is_some()).unwrap_or(false) {
        return;
    }

    let incident_id = Uuid::new_v4();
    let severity_str = severity.to_string();
    let title = format!("Alert group '{}' triggered", group.name);

    let _ = db
        .execute(
            "INSERT INTO incidents \
             (id, cluster_id, server_id, title, type, severity, \
              is_global, started_at) \
             VALUES ($1, $2, $3, $4, 'MetricAlert', $5, false, NOW())",
            &[&incident_id, &cluster_id, &server_id, &title, &severity_str],
        )
        .await;

    let event_id = Uuid::new_v4();
    let _ = db
        .execute(
            "INSERT INTO incident_events (id, incident_id, event_type, message) \
             VALUES ($1, $2, 'GroupAlertTriggered', $3)",
            &[&event_id, &incident_id, &title],
        )
        .await;

    info!(%incident_id, group = %group.name, "group incident created");

    send_notification_requests(
        db,
        nats,
        group.user_id,
        &format!("Alert Group: {}", group.name),
        &format!(
            "Server {}: all conditions in '{}' met ({})",
            server_id, group.name, severity_str
        ),
    )
    .await;
}

async fn send_notification_requests(
    db: &PgClient,
    nats: &async_nats::Client,
    user_id: Uuid,
    subject: &str,
    body: &str,
) {
    let channels = db
        .query(
            "SELECT id, type, config_json FROM notification_channels \
             WHERE user_id = $1 AND verified = true",
            &[&user_id],
        )
        .await;

    let channels = match channels {
        Ok(rows) => rows,
        Err(_) => return,
    };

    for row in &channels {
        let ch_type: String = row.get("type");
        let config_json: String = row.get("config_json");

        let request = serde_json::json!({
            "user_id": user_id,
            "channel_type": ch_type,
            "config_json": config_json,
            "subject": subject,
            "body": body,
        });

        let _ = nats
            .publish(
                "vezha.notification.request",
                serde_json::to_vec(&request).unwrap_or_default().into(),
            )
            .await;
    }
}

fn compute_dim_hash(labels: &HashMap<String, String>) -> String {
    if labels.is_empty() {
        return "default".to_string();
    }
    use sha2::{Digest, Sha256};
    let mut sorted: Vec<_> = labels.iter().collect();
    sorted.sort_by_key(|(k, _)| *k);
    let input: String = sorted
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");
    let hash = Sha256::digest(input.as_bytes());
    hex::encode(&hash[..8])
}

fn matches_dimension_filter(
    filter_json: Option<&str>,
    labels: &HashMap<String, String>,
) -> bool {
    let Some(json) = filter_json else {
        return true;
    };
    let filter: HashMap<String, String> = match serde_json::from_str(json) {
        Ok(f) => f,
        Err(_) => return true,
    };
    filter
        .iter()
        .all(|(k, v)| labels.get(k).map(|lv| lv == v).unwrap_or(false))
}

// hex encoding helper (avoid adding hex crate dependency)
mod hex {
    pub fn encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }
}
