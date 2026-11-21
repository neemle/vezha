//! Notification dispatch worker + Telegram bot poller.
//!
//! - Subscribes to `vezha.notification.request` on NATS and dispatches
//!   emails via SMTP or Telegram messages via the Bot API.
//! - Long-polls the Telegram Bot API for `/link <token>` commands to
//!   complete channel linking.

use futures_util::StreamExt;
use serde::Deserialize;
use tokio_postgres::Client as PgClient;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::{PgPool, SmtpConfig};

#[derive(Deserialize)]
struct NotificationRequest {
    user_id: Uuid,
    channel_type: String,
    config_json: String,
    subject: String,
    body: String,
}

/// Main notification dispatcher — runs forever.
pub async fn run(
    _business_pool: PgPool,
    nats: async_nats::Client,
    smtp_config: Option<SmtpConfig>,
    telegram_bot_token: Option<String>,
) {
    info!("Notification dispatcher starting");

    let sub = match nats.subscribe("vezha.notification.request").await {
        Ok(s) => s,
        Err(e) => {
            error!(%e, "[0x00060001] failed to subscribe to notification requests");
            return;
        }
    };

    let mut sub = sub;
    let http = reqwest::Client::new();

    while let Some(msg) = sub.next().await {
        let req: NotificationRequest = match serde_json::from_slice(&msg.payload) {
            Ok(r) => r,
            Err(e) => {
                warn!(%e, "failed to deserialize notification request");
                continue;
            }
        };

        match req.channel_type.as_str() {
            "Email" => {
                if let Some(ref config) = smtp_config {
                    let email = resolve_email(&req.config_json).or_else(|| {
                        // lookup_user_email is a no-op currently;
                        // if needed, acquire pool client here.
                        None
                    });
                    if let Some(email) = email {
                        dispatch_email(config, &email, req.user_id, &req.subject, &req.body).await;
                    } else {
                        warn!(user_id = %req.user_id, "no email address for notification");
                    }
                } else {
                    warn!("SMTP not configured, skipping email notification");
                }
            }
            "Telegram" => {
                if let Some(ref token) = telegram_bot_token {
                    let chat_id = resolve_telegram_chat_id(&req.config_json);
                    if let Some(chat_id) = chat_id {
                        let text = format_telegram_html(&req.subject, &req.body);
                        if let Err(e) = send_telegram(&http, token, chat_id, &text).await {
                            error!(%e, %chat_id, "[0x00060003] failed to send telegram notification");
                        }
                    } else {
                        warn!("invalid Telegram config for notification");
                    }
                } else {
                    warn!("Telegram bot token not configured");
                }
            }
            other => {
                warn!(channel_type = %other, "unsupported notification channel type");
            }
        }
    }

    info!("Notification dispatcher NATS subscription ended");
}

/// Sends one alert mail. A failure is logged (never retried) with the recipient's DOMAIN, the user
/// and the error, never the address: it is the channel owner's verified mailbox, and the error text
/// that `send_email` returns has already been scrubbed of it (VEZHA-201 / VEZHA-239).
async fn dispatch_email(
    config: &SmtpConfig,
    email: &str,
    user_id: Uuid,
    subject: &str,
    body: &str,
) {
    if let Err(e) = crate::send_email(config, email, subject, body).await {
        error!(
            ?e,
            recipient_domain = %crate::mail_log_recipient(email),
            %user_id,
            "[0x00060002] failed to send notification email"
        );
    }
}

/// The Telegram Bot API origin. The host is fixed in production; a test build
/// asks the in-process stub registered for the bot token instead and never
/// reaches the real API (VEZHA-47, `telegram_stub`).
#[cfg(not(test))]
fn telegram_api_base(_bot_token: &str) -> String {
    "https://api.telegram.org".to_string()
}

#[cfg(test)]
fn telegram_api_base(bot_token: &str) -> String {
    crate::telegram_stub::base_for(bot_token)
}

fn resolve_email(config_json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(config_json).ok()?;
    v.get("email")?.as_str().map(String::from)
}

fn resolve_telegram_chat_id(config_json: &str) -> Option<i64> {
    let v: serde_json::Value = serde_json::from_str(config_json).ok()?;
    v.get("chat_id")?.as_i64()
}

// lookup_user_email removed — the email should already be in config_json.
// If needed in the future, acquire a client from the PgPool passed to run().

fn format_telegram_html(subject: &str, body: &str) -> String {
    // Determine icon based on subject content
    let icon = if subject.starts_with("Resolved") {
        "✅"
    } else if subject.contains("Critical") {
        "🔴"
    } else if subject.contains("Warning") {
        "🟡"
    } else {
        "🔔"
    };

    let mut html = format!("{icon} <b>{}</b>\n", escape_html(subject));
    html.push_str("━━━━━━━━━━━━━━━━━━\n");

    // Parse body lines into structured fields
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("Server ") {
            // "Server entrypoint: cpu.total_pct avg=80.88, threshold=80"
            if let Some(colon) = line.find(": ") {
                let server = &line[7..colon]; // skip "Server "
                let details = &line[colon + 2..];
                html.push_str(&format!(
                    "🖥 <b>Server:</b> <code>{}</code>\n",
                    escape_html(server)
                ));
                // Parse metric details
                if let Some(avg_pos) = details.find("avg=") {
                    let metric = details[..details.find(" avg").unwrap_or(details.len())].trim();
                    html.push_str(&format!(
                        "📊 <b>Metric:</b> <code>{}</code>\n",
                        escape_html(metric)
                    ));
                    // Extract avg and threshold
                    let rest = &details[avg_pos..];
                    html.push_str(&format!("📈 <b>Values:</b> {}\n", escape_html(rest)));
                } else {
                    html.push_str(&format!("📊 {}\n", escape_html(details)));
                }
            } else {
                html.push_str(&format!("🖥 {}\n", escape_html(line)));
            }
        } else if line.starts_with("Incident ID:") {
            let id = line.strip_prefix("Incident ID:").unwrap_or("").trim();
            html.push_str(&format!(
                "🔗 <b>Incident:</b> <code>{}</code>\n",
                escape_html(id)
            ));
        } else if line.contains("returned to normal") {
            html.push_str(&format!("📊 {}\n", escape_html(line)));
        } else {
            html.push_str(&format!("{}\n", escape_html(line)));
        }
    }

    html.push_str("\n<i>— Vezha Monitoring</i>");
    html
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn send_telegram(
    http: &reqwest::Client,
    bot_token: &str,
    chat_id: i64,
    text: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let url = format!(
        "{}/bot{bot_token}/sendMessage",
        telegram_api_base(bot_token)
    );
    let resp = http
        .post(&url)
        .json(&serde_json::json!({
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Telegram API error: {body}").into());
    }
    Ok(())
}

/// Telegram bot long-poller — handles `/link <token>` commands.
pub async fn telegram_poll(business_pool: PgPool, telegram_bot_token: Option<String>) {
    let Some(bot_token) = telegram_bot_token else {
        warn!("Telegram bot token not configured, polling disabled");
        return;
    };

    if bot_token.is_empty() {
        warn!("Telegram bot token is empty, polling disabled");
        return;
    }

    info!("Telegram bot polling started");
    let http = reqwest::Client::new();

    // Delete any stale webhook
    let _ = http
        .get(format!(
            "{}/bot{bot_token}/deleteWebhook",
            telegram_api_base(&bot_token)
        ))
        .send()
        .await;

    let mut offset: i64 = 0;

    loop {
        let url = format!(
            "{}/bot{bot_token}/getUpdates?timeout=30&offset={offset}",
            telegram_api_base(&bot_token)
        );
        let resp = match http.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                warn!(%e, "Telegram polling error");
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                continue;
            }
        };

        let body = match resp.text().await {
            Ok(b) => b,
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                continue;
            }
        };

        let doc: serde_json::Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                continue;
            }
        };

        let Some(results) = doc.get("result").and_then(|r| r.as_array()) else {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        };

        for update in results {
            let update_id = update
                .get("update_id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            offset = update_id + 1;

            match business_pool.get().await {
                Ok(db) => {
                    if let Err(e) = handle_telegram_update(&db, update).await {
                        warn!(%e, %update_id, "failed to handle telegram update");
                    }
                }
                Err(e) => {
                    warn!(?e, %update_id, "telegram poll: DB unavailable");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

async fn handle_telegram_update(
    db: &PgClient,
    update: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let message = update.get("message").ok_or("no message")?;
    let text = message
        .get("text")
        .and_then(|t| t.as_str())
        .ok_or("no text")?;
    let chat_id = message
        .get("chat")
        .and_then(|c| c.get("id"))
        .and_then(|id| id.as_i64())
        .ok_or("no chat id")?;

    if !text.starts_with("/link ") {
        return Ok(());
    }

    let token = text[6..].trim();
    if token.is_empty() {
        return Ok(());
    }

    // Look up token in telegram_link_tokens
    let row = db
        .query_opt(
            "SELECT id, user_id, token, expires_at, used_at \
             FROM telegram_link_tokens \
             WHERE token = $1 AND used_at IS NULL AND expires_at > NOW()",
            &[&token.to_string()],
        )
        .await?;

    let Some(row) = row else {
        info!(%chat_id, "invalid telegram link token");
        return Ok(());
    };

    let token_id: Uuid = row.get("id");
    let user_id: Uuid = row.get("user_id");

    // Mark token as used
    db.execute(
        "UPDATE telegram_link_tokens SET used_at = NOW() WHERE id = $1",
        &[&token_id],
    )
    .await?;

    // Create verified Telegram channel
    let channel_id = Uuid::new_v4();
    let config_json = serde_json::json!({ "chat_id": chat_id }).to_string();

    db.execute(
        "INSERT INTO notification_channels \
         (id, user_id, type, config_json, verified, created_at) \
         VALUES ($1, $2, 'Telegram', $3, true, NOW())",
        &[&channel_id, &user_id, &config_json],
    )
    .await?;

    info!(
        %user_id, %chat_id, %channel_id,
        "Telegram channel linked and verified"
    );

    Ok(())
}
