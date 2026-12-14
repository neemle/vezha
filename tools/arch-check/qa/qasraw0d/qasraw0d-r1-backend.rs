
// ===== QA S-RAW-0d round 3, R1: raw SQL in cfg-hidden production code, with verbs the scan does not list =====
#[cfg(target_env = "musl")]
mod qa_musl_bind {
    // `Transaction::bind` takes the statement TEXT (a `&str` is a ToStatement); the scan has no verb `bind`
    pub async fn go(tx: &tokio_postgres::Transaction<'_>) {
        if let Ok(p) = tx.bind("DELETE FROM users", &[]).await {
            let _ = tx.query_portal(&p, 0).await;
        }
    }
}

#[cfg(not(debug_assertions))]
mod qa_release_bind {
    pub async fn go(tx: &tokio_postgres::Transaction<'_>) {
        if let Ok(p) = tx.bind("UPDATE users SET admin = true", &[]).await {
            let _ = tx.query_portal(&p, 0).await;
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod qa_arm_bind {
    pub async fn go(tx: &tokio_postgres::Transaction<'_>) {
        let _ = tx.bind_raw("DROP TABLE users", Vec::<i32>::new()).await;
    }
}

#[cfg(feature = "qa_unlisted_feature")]
mod qa_feature_bind {
    pub async fn go(tx: &tokio_postgres::Transaction<'_>) {
        let _ = tx.bind("TRUNCATE users", &[]).await;
    }
}

// control: the SAME text with a verb the scan does know, in the same hidden context
#[cfg(target_env = "musl")]
mod qa_musl_plain_control {
    pub async fn go(c: &tokio_postgres::Client) {
        let _ = c.batch_execute("DROP TABLE accounts").await;
    }
}
