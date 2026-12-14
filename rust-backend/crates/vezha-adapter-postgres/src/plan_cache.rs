//! The server's `plan_cache_mode` of the pools' connections (VEZHA-29 S-RAW-2c, F-1 of the S-RAW-9 QA). The value, how it travels (the
//! startup `options` built by [`crate::config::PgConfig::dial_string`]) and its tests live here so that `config.rs` stays under the size
//! limit of the architecture gate.

/// The server's `plan_cache_mode` of every connection of a pool (VEZHA-29 S-RAW-2c, F-1 of the S-RAW-9 QA), sent in the startup `options`
/// (`-c plan_cache_mode=<value>`, no SQL, no round trip).
///
/// **Why a pool of this adapter needs it.** diesel-async prepares every statement once per connection and keeps it (a NAMED prepared
/// statement), so from its sixth execution on the same connection PostgreSQL may plan it GENERICALLY (`plan_cache_mode = auto`: a generic
/// plan is adopted when its estimated cost is not above the average of the five custom plans). A generic plan cannot see the values: a
/// `server_id = ANY($1)` read of a list of 60,000 servers is planned as if the array had ten elements and filters the table row by row
/// (75 ms with a custom plan, 10,000 ms with the generic one, measured on the lab of the S-RAW-9 QA). The old in-tree routes (tokio-postgres)
/// prepared at every call, and so planned every call with its values; [`PlanCacheMode::ForceCustomPlan`] restores exactly that for the
/// typed statements, at the price of one planning per call (microseconds for the hot statements: `## VEZHA-29 S-RAW-2c` of
/// rust-backend/TESTING.md has the table).
///
/// Like the other server-side settings of the pools it is skipped for a connection string that sets `options` itself (the operator's
/// `options` replace the pool's whole set), and [`crate::bounds::disabled_bounds_for_pool`] says so; an operator who wants it in that case
/// puts `-c plan_cache_mode=force_custom_plan` in their own `options`, or sets it for the role or the database
/// (`ALTER ROLE .. SET plan_cache_mode = force_custom_plan`; a pooler in front of the database must ignore the startup `options`:
/// `ignore_startup_parameters = options`, as for the other settings). The setting exists since PostgreSQL 12 (the repository's minimum is 16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanCacheMode {
    /// The server's default: a generic plan may replace the custom ones from the sixth execution of a prepared statement.
    Auto,
    /// Plan every execution with its values (what the in-tree routes always did).
    ForceCustomPlan,
    /// Plan once without the values (never what a pool of this crate wants; here so that a test can plant it).
    ForceGenericPlan,
}

impl PlanCacheMode {
    /// The server's name of the value.
    pub const fn setting(self) -> &'static str {
        match self {
            PlanCacheMode::Auto => "auto",
            PlanCacheMode::ForceCustomPlan => "force_custom_plan",
            PlanCacheMode::ForceGenericPlan => "force_generic_plan",
        }
    }
}

/// VEZHA-29 S-RAW-2c: the `plan_cache_mode` of the pools' connections travels in the startup `options`, last, as every other server-side
/// setting does (no SQL, no round trip).
#[cfg(test)]
mod plan_cache_mode_tests {
    use std::time::Duration;

    use super::*;
    use crate::config::{PgConfig, SocketGuard, normalize_connection_string};

    #[test]
    fn the_plan_cache_mode_goes_into_the_options_of_a_url_and_of_a_key_value_string_last() {
        let url = PgConfig::new("postgres://u@h/db", 1)
            .unwrap()
            .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
            .dial_string()
            .unwrap();
        assert_eq!(
            url,
            "postgres://u@h/db?options=-c%20plan_cache_mode%3Dforce_custom_plan"
        );
        let kv = PgConfig::new("Host=h;Database=d;Username=u", 1)
            .unwrap()
            .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
            .dial_string()
            .unwrap();
        assert!(
            kv.ends_with(" options='-c plan_cache_mode=force_custom_plan'"),
            "{kv}"
        );
        // after the bounds and the dead-client detection, in the same `options`
        let all = PgConfig::new("postgres://u@h/db", 1)
            .unwrap()
            .with_socket_guard(SocketGuard::production())
            .with_statement_timeout(Duration::from_secs(15))
            .with_lock_timeout(Duration::from_secs(2))
            .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan)
            .dial_string()
            .unwrap();
        assert!(
            all.starts_with("postgres://u@h/db?options=-c%20statement_timeout%3D15000%20-c%20lock_timeout%3D2000%20-c%20tcp_keepalives_idle%3D10")
                && all.ends_with("%20-c%20tcp_user_timeout%3D30000%20-c%20plan_cache_mode%3Dforce_custom_plan"),
            "{all}"
        );
        // the other two values are named as the server names them
        assert_eq!(PlanCacheMode::Auto.setting(), "auto");
        assert_eq!(
            PlanCacheMode::ForceGenericPlan.setting(),
            "force_generic_plan"
        );
    }

    #[test]
    fn a_pool_without_the_mode_dials_the_string_it_always_did() {
        for raw in ["postgres://u@h/db", "Host=h;Database=d;Username=u"] {
            let config = PgConfig::new(raw, 1).unwrap();
            assert!(config.plan_cache_mode.is_none());
            assert_eq!(
                config.dial_string().unwrap(),
                normalize_connection_string(raw).unwrap()
            );
            assert!(!config.dial_url().unwrap().contains("plan_cache_mode"));
        }
    }

    #[test]
    fn an_operators_options_keep_the_pool_from_sending_the_mode_and_do_not_stop_the_start() {
        let raw = "postgres://u@h/db?options=-c%20work_mem%3D1MB";
        let config = PgConfig::new(raw, 1)
            .unwrap()
            .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan);
        assert_eq!(
            config.dial_string().unwrap(),
            raw,
            "the operator's string as it is"
        );
        // ... while a statement bound still cannot be added to it (as before)
        assert!(
            config
                .with_statement_timeout(Duration::from_secs(1))
                .dial_string()
                .is_err()
        );
    }

    #[test]
    fn the_debug_form_shows_the_mode_and_never_the_string() {
        let config = PgConfig::new("postgres://u:pw@h/db", 1)
            .unwrap()
            .with_plan_cache_mode(PlanCacheMode::ForceCustomPlan);
        let text = format!("{config:?}");
        assert!(
            text.contains("ForceCustomPlan") && !text.contains("pw@h"),
            "{text}"
        );
    }
}
