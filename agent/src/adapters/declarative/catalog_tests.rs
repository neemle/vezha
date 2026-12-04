//! The built-in catalog (VEZHA-208 S3): every definition parses, none names a third-party address, none
//! runs by itself, each cites its public source, and each has a FIXTURE test: a loopback stub that serves a
//! sample answer written by hand from the public documentation of the service or its exporter, run
//! through the real collector, which must produce the expected keys and values (and every metric the
//! definition declares: a typo in an `expr` is a metric that never appears).

use std::collections::BTreeSet;
use std::sync::Arc;

use super::catalog::{self, descriptors, BUILTIN};
use super::definition::{Definition, SourceDef};
use super::loader::{self, Origin};
use super::testkit::*;
use crate::ports::collector::{CollectCtx, Collector, Platform};
use crate::ports::config::ConfigStore;
use crate::ports::registry::CollectorRegistry;

fn builtin(id: &str) -> &'static str {
    BUILTIN
        .iter()
        .find(|(i, _)| *i == id)
        .unwrap_or_else(|| panic!("no built-in definition {id}"))
        .1
}

fn definition(id: &str) -> Definition {
    Definition::from_toml(builtin(id)).unwrap_or_else(|e| panic!("{id}: {e}"))
}

/// Run the built-in `id` against `stub` twice (so that a rate has its baseline) and return the second
/// run's points.
fn run_against(id: &str, binding: &str) -> Vec<(String, String, f64)> {
    let c = collector(builtin(id), binding);
    c.collect(&CollectCtx::default());
    std::thread::sleep(std::time::Duration::from_millis(30));
    run_once(&c)
}

/// What a fixture expects: `(metric name, labels as the rows print them, value or None = present)`.
type Expect = &'static [(&'static str, &'static str, Option<f64>)];

struct Fixture {
    id: &'static str,
    /// An answer of the target, as its public documentation shows it.
    body: &'static str,
    json: bool,
    expect: Expect,
}

const FIXTURES: &[Fixture] = &[
    Fixture {
        id: "apache",
        json: false,
        body: "\
# HELP apache_up Could the apache server be reached
# TYPE apache_up gauge
apache_up 1
# TYPE apache_accesses_total counter
apache_accesses_total 1234
# TYPE apache_sent_kilobytes_total counter
apache_sent_kilobytes_total 56789
# TYPE apache_cpuload gauge
apache_cpuload 0.12
# TYPE apache_uptime_seconds_total counter
apache_uptime_seconds_total 8000
# TYPE apache_workers gauge
apache_workers{state=\"busy\"} 3
apache_workers{state=\"idle\"} 47
",
        expect: &[
            ("exporter_up", "", Some(1.0)),
            ("workers_busy", "", Some(3.0)),
            ("workers_idle", "", Some(47.0)),
            ("cpu_load", "", Some(0.12)),
            ("uptime_seconds", "", Some(8000.0)),
            ("accesses_per_s", "", None),
            ("sent_kb_per_s", "", None),
        ],
    },
    Fixture {
        id: "docker",
        json: false,
        body: "\
# TYPE engine_daemon_container_states_containers gauge
engine_daemon_container_states_containers{state=\"paused\"} 0
engine_daemon_container_states_containers{state=\"running\"} 4
engine_daemon_container_states_containers{state=\"stopped\"} 2
# TYPE engine_daemon_health_checks_total counter
engine_daemon_health_checks_total 100
# TYPE engine_daemon_health_checks_failed_total counter
engine_daemon_health_checks_failed_total 2
# TYPE engine_daemon_events_total counter
engine_daemon_events_total 5000
",
        expect: &[
            ("containers_running", "", Some(4.0)),
            ("containers_paused", "", Some(0.0)),
            ("containers_stopped", "", Some(2.0)),
            ("health_checks_per_s", "", None),
            ("health_checks_failed_per_s", "", None),
            ("events_per_s", "", None),
        ],
    },
    Fixture {
        id: "elasticsearch",
        json: true,
        body: r#"{"cluster_name":"testcluster","status":"yellow","timed_out":false,"number_of_nodes":3,"number_of_data_nodes":3,"active_primary_shards":9,"active_shards":18,"relocating_shards":0,"initializing_shards":1,"unassigned_shards":2,"delayed_unassigned_shards":0,"number_of_pending_tasks":0,"number_of_in_flight_fetch":0,"task_max_waiting_in_queue_millis":0,"active_shards_percent_as_number":90.0}"#,
        expect: &[
            ("nodes", "", Some(3.0)),
            ("data_nodes", "", Some(3.0)),
            ("active_primary_shards", "", Some(9.0)),
            ("active_shards", "", Some(18.0)),
            ("relocating_shards", "", Some(0.0)),
            ("initializing_shards", "", Some(1.0)),
            ("unassigned_shards", "", Some(2.0)),
            ("delayed_unassigned_shards", "", Some(0.0)),
            ("pending_tasks", "", Some(0.0)),
            ("active_shards_percent", "", Some(90.0)),
            ("task_max_waiting_ms", "", Some(0.0)),
        ],
    },
    Fixture {
        id: "etcd",
        json: false,
        body: "\
# TYPE etcd_server_has_leader gauge
etcd_server_has_leader 1
# TYPE etcd_server_leader_changes_seen_total counter
etcd_server_leader_changes_seen_total 3
# TYPE etcd_server_proposals_failed_total counter
etcd_server_proposals_failed_total 0
# TYPE etcd_server_proposals_committed_total gauge
etcd_server_proposals_committed_total 1000
# TYPE etcd_server_proposals_pending gauge
etcd_server_proposals_pending 2
# TYPE etcd_mvcc_db_total_size_in_bytes gauge
etcd_mvcc_db_total_size_in_bytes 2.4e+07
# TYPE etcd_network_client_grpc_received_bytes_total counter
etcd_network_client_grpc_received_bytes_total 5e+06
# TYPE etcd_network_client_grpc_sent_bytes_total counter
etcd_network_client_grpc_sent_bytes_total 8e+06
",
        expect: &[
            ("has_leader", "", Some(1.0)),
            ("proposals_pending", "", Some(2.0)),
            ("db_size_bytes", "", Some(2.4e7)),
            ("leader_changes_per_s", "", None),
            ("proposals_failed_per_s", "", None),
            ("proposals_committed_per_s", "", None),
            ("grpc_received_bytes_per_s", "", None),
            ("grpc_sent_bytes_per_s", "", None),
        ],
    },
    Fixture {
        id: "haproxy",
        json: false,
        body: "\
# TYPE haproxy_frontend_current_sessions gauge
haproxy_frontend_current_sessions{proxy=\"www\"} 12
# TYPE haproxy_frontend_http_requests_total counter
haproxy_frontend_http_requests_total{proxy=\"www\"} 9000
# TYPE haproxy_frontend_bytes_in_total counter
haproxy_frontend_bytes_in_total{proxy=\"www\"} 1e+06
# TYPE haproxy_frontend_bytes_out_total counter
haproxy_frontend_bytes_out_total{proxy=\"www\"} 5e+07
# TYPE haproxy_backend_current_sessions gauge
haproxy_backend_current_sessions{proxy=\"app\"} 7
# TYPE haproxy_backend_status gauge
haproxy_backend_status{proxy=\"app\",state=\"UP\"} 1
haproxy_backend_status{proxy=\"app\",state=\"DOWN\"} 0
# TYPE haproxy_backend_http_responses_total counter
haproxy_backend_http_responses_total{proxy=\"app\",code=\"2xx\"} 800
haproxy_backend_http_responses_total{proxy=\"app\",code=\"5xx\"} 2
# TYPE haproxy_server_status gauge
haproxy_server_status{proxy=\"app\",server=\"app1\",state=\"UP\"} 1
haproxy_server_status{proxy=\"app\",server=\"app2\",state=\"UP\"} 0
haproxy_server_status{proxy=\"app\",server=\"app2\",state=\"DOWN\"} 1
# TYPE haproxy_server_check_failures_total counter
haproxy_server_check_failures_total{proxy=\"app\",server=\"app2\"} 4
",
        expect: &[
            ("frontend_sessions", "proxy=www", Some(12.0)),
            ("backend_sessions", "proxy=app", Some(7.0)),
            ("backend_status", "proxy=app,state=UP", Some(1.0)),
            ("backend_status", "proxy=app,state=DOWN", Some(0.0)),
            ("server_status", "proxy=app,server=app1,state=UP", Some(1.0)),
            ("server_status", "proxy=app,server=app2,state=UP", Some(0.0)),
            ("server_status", "proxy=app,server=app2,state=DOWN", Some(1.0)),
            ("frontend_requests_per_s", "proxy=www", None),
            ("frontend_bytes_in_per_s", "proxy=www", None),
            ("frontend_bytes_out_per_s", "proxy=www", None),
            ("backend_responses_per_s", "code=2xx,proxy=app", None),
            ("backend_responses_per_s", "code=5xx,proxy=app", None),
            ("server_check_failures_per_s", "proxy=app,server=app2", None),
        ],
    },
    Fixture {
        id: "memcached",
        json: false,
        body: "\
# TYPE memcached_up gauge
memcached_up 1
# TYPE memcached_current_connections gauge
memcached_current_connections 12
# TYPE memcached_max_connections gauge
memcached_max_connections 1024
# TYPE memcached_connections_total counter
memcached_connections_total 5000
# TYPE memcached_current_items gauge
memcached_current_items 300
# TYPE memcached_current_bytes gauge
memcached_current_bytes 123456
# TYPE memcached_limit_bytes gauge
memcached_limit_bytes 6.7108864e+07
# TYPE memcached_items_evicted_total counter
memcached_items_evicted_total 7
# TYPE memcached_commands_total counter
memcached_commands_total{command=\"get\",status=\"hit\"} 900
memcached_commands_total{command=\"get\",status=\"miss\"} 100
memcached_commands_total{command=\"set\",status=\"hit\"} 50
# TYPE memcached_read_bytes_total counter
memcached_read_bytes_total 1e+06
# TYPE memcached_written_bytes_total counter
memcached_written_bytes_total 2e+06
# TYPE memcached_uptime_seconds counter
memcached_uptime_seconds 3600
",
        expect: &[
            ("exporter_up", "", Some(1.0)),
            ("connections_current", "", Some(12.0)),
            ("connections_max", "", Some(1024.0)),
            ("items", "", Some(300.0)),
            ("bytes_used", "", Some(123456.0)),
            ("bytes_limit", "", Some(67_108_864.0)),
            ("uptime_seconds", "", Some(3600.0)),
            ("connections_per_s", "", None),
            ("evictions_per_s", "", None),
            ("gets_hit_per_s", "", None),
            ("gets_miss_per_s", "", None),
            ("read_bytes_per_s", "", None),
            ("written_bytes_per_s", "", None),
        ],
    },
    Fixture {
        id: "mysql",
        json: false,
        body: "\
# TYPE mysql_up gauge
mysql_up 1
# TYPE mysql_global_status_threads_connected untyped
mysql_global_status_threads_connected 21
# TYPE mysql_global_status_threads_running untyped
mysql_global_status_threads_running 3
# TYPE mysql_global_variables_max_connections untyped
mysql_global_variables_max_connections 151
# TYPE mysql_global_status_queries untyped
mysql_global_status_queries 100000
# TYPE mysql_global_status_slow_queries untyped
mysql_global_status_slow_queries 12
# TYPE mysql_global_status_connections untyped
mysql_global_status_connections 5000
# TYPE mysql_global_status_aborted_connects untyped
mysql_global_status_aborted_connects 3
# TYPE mysql_global_status_bytes_received untyped
mysql_global_status_bytes_received 4e+09
# TYPE mysql_global_status_bytes_sent untyped
mysql_global_status_bytes_sent 9e+09
# TYPE mysql_global_status_uptime untyped
mysql_global_status_uptime 123456
",
        expect: &[
            ("exporter_up", "", Some(1.0)),
            ("threads_connected", "", Some(21.0)),
            ("threads_running", "", Some(3.0)),
            ("max_connections", "", Some(151.0)),
            ("uptime_seconds", "", Some(123_456.0)),
            ("queries_per_s", "", None),
            ("slow_queries_per_s", "", None),
            ("connections_per_s", "", None),
            ("aborted_connects_per_s", "", None),
            ("bytes_received_per_s", "", None),
            ("bytes_sent_per_s", "", None),
        ],
    },
    Fixture {
        id: "nginx",
        json: false,
        body: "\
# TYPE nginx_connections_active gauge
nginx_connections_active 291
# TYPE nginx_connections_accepted counter
nginx_connections_accepted 16630948
# TYPE nginx_connections_handled counter
nginx_connections_handled 16630948
# TYPE nginx_connections_reading gauge
nginx_connections_reading 6
# TYPE nginx_connections_waiting gauge
nginx_connections_waiting 106
# TYPE nginx_connections_writing gauge
nginx_connections_writing 179
# TYPE nginx_http_requests_total counter
nginx_http_requests_total 31070465
# TYPE nginx_up gauge
nginx_up 1
",
        expect: &[
            ("connections_active", "", Some(291.0)),
            ("connections_reading", "", Some(6.0)),
            ("connections_writing", "", Some(179.0)),
            ("connections_waiting", "", Some(106.0)),
            ("exporter_up", "", Some(1.0)),
            ("accepted_per_s", "", None),
            ("handled_per_s", "", None),
            ("requests_per_s", "", None),
        ],
    },
    Fixture {
        id: "php_fpm",
        json: true,
        body: r#"{"pool":"www","process manager":"dynamic","start time":1700000000,"start since":3600,"accepted conn":12345,"listen queue":1,"max listen queue":4,"listen queue len":128,"idle processes":8,"active processes":2,"total processes":10,"max active processes":5,"max children reached":0,"slow requests":3}"#,
        expect: &[
            ("listen_queue", "", Some(1.0)),
            ("listen_queue_max", "", Some(4.0)),
            ("listen_queue_len", "", Some(128.0)),
            ("processes_idle", "", Some(8.0)),
            ("processes_active", "", Some(2.0)),
            ("processes_total", "", Some(10.0)),
            ("processes_active_max", "", Some(5.0)),
            ("max_children_reached", "", Some(0.0)),
            ("uptime_seconds", "", Some(3600.0)),
            ("accepted_per_s", "", None),
            ("slow_requests_per_s", "", None),
        ],
    },
    Fixture {
        id: "postgres",
        json: false,
        body: "\
# TYPE pg_up gauge
pg_up 1
# TYPE pg_stat_database_numbackends gauge
pg_stat_database_numbackends{datid=\"16384\",datname=\"app\"} 5
pg_stat_database_numbackends{datid=\"1\",datname=\"postgres\"} 1
# TYPE pg_stat_database_xact_commit counter
pg_stat_database_xact_commit{datid=\"16384\",datname=\"app\"} 100000
# TYPE pg_stat_database_xact_rollback counter
pg_stat_database_xact_rollback{datid=\"16384\",datname=\"app\"} 12
# TYPE pg_stat_database_blks_read counter
pg_stat_database_blks_read{datid=\"16384\",datname=\"app\"} 5000
# TYPE pg_stat_database_blks_hit counter
pg_stat_database_blks_hit{datid=\"16384\",datname=\"app\"} 900000
# TYPE pg_stat_database_tup_returned counter
pg_stat_database_tup_returned{datid=\"16384\",datname=\"app\"} 7000000
# TYPE pg_stat_database_tup_fetched counter
pg_stat_database_tup_fetched{datid=\"16384\",datname=\"app\"} 600000
# TYPE pg_stat_database_tup_inserted counter
pg_stat_database_tup_inserted{datid=\"16384\",datname=\"app\"} 40000
# TYPE pg_stat_database_tup_updated counter
pg_stat_database_tup_updated{datid=\"16384\",datname=\"app\"} 30000
# TYPE pg_stat_database_tup_deleted counter
pg_stat_database_tup_deleted{datid=\"16384\",datname=\"app\"} 2000
# TYPE pg_stat_database_deadlocks counter
pg_stat_database_deadlocks{datid=\"16384\",datname=\"app\"} 1
# TYPE pg_stat_database_temp_bytes counter
pg_stat_database_temp_bytes{datid=\"16384\",datname=\"app\"} 1e+06
",
        expect: &[
            ("exporter_up", "", Some(1.0)),
            ("backends", "datname=app", Some(5.0)),
            ("backends", "datname=postgres", Some(1.0)),
            ("commits_per_s", "datname=app", None),
            ("rollbacks_per_s", "datname=app", None),
            ("blocks_read_per_s", "datname=app", None),
            ("blocks_hit_per_s", "datname=app", None),
            ("rows_returned_per_s", "datname=app", None),
            ("rows_fetched_per_s", "datname=app", None),
            ("rows_inserted_per_s", "datname=app", None),
            ("rows_updated_per_s", "datname=app", None),
            ("rows_deleted_per_s", "datname=app", None),
            ("deadlocks_per_s", "datname=app", None),
            ("temp_bytes_per_s", "datname=app", None),
        ],
    },
    Fixture {
        id: "prometheus",
        json: false,
        body: "\
# TYPE process_cpu_seconds_total counter
process_cpu_seconds_total 12.5
# TYPE process_resident_memory_bytes gauge
process_resident_memory_bytes 5.2e+07
# TYPE process_virtual_memory_bytes gauge
process_virtual_memory_bytes 1.2e+09
# TYPE process_open_fds gauge
process_open_fds 23
# TYPE process_max_fds gauge
process_max_fds 1024
# TYPE go_goroutines gauge
go_goroutines 17
# TYPE go_memstats_alloc_bytes gauge
go_memstats_alloc_bytes 3.1e+06
# TYPE go_gc_duration_seconds summary
go_gc_duration_seconds{quantile=\"0.5\"} 0.0001
go_gc_duration_seconds_sum 0.25
go_gc_duration_seconds_count 40
",
        expect: &[
            ("resident_memory_bytes", "", Some(5.2e7)),
            ("virtual_memory_bytes", "", Some(1.2e9)),
            ("open_fds", "", Some(23.0)),
            ("max_fds", "", Some(1024.0)),
            ("goroutines", "", Some(17.0)),
            ("heap_alloc_bytes", "", Some(3.1e6)),
            ("cpu_cores", "", None),
            ("gc_seconds_per_s", "", None),
        ],
    },
    Fixture {
        id: "rabbitmq",
        json: true,
        body: r#"{"management_version":"3.13.0","rabbitmq_version":"3.13.0","cluster_name":"rabbit@node1","object_totals":{"channels":10,"connections":4,"consumers":6,"exchanges":9,"queues":5},"queue_totals":{"messages":120,"messages_ready":100,"messages_unacknowledged":20},"message_stats":{"publish":1000,"publish_details":{"rate":12.5},"deliver_get":900,"deliver_get_details":{"rate":11.0},"ack":890,"ack_details":{"rate":10.5}}}"#,
        expect: &[
            ("connections", "", Some(4.0)),
            ("channels", "", Some(10.0)),
            ("consumers", "", Some(6.0)),
            ("queues", "", Some(5.0)),
            ("exchanges", "", Some(9.0)),
            ("messages", "", Some(120.0)),
            ("messages_ready", "", Some(100.0)),
            ("messages_unacknowledged", "", Some(20.0)),
            ("publish_per_s", "", Some(12.5)),
            ("deliver_per_s", "", Some(11.0)),
            ("ack_per_s", "", Some(10.5)),
        ],
    },
    Fixture {
        id: "redis",
        json: false,
        body: "\
# TYPE redis_up gauge
redis_up 1
# TYPE redis_connected_clients gauge
redis_connected_clients 8
# TYPE redis_blocked_clients gauge
redis_blocked_clients 0
# TYPE redis_memory_used_bytes gauge
redis_memory_used_bytes 1.048576e+06
# TYPE redis_memory_max_bytes gauge
redis_memory_max_bytes 0
# TYPE redis_commands_processed_total counter
redis_commands_processed_total 1000
# TYPE redis_keyspace_hits_total counter
redis_keyspace_hits_total 900
# TYPE redis_keyspace_misses_total counter
redis_keyspace_misses_total 100
# TYPE redis_evicted_keys_total counter
redis_evicted_keys_total 0
# TYPE redis_expired_keys_total counter
redis_expired_keys_total 12
# TYPE redis_rejected_connections_total counter
redis_rejected_connections_total 0
# TYPE redis_net_input_bytes_total counter
redis_net_input_bytes_total 5000
# TYPE redis_net_output_bytes_total counter
redis_net_output_bytes_total 7000
# TYPE redis_connected_slaves gauge
redis_connected_slaves 1
# TYPE redis_db_keys gauge
redis_db_keys{db=\"db0\"} 42
# TYPE redis_uptime_in_seconds gauge
redis_uptime_in_seconds 86400
",
        expect: &[
            ("exporter_up", "", Some(1.0)),
            ("clients_connected", "", Some(8.0)),
            ("clients_blocked", "", Some(0.0)),
            ("memory_used_bytes", "", Some(1_048_576.0)),
            ("memory_max_bytes", "", Some(0.0)),
            ("replicas_connected", "", Some(1.0)),
            ("keys", "db=db0", Some(42.0)),
            ("uptime_seconds", "", Some(86400.0)),
            ("commands_per_s", "", None),
            ("keyspace_hits_per_s", "", None),
            ("keyspace_misses_per_s", "", None),
            ("evicted_keys_per_s", "", None),
            ("expired_keys_per_s", "", None),
            ("rejected_connections_per_s", "", None),
            ("net_input_bytes_per_s", "", None),
            ("net_output_bytes_per_s", "", None),
        ],
    },
    Fixture {
        id: "traefik",
        json: false,
        body: "\
# TYPE traefik_entrypoint_requests_total counter
traefik_entrypoint_requests_total{code=\"200\",entrypoint=\"web\",method=\"GET\",protocol=\"http\"} 100
traefik_entrypoint_requests_total{code=\"500\",entrypoint=\"web\",method=\"GET\",protocol=\"http\"} 1
# TYPE traefik_open_connections gauge
traefik_open_connections{entrypoint=\"web\",protocol=\"TCP\"} 3
# TYPE traefik_service_requests_total counter
traefik_service_requests_total{code=\"200\",method=\"GET\",protocol=\"http\",service=\"app@docker\"} 99
# TYPE traefik_config_reloads_total counter
traefik_config_reloads_total 4
# TYPE traefik_config_last_reload_success gauge
traefik_config_last_reload_success 1.7e+09
",
        expect: &[
            ("open_connections", "entrypoint=web,protocol=TCP", Some(3.0)),
            ("config_last_reload_success", "", Some(1.7e9)),
            ("requests_per_s", "code=200,entrypoint=web", None),
            ("requests_per_s", "code=500,entrypoint=web", None),
            ("service_requests_per_s", "code=200,service=app@docker", None),
            ("config_reloads_per_s", "", None),
        ],
    },
];

/// The ids of the four probe definitions, tested through their own stubs below.
const PROBES: [&str; 4] = ["probe_dns", "probe_http", "probe_tcp", "probe_tls"];

#[test]
fn the_catalog_lists_twenty_eight_definitions_each_named_after_its_file_and_each_valid() {
    let (defs, bad) = catalog::definitions();
    assert!(bad.is_empty(), "{bad:?}");
    assert_eq!(defs.len(), 28);
    assert_eq!(BUILTIN.len(), 28);
    let ids: BTreeSet<&str> = BUILTIN.iter().map(|(i, _)| *i).collect();
    assert_eq!(ids.len(), 28, "no id twice");
    for (id, _) in BUILTIN {
        let d = definition(id);
        assert_eq!(d.id, *id);
        assert!(d.schema == 1);
        assert!(!d.category.is_empty(), "{id} says what it is");
        assert!(
            d.series_budget() >= d.metrics.len(),
            "{id}: the budget holds at least one series of every metric"
        );
    }
    // the names are sorted (the macro list is the catalog's order; a new file goes in its place)
    let listed: Vec<&str> = BUILTIN.iter().map(|(i, _)| *i).collect();
    let mut sorted = listed.clone();
    sorted.sort_unstable();
    assert_eq!(listed, sorted);
    // and the catalog is exactly the files of agent/collectors/catalog
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("collectors/catalog");
    let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| {
            e.file_name()
                .to_string_lossy()
                .trim_end_matches(".toml")
                .to_string()
        })
        .collect();
    on_disk.sort();
    assert_eq!(
        on_disk, sorted,
        "every file of the catalog directory is compiled in"
    );
}

/// `.com`, `.org`, `.net` or `.io` as the end of a host name: followed by anything that is not part of a
/// word (so the metric table `[metrics.commits_per_s]` and `[metrics.net_input_bytes_per_s]` are not hosts).
fn names_a_host(code: &str) -> bool {
    [".com", ".org", ".net", ".io"].iter().any(|tld| {
        code.match_indices(tld).any(|(at, _)| {
            !code[at + tld.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    })
}

#[test]
fn no_definition_of_the_catalog_names_a_third_party_address_or_a_target() {
    assert!(names_a_host("a.example.com/"));
    assert!(names_a_host("host.io"));
    assert!(!names_a_host("[metrics.commits_per_s]"));
    assert!(!names_a_host("[metrics.net_input_bytes_per_s]"));
    for (id, text) in BUILTIN {
        for line in text.lines() {
            let code = line.split('#').next().unwrap_or("");
            assert!(
                !code.contains("://") && !code.contains("www.") && !names_a_host(code),
                "{id}: a third-party address in a value: {line}"
            );
        }
        // the schema has no field for a target, and the file does not try one
        let table: toml::Table = text.parse().unwrap();
        for key in [
            "target", "targets", "url", "address", "listen", "file", "token", "auth", "enabled",
        ] {
            assert!(!table.contains_key(key), "{id} has a top-level `{key}`");
        }
    }
}

#[test]
fn every_definition_cites_the_public_documentation_it_was_written_from() {
    for (id, text) in BUILTIN {
        assert!(
            text.contains("Source (public documentation)")
                || text.contains("Source (public documentation):"),
            "{id}: no source line"
        );
        // the citation is in the header comment, with an address of the public page
        let header: String = text
            .lines()
            .take_while(|l| l.starts_with('#') || l.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            header.contains("https://"),
            "{id}: the header names no public page"
        );
        assert!(
            header.contains("DATA ONLY")
                || header.contains("The names to look up")
                || header.contains("The addresses are")
                || header.contains("The addresses and their names")
                || header.contains("targets, with their names")
                || header.contains("This file is DATA"),
            "{id}: the header does not say that the target is the operator's"
        );
    }
}

#[test]
fn every_definition_offers_a_chart_or_an_alert_and_every_alert_names_its_metric() {
    for (id, _) in BUILTIN {
        let d = definition(id);
        assert!(
            !d.hints.charts.is_empty() || !d.hints.alerts.is_empty(),
            "{id}: no hint"
        );
        for a in &d.hints.alerts {
            assert!(d.metrics.contains_key(&a.metric), "{id}: {}", a.id);
            assert!(!a.summary.is_empty(), "{id}: alert {} says nothing", a.id);
            assert!(
                !a.severity.is_empty(),
                "{id}: alert {} has no severity",
                a.id
            );
        }
    }
}

#[test]
fn every_definition_has_a_fixture_and_the_fixtures_name_only_definitions() {
    let fixtures: BTreeSet<&str> = FIXTURES
        .iter()
        .map(|f| f.id)
        .chain(PROBES)
        .chain(super::s4a_tests::TEXT_FIXTURES)
        .chain(super::snmp::profile_tests::PROFILES)
        .collect();
    let ids: BTreeSet<&str> = BUILTIN.iter().map(|(i, _)| *i).collect();
    assert_eq!(
        fixtures, ids,
        "a definition without a fixture, or a fixture without a definition"
    );
}

#[test]
fn each_fixture_runs_through_its_definition_and_gives_the_expected_keys_and_values() {
    for f in FIXTURES {
        let stub = if f.json {
            let body = f.body;
            Stub::start(move |_| http(200, "application/json", body))
        } else {
            Stub::text(f.body)
        };
        let rows = run_against(f.id, &format!("target = \"{}\"\n", stub.url("")));
        let key = |name: &str| format!("app.{}.{name}", f.id);
        assert_eq!(
            value_of(&rows, &key("up"), ""),
            Some(1.0),
            "{}: the collector's own `up`: {rows:?}",
            f.id
        );
        for (name, labels, want) in f.expect {
            let got = value_of(&rows, &key(name), labels);
            match want {
                Some(w) => {
                    let got = got
                        .unwrap_or_else(|| panic!("{}: no point {name} {labels}\n{rows:#?}", f.id));
                    assert!(
                        (got - w).abs() <= w.abs() * 1e-9 + 1e-12,
                        "{}: {name} {labels}: {got} != {w}",
                        f.id
                    );
                }
                None => assert!(
                    got.is_some(),
                    "{}: no point {name} {labels}\n{rows:#?}",
                    f.id
                ),
            }
        }
        // the other direction: every metric the definition declares is produced, so an expression that
        // matches nothing cannot hide behind a fixture that does not look at it
        let produced: BTreeSet<String> = rows.iter().map(|r| r.0.clone()).collect();
        for name in definition(f.id).metrics.keys() {
            assert!(
                produced.contains(&key(name)),
                "{}: the metric `{name}` was never produced by its sample answer",
                f.id
            );
        }
        // and nothing else comes out of it but the definition's keys and its own three
        let declared: BTreeSet<String> = definition(f.id)
            .metrics
            .keys()
            .map(|n| key(n))
            .chain(["up", "collect_ms", "dropped_series"].map(&key))
            .collect();
        for p in &produced {
            assert!(declared.contains(p), "{}: unexpected key {p}", f.id);
        }
        assert_eq!(
            value_of(&rows, &key("dropped_series"), ""),
            Some(0.0),
            "{}: the sample fits the series budget",
            f.id
        );
    }
}

fn probe_http_stub() -> Stub {
    Stub::start(|head| {
        if head.starts_with("GET /health ") {
            http(200, "application/json", "{\"status\": \"ok\"}")
        } else {
            http(200, "text/html", "<html>home</html>")
        }
    })
}

#[test]
fn the_http_probe_definition_gives_up_latency_and_status() {
    let stub = probe_http_stub();
    let rows = run_against(
        "probe_http",
        &format!(
            "targets = [{{ name = \"home\", address = \"{}\" }}, {{ name = \"api\", address = \"{}\", expect_body = \"ok\" }}]",
            stub.url("/"),
            stub.url("/health")
        ),
    );
    for t in ["home", "api"] {
        let l = format!("target={t}");
        assert_eq!(
            value_of(&rows, "app.probe_http.reachable", &l),
            Some(1.0),
            "{rows:?}"
        );
        assert_eq!(
            value_of(&rows, "app.probe_http.status_code", &l),
            Some(200.0)
        );
        assert!(value_of(&rows, "app.probe_http.response_ms", &l).is_some());
    }
}

#[test]
fn the_tcp_probe_definition_gives_up_and_connect_time_for_a_listener_and_down_for_a_closed_port() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap();
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let rows = run_against(
        "probe_tcp",
        &format!(
            "targets = [{{ name = \"open\", address = \"{open}\" }}, {{ name = \"shut\", address = \"{closed}\" }}]"
        ),
    );
    assert_eq!(
        value_of(&rows, "app.probe_tcp.reachable", "target=open"),
        Some(1.0)
    );
    assert!(value_of(&rows, "app.probe_tcp.connect_ms", "target=open").is_some());
    assert_eq!(
        value_of(&rows, "app.probe_tcp.reachable", "target=shut"),
        Some(0.0)
    );
    assert_eq!(
        value_of(&rows, "app.probe_tcp.connect_ms", "target=shut"),
        None
    );
}

#[test]
fn the_dns_probe_definition_resolves_the_local_name() {
    let rows = run_against(
        "probe_dns",
        "targets = [{ name = \"local\", address = \"localhost\" }]",
    );
    assert_eq!(
        value_of(&rows, "app.probe_dns.resolves", "target=local"),
        Some(1.0),
        "{rows:?}"
    );
    assert!(value_of(&rows, "app.probe_dns.answers", "target=local").unwrap() >= 1.0);
    assert!(value_of(&rows, "app.probe_dns.lookup_ms", "target=local").is_some());
}

#[cfg(unix)]
#[test]
fn the_tls_probe_definition_reports_the_days_left_on_a_certificate() {
    use super::probe_tests::{stamp, tls_server};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let Some(server) = tls_server::start(&stamp(now - 86_400), &stamp(now + 20 * 86_400)) else {
        eprintln!("skipped: no working `openssl` on this machine");
        return;
    };
    let rows = run_against(
        "probe_tls",
        &format!(
            "targets = [{{ name = \"site\", address = \"https://localhost:{}/\" }}]",
            server.port
        ),
    );
    assert_eq!(
        value_of(&rows, "app.probe_tls.reachable", "target=site"),
        Some(1.0),
        "{rows:?}"
    );
    let days = value_of(&rows, "app.probe_tls.days_until_expiry", "target=site").unwrap();
    assert!((19.5..=20.1).contains(&days), "{days}");
    assert!(value_of(&rows, "app.probe_tls.handshake_ms", "target=site").is_some());
}

// ── the catalog and the loader ───────────────────────────────────────────────────────────────────

struct DirStore {
    root: tempfile::TempDir,
}

impl DirStore {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
        }
    }
    fn put(&self, rel: &str, text: &str) {
        let path = self.root.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

impl ConfigStore for DirStore {
    fn data_dir(&self) -> std::path::PathBuf {
        self.root.path().join("data")
    }
    fn config_path(&self) -> std::path::PathBuf {
        self.root.path().join("agent.toml")
    }
}

#[test]
fn the_whole_catalog_is_known_and_disabled_with_no_table_of_the_operator() {
    let store = DirStore::new();
    store.put(
        "agent.toml",
        "server_id = \"s\"\nendpoint = \"https://e.test\"\n",
    );
    let registry = CollectorRegistry::new(Platform::Linux);
    let loaded = loader::register(&registry, &store);
    assert!(loaded.rejected.is_empty(), "{:?}", loaded.rejected);
    assert!(loaded.collectors.is_empty(), "no collector without a table");
    assert!(
        loaded.discovery.is_none(),
        "no discovery without a [discovery] table"
    );
    assert_eq!(loaded.origins.len(), 28);
    assert!(loaded.origins.values().all(|o| *o == Origin::Builtin));
    assert_eq!(
        loaded.parsed, 0,
        "an agent with no table parses none of the catalog (its text sits in the binary)"
    );
    assert!(registry.enabled().is_empty(), "nothing runs by itself");
    // and a table that names a catalog definition without enabling it registers it switched off, and only
    // that definition is parsed
    store.put(
        "agent.toml",
        "[collectors.cache]\ndefinition = \"redis\"\ntarget = \"http://127.0.0.1:9\"\n",
    );
    let registry = CollectorRegistry::new(Platform::Linux);
    let loaded = loader::register(&registry, &store);
    assert!(loaded.rejected.is_empty(), "{:?}", loaded.rejected);
    assert_eq!(loaded.collectors.len(), 1);
    assert_eq!(loaded.parsed, 1);
    assert!(registry.enabled().is_empty(), "enabled defaults to false");
    // the discovery reads the hints of every definition: it parses the rest
    store.put("agent.toml", "[discovery]\nenabled = false\n");
    let loaded = loader::load(&store);
    assert_eq!(loaded.parsed, 28);
    assert!(loaded.discovery.is_some() && loaded.rejected.is_empty());
}

#[test]
fn a_table_of_the_operator_runs_a_catalog_definition_with_no_file_of_definitions() {
    let stub = Stub::text(
        FIXTURES
            .iter()
            .find(|f| f.id == "redis")
            .map(|f| f.body)
            .unwrap(),
    );
    let store = DirStore::new();
    store.put(
        "agent.toml",
        &format!(
            "[collectors.cache]\ndefinition = \"redis\"\nenabled = true\ntarget = \"{}\"\n",
            stub.url("")
        ),
    );
    let registry = CollectorRegistry::new(Platform::Linux);
    let loaded = loader::register(&registry, &store);
    assert!(loaded.rejected.is_empty(), "{:?}", loaded.rejected);
    let enabled = registry.enabled();
    assert_eq!(enabled.len(), 1);
    let samples = enabled[0].1.collect(&CollectCtx::default());
    let rows: Vec<_> = samples.metrics.iter().map(row).collect();
    assert_eq!(
        value_of(&rows, "app.redis.clients_connected", ""),
        Some(8.0)
    );
    assert!(
        rows.iter().all(|r| r.1.contains("instance=cache")),
        "{rows:?}"
    );
}

#[test]
fn the_operators_own_definition_of_an_id_wins_over_the_catalogs() {
    let store = DirStore::new();
    store.put(
        "collectors/redis.toml",
        "schema = 1\nid = \"redis\"\nname = \"my redis\"\n[source]\nkind = \"openmetrics\"\n[metrics.x]\nexpr = \"my_metric\"\n",
    );
    let loaded = loader::load(&store);
    assert_eq!(loaded.origins.get("redis"), Some(&Origin::Local));
    assert_eq!(loaded.origins.get("mysql"), Some(&Origin::Builtin));
    assert_eq!(
        loaded.definitions, 1,
        "the count of the operator's own files, as before"
    );
}

/// A probe, run by hand (`cargo test s3_probe_footprint -- --ignored --nocapture`): what S3 adds to a default
/// start of the agent and to a run of the discovery on THIS machine. Prints; asserts nothing about the machine.
#[test]
#[ignore = "a probe: measures this machine, run by hand"]
fn s3_probe_footprint() {
    use std::time::Instant;
    let rss = || {
        std::fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with("VmRSS:"))
            .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let text_bytes: usize = BUILTIN.iter().map(|(_, t)| t.len()).sum();
    // two configurations: the default agent (no table: the catalog is not parsed) and one with a [discovery]
    // table (all 28 definitions are parsed for their hints). Three phases of growing length each: a leak shows
    // as an RSS that keeps growing with the number of loads, a heap high-water mark as one that stops.
    for (label, agent_toml) in [
        (
            "no table",
            "server_id = \"s\"\nendpoint = \"https://e.test\"\n",
        ),
        (
            "a [discovery] table (parses the catalog)",
            "[discovery]\nenabled = false\n",
        ),
    ] {
        let store = DirStore::new();
        store.put("agent.toml", agent_toml);
        let before = rss();
        let mut done = 0u32;
        for runs in [100u32, 300, 600] {
            let started = Instant::now();
            for _ in 0..runs {
                let loaded = loader::load(&store);
                assert_eq!(loaded.origins.len(), 28);
            }
            done += runs;
            let per_load = started.elapsed().as_secs_f64() * 1000.0 / f64::from(runs);
            println!(
                "S3-FOOTPRINT loader::load, {label}: {per_load:.3} ms per load (debug build), {done} loads so far, catalog text {text_bytes} bytes, rss {before} -> {} kB",
                rss()
            );
        }
    }
    // the discovery on this machine's own /proc, with and without the engine's socket
    let defs = catalog::definitions().0;
    for (label, docker) in [
        ("no engine socket", false),
        ("with the engine socket path", true),
    ] {
        let src = super::discovery::LocalSources::host(docker);
        let started = Instant::now();
        let mut found = 0;
        for _ in 0..50 {
            use super::discovery::Sources;
            let (l, c) = src.gather();
            found = super::discovery::suggest::suggest(&defs, &l, &c).len();
        }
        println!(
            "S3-FOOTPRINT discovery run ({label}): {:.3} ms per run (debug build), {found} suggestions, rss {} kB",
            started.elapsed().as_secs_f64() * 1000.0 / 50.0,
            rss()
        );
    }
}

// ── the descriptors ──────────────────────────────────────────────────────────────────────────────

#[test]
fn the_descriptors_list_every_metric_with_its_unit_kind_labels_and_hints() {
    let entries = descriptors::builtin_entries();
    assert_eq!(entries.len(), 28);
    let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
    let mut keys = BTreeSet::new();
    for e in &entries {
        assert_eq!(e.origin, "builtin");
        assert!(!e.metrics.is_empty());
        for m in &e.metrics {
            assert_eq!(m.key, format!("app.{}.{}", e.id, m.name));
            assert!(keys.insert(m.key.clone()), "{} twice", m.key);
            assert!(["gauge", "counter", "rate"].contains(&m.kind));
            assert!(m.labels.contains(&"instance".to_string()));
            let mut sorted = m.labels.clone();
            sorted.sort();
            assert_eq!(m.labels, sorted);
        }
    }
    let redis = entries.iter().find(|e| e.id == "redis").unwrap();
    let keys_metric = redis.metrics.iter().find(|m| m.name == "keys").unwrap();
    assert_eq!(keys_metric.labels, vec!["db", "instance"]);
    assert_eq!(keys_metric.unit, "keys");
    let evictions = redis
        .metrics
        .iter()
        .find(|m| m.name == "evicted_keys_per_s")
        .unwrap();
    assert_eq!(evictions.kind, "rate");
    assert!(redis
        .alerts
        .iter()
        .any(|a| a.id == "redis_down" && a.op == "lt" && a.severity == "critical"));
    assert_eq!(redis.discovery.as_ref().unwrap().ports, vec![6379]);
    let probe = entries.iter().find(|e| e.id == "probe_http").unwrap();
    assert!(probe.metrics[0].labels.contains(&"target".to_string()));
}

#[test]
fn the_descriptor_export_is_json_a_catalog_can_be_fed_from() {
    let entries = descriptors::builtin_entries();
    let json = descriptors::export_json(&entries);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["descriptor_format"], 1);
    let defs = value["definitions"].as_array().unwrap();
    assert_eq!(defs.len(), 28);
    let nginx = defs.iter().find(|d| d["id"] == "nginx").unwrap();
    assert_eq!(nginx["source"], "openmetrics");
    assert_eq!(nginx["interval_secs"], 10);
    assert_eq!(nginx["discovery"]["exporter_ports"][0], 9113);
    let metric = nginx["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "requests_per_s")
        .unwrap();
    assert_eq!(metric["key"], "app.nginx.requests_per_s");
    assert_eq!(metric["kind"], "rate");
    assert_eq!(metric["unit"], "requests/s");
    // the alert hint is DATA: op, threshold, for, severity
    let alert = &nginx["alerts"][0];
    assert_eq!(alert["op"], "lt");
    assert_eq!(alert["threshold"], 1.0);
    assert_eq!(alert["for_secs"], 60);
    assert_eq!(alert["severity"], "critical");
}

#[test]
fn the_discovery_hints_of_the_catalog_are_consistent() {
    for (id, _) in BUILTIN {
        let d = definition(id);
        let Some(h) = &d.discovery else { continue };
        if !h.exporter_ports.is_empty() {
            assert!(
                matches!(
                    d.source,
                    SourceDef::Openmetrics { .. } | SourceDef::HttpJson { .. }
                ),
                "{id}"
            );
        }
        // a definition a probe, statsd or log source reads has no service to look for
        assert!(
            !matches!(d.source, SourceDef::Probe { .. } | SourceDef::Statsd {}),
            "{id}"
        );
    }
    let with_hints = BUILTIN
        .iter()
        .filter(|(id, _)| definition(id).discovery.is_some())
        .count();
    assert_eq!(
        with_hints, 13,
        "13 of the 28 have something to look for on a host"
    );
    let _ = Arc::new(0); // (keeps the import list honest when a test above is removed)
}
