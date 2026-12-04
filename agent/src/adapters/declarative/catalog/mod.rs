//! The built-in collector catalog (VEZHA-208 S3): the definitions that ship inside the agent binary.
//!
//! Every file of `agent/collectors/catalog/` is one definition (`schema = 1`), written clean-room from the
//! PUBLIC documentation of the service or its exporter, which each file cites in its header; none names an
//! address (a definition has no field for one), and none of them RUNS: a definition is only known to the
//! agent, it becomes a collector when the operator writes `[collectors.<id>]` with `enabled = true` and a
//! target of their own. All of the catalog is therefore DISABLED by default, by construction, and the
//! agent with the catalog behaves exactly as the agent without it until a table is written.
//!
//! The precedence of definitions with one id (the first wins): the operator's own `collectors/*.toml`,
//! then the active signed pack (`pack/`), then this catalog.
//!
//! [`descriptors`] turns the definitions into the machine-readable table the frontend's metric catalog
//! (S13a) and the backend's default charts and alerts are fed from, in the way `HOST_METRICS` does it for
//! the host keys.

pub mod descriptors;

use super::definition::Definition;

macro_rules! builtin {
    ($($id:literal),+ $(,)?) => {
        &[$(($id, include_str!(concat!("../../../../collectors/catalog/", $id, ".toml")))),+]
    };
}

/// `(id, text)` of every built-in definition, by id.
pub const BUILTIN: &[(&str, &str)] = builtin![
    "apache",
    "apache_status",
    "docker",
    "elasticsearch",
    "etcd",
    "haproxy",
    "haproxy_stats",
    "memcached",
    "memcached_stats",
    "mysql",
    "nginx",
    "nginx_status",
    "php_fpm",
    "php_fpm_status",
    "postgres",
    "probe_dns",
    "probe_http",
    "probe_tcp",
    "probe_tls",
    "prometheus",
    "rabbitmq",
    "redis",
    "redis_info",
    "snmp_host_resources",
    "snmp_if_mib",
    "snmp_system",
    "snmp_ucd_snmp",
    "traefik",
];

/// One built-in definition, parsed (the loader parses a definition when a table or the discovery asks).
pub fn parse_one(id: &str) -> Result<Definition, String> {
    let (_, text) = BUILTIN
        .iter()
        .find(|(i, _)| *i == id)
        .ok_or_else(|| "not a built-in definition".to_string())?;
    match Definition::from_toml(text) {
        Ok(def) if def.id == id => Ok(def),
        Ok(_) => Err("the id is not the file name".to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// The built-in definitions, parsed. A text that does not parse is a defect of the build (a test fails on
/// it); at run time it is skipped and named in the second list, never fatal.
pub fn definitions() -> (Vec<Definition>, Vec<(&'static str, String)>) {
    let mut ok = Vec::with_capacity(BUILTIN.len());
    let mut bad = Vec::new();
    for (id, text) in BUILTIN {
        match Definition::from_toml(text) {
            Ok(def) if def.id == *id => ok.push(def),
            Ok(_) => bad.push((*id, "the id is not the file name".to_string())),
            Err(e) => bad.push((*id, e.to_string())),
        }
    }
    (ok, bad)
}
