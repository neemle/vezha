//! What a verified pack may contain (VEZHA-208 S3): the content policy, applied AFTER the signature and
//! the hashes verified (format.rs) and BEFORE anything of the pack reaches the loader. A pack is all or
//! nothing: one definition that breaks a rule rejects the whole pack, so a publisher's mistake never
//! leaves half a pack installed.
//!
//! A pack carries DEFINITIONS and nothing else. The definition schema has no field for `enabled`, a
//! target, an address, a file to read (but a `/proc` or `/sys` path of `file_parse`, held here to an
//! ALLOWLIST), a credential or a command, and every table refuses keys it does not know, so a signed
//! pack cannot carry any of them either: the schema is the same one an operator's local definition is
//! read with. Enabling is, and stays, the operator's `[collectors.<id>]` table.
//!
//! Beyond the schema, for a definition from outside:
//!
//! * the entry is named `<id>.toml` (an id cannot hide behind another name) and its `schema` is the
//!   manifest's;
//! * a `file_parse` path is on the allowlist (`file_parse::check_pack_path`);
//! * every pattern of a `log_parse` or `file_parse` metric is cheap: 4 KiB of letters and 4 KiB of mixed
//!   text in at most 100 ms each (S2 QA F-11: an engine that is linear in its input can still have a
//!   large constant);
//! * the definition does not ask to run more often than every 5 s, nor to emit more than 2000 points a run
//!   by default (the operator's table can still override both, for a collector the operator chose).

use super::format::{PackError, VerifiedPack};
use crate::adapters::declarative::definition::{Definition, SourceDef};
use crate::adapters::declarative::pattern;
use crate::adapters::declarative::sources::{file_parse, text};

/// The fastest a definition of a pack runs by default.
pub const MIN_PACK_INTERVAL_SECS: u64 = 5;
/// The most points a definition of a pack emits by default.
pub const MAX_PACK_SERIES_BUDGET: usize = 2000;

fn refuse<T>(entry: &str, why: &str) -> Result<T, PackError> {
    Err(PackError::Definition(format!("{entry}: {why}")))
}

/// Parse and check the definitions of a verified pack. The first problem rejects the pack.
pub fn definitions_of(pack: &VerifiedPack) -> Result<Vec<Definition>, PackError> {
    let mut out = Vec::with_capacity(pack.entries.len());
    for entry in &pack.entries {
        let def = match Definition::from_toml(&entry.text) {
            Ok(def) => def,
            Err(e) => return refuse(&entry.name, &e.to_string()),
        };
        check_definition(&entry.name, &def, pack.schema)?;
        out.push(def);
    }
    Ok(out)
}

/// The source kinds a pack may carry, decided by an EXHAUSTIVE match (VEZHA-208 S4a, the S3 handover "refuse
/// any exec source in a pack's policy before adding one"): a new `SourceDef` variant does not compile until
/// someone has decided here whether a pack may carry it. None of the kinds below starts a program: the schema
/// has no `exec`, `command` (the `tcp_text` command is a few read-only verbs written to a socket, see
/// `sources/tcp_text.rs`), `shell` or `script` source, and a document that names one does not parse.
fn source_allowed_in_pack(source: &SourceDef) -> bool {
    match source {
        SourceDef::Openmetrics { .. }
        | SourceDef::HttpJson { .. }
        | SourceDef::Statsd {}
        | SourceDef::LogParse {}
        | SourceDef::FileParse { .. }
        | SourceDef::Probe { .. }
        | SourceDef::HttpText { .. }
        | SourceDef::TcpText { .. }
        | SourceDef::Snmp { .. } => true,
    }
}

/// The rules of the module documentation for one definition.
pub fn check_definition(entry_name: &str, def: &Definition, schema: u32) -> Result<(), PackError> {
    if !source_allowed_in_pack(&def.source) {
        return refuse(entry_name, "this source kind may not be carried by a pack");
    }
    if format!("{}.toml", def.id) != entry_name {
        return refuse(
            entry_name,
            "the entry is not named after the id of its definition",
        );
    }
    if def.schema != schema {
        return refuse(entry_name, "the definition's schema is not the manifest's");
    }
    if def.interval_secs() < MIN_PACK_INTERVAL_SECS {
        return refuse(
            entry_name,
            "a definition of a pack runs at most every 5 seconds",
        );
    }
    if def.series_budget() > MAX_PACK_SERIES_BUDGET {
        return refuse(
            entry_name,
            "a definition of a pack emits at most 2000 points a run",
        );
    }
    if let SourceDef::FileParse { path: Some(path) } = &def.source {
        if let Err(why) = file_parse::check_pack_path(path) {
            return refuse(entry_name, &why);
        }
    }
    if matches!(
        def.source,
        SourceDef::LogParse {} | SourceDef::FileParse { .. }
    ) {
        for (name, metric) in &def.metrics {
            let re = match pattern::compile(&metric.expr) {
                Ok(re) => re,
                Err(why) => return refuse(entry_name, &why),
            };
            if !pattern::cost_is_acceptable(&re) {
                return refuse(
                    entry_name,
                    &format!("the pattern of metric `{name}` is too slow on a 4 KiB line"),
                );
            }
        }
    }
    // (S4a) the `re <pattern>` metrics of a text source are held to the same cost as those of file_parse
    if matches!(
        def.source,
        SourceDef::HttpText { .. } | SourceDef::TcpText { .. }
    ) {
        for (name, metric) in &def.metrics {
            let Ok(text::Expr::Re { pattern: source }) = text::parse_expr(&metric.expr) else {
                continue;
            };
            let re = match pattern::compile(&source) {
                Ok(re) => re,
                Err(why) => return refuse(entry_name, &why),
            };
            if !pattern::cost_is_acceptable(&re) {
                return refuse(
                    entry_name,
                    &format!("the pattern of metric `{name}` is too slow on a 4 KiB line"),
                );
            }
        }
    }
    Ok(())
}
