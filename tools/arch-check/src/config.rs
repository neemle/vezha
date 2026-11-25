//! The committed layer map (`ci/arch/architecture.toml`): the frozen artifact of rulebook 201.2 and the
//! input of this checker at once.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub settings: Settings,
    #[serde(default)]
    pub layer: Vec<Layer>,
    #[serde(default)]
    pub edge: Vec<Edge>,
    #[serde(default, rename = "crate")]
    pub krate: Vec<CrateDef>,
    #[serde(default)]
    pub module: Vec<Module>,
    #[serde(default)]
    pub forbid: Vec<Forbid>,
    #[serde(default)]
    pub allow_sql: Vec<AllowSql>,
    #[serde(default)]
    pub ignore: Vec<Ignore>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// A production file with more lines than this is a `file-size` finding (the count is its line count).
    pub size_limit_lines: usize,
    /// One crate name per line, `#` comments (the format of ci/baselines/banned-crates.txt), relative to the root.
    #[serde(default)]
    pub banned_crates_file: Option<String>,
    /// Rules that are counted and printed but never fail a mode and are not part of the baseline.
    #[serde(default)]
    pub informational_rules: Vec<String>,
    /// The Postgres adapter: raw SQL found here is `raw-sql-in-adapter` (the interim debt counter), not exempt.
    #[serde(default)]
    pub sql_adapter_globs: Vec<String>,
    /// Layers whose production code may hold NATS subject / Redis key / URL literals (the integration adapters).
    #[serde(default)]
    pub infra_allowed_layers: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrateDef {
    pub name: String,
    pub path: String,
    pub layer: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub glob: String,
    pub layer: String,
    /// Why the module is in this layer (documentation of the frozen map; not read by the checker).
    #[serde(default)]
    #[allow(dead_code)]
    pub note: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forbid {
    pub layers: Vec<String>,
    pub crates: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowSql {
    pub file: String,
    pub justification: String,
    pub approval: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ignore {
    pub file: String,
    pub rule: String,
    pub justification: String,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let config: Config = toml::from_str(text).map_err(|error| error.to_string())?;
        config.validate()?;
        Ok(config)
    }

    pub fn layer_names(&self) -> BTreeSet<&str> {
        self.layer.iter().map(|l| l.name.as_str()).collect()
    }

    pub fn edges(&self) -> BTreeSet<(String, String)> {
        self.edge
            .iter()
            .map(|e| (e.from.clone(), e.to.clone()))
            .collect()
    }

    fn validate(&self) -> Result<(), String> {
        let names = self.layer_names();
        if names.len() != self.layer.len() {
            return Err("two [[layer]] entries share a name".into());
        }
        if self.layer.iter().any(|l| l.description.trim().is_empty()) {
            return Err("a [[layer]] has an empty description".into());
        }
        let known = |layer: &str, what: &str| -> Result<(), String> {
            if names.contains(layer) {
                Ok(())
            } else {
                Err(format!("{what} names the undefined layer '{layer}'"))
            }
        };
        for edge in &self.edge {
            known(&edge.from, "an [[edge]] 'from'")?;
            known(&edge.to, "an [[edge]] 'to'")?;
            if edge.from == edge.to {
                return Err(format!(
                    "[[edge]] {0} -> {0}: a layer needs no edge to itself",
                    edge.from
                ));
            }
        }
        for c in &self.krate {
            known(&c.layer, &format!("[[crate]] {}", c.name))?;
        }
        for m in &self.module {
            known(&m.layer, &format!("[[module]] {}", m.glob))?;
        }
        for f in &self.forbid {
            for l in &f.layers {
                known(l, "a [[forbid]]")?;
            }
            if f.reason.trim().is_empty() {
                return Err("a [[forbid]] has no reason".into());
            }
        }
        for l in &self.settings.infra_allowed_layers {
            known(l, "settings.infra_allowed_layers")?;
        }
        for a in &self.allow_sql {
            if a.justification.trim().is_empty() || a.approval.trim().is_empty() {
                return Err(format!(
                    "[[allow_sql]] {} needs a justification AND an approval (rulebook 5.3.3 waiver)",
                    a.file
                ));
            }
        }
        for i in &self.ignore {
            if i.justification.trim().is_empty() {
                return Err(format!(
                    "[[ignore]] {} {} needs a justification",
                    i.file, i.rule
                ));
            }
            if !crate::RULES.iter().any(|(rule, _)| *rule == i.rule) {
                return Err(format!("[[ignore]] names the unknown rule '{}'", i.rule));
            }
        }
        for rule in &self.settings.informational_rules {
            if !crate::RULES.iter().any(|(r, _)| r == rule) {
                return Err(format!(
                    "settings.informational_rules names the unknown rule '{rule}'"
                ));
            }
        }
        // The edge list must be acyclic (rulebook 201.1).
        let mut graph: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for e in &self.edge {
            graph
                .entry(e.from.as_str())
                .or_default()
                .push(e.to.as_str());
        }
        for start in graph.keys() {
            let mut stack = vec![*start];
            let mut seen = BTreeSet::new();
            while let Some(node) = stack.pop() {
                for next in graph.get(node).into_iter().flatten() {
                    if next == start {
                        return Err(format!(
                            "the [[edge]] list has a cycle through layer '{start}'"
                        ));
                    }
                    if seen.insert(*next) {
                        stack.push(next);
                    }
                }
            }
        }
        Ok(())
    }
}
