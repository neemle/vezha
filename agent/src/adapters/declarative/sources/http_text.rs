//! The `http_text` source (VEZHA-208 S4a): a GET of the plain-text page the operator configured, read
//! with the extractors of `text.rs` (`kv`, `col`, `csv`, `re`). It is the text-only sources that need no
//! exporter: nginx `stub_status`, Apache `mod_status` `?auto`, HAProxy `;csv`, PHP-FPM `pm.status_path`.
//!
//! It is the same client as the other HTTP sources (`net.rs`) with the same rules, each with a test:
//! the target is the operator's `[collectors.<id>]` `target` (never the definition's), `http` or
//! `https` with no credentials in the URL, a bearer token or a basic password only from a file (never over
//! plain `http` to another host), a redirect only to the same origin, no proxy, the name lookup and the
//! whole request bounded by the timeout, the body by `max_response_bytes`, and a failure is a class
//! (`connect`, `timeout`, `status`, `too_large`, `parse`), never a URL, a header or a body.

use std::time::Instant;

use super::text::{TextEngine, TextFormat};
use super::{HttpTarget, Source, SourceError};
use crate::adapters::declarative::binding::Plan;
use crate::adapters::declarative::emit::Emitter;

const ACCEPT: &str = "text/plain, text/csv;q=0.9, */*;q=0.1";

pub struct HttpTextSource {
    target: HttpTarget,
    engine: TextEngine,
}

impl HttpTextSource {
    pub fn new(plan: &Plan) -> Result<Self, String> {
        let format = match TextFormat::of(&plan.definition.source) {
            Some(f) => f?,
            None => return Err("not a text source".into()),
        };
        Ok(Self {
            target: HttpTarget::from_plan(plan)?,
            engine: TextEngine::new(plan, format)?,
        })
    }

    /// The lookups of the target, replaced (a test gives it a resolver that hangs).
    #[cfg(test)]
    pub fn with_lookups(mut self, lookups: crate::adapters::declarative::net::Lookups) -> Self {
        self.target = self.target.with_lookups(lookups);
        self
    }
}

impl Source for HttpTextSource {
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError> {
        let body = self.target.fetch(ACCEPT)?;
        self.engine.map(&body, em, started)
    }

    fn stop(&self) {
        self.engine.clear();
    }
}
