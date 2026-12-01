//! SSL certificates: days until expiry of the certificates of the web servers' configurations and of
//! the well-known certificate directories (VEZHA-208 S1: the collector of `metrics/ssl.rs`). The scan
//! is expensive (it asks `nginx -T`, reads files), so the scanner keeps its result for a minute; the
//! cache is the scanner's own, not a process-wide one.

use crate::metrics::ssl::SslScanner;
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::wire::CollectionFeature;

pub struct SslCollector {
    scanner: SslScanner,
}

impl SslCollector {
    pub fn new() -> Self {
        Self {
            scanner: SslScanner::new(),
        }
    }
}

impl Collector for SslCollector {
    fn describe(&self) -> CollectorSpec {
        let mut spec = CollectorSpec::native("ssl", Some(CollectionFeature::Ssl as i32));
        // a rescan runs a program and reads many files: a minute is its own bound
        spec.timeout = std::time::Duration::from_secs(60);
        spec
    }

    /// `ssl.days_until_expiry` per certificate (`source`, `vhost`, ...).
    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        Samples::metrics(self.scanner.collect())
    }
}
