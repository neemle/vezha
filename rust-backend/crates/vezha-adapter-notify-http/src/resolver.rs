//! Name resolution under the address rules (VEZHA-208 S7a): the one place a host NAME becomes the addresses the client connects to.
//!
//! The client's connector asks this resolver for every name (reqwest's `dns_resolver`), so the addresses that are CHECKED are the
//! addresses that are USED: there is no second lookup between the check and the connect for a rebinding answer to change (the
//! classic time-of-check / time-of-use gap of an SSRF filter that resolves once to look and again to connect). A name for which ANY
//! answer is refused is refused as a whole: a name that resolves to one public and one private address is exactly what a
//! rebinding probe serves, and picking the public one "this time" would only move the race.

use std::error::Error;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::ssrf::{BlockClass, HttpPolicy};

/// Turns a host name into addresses. [`SystemResolver`] is the production one; the tests bring scripted ones (rebinding, mixed
/// answers) without any DNS server.
#[async_trait]
pub trait HostResolver: Send + Sync {
    /// The addresses of `host`, in the order to try them.
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>>;
}

/// The operating system's resolver (`getaddrinfo` through tokio).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

#[async_trait]
impl HostResolver for SystemResolver {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let addrs = tokio::net::lookup_host((host, 0)).await?;
        Ok(addrs.map(|a| a.ip()).collect())
    }
}

/// The refusal of an address, carried through the connector's error chain so that the client can tell "refused by policy" from "could
/// not connect" without reading a message.
#[derive(Debug)]
pub(crate) struct GuardError(pub(crate) BlockClass);

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "address refused ({})", self.0.as_str())
    }
}

impl Error for GuardError {}

/// No address came back for the name.
#[derive(Debug)]
struct NoAddress;

impl fmt::Display for NoAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the name has no address")
    }
}

impl Error for NoAddress {}

pub(crate) struct GuardedResolver {
    pub(crate) inner: Arc<dyn HostResolver>,
    pub(crate) policy: Arc<HttpPolicy>,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let inner = self.inner.clone();
        let policy = self.policy.clone();
        Box::pin(async move {
            let ips = inner
                .resolve(name.as_str())
                .await
                .map_err(|e| Box::new(e) as Box<dyn Error + Send + Sync>)?;
            if ips.is_empty() {
                return Err(Box::new(NoAddress) as Box<dyn Error + Send + Sync>);
            }
            for ip in &ips {
                if let Err(class) = policy.check_ip(*ip) {
                    return Err(Box::new(GuardError(class)) as Box<dyn Error + Send + Sync>);
                }
            }
            // port 0: the connector puts the URL's port in
            let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}
