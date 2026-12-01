//! The ONE HTTP client of the fourteen channels (VEZHA-208 S7a), and everything that makes it safe to point at an address a user typed.
//!
//! What it enforces, in the order a request meets it:
//!
//! 1. the URL rules of [`crate::ssrf::check_url`] (https, no userinfo, no literal address in a refused range, no refused name);
//! 2. the name is resolved by the guarded resolver ([`crate::resolver`]) and the connection is made to the addresses it vetted;
//! 3. NO environment proxy (`no_proxy`: a proxy would do the connecting, and the address rules would apply to the proxy, not to the
//!    destination), NO redirect (a 3xx answer is [`ChannelErrorKind::Redirected`]; following it would walk around every rule above),
//!    no connection reuse (`pool_max_idle_per_host(0)`: one exchange, one connection);
//! 4. a connect timeout and a total timeout, both from the caller's [`SendLimits`] (the total one also bounds reading the body);
//! 5. a cap on the size of the answer (a declared length over it fails at once; a body that grows past it stops being read) and on
//!    the size of the request.
//!
//! What it never does: put a URL, a query string, a header value or a reply body into an error or a log line. `reqwest::Error`'s own
//! text carries the URL, so no error of the client is ever printed: it is classified by what it IS (timeout, refused by the guard,
//! connect failure) and the fixed text of that class is what the caller sees.

use std::collections::HashMap;
use std::error::Error as StdError;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::{Client, Url};
use vezha_application::{ChannelError, ChannelErrorKind, SendLimits};

use crate::classify::parse_retry_after;
use crate::resolver::{GuardError, GuardedResolver, HostResolver, SystemResolver};
use crate::ssrf::{HttpPolicy, check_url};

/// The methods the channels use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Post,
    Put,
}

/// A request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Body {
    /// JSON bytes, sent as `application/json`.
    Json(Vec<u8>),
    /// A form, sent as `application/x-www-form-urlencoded`.
    Form(Vec<(String, String)>),
}

/// One request, as a channel builds it (pure data: the tests compare it without a socket). Its `Debug` is hand-written: the URL
/// and the header values are secrets.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct HttpRequest {
    pub(crate) method: Method,
    pub(crate) url: Url,
    pub(crate) headers: Vec<(&'static str, String)>,
    pub(crate) basic_auth: Option<(String, String)>,
    pub(crate) body: Body,
}

impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field(
                "headers",
                &self.headers.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// An answer: the status, the advised wait of a 429 and the body (at most the cap).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) retry_after: Option<Duration>,
    pub(crate) body: Vec<u8>,
}

/// The client. Cheap to share: the channels hold it in an `Arc`.
pub struct HttpClient {
    policy: Arc<HttpPolicy>,
    resolver: Arc<dyn HostResolver>,
    /// One `reqwest::Client` per connect timeout in use (reqwest fixes the connect timeout at build time; the callers use one or two).
    clients: Mutex<HashMap<u128, Client>>,
}

impl HttpClient {
    /// A client under `policy` that resolves names with the system resolver.
    pub fn new(policy: HttpPolicy) -> Self {
        Self::with_resolver(policy, Arc::new(SystemResolver))
    }

    /// A client under `policy` that resolves names with `resolver` (the tests' scripted answers).
    pub fn with_resolver(policy: HttpPolicy, resolver: Arc<dyn HostResolver>) -> Self {
        HttpClient {
            policy: Arc::new(policy),
            resolver,
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// The policy the client enforces.
    pub fn policy(&self) -> &HttpPolicy {
        &self.policy
    }

    fn client_for(&self, connect_timeout: Duration) -> Result<Client, ChannelError> {
        let key = connect_timeout.as_millis();
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(client) = clients.get(&key) {
            return Ok(client.clone());
        }
        let built = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(GuardedResolver {
                inner: self.resolver.clone(),
                policy: self.policy.clone(),
            }))
            .connect_timeout(connect_timeout)
            .pool_max_idle_per_host(0)
            .https_only(!self.policy.is_local_test())
            .user_agent("vezha-notify/1")
            .build()
            .map_err(|_| {
                ChannelError::new(
                    ChannelErrorKind::Network,
                    "the HTTP client could not be built",
                )
            })?;
        // a handful of distinct connect timeouts at most; a flood of them would be a caller bug, not a reason to grow
        if clients.len() >= 8 {
            clients.clear();
        }
        clients.insert(key, built.clone());
        Ok(built)
    }

    /// Sends `request` within `limits`. Never follows a redirect; never returns more than the cap of body.
    pub(crate) async fn exchange(
        &self,
        request: HttpRequest,
        limits: SendLimits,
    ) -> Result<HttpResponse, ChannelError> {
        check_url(&request.url, &self.policy, "destination")?;
        let client = self.client_for(limits.connect_timeout)?;
        let mut builder = match request.method {
            Method::Post => client.post(request.url.clone()),
            Method::Put => client.put(request.url.clone()),
        }
        .timeout(limits.total_timeout);
        for (name, value) in &request.headers {
            builder = builder.header(*name, value.as_str());
        }
        if let Some((user, password)) = &request.basic_auth {
            builder = builder.basic_auth(user, Some(password));
        }
        builder = match &request.body {
            Body::Json(bytes) => {
                if bytes.len() > self.policy.max_request_bytes() {
                    return Err(ChannelError::new(
                        ChannelErrorKind::Rejected,
                        "the request is too large",
                    ));
                }
                builder
                    .header("content-type", "application/json")
                    .body(bytes.clone())
            }
            Body::Form(pairs) => builder.form(pairs),
        };
        let cap = self.policy.max_response_bytes();
        let exchange = async {
            let mut response = builder.send().await.map_err(classify_error)?;
            let status = response.status().as_u16();
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after);
            if (300..400).contains(&status) {
                // never read, never follow
                return Ok(HttpResponse {
                    status,
                    retry_after,
                    body: Vec::new(),
                });
            }
            if response.content_length().is_some_and(|n| n > cap as u64) {
                return Err(too_large());
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(classify_error)? {
                if body.len() + chunk.len() > cap {
                    return Err(too_large());
                }
                body.extend_from_slice(&chunk);
            }
            Ok(HttpResponse {
                status,
                retry_after,
                body,
            })
        };
        match tokio::time::timeout(limits.total_timeout, exchange).await {
            Ok(result) => result,
            Err(_) => Err(ChannelError::new(
                ChannelErrorKind::Timeout,
                "the total timeout ended the exchange",
            )),
        }
    }
}

fn too_large() -> ChannelError {
    ChannelError::new(
        ChannelErrorKind::ResponseTooLarge,
        "the answer is larger than the cap",
    )
}

/// A `reqwest` error by what it IS. Its own text is never used (it holds the URL).
fn classify_error(error: reqwest::Error) -> ChannelError {
    let mut source: Option<&(dyn StdError + 'static)> = Some(&error);
    while let Some(current) = source {
        if let Some(guard) = current.downcast_ref::<GuardError>() {
            return ChannelError::new(
                ChannelErrorKind::Blocked,
                format!("the address is refused ({})", guard.0.as_str()),
            );
        }
        source = current.source();
    }
    if error.is_timeout() {
        ChannelError::new(ChannelErrorKind::Timeout, "timeout")
    } else if error.is_builder() {
        ChannelError::new(
            ChannelErrorKind::InvalidConfig,
            "the request could not be built (a header value?)",
        )
    } else if error.is_redirect() {
        ChannelError::new(ChannelErrorKind::Redirected, "redirect refused")
    } else if error.is_connect() {
        ChannelError::new(ChannelErrorKind::Network, "connect failed")
    } else {
        ChannelError::new(ChannelErrorKind::Network, "the exchange failed")
    }
}
