//! The settings of the relay: the `SMTP_*` values of today's `SmtpConfig`, plus the TLS mode.
//!
//! Where they come from stays with the caller (the composition root reads `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`,
//! `SMTP_FROM`); [`SmtpSettings::from_values`] is the one place that says what the values mean (VEZHA-36 O4: today the rule is
//! written twice, `AppConfig::from_lookup` and the notification worker's start, and the two differ on the quotes around `SMTP_FROM`).
//! The secret never leaves the value: `Debug` shows the host and the port and nothing that is a credential or an address.

use std::fmt;

/// The submission port `SMTP_PORT` falls back to (today's `unwrap_or(587)`).
pub const DEFAULT_PORT: u16 = 587;

/// How the connection to the relay is protected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Tls {
    /// STARTTLS is REQUIRED: a relay that does not offer it, or answers its `STARTTLS` badly, fails the send before the credentials
    /// or the mail are sent (lettre's `Tls::Required`: today's `starttls_relay`). The certificate is checked against the bundled
    /// webpki roots and the host name, plus the extra roots (private-CA relays), which are empty by default.
    StartTlsRequired {
        /// DER certificates trusted in addition to the webpki roots (empty: today's behaviour).
        extra_roots: Vec<Vec<u8>>,
    },
    /// No TLS at all, for a relay on THIS machine (`127.0.0.1`, `::1`, `localhost`): the tests of the backend's call sites point it at
    /// their stub (today's `#[cfg(test)]` seam `mail_stub::checked_host`). A host that is not loopback is refused at send time.
    PlaintextLoopback,
}

/// The relay and the sender.
#[derive(Clone)]
pub struct SmtpSettings {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    pub(crate) pass: String,
    pub(crate) from: String,
    pub(crate) tls: Tls,
}

impl SmtpSettings {
    /// A relay reached with STARTTLS required (the only mode production uses). `from` is parsed at SEND time, as today: a sender
    /// that does not parse is a `MailStage::InvalidFrom` failure of every send, never a failure of the construction.
    pub fn new(
        host: impl Into<String>,
        port: u16,
        user: impl Into<String>,
        pass: impl Into<String>,
        from: impl Into<String>,
    ) -> Self {
        SmtpSettings {
            host: host.into(),
            port,
            user: user.into(),
            pass: pass.into(),
            from: from.into(),
            tls: Tls::StartTlsRequired {
                extra_roots: Vec::new(),
            },
        }
    }

    /// The settings the `SMTP_*` values mean: `None` (no mail) unless BOTH the host and the sender are set; the port is the
    /// submission port 587 when it is unset or is not a port number; the user and the password are empty when unset; the quotes
    /// around the sender are dropped (Docker env files do not strip them). This is `AppConfig::from_lookup`'s rule.
    pub fn from_values(
        host: Option<String>,
        from: Option<String>,
        port: Option<String>,
        user: Option<String>,
        pass: Option<String>,
    ) -> Option<Self> {
        // a BLANK host or sender is no relay (VEZHA-36 O4b, QA-F5): `stack.yml` passes `SMTP_HOST: ${VEZHA_SMTP_HOST}`, which compose
        // turns into an EMPTY string for a deployment without mail, and "mail is on, every send fails (and is retried)" is the wrong
        // reading of that; the quotes of the sender are dropped first, so a sender that is only quotes is blank too
        let host = host.filter(|h| !h.trim().is_empty())?;
        let from = from?;
        let from = from.trim_matches('"');
        if from.trim().is_empty() {
            return None;
        }
        Some(SmtpSettings::new(
            host,
            port.and_then(|p| p.parse().ok()).unwrap_or(DEFAULT_PORT),
            user.unwrap_or_default(),
            pass.unwrap_or_default(),
            from,
        ))
    }

    /// Also trusts the DER certificate `der` as a root (a relay behind a private CA, the tests' CA). The webpki roots stay trusted
    /// and the host name is still checked. Not used by the backend: nothing in production calls this.
    #[must_use]
    pub fn with_extra_root_der(mut self, der: Vec<u8>) -> Self {
        if let Tls::StartTlsRequired { extra_roots } = &mut self.tls {
            extra_roots.push(der);
        }
        self
    }

    /// No TLS, for a relay on this machine only (see [`Tls::PlaintextLoopback`]). For tests: production never calls it; a
    /// host that is not loopback makes every send fail with `MailStage::RelaySetup` before any connection is made.
    #[must_use]
    pub fn plaintext_loopback_for_tests(mut self) -> Self {
        self.tls = Tls::PlaintextLoopback;
        self
    }

    /// The host of the relay.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port of the relay.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The sender as configured (what every mail says in `From:`: public by nature, unlike the credentials, which have no getter). The
    /// composition root logs it once at start (`SMTP configured`, as before); `Debug` still redacts it.
    pub fn sender(&self) -> &str {
        &self.from
    }
}

impl fmt::Debug for SmtpSettings {
    /// The relay, never a credential or an address.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpSettings")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &"<redacted>")
            .field("pass", &"<redacted>")
            .field("from", &"<redacted>")
            .field(
                "tls",
                &match &self.tls {
                    Tls::StartTlsRequired { extra_roots } => {
                        format!("StartTlsRequired(extra_roots: {})", extra_roots.len())
                    }
                    Tls::PlaintextLoopback => "PlaintextLoopback".to_string(),
                },
            )
            .finish()
    }
}

/// Whether `host` is this machine (exactly what `mail_stub::checked_host` accepts today).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "localhost" || host == "::1"
}
