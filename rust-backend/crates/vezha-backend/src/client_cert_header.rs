//! The forwarded client certificate as a SECOND factor of the agent identity (VEZHA-177, slice M1).
//!
//! The certificate `MintCert` issues authenticates nothing by itself: both gRPC servers are plain
//! h2c behind the reverse proxy and no client certificate is requested at the TLS layer of this
//! process. This module lets the owner turn the proxy's TLS layer into evidence: the proxy
//! (Traefik `passTLSClientCert`) forwards the certificate the client presented in
//! `X-Forwarded-Tls-Client-Cert`, and the APPLICATION verifies it (chain to the CA this backend
//! itself mints with, validity, client-auth usage, the server id it names, revocation). Nothing is
//! trusted from the header's other fields (`X-Forwarded-Tls-Client-Cert-Info` is never read: it is
//! derived from the certificate and adds nothing a verifier needs).
//!
//! * `CLIENT_CERT_MODE=off` (the default): nothing is read, nothing is counted, nothing changes.
//! * `observe`: the certificate is verified for every hello and every renewal, the outcome is
//!   counted (`vezha_agent_client_cert_total{outcome}`) and logged once per server per hour, and
//!   the call is NEVER refused because of it.
//! * `enforce`: a call whose outcome is not `ok` is refused with the one uniform refusal of every
//!   identity failure.
//!
//! The header can be sent by anyone who reaches the backend, so it is read ONLY when a request also
//! carries the shared secret the proxy injects (`X-Vezha-Proxy-Secret`, `CLIENT_CERT_PROXY_SECRET`):
//! without a configured secret, or without the right one, the certificate header is ignored
//! entirely (a forged certificate is then no more than a counted `bad_secret`). Whether the proxy
//! strips a client-supplied copy of the header is the proxy's job; the secret makes forging
//! impossible even when it does not.
//!
//! The pure part (parse and verify) is [`inspect`]; the revocation lookup is the one database
//! statement of this module ([`is_revoked`]); the wiring is in `grpc_modes.rs`.

use std::time::Duration;

use axum::http::{HeaderMap, HeaderName};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use tokio_postgres::Client;
use tracing::error;
use uuid::Uuid;

/// The header the proxy puts the client's certificate in (Traefik's `passTLSClientCert`, `pem`).
pub(crate) const CERT_HEADER: &str = "x-forwarded-tls-client-cert";
/// The header the proxy injects with the shared secret.
pub(crate) const SECRET_HEADER: &str = "x-vezha-proxy-secret";
/// The longest certificate header (raw, before decoding) that is looked at.
pub(crate) const MAX_HEADER_BYTES: usize = 8 * 1024;
/// The longest DER certificate that is looked at (a certificate of this CA is about 400 bytes).
pub(crate) const MAX_DER_BYTES: usize = 4 * 1024;
/// The shortest proxy secret that is accepted (bytes): a shorter one is treated as not set.
pub(crate) const MIN_SECRET_BYTES: usize = 16;
/// The prefix of the SAN URI `ca::mint_agent_cert` writes.
const SPIFFE_PREFIX: &str = "spiffe://vezha/server/";
/// How far (seconds) this verifier's clock may be BEHIND the clock that minted a certificate
/// (`notBefore` is accepted up to this far in the future). `ca::AGENT_CERT_BACKDATE_SECS` is the
/// same figure on the minting side.
pub(crate) const CLOCK_SKEW_SECS: i64 = 60;
/// One log line per server per this long.
pub(crate) const LOG_INTERVAL: Duration = Duration::from_secs(3600);
/// How many servers the log gate remembers.
pub(crate) const LOG_SERVERS: usize = 4096;

/// DER of the extended key usage `id-kp-clientAuth` (1.3.6.1.5.5.7.3.2).
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
/// DER of `id-at-commonName` (2.5.4.3) and `id-ce-subjectAltName` (2.5.29.17).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// What the process does with the forwarded certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum ClientCertMode {
    /// Nothing is read or counted (the default).
    #[default]
    Off,
    /// Verified, counted and logged, never refused.
    Observe,
    /// A call without a verified certificate of its own server is refused.
    Enforce,
}

impl ClientCertMode {
    /// The `mode` label of `vezha_agent_client_cert_mode` (the same words the variable takes).
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }

    /// `off`, `observe` or `enforce` (any case, blanks ignored); unset or blank is `off`.
    /// Anything else is an error: the caller falls back to `off` (see [`ClientCertConfig`]).
    pub(crate) fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::Off);
        };
        match raw.to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "observe" => Ok(Self::Observe),
            "enforce" => Ok(Self::Enforce),
            _ => Err(format!(
                "CLIENT_CERT_MODE must be `off`, `observe` or `enforce`, got {raw:?}"
            )),
        }
    }
}

/// The settings of one process: the mode and the proxy secret.
#[derive(Clone, Default)]
pub(crate) struct ClientCertConfig {
    pub(crate) mode: ClientCertMode,
    /// `CLIENT_CERT_PROXY_SECRET`, at least [`MIN_SECRET_BYTES`] long; `None` when unset or too short.
    secret: Option<Vec<u8>>,
}

impl ClientCertConfig {
    /// A config of the tests (and of nothing else): the mode and the secret as given.
    #[cfg(test)]
    pub(crate) fn new(mode: ClientCertMode, secret: Option<&str>) -> Self {
        Self {
            mode,
            secret: secret
                .map(|s| s.as_bytes().to_vec())
                .filter(|s| s.len() >= MIN_SECRET_BYTES),
        }
    }

    /// The settings of the process (an environment lookup). By default NEVER stops the start and
    /// never reaches `enforce` by accident: an unreadable mode is `off` with an `ERROR` (the
    /// ingress must not refuse every agent because of a typo, and a typo must not switch
    /// enforcement on); `enforce` without a usable proxy secret would refuse every agent (no header
    /// could ever be believed), so it is `off` with an `ERROR` too; `observe` without a secret only
    /// counts `not_forwarded`, with a `WARN`. The secret value is never logged.
    ///
    /// That fallback is silent for an operator who looks only at the deployment, so two things
    /// show it: the EFFECTIVE mode is exported as `vezha_agent_client_cert_mode{mode}` and logged
    /// at start, and `CLIENT_CERT_STRICT_START=1` (default `0`) turns the fallback into a refusal:
    /// the process does not start when the mode asked for cannot be honoured (an `enforce` without
    /// a usable secret, or a mode value that cannot be read: it might have been `enforce`). A
    /// value of `CLIENT_CERT_STRICT_START` other than `0`/`1`/`false`/`true` also stops the start.
    pub(crate) fn from_lookup_checked(
        lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let strict = strict_start(lookup)?;
        let (config, not_honoured) = Self::resolve(lookup);
        match not_honoured {
            Some(reason) if strict => Err(format!(
                "CLIENT_CERT_STRICT_START=1 and {reason}: refusing to start"
            )),
            _ => Ok(config),
        }
    }

    /// TEST-ONLY: the degrading settings (the strict flag is not looked at).
    #[cfg(test)]
    pub(crate) fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Self {
        Self::resolve(lookup).0
    }

    /// The settings that the process would run with, and the reason (if any) why the mode that was
    /// asked for cannot be honoured. Logs; refuses nothing.
    fn resolve(lookup: &dyn Fn(&str) -> Option<String>) -> (Self, Option<String>) {
        let secret = lookup("CLIENT_CERT_PROXY_SECRET")
            .map(|s| s.trim().as_bytes().to_vec())
            .filter(|s| !s.is_empty());
        let secret_usable = secret.as_ref().is_some_and(|s| s.len() >= MIN_SECRET_BYTES);
        if secret.is_some() && !secret_usable {
            error!(
                "CLIENT_CERT_PROXY_SECRET is shorter than {MIN_SECRET_BYTES} bytes: it is treated as not set"
            );
        }
        let secret = secret.filter(|s| s.len() >= MIN_SECRET_BYTES);
        let mut not_honoured = None;
        let mode = match ClientCertMode::parse(lookup("CLIENT_CERT_MODE").as_deref()) {
            Ok(mode) => mode,
            Err(message) => {
                error!("{message}; using `off`");
                not_honoured = Some(message);
                ClientCertMode::Off
            }
        };
        let config = match (mode, secret.is_some()) {
            (ClientCertMode::Enforce, false) => {
                error!(
                    "CLIENT_CERT_MODE=enforce needs CLIENT_CERT_PROXY_SECRET (at least {MIN_SECRET_BYTES} bytes): without it no forwarded certificate can be believed and every agent would be refused; using `off`"
                );
                not_honoured = Some(format!(
                    "CLIENT_CERT_MODE=enforce needs CLIENT_CERT_PROXY_SECRET (at least {MIN_SECRET_BYTES} bytes)"
                ));
                Self::default()
            }
            (ClientCertMode::Observe, false) => {
                tracing::warn!(
                    "CLIENT_CERT_MODE=observe without CLIENT_CERT_PROXY_SECRET: every call is counted as not_forwarded"
                );
                Self { mode, secret }
            }
            _ => Self { mode, secret },
        };
        tracing::info!(
            effective_mode = config.mode.label(),
            honoured = not_honoured.is_none(),
            "forwarded client certificate: effective CLIENT_CERT_MODE (also vezha_agent_client_cert_mode)"
        );
        (config, not_honoured)
    }
}

/// `CLIENT_CERT_STRICT_START`: `1`/`true` (any case) is strict; unset, blank, `0` or `false` is not;
/// anything else is an error (a typo of a safety switch must not silently mean "not strict").
fn strict_start(lookup: &dyn Fn(&str) -> Option<String>) -> Result<bool, String> {
    let raw = lookup("CLIENT_CERT_STRICT_START").unwrap_or_default();
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        other => Err(format!(
            "CLIENT_CERT_STRICT_START must be `0` or `1`, got {other:?}"
        )),
    }
}

/// The outcome of the check of one call. The labels are the closed set of the metric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Verified: the certificate of the very server the call names.
    Ok,
    /// The proxy vouched (right secret) and forwarded no certificate: the client presented none.
    Missing,
    /// Unreadable, not from this CA, wrong usage, not valid yet, two certificates, ...
    InvalidChain,
    /// From this CA, for client auth, past its `notAfter`.
    Expired,
    /// A valid certificate of ANOTHER server than the call names.
    WrongServer,
    /// A valid certificate of the right server whose serial is revoked.
    Revoked,
    /// The secret header is there and does not match (or is there twice).
    BadSecret,
    /// No secret is configured here or no secret header came with the request: the certificate
    /// header (if any) was not looked at.
    NotForwarded,
}

impl Outcome {
    /// The value of the `outcome` label.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing => "missing",
            Self::InvalidChain => "invalid_chain",
            Self::Expired => "expired",
            Self::WrongServer => "wrong_server",
            Self::Revoked => "revoked",
            Self::BadSecret => "bad_secret",
            Self::NotForwarded => "not_forwarded",
        }
    }

    pub(crate) fn is_ok(self) -> bool {
        self == Self::Ok
    }
}

/// A certificate that passed everything the pure check can say.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Verified {
    pub(crate) server_id: Uuid,
    pub(crate) serial_hex: String,
}

/// Equality of the proxy secret without an early exit on the first differing byte or on the length:
/// both sides are hashed to 32 bytes first, so the comparison is over equal lengths.
fn secret_matches(expected: &[u8], provided: &[u8]) -> bool {
    let expected = Sha256::digest(expected);
    let provided = Sha256::digest(provided);
    crate::constant_time_eq(&expected[..], &provided[..])
}

/// The pure check of one call: the headers of the request, the settings, the CA's PEM, the server
/// the call names and the clock (Unix seconds). `Err` is the outcome (and a fixed word for the log:
/// never a value of the peer). Revocation is NOT here: see [`finish`].
pub(crate) fn inspect(
    headers: &HeaderMap,
    config: &ClientCertConfig,
    ca_pem: &str,
    claimed_server: Uuid,
    now_unix: i64,
) -> Result<Verified, (Outcome, &'static str)> {
    // 1. the proxy's secret decides whether the certificate header is read at all
    let Some(secret) = config.secret.as_deref() else {
        return Err((Outcome::NotForwarded, "no proxy secret configured"));
    };
    let mut provided = headers
        .get_all(HeaderName::from_static(SECRET_HEADER))
        .iter();
    let Some(first) = provided.next() else {
        return Err((Outcome::NotForwarded, "no proxy secret header"));
    };
    let secret_ok = secret_matches(secret, first.as_bytes());
    if provided.next().is_some() || !secret_ok {
        return Err((Outcome::BadSecret, "proxy secret does not match"));
    }
    // 2. exactly one certificate header
    let mut values = headers.get_all(HeaderName::from_static(CERT_HEADER)).iter();
    let Some(value) = values.next() else {
        return Err((Outcome::Missing, "no certificate forwarded"));
    };
    if values.next().is_some() {
        return Err((Outcome::InvalidChain, "certificate header sent twice"));
    }
    let raw = value.as_bytes();
    if raw.is_empty() {
        return Err((Outcome::Missing, "empty certificate header"));
    }
    if raw.len() > MAX_HEADER_BYTES {
        return Err((Outcome::InvalidChain, "certificate header too long"));
    }
    let der = decode_header(raw).map_err(|word| (Outcome::InvalidChain, word))?;
    let ca_der = pem_to_der(ca_pem.as_bytes())
        .map_err(|_| (Outcome::InvalidChain, "the CA certificate is unreadable"))?;
    verify_der(&der, &ca_der, claimed_server, now_unix)
}

/// What the check of one call tells its caller: whether the call goes on, and the serial of the
/// certificate that verified (for the renewal's log line).
pub(crate) struct CertCheck {
    pub(crate) admitted: bool,
    pub(crate) serial_hex: Option<String>,
}

impl CertCheck {
    pub(crate) fn new(admitted: bool, serial_hex: Option<String>) -> Self {
        Self {
            admitted,
            serial_hex,
        }
    }
}

/// The revocation verdict applied: `Valid` and a revoked serial is `Revoked`.
pub(crate) fn finish(
    verified: Result<Verified, (Outcome, &'static str)>,
    revoked: bool,
) -> Outcome {
    match verified {
        Ok(_) if revoked => Outcome::Revoked,
        Ok(_) => Outcome::Ok,
        Err((outcome, _)) => outcome,
    }
}

/// [`inspect`] and [`finish`] with a revocation list in hand (the pure tests; the server asks the
/// database only for a certificate that passed [`inspect`]).
#[cfg(test)]
pub(crate) fn verify(
    headers: &HeaderMap,
    config: &ClientCertConfig,
    ca_pem: &str,
    claimed_server: Uuid,
    now_unix: i64,
    revoked: &dyn Fn(&str) -> bool,
) -> Outcome {
    let verified = inspect(headers, config, ca_pem, claimed_server, now_unix);
    let is_revoked = verified
        .as_ref()
        .map(|v| revoked(&v.serial_hex))
        .unwrap_or(false);
    finish(verified, is_revoked)
}

/// The header's bytes to a DER certificate. Traefik's `pem: true` forwards the base64 of the DER
/// with the armour lines and the newlines removed, URL-escaped; several certificates of a chain are
/// joined with `,`. This accepts that, and the armoured PEM as well (escaped or not), and refuses
/// everything else, in particular more than one certificate.
fn decode_header(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    // a chain is joined with a literal comma, BEFORE the escaping of the parts is undone
    let mut parts = raw.split(|b| *b == b',').filter(|p| !p.is_empty());
    let Some(only) = parts.next() else {
        return Err("certificate header is empty");
    };
    if parts.next().is_some() {
        return Err("more than one certificate forwarded");
    }
    let decoded = percent_decode(only)?;
    pem_to_der(&decoded)
}

/// `%XX` undone; a `%` that is not followed by two hex digits is an error; `+` stays `+` (it is a
/// base64 character: Traefik escapes it as `%2B`, and no space is meant).
fn percent_decode(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' {
            let hex = raw.get(i + 1..i + 3).ok_or("bad percent escape")?;
            let text = std::str::from_utf8(hex).map_err(|_| "bad percent escape")?;
            out.push(u8::from_str_radix(text, 16).map_err(|_| "bad percent escape")?);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// One certificate, armoured or bare base64, to its DER. Exactly one armoured block at most; the
/// label must be `CERTIFICATE`; whitespace anywhere in the body is dropped; nothing may follow.
fn pem_to_der(text: &[u8]) -> Result<Vec<u8>, &'static str> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = std::str::from_utf8(text).map_err(|_| "certificate is not text")?;
    let text = text.trim();
    let body = if text.contains("-----") {
        let rest = text
            .strip_prefix(BEGIN)
            .ok_or("certificate armour is not a CERTIFICATE block")?;
        let (body, after) = rest
            .split_once(END)
            .ok_or("certificate armour has no end line")?;
        if !after.trim().is_empty() {
            return Err("more than one certificate forwarded");
        }
        body
    } else {
        text
    };
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return Err("certificate is empty");
    }
    // the largest base64 that can hold MAX_DER_BYTES, checked before decoding anything
    if compact.len() > MAX_DER_BYTES / 3 * 4 + 4 {
        return Err("certificate too long");
    }
    let der = STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| "certificate is not base64")?;
    if der.is_empty() || der.len() > MAX_DER_BYTES {
        return Err("certificate too long");
    }
    Ok(der)
}

/// The facts of the leaf this module reads out of its DER.
struct Leaf {
    serial_hex: String,
    not_before: i64,
    not_after: i64,
    common_names: Vec<String>,
    uri_sans: Vec<String>,
}

/// Chain, usage, window and identity of one DER certificate.
fn verify_der(
    der: &[u8],
    ca_der: &[u8],
    claimed_server: Uuid,
    now_unix: i64,
) -> Result<Verified, (Outcome, &'static str)> {
    let leaf = read_leaf(der).ok_or((Outcome::InvalidChain, "certificate is not a certificate"))?;
    match chain_check_skewed(der, ca_der, now_unix) {
        Ok(()) => {}
        Err(webpki::Error::CertExpired { .. }) => {
            // `expired` is only said of a certificate that is otherwise good: the same check in the
            // middle of its own window must pass (webpki looks at the validity before the issuer,
            // so a forged certificate that is also out of date would otherwise read as `expired`)
            let middle = leaf.not_before + (leaf.not_after - leaf.not_before) / 2;
            return match chain_check(der, ca_der, middle) {
                Ok(()) if leaf.not_after < leaf.not_before => {
                    Err((Outcome::InvalidChain, "validity window is reversed"))
                }
                Ok(()) => Err((Outcome::Expired, "certificate has expired")),
                Err(_) => Err((Outcome::InvalidChain, "chain does not verify")),
            };
        }
        Err(webpki::Error::CertNotValidYet { .. }) => {
            return Err((Outcome::InvalidChain, "certificate is not valid yet"));
        }
        Err(_) => return Err((Outcome::InvalidChain, "chain does not verify")),
    }
    // the identity: ONE common name and ONE spiffe URI, both naming the same server
    let [cn] = leaf.common_names.as_slice() else {
        return Err((
            Outcome::InvalidChain,
            "certificate has no single common name",
        ));
    };
    let uris: Vec<&String> = leaf
        .uri_sans
        .iter()
        .filter(|u| u.starts_with(SPIFFE_PREFIX))
        .collect();
    let [uri] = uris.as_slice() else {
        return Err((
            Outcome::InvalidChain,
            "certificate has no single server URI",
        ));
    };
    let from_cn = Uuid::parse_str(cn).ok();
    let from_uri = Uuid::parse_str(&uri[SPIFFE_PREFIX.len()..]).ok();
    let (Some(from_cn), Some(from_uri)) = (from_cn, from_uri) else {
        return Err((Outcome::InvalidChain, "certificate names no server"));
    };
    if from_cn != from_uri {
        return Err((
            Outcome::InvalidChain,
            "common name and URI name different servers",
        ));
    }
    if from_cn != claimed_server {
        return Err((Outcome::WrongServer, "certificate is of another server"));
    }
    Ok(Verified {
        server_id: from_cn,
        serial_hex: leaf.serial_hex,
    })
}

/// [`chain_check`] at `now`, and, only when the certificate is not valid YET, once more at
/// `now + CLOCK_SKEW_SECS`: a replica whose clock is a little behind the one that minted the
/// certificate must not read a fresh one as "not valid yet". The tolerance is one-sided (the end of
/// a 30-day life is exact) and bounded (a certificate that starts further in the future is still
/// `invalid_chain`: not valid yet). Together with the backdating at mint (`ca.rs`) a replica may be
/// up to 2 minutes behind for a certificate this build minted, and 1 minute for an older one.
fn chain_check_skewed(der: &[u8], ca_der: &[u8], now: i64) -> Result<(), webpki::Error> {
    match chain_check(der, ca_der, now) {
        Err(early @ webpki::Error::CertNotValidYet { .. }) => {
            chain_check(der, ca_der, now + CLOCK_SKEW_SECS).map_err(|_| early)
        }
        other => other,
    }
}

/// webpki: the leaf chains straight to the CA (the only trust anchor), is valid at `at`, is not a CA
/// itself and carries the client-auth usage (REQUIRED present).
fn chain_check(der: &[u8], ca_der: &[u8], at: i64) -> Result<(), webpki::Error> {
    use rustls_pki_types::{CertificateDer, UnixTime};
    let leaf = CertificateDer::from(der);
    let ca = CertificateDer::from(ca_der);
    let anchor = webpki::anchor_from_trusted_cert(&ca)?;
    let end_entity = webpki::EndEntityCert::try_from(&leaf)?;
    let at = UnixTime::since_unix_epoch(Duration::from_secs(at.max(0) as u64));
    end_entity
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            &[],
            at,
            webpki::KeyUsage::required(OID_EKU_CLIENT_AUTH),
            None,
            None,
        )
        .map(|_| ())
}

// --- a minimal DER reader (the certificate has already been verified by webpki when its identity
// is read, but every read is still bounds-checked and a failure is `None`) ---

/// `(tag, body, rest)` of the first TLV of `input`.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 2 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |l, b| (l << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn read_leaf(der: &[u8]) -> Option<Leaf> {
    let (0x30, cert, trailing) = tlv(der)? else {
        return None;
    };
    if !trailing.is_empty() {
        return None;
    }
    let (0x30, tbs, _) = tlv(cert)? else {
        return None;
    };
    let (mut tag, mut body, mut after) = tlv(tbs)?;
    if tag == 0xa0 {
        // the version
        (tag, body, after) = tlv(after)?;
    }
    if tag != 0x02 {
        return None;
    }
    let serial_hex = normalize_serial(&hex::encode(body));
    let (0x30, _sigalg, after) = tlv(after)? else {
        return None;
    };
    let (0x30, _issuer, after) = tlv(after)? else {
        return None;
    };
    let (0x30, validity, after) = tlv(after)? else {
        return None;
    };
    let (0x30, subject, after) = tlv(after)? else {
        return None;
    };
    let nb = tlv(validity)?;
    let na = tlv(nb.2)?;
    let not_before = read_time(nb.0, nb.1)?;
    let not_after = read_time(na.0, na.1)?;
    let mut common_names = Vec::new();
    let mut rdns = subject;
    while !rdns.is_empty() {
        let (0x31, set, next) = tlv(rdns)? else {
            return None;
        };
        let mut attrs = set;
        while !attrs.is_empty() {
            let (0x30, attr, more) = tlv(attrs)? else {
                return None;
            };
            let (0x06, oid, value) = tlv(attr)? else {
                return None;
            };
            if oid == OID_COMMON_NAME {
                let (tag, text, _) = tlv(value)?;
                if matches!(tag, 0x0c | 0x13 | 0x16) {
                    common_names.push(String::from_utf8(text.to_vec()).ok()?);
                } else {
                    return None;
                }
            }
            attrs = more;
        }
        rdns = next;
    }
    // skip the public key, then the optional unique ids, to the extensions `[3]`
    let (0x30, _spki, mut tail) = tlv(after)? else {
        return None;
    };
    let mut uri_sans = Vec::new();
    while !tail.is_empty() {
        let (tag, body, next) = tlv(tail)?;
        if tag == 0xa3 {
            let (0x30, exts, _) = tlv(body)? else {
                return None;
            };
            let mut exts = exts;
            while !exts.is_empty() {
                let (0x30, ext, more) = tlv(exts)? else {
                    return None;
                };
                let (0x06, oid, value) = tlv(ext)? else {
                    return None;
                };
                if oid == OID_SUBJECT_ALT_NAME {
                    // [critical BOOLEAN] OCTET STRING { SEQUENCE OF GeneralName }
                    let (mut t, mut v, mut r) = tlv(value)?;
                    if t == 0x01 {
                        (t, v, r) = tlv(r)?;
                    }
                    if t != 0x04 || !r.is_empty() {
                        return None;
                    }
                    let (0x30, names, _) = tlv(v)? else {
                        return None;
                    };
                    let mut names = names;
                    while !names.is_empty() {
                        let (tag, name, more) = tlv(names)?;
                        if tag == 0x86 {
                            uri_sans.push(String::from_utf8(name.to_vec()).ok()?);
                        }
                        names = more;
                    }
                }
                exts = more;
            }
        }
        tail = next;
    }
    Some(Leaf {
        serial_hex,
        not_before,
        not_after,
        common_names,
        uri_sans,
    })
}

/// `UTCTime` (`YYMMDDHHMMSSZ`) or `GeneralizedTime` (`YYYYMMDDHHMMSSZ`) to Unix seconds.
fn read_time(tag: u8, body: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(body).ok()?;
    let digits = text.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest): (i32, &str) = match (tag, digits.len()) {
        (0x17, 12) => {
            let yy: i32 = digits[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
        }
        (0x18, 14) => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let part = |i: usize| -> Option<u8> { rest[i..i + 2].parse().ok() };
    let month = time::Month::try_from(part(0)?).ok()?;
    let date = time::Date::from_calendar_date(year, month, part(2)?).ok()?;
    let at = time::Time::from_hms(part(4)?, part(6)?, part(8)?).ok()?;
    Some(
        time::PrimitiveDateTime::new(date, at)
            .assume_utc()
            .unix_timestamp(),
    )
}

// --- the revocation store -------------------------------------------------------------------

/// A serial as it is stored and compared: lower case, without leading zeros (the DER INTEGER of
/// a serial whose first byte has the high bit set carries a padding `00`, and `MintCertResponse.serial`
/// is the raw bytes: both name the same serial).
pub(crate) fn normalize_serial(serial_hex: &str) -> String {
    let lower = serial_hex.trim().to_ascii_lowercase();
    match lower.trim_start_matches('0') {
        "" => "0".to_string(),
        rest => rest.to_string(),
    }
}

/// `true` when `serial_hex` is in `revoked_agent_certs`. One keyed statement; an error is the
/// caller's to treat (`enforce` fails closed, `observe` counts nothing).
pub(crate) async fn is_revoked(
    db: &Client,
    serial_hex: &str,
) -> Result<bool, tokio_postgres::Error> {
    let serial_hex = normalize_serial(serial_hex);
    Ok(db
        .query_opt(
            "SELECT 1 FROM revoked_agent_certs WHERE serial_hex = $1",
            &[&serial_hex],
        )
        .await?
        .is_some())
}

/// Revokes one certificate by serial (idempotent; the first reason stays). The route that calls
/// this for an Admin is a later slice (M4); until then it is called by the tests only.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn revoke(
    db: &Client,
    serial_hex: &str,
    server_id: Option<Uuid>,
    reason: &str,
) -> Result<bool, tokio_postgres::Error> {
    let serial_hex = normalize_serial(serial_hex);
    let written = db
        .execute(
            "INSERT INTO revoked_agent_certs (serial_hex, server_id, reason) VALUES ($1, $2, $3) \
             ON CONFLICT (serial_hex) DO NOTHING",
            &[&serial_hex, &server_id, &reason],
        )
        .await?;
    Ok(written == 1)
}

// --- the runtime of one process: settings, counter, log gate --------------------------------

/// The settings, the outcome counter and the per-server log gate of one runtime (a test has its
/// own, so it never reads a counter another test moved).
pub(crate) struct ClientCertRuntime {
    config: ClientCertConfig,
    outcomes: crate::metrics::ClientCertOutcomes,
    log: crate::log_gate::KeyedGate<(Uuid, &'static str)>,
}

impl ClientCertRuntime {
    pub(crate) fn new(
        config: ClientCertConfig,
        outcomes: crate::metrics::ClientCertOutcomes,
    ) -> Self {
        // the EFFECTIVE mode, as the scrape of this process shows it (VEZHA-177 QA-fix)
        outcomes.set_mode(config.mode.label());
        Self {
            config,
            outcomes,
            log: crate::log_gate::KeyedGate::new(LOG_INTERVAL, LOG_SERVERS),
        }
    }

    /// The default of every runtime until the process says otherwise: `off`, nothing read.
    pub(crate) fn off() -> Self {
        Self::new(ClientCertConfig::default(), Default::default())
    }

    pub(crate) fn config(&self) -> &ClientCertConfig {
        &self.config
    }

    pub(crate) fn mode(&self) -> ClientCertMode {
        self.config.mode
    }

    pub(crate) fn enforcing(&self) -> bool {
        self.config.mode == ClientCertMode::Enforce
    }

    /// Counts the outcome and logs one line per server and outcome per [`LOG_INTERVAL`]: `info`
    /// for `ok`, `warn` for the rest (the server id and fixed words only: nothing the peer wrote).
    /// This line is the owner's evidence in a process that has no scrape (`MODE=ingress`).
    pub(crate) fn record(&self, server_id: Uuid, outcome: Outcome, reason: &str, call: &str) {
        self.outcomes.record(outcome.label());
        let Some(held_back) = self
            .log
            .due((server_id, outcome.label()), std::time::Instant::now())
        else {
            return;
        };
        if outcome.is_ok() {
            tracing::info!(
                %server_id,
                call,
                outcome = outcome.label(),
                mode = ?self.config.mode,
                similar_held_back = held_back,
                "forwarded client certificate verified (CLIENT_CERT_MODE); logged at most once an hour per server and outcome"
            );
        } else {
            tracing::warn!(
                %server_id,
                call,
                outcome = outcome.label(),
                reason,
                mode = ?self.config.mode,
                similar_held_back = held_back,
                "forwarded client certificate not verified (CLIENT_CERT_MODE); logged at most once an hour per server and outcome"
            );
        }
    }

    /// One line per renewal that looked at a certificate (`observe` / `enforce`): the serial that
    /// was PRESENTED (`None`: no certificate verified for this call) and the serial of the NEW one
    /// that was minted, so the owner sees the rotation in the observe window. The old certificate
    /// is NOT revoked by a renewal (it lives out its 30 days). Serials are public (they are in the
    /// certificates); nothing else of the call is written.
    pub(crate) fn log_renewal(&self, server_id: Uuid, presented: Option<&str>, issued: &str) {
        tracing::info!(
            %server_id,
            presented_serial = %presented.map_or_else(|| "none".to_string(), normalize_serial),
            issued_serial = %normalize_serial(issued),
            mode = ?self.config.mode,
            "client certificate renewed: presented serial replaced by the issued serial (the presented one is not revoked)"
        );
    }

    /// TEST-ONLY: what was counted for `outcome`.
    #[cfg(test)]
    pub(crate) fn counted(&self, outcome: Outcome) -> u64 {
        self.outcomes.get(outcome.label())
    }
}
