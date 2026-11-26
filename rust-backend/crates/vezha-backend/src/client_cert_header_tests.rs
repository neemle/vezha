//! The forwarded client certificate check without a database (VEZHA-177, slice M1): the parse of the
//! header Traefik's `passTLSClientCert` writes, the verification against the CA this backend mints
//! with, the proxy secret, the settings, the counter and its exposure. Every certificate is made
//! here (rcgen, test keys that exist for one test); the CA is the backend's own `ca.rs` material.
//! The database part (revocation store, the Hello and the renewal in the three modes) is in
//! `grpc_modes/client_cert_tests.rs`.

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber,
};
use uuid::Uuid;

use crate::ca::{CaMaterial, mint_agent_cert, test_material};
use crate::client_cert_header::{
    CERT_HEADER, ClientCertConfig, ClientCertMode, MAX_HEADER_BYTES, Outcome, SECRET_HEADER,
    inspect, normalize_serial, verify,
};

mod qa;
mod qa_fix;

pub(crate) const SECRET: &str = "test-proxy-secret-0123456789abcdef";

fn now() -> i64 {
    crate::datetime::unix_now()
}

fn config() -> ClientCertConfig {
    ClientCertConfig::new(ClientCertMode::Observe, Some(SECRET))
}

/// What a test varies of a certificate; the defaults are what `ca::mint_agent_cert` writes.
pub(crate) struct Spec {
    pub(crate) cn: Option<String>,
    pub(crate) uri: Option<String>,
    pub(crate) eku: Vec<ExtendedKeyUsagePurpose>,
    pub(crate) not_before: time::OffsetDateTime,
    pub(crate) not_after: time::OffsetDateTime,
    pub(crate) is_ca: bool,
    pub(crate) serial: Vec<u8>,
}

impl Spec {
    pub(crate) fn for_server(server: Uuid) -> Spec {
        let at = time::OffsetDateTime::now_utc();
        Spec {
            cn: Some(server.to_string()),
            uri: Some(format!("spiffe://vezha/server/{server}")),
            eku: vec![ExtendedKeyUsagePurpose::ClientAuth],
            not_before: at - time::Duration::hours(1),
            not_after: at + time::Duration::days(30),
            is_ca: false,
            serial: Uuid::new_v4().as_bytes().to_vec(),
        }
    }
}

/// `(PEM, DER-less serial hex)` of a certificate signed by `ca`.
pub(crate) fn leaf(ca: &CaMaterial, spec: &Spec) -> (String, String) {
    let key = KeyPair::generate().expect("a test key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    // (rcgen's default subject has a common name of its own: start from an empty one)
    params.distinguished_name = rcgen::DistinguishedName::new();
    if let Some(cn) = &spec.cn {
        params
            .distinguished_name
            .push(DnType::CommonName, cn.clone());
    }
    if let Some(uri) = &spec.uri {
        params.subject_alt_names = vec![SanType::URI(uri.clone().try_into().expect("a URI"))];
    }
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    if spec.is_ca {
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    }
    params.extended_key_usages = spec.eku.clone();
    params.not_before = spec.not_before;
    params.not_after = spec.not_after;
    params.serial_number = Some(SerialNumber::from_slice(&spec.serial));
    let cert = params
        .signed_by(&key, &ca.ca_cert, &ca.ca_keypair)
        .expect("sign a test certificate");
    (cert.pem(), hex::encode(&spec.serial))
}

/// URL-escapes everything but the unreserved characters (Go's `url.QueryEscape` escapes more
/// than that and a space as `+`, the decoder reads both).
fn escape(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The value Traefik's `passTLSClientCert` `pem: true` writes: the base64 body of the PEM, the
/// armour and the newlines removed, URL-escaped.
pub(crate) fn traefik_value(pem: &str) -> String {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    escape(&body)
}

pub(crate) fn headers(secret: Option<&str>, cert: Option<&str>) -> HeaderMap {
    let mut map = HeaderMap::new();
    if let Some(secret) = secret {
        map.append(
            HeaderName::from_static(SECRET_HEADER),
            HeaderValue::from_str(secret).expect("a header value"),
        );
    }
    if let Some(cert) = cert {
        map.append(
            HeaderName::from_static(CERT_HEADER),
            HeaderValue::from_str(cert).expect("a header value"),
        );
    }
    map
}

fn proxied(pem: &str) -> HeaderMap {
    headers(Some(SECRET), Some(&traefik_value(pem)))
}

fn check(ca: &CaMaterial, headers: &HeaderMap, server: Uuid) -> Outcome {
    verify(headers, &config(), &ca.cert_pem, server, now(), &|_| false)
}

#[test]
fn a_certificate_minted_by_the_backend_verifies_for_its_own_server() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let minted = mint_agent_cert(&ca, server).expect("mint");
    let map = proxied(&minted.cert_pem);
    let verified = inspect(&map, &config(), &ca.cert_pem, server, now()).expect("verifies");
    assert_eq!(verified.server_id, server);
    assert_eq!(
        verified.serial_hex,
        normalize_serial(&minted.serial_hex),
        "the serial read from the certificate is the serial MintCert reported"
    );
    assert_eq!(check(&ca, &map, server), Outcome::Ok);
}

#[test]
fn every_spelling_of_the_header_that_names_one_certificate_is_read() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let (pem, _) = leaf(&ca, &Spec::for_server(server));
    let bare: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let armoured_one_line = pem.replace('\n', " ").trim().to_string();
    let spellings = [
        ("traefik: escaped base64", traefik_value(&pem)),
        (
            "lower-case hex in the escapes",
            traefik_value(&pem)
                .replace("%2B", "%2b")
                .replace("%2F", "%2f"),
        ),
        ("unescaped base64", bare.clone()),
        ("armoured PEM, escaped, newlines as %0A", escape(&pem)),
        ("armoured PEM on one line", armoured_one_line.clone()),
        (
            "armoured PEM on one line, escaped",
            escape(&armoured_one_line),
        ),
        (
            "base64 with the newlines escaped",
            escape(
                &pem.lines()
                    .filter(|l| !l.starts_with("-----"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
        ),
        (
            "a single trailing comma",
            format!("{},", traefik_value(&pem)),
        ),
    ];
    for (label, value) in spellings {
        let map = headers(Some(SECRET), Some(&value));
        assert_eq!(
            check(&ca, &map, server),
            Outcome::Ok,
            "{label}: {value:.60}"
        );
    }
}

#[test]
fn a_certificate_past_its_not_after_is_expired_and_one_not_yet_valid_is_not_valid() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let at = time::OffsetDateTime::now_utc();
    let mut spec = Spec::for_server(server);
    spec.not_before = at - time::Duration::days(40);
    spec.not_after = at - time::Duration::hours(1);
    let (pem, _) = leaf(&ca, &spec);
    assert_eq!(check(&ca, &proxied(&pem), server), Outcome::Expired);

    let mut spec = Spec::for_server(server);
    spec.not_before = at + time::Duration::hours(1);
    spec.not_after = at + time::Duration::days(30);
    let (pem, _) = leaf(&ca, &spec);
    let map = proxied(&pem);
    assert_eq!(check(&ca, &map, server), Outcome::InvalidChain);
    let (_, word) = inspect(&map, &config(), &ca.cert_pem, server, now()).unwrap_err();
    assert_eq!(word, "certificate is not valid yet");
}

#[test]
fn a_certificate_of_another_ca_is_refused_even_when_the_names_agree_and_it_is_also_expired() {
    let ca = test_material();
    // the same subject name, another key: only the signature tells them apart
    let impostor = test_material();
    let server = Uuid::new_v4();
    let (pem, _) = leaf(&impostor, &Spec::for_server(server));
    assert_eq!(check(&ca, &proxied(&pem), server), Outcome::InvalidChain);
    // out of date AND from another CA: not `expired` (that word is for a certificate that is
    // otherwise good)
    let at = time::OffsetDateTime::now_utc();
    let mut spec = Spec::for_server(server);
    spec.not_before = at - time::Duration::days(40);
    spec.not_after = at - time::Duration::hours(1);
    let (pem, _) = leaf(&impostor, &spec);
    assert_eq!(check(&ca, &proxied(&pem), server), Outcome::InvalidChain);
    // and the genuine one still passes with the same CA object
    let (pem, _) = leaf(&ca, &Spec::for_server(server));
    assert_eq!(check(&ca, &proxied(&pem), server), Outcome::Ok);
}

#[test]
fn a_certificate_without_the_client_auth_usage_is_refused() {
    let ca = test_material();
    let server = Uuid::new_v4();
    for (label, eku) in [
        (
            "server auth only",
            vec![ExtendedKeyUsagePurpose::ServerAuth],
        ),
        ("no extended key usage at all", Vec::new()),
        (
            "code signing only",
            vec![ExtendedKeyUsagePurpose::CodeSigning],
        ),
    ] {
        let mut spec = Spec::for_server(server);
        spec.eku = eku;
        let (pem, _) = leaf(&ca, &spec);
        assert_eq!(
            check(&ca, &proxied(&pem), server),
            Outcome::InvalidChain,
            "{label}"
        );
    }
    // client auth next to another usage is fine
    let mut spec = Spec::for_server(server);
    spec.eku = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let (pem, _) = leaf(&ca, &spec);
    assert_eq!(check(&ca, &proxied(&pem), server), Outcome::Ok);
}

#[test]
fn a_ca_certificate_is_no_client_certificate() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let mut spec = Spec::for_server(server);
    spec.is_ca = true;
    let (pem, _) = leaf(&ca, &spec);
    assert_eq!(check(&ca, &proxied(&pem), server), Outcome::InvalidChain);
}

#[test]
fn the_certificate_must_name_the_server_of_the_call_and_both_names_must_agree() {
    let ca = test_material();
    let (server, other) = (Uuid::new_v4(), Uuid::new_v4());
    let (pem, _) = leaf(&ca, &Spec::for_server(server));
    let map = proxied(&pem);
    assert_eq!(check(&ca, &map, server), Outcome::Ok);
    assert_eq!(check(&ca, &map, other), Outcome::WrongServer);

    let mut spec = Spec::for_server(server);
    spec.uri = Some(format!("spiffe://vezha/server/{other}"));
    let (pem, _) = leaf(&ca, &spec);
    assert_eq!(
        check(&ca, &proxied(&pem), server),
        Outcome::InvalidChain,
        "the common name and the URI name different servers"
    );
    assert_eq!(check(&ca, &proxied(&pem), other), Outcome::InvalidChain);

    for (label, cn, uri) in [
        ("no URI", Some(server.to_string()), None),
        (
            "no common name",
            None,
            Some(format!("spiffe://vezha/server/{server}")),
        ),
        (
            "a URI of another scheme",
            Some(server.to_string()),
            Some(format!("https://vezha/server/{server}")),
        ),
        (
            "a common name that is no UUID",
            Some("not-a-server".to_string()),
            Some(format!("spiffe://vezha/server/{server}")),
        ),
        (
            "a URI whose tail is no UUID",
            Some(server.to_string()),
            Some("spiffe://vezha/server/nope".to_string()),
        ),
    ] {
        let mut spec = Spec::for_server(server);
        spec.cn = cn;
        spec.uri = uri;
        let (pem, _) = leaf(&ca, &spec);
        assert_eq!(
            check(&ca, &proxied(&pem), server),
            Outcome::InvalidChain,
            "{label}"
        );
    }
}

#[test]
fn a_revoked_serial_is_revoked_and_only_a_certificate_that_would_pass_is_looked_up() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let (pem, serial) = leaf(&ca, &Spec::for_server(server));
    let map = proxied(&pem);
    let asked = std::cell::RefCell::new(Vec::<String>::new());
    let revoked_set = [normalize_serial(&serial)];
    let lookup = |s: &str| {
        asked.borrow_mut().push(s.to_string());
        revoked_set.iter().any(|r| r == s)
    };
    assert_eq!(
        verify(&map, &config(), &ca.cert_pem, server, now(), &lookup),
        Outcome::Revoked
    );
    assert_eq!(asked.borrow().as_slice(), [normalize_serial(&serial)]);
    // another serial of the same server is fine
    let (pem2, _) = leaf(&ca, &Spec::for_server(server));
    assert_eq!(
        verify(
            &proxied(&pem2),
            &config(),
            &ca.cert_pem,
            server,
            now(),
            &lookup
        ),
        Outcome::Ok
    );
    // a revoked certificate presented for ANOTHER server is wrong_server, not revoked
    assert_eq!(
        verify(
            &map,
            &config(),
            &ca.cert_pem,
            Uuid::new_v4(),
            now(),
            &lookup
        ),
        Outcome::WrongServer
    );
}

#[test]
fn serials_compare_without_padding_and_case() {
    assert_eq!(normalize_serial("00AB"), "ab");
    assert_eq!(normalize_serial("ab"), "ab");
    assert_eq!(normalize_serial("0"), "0");
    assert_eq!(normalize_serial("000"), "0");
    assert_eq!(normalize_serial(" 0aB "), "ab");
    // a serial with the high bit set is padded in the DER INTEGER: still the serial MintCert reports
    let ca = test_material();
    let server = Uuid::new_v4();
    let mut spec = Spec::for_server(server);
    spec.serial = vec![0xf0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let (pem, serial) = leaf(&ca, &spec);
    let verified = inspect(&proxied(&pem), &config(), &ca.cert_pem, server, now()).unwrap();
    assert_eq!(verified.serial_hex, normalize_serial(&serial));
}

#[test]
fn a_header_that_is_not_one_certificate_is_invalid_and_never_a_panic() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let (pem, _) = leaf(&ca, &Spec::for_server(server));
    let good = traefik_value(&pem);
    let (pem_b, _) = leaf(&ca, &Spec::for_server(server));
    let two_comma = format!("{good},{}", traefik_value(&pem_b));
    let two_armoured = escape(&format!("{pem}{pem_b}"));
    let mut trailing = base64_der(&pem);
    trailing.push(0);
    let truncated = {
        let der = base64_der(&pem);
        der[..der.len() / 2].to_vec()
    };
    let b64 = |bytes: &[u8]| {
        use base64::Engine as _;
        escape(&base64::engine::general_purpose::STANDARD.encode(bytes))
    };
    let cases: Vec<(&str, String)> = vec![
        ("garbage text", "hello world".to_string()),
        ("a bad percent escape", "%zz%".to_string()),
        ("a lone percent", "%".to_string()),
        ("a percent at the end", "AAAA%4".to_string()),
        ("base64 of random bytes", b64(&[7u8; 300])),
        ("a truncated certificate", b64(&truncated)),
        ("a certificate with a byte after it", b64(&trailing)),
        ("two certificates, comma", two_comma),
        ("two certificates, armoured", two_armoured),
        (
            "an armoured block that is not a certificate",
            escape("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"),
        ),
        (
            "an armour with no end",
            escape("-----BEGIN CERTIFICATE-----\nAAAA"),
        ),
        (
            "armour only",
            escape("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----"),
        ),
        (
            "the chain of the CA on its own as a bare comma",
            ",,,".to_string(),
        ),
    ];
    for (label, value) in cases {
        let map = headers(Some(SECRET), Some(&value));
        let outcome = check(&ca, &map, server);
        assert!(
            matches!(outcome, Outcome::InvalidChain | Outcome::Missing),
            "{label}: {outcome:?}"
        );
        assert_ne!(outcome, Outcome::Ok, "{label}");
    }
    // the same certificate twice is two certificates (and two header lines are two headers)
    let mut twice = proxied(&pem);
    twice.append(
        HeaderName::from_static(CERT_HEADER),
        HeaderValue::from_str(&good).unwrap(),
    );
    assert_eq!(check(&ca, &twice, server), Outcome::InvalidChain);
    // a header that is not visible ASCII cannot even be made into text; it is not a certificate
    let mut odd = HeaderMap::new();
    odd.append(
        HeaderName::from_static(SECRET_HEADER),
        HeaderValue::from_str(SECRET).unwrap(),
    );
    odd.append(
        HeaderName::from_static(CERT_HEADER),
        HeaderValue::from_bytes(&[0xe9, 0xff, 0x80]).unwrap(),
    );
    assert_eq!(check(&ca, &odd, server), Outcome::InvalidChain);
}

fn base64_der(pem: &str) -> Vec<u8> {
    use base64::Engine as _;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("a PEM body")
}

#[test]
fn a_huge_header_is_refused_before_it_is_decoded() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let (pem, _) = leaf(&ca, &Spec::for_server(server));
    // a valid certificate padded with whitespace past the cap: refused on its size alone
    let padded = format!("{}{}", traefik_value(&pem), "%20".repeat(MAX_HEADER_BYTES));
    assert!(padded.len() > MAX_HEADER_BYTES);
    assert_eq!(
        check(&ca, &headers(Some(SECRET), Some(&padded)), server),
        Outcome::InvalidChain
    );
    // exactly at the cap is read like any other header (and is not a certificate here)
    let at_cap = "A".repeat(MAX_HEADER_BYTES);
    assert_eq!(
        check(&ca, &headers(Some(SECRET), Some(&at_cap)), server),
        Outcome::InvalidChain
    );
    // a megabyte of base64 is not decoded at all
    let huge = "A".repeat(1 << 20);
    let started = std::time::Instant::now();
    assert_eq!(
        check(&ca, &headers(Some(SECRET), Some(&huge)), server),
        Outcome::InvalidChain
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn the_certificate_header_is_read_only_with_the_proxy_secret() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let (pem, _) = leaf(&ca, &Spec::for_server(server));
    let value = traefik_value(&pem);
    let run = |config: &ClientCertConfig, map: &HeaderMap| {
        verify(map, config, &ca.cert_pem, server, now(), &|_| false)
    };
    // the right secret: read
    assert_eq!(
        run(&config(), &headers(Some(SECRET), Some(&value))),
        Outcome::Ok
    );
    // a forged header with no secret header: not looked at
    assert_eq!(
        run(&config(), &headers(None, Some(&value))),
        Outcome::NotForwarded
    );
    // a forged header with a wrong secret, a prefix of it, an extension of it, another length
    for wrong in [
        "test-proxy-secret-0123456789abcdeX",
        "test-proxy-secret-0123456789abcde",
        "test-proxy-secret-0123456789abcdef!",
        "x",
        "",
    ] {
        assert_eq!(
            run(&config(), &headers(Some(wrong), Some(&value))),
            Outcome::BadSecret,
            "{wrong:?}"
        );
    }
    // the secret twice (one of them right) is no secret
    let mut twice = headers(Some(SECRET), Some(&value));
    twice.append(
        HeaderName::from_static(SECRET_HEADER),
        HeaderValue::from_static("another"),
    );
    assert_eq!(run(&config(), &twice), Outcome::BadSecret);
    // a secret that matches and no certificate: the client presented none
    assert_eq!(
        run(&config(), &headers(Some(SECRET), None)),
        Outcome::Missing
    );
    assert_eq!(
        run(&config(), &headers(Some(SECRET), Some(""))),
        Outcome::Missing
    );
    // no secret configured here: the header is ignored whatever it says, even with a secret header
    let unset = ClientCertConfig::new(ClientCertMode::Observe, None);
    assert_eq!(
        run(&unset, &headers(Some(SECRET), Some(&value))),
        Outcome::NotForwarded
    );
    // a configured secret shorter than the minimum is "not set"
    let short = ClientCertConfig::new(ClientCertMode::Observe, Some("short"));
    assert_eq!(
        run(&short, &headers(Some("short"), Some(&value))),
        Outcome::NotForwarded
    );
}

#[test]
fn the_secret_comparison_is_the_constant_time_one_over_equal_length_digests() {
    let src = include_str!("client_cert_header.rs").replace("\r\n", "\n");
    let compare = src
        .split("fn secret_matches(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("secret_matches");
    assert!(compare.contains("Sha256::digest(expected)"), "{compare}");
    assert!(compare.contains("Sha256::digest(provided)"), "{compare}");
    assert!(
        compare.contains("crate::constant_time_eq(&expected[..], &provided[..])"),
        "{compare}"
    );
    assert!(
        !compare.contains("=="),
        "no `==` in the comparison: {compare}"
    );
    // and nothing else in the production part compares the secret with an operator
    let inspect_body = src
        .split("pub(crate) fn inspect(")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("inspect");
    assert!(
        inspect_body.contains("secret_matches(secret, first.as_bytes())"),
        "{inspect_body}"
    );
    assert!(!inspect_body.contains("== secret") && !inspect_body.contains("secret =="));
    // the helper the digests meet is the crate's one (early exit on length only, equal here)
    assert!(crate::constant_time_eq(b"abc", b"abc"));
    assert!(!crate::constant_time_eq(b"abc", b"abd"));
}

#[test]
fn the_mode_and_the_settings_parse_and_an_unreadable_value_is_never_enforcement() {
    assert_eq!(ClientCertMode::parse(None), Ok(ClientCertMode::Off));
    assert_eq!(ClientCertMode::parse(Some("  ")), Ok(ClientCertMode::Off));
    assert_eq!(ClientCertMode::parse(Some("OFF")), Ok(ClientCertMode::Off));
    assert_eq!(
        ClientCertMode::parse(Some(" Observe ")),
        Ok(ClientCertMode::Observe)
    );
    assert_eq!(
        ClientCertMode::parse(Some("enforce")),
        Ok(ClientCertMode::Enforce)
    );
    for bad in ["true", "on", "enforced", "1", "observ", "require"] {
        let err = ClientCertMode::parse(Some(bad)).unwrap_err();
        assert!(err.contains("CLIENT_CERT_MODE"), "{err}");
    }
    let lookup = |mode: Option<&'static str>, secret: Option<&'static str>| {
        move |key: &str| match key {
            "CLIENT_CERT_MODE" => mode.map(str::to_string),
            "CLIENT_CERT_PROXY_SECRET" => secret.map(str::to_string),
            _ => None,
        }
    };
    let long = "0123456789abcdef0123";
    // default: off
    assert_eq!(
        ClientCertConfig::from_lookup(&lookup(None, None)).mode,
        ClientCertMode::Off
    );
    // a typo is off (an ERROR is logged), also with a secret
    assert_eq!(
        ClientCertConfig::from_lookup(&lookup(Some("enforse"), Some(long))).mode,
        ClientCertMode::Off
    );
    // enforce without a usable secret would refuse everyone: off
    assert_eq!(
        ClientCertConfig::from_lookup(&lookup(Some("enforce"), None)).mode,
        ClientCertMode::Off
    );
    assert_eq!(
        ClientCertConfig::from_lookup(&lookup(Some("enforce"), Some("short"))).mode,
        ClientCertMode::Off
    );
    assert_eq!(
        ClientCertConfig::from_lookup(&lookup(Some("enforce"), Some(long))).mode,
        ClientCertMode::Enforce
    );
    assert_eq!(
        ClientCertConfig::from_lookup(&lookup(Some("observe"), Some(long))).mode,
        ClientCertMode::Observe
    );
    // observe without a secret is allowed (it counts not_forwarded)
    assert_eq!(
        ClientCertConfig::from_lookup(&lookup(Some("observe"), None)).mode,
        ClientCertMode::Observe
    );
    // the default of a runtime is off
    assert_eq!(ClientCertConfig::default().mode, ClientCertMode::Off);
}

#[test]
fn the_outcome_labels_are_the_closed_set_of_the_metric() {
    let all = [
        Outcome::Ok,
        Outcome::Missing,
        Outcome::InvalidChain,
        Outcome::Expired,
        Outcome::WrongServer,
        Outcome::Revoked,
        Outcome::BadSecret,
        Outcome::NotForwarded,
    ];
    let labels: Vec<&str> = all.iter().map(|o| o.label()).collect();
    assert_eq!(
        labels,
        [
            "ok",
            "missing",
            "invalid_chain",
            "expired",
            "wrong_server",
            "revoked",
            "bad_secret",
            "not_forwarded"
        ]
    );
    assert!(all.iter().filter(|o| o.is_ok()).count() == 1);
}

#[test]
fn the_counter_is_one_family_of_the_scrape_and_moves_per_instance() {
    let metrics = crate::metrics::VezhaMetrics::new(Default::default());
    let scrape = metrics.encode();
    assert!(
        scrape.contains("# TYPE vezha_agent_client_cert counter"),
        "{scrape}"
    );
    assert_eq!(
        scrape.matches("# TYPE vezha_agent_client_cert ").count(),
        1,
        "registered once"
    );
    assert!(
        !scrape.contains("vezha_agent_client_cert_total"),
        "no series before the first outcome: {scrape}"
    );
    let runtime =
        crate::client_cert_header::ClientCertRuntime::new(config(), metrics.client_cert.clone());
    let server = Uuid::new_v4();
    runtime.record(server, Outcome::Ok, "", "Hello");
    runtime.record(server, Outcome::Ok, "", "Hello");
    runtime.record(
        server,
        Outcome::BadSecret,
        "proxy secret does not match",
        "Hello",
    );
    assert_eq!(runtime.counted(Outcome::Ok), 2);
    assert_eq!(runtime.counted(Outcome::BadSecret), 1);
    assert_eq!(runtime.counted(Outcome::Revoked), 0);
    let scrape = metrics.encode();
    assert!(
        scrape.contains("vezha_agent_client_cert_total{outcome=\"ok\"} 2"),
        "{scrape}"
    );
    assert!(
        scrape.contains("vezha_agent_client_cert_total{outcome=\"bad_secret\"} 1"),
        "{scrape}"
    );
    // another runtime (another test) has a counter of its own
    let other = crate::client_cert_header::ClientCertRuntime::off();
    assert_eq!(other.counted(Outcome::Ok), 0);
    assert_eq!(other.mode(), ClientCertMode::Off);
}

#[test]
fn no_secret_and_no_certificate_ever_reach_a_log_line() {
    // the only log statement of the runtime names the server and fixed words
    let src = include_str!("client_cert_header.rs").replace("\r\n", "\n");
    let record = src
        .split("pub(crate) fn record(")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("record");
    for allowed in [
        "%server_id",
        "call,",
        "outcome = outcome.label()",
        "reason,",
        "mode = ?self.config.mode",
        // one line per server AND outcome per hour: a first `ok` must not hide a later failure
        ".due((server_id, outcome.label())",
    ] {
        assert!(record.contains(allowed), "{allowed}: {record}");
    }
    assert!(
        !record.contains("headers") && !record.contains("secret"),
        "{record}"
    );
}
