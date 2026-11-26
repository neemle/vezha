//! VEZHA-177 independent QA (branch `run8-c177-qa`): a seeded fuzz of the verifier and the header
//! forms that must never read as a certificate. The invariant of every test here: no panic, and
//! `Ok` only for a certificate the test CA issued for THIS server.

use super::*;
use crate::client_cert_header::ClientCertRuntime;
use base64::Engine as _;

/// xorshift64*: a fixed seed makes every run the same run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn b64(der: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(der)
}

fn map_of(secret_values: &[&[u8]], cert_values: &[&[u8]]) -> Option<HeaderMap> {
    let mut map = HeaderMap::new();
    for value in secret_values {
        map.append(
            HeaderName::from_static(SECRET_HEADER),
            HeaderValue::from_bytes(value).ok()?,
        );
    }
    for value in cert_values {
        map.append(
            HeaderName::from_static(CERT_HEADER),
            HeaderValue::from_bytes(value).ok()?,
        );
    }
    Some(map)
}

fn outcome_of(ca: &CaMaterial, map: &HeaderMap, server: Uuid) -> Outcome {
    verify(map, &config(), &ca.cert_pem, server, now(), &|_| false)
}

/// Mutated DER (bit flips, truncation, insertion, deletion, swaps), in every header form the
/// parser knows: never `Ok`, never a panic.
#[test]
fn client_cert_qa_fuzz_a_mutated_der_is_never_ok_and_never_a_panic() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let minted = mint_agent_cert(&ca, server).expect("mint");
    let good = base64_der(&minted.cert_pem);
    let cfg = config();
    let at = now();
    assert!(inspect(&proxied(&minted.cert_pem), &cfg, &ca.cert_pem, server, at).is_ok());
    let mut rng = Rng(0x5EED_0177);
    let mut seen = std::collections::BTreeMap::<&'static str, usize>::new();
    for i in 0..4000 {
        let mut der = good.clone();
        for _ in 0..1 + rng.below(3) {
            if der.len() < 8 {
                break;
            }
            match rng.below(7) {
                0 => {
                    let p = rng.below(der.len());
                    der[p] ^= 1 << rng.below(8);
                }
                1 => {
                    let p = rng.below(der.len());
                    der[p] = rng.next() as u8;
                }
                2 => {
                    let n = rng.below(der.len());
                    der.truncate(n);
                }
                3 => {
                    for _ in 0..1 + rng.below(16) {
                        der.push(rng.next() as u8);
                    }
                }
                4 => {
                    let p = rng.below(der.len() - 1);
                    let n = 1 + rng.below((der.len() - p).min(8));
                    der.drain(p..p + n);
                }
                5 => {
                    let p = rng.below(der.len());
                    der.insert(p, rng.next() as u8);
                }
                _ => {
                    let (a, b) = (rng.below(der.len()), rng.below(der.len()));
                    der.swap(a, b);
                }
            }
        }
        if der == good {
            continue;
        }
        let enc = b64(&der);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{enc}\n-----END CERTIFICATE-----\n");
        for value in [
            enc.clone(),
            escape(&enc),
            traefik_value(&pem),
            pem.replace('\n', " "),
        ] {
            match inspect(
                &headers(Some(SECRET), Some(&value)),
                &cfg,
                &ca.cert_pem,
                server,
                at,
            ) {
                Ok(found) => panic!(
                    "iteration {i}: a mutated certificate verified ({found:?}): {}",
                    hex::encode(&der)
                ),
                Err((outcome, _)) => *seen.entry(outcome.label()).or_default() += 1,
            }
        }
    }
    eprintln!("client_cert qa fuzz (mutated DER) outcomes: {seen:?}");
    // pure garbage that starts like a certificate
    for _ in 0..3000 {
        let mut der = vec![0x30, 0x82, rng.next() as u8, rng.next() as u8];
        for _ in 0..rng.below(600) {
            der.push(rng.next() as u8);
        }
        let value = b64(&der);
        let map = headers(Some(SECRET), Some(&value));
        assert!(inspect(&map, &cfg, &ca.cert_pem, server, at).is_err());
    }
}

/// Noise in the header text itself (commas, percent signs, blanks, foreign bytes, armour
/// fragments): no panic, and an `Ok` can only be the certificate that was issued.
#[test]
fn client_cert_qa_fuzz_header_noise_never_panics_and_ok_is_only_the_issued_certificate() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let minted = mint_agent_cert(&ca, server).expect("mint");
    let want = normalize_serial(&minted.serial_hex);
    let cfg = config();
    let at = now();
    let base = traefik_value(&minted.cert_pem).into_bytes();
    let pieces: [&[u8]; 14] = [
        b",",
        b"%",
        b"%00",
        b"%0D%0A",
        b"%2C",
        b"%25",
        b" ",
        b"\t",
        b"-----BEGIN CERTIFICATE-----",
        b"-----END CERTIFICATE-----",
        b"=",
        b"\xff",
        b"\x80\xe9",
        b"A",
    ];
    let mut rng = Rng(0xC0FF_EE17);
    let mut oks = 0usize;
    for _ in 0..4000 {
        let mut bytes = base.clone();
        for _ in 0..1 + rng.below(4) {
            match rng.below(4) {
                0 => {
                    let p = rng.below(bytes.len() + 1);
                    let piece = pieces[rng.below(pieces.len())];
                    bytes.splice(p..p, piece.iter().copied());
                }
                1 => {
                    if bytes.len() > 1 {
                        let p = rng.below(bytes.len() - 1);
                        let n = 1 + rng.below((bytes.len() - p).min(6));
                        bytes.drain(p..p + n);
                    }
                }
                2 => {
                    let p = rng.below(bytes.len());
                    bytes[p] = rng.next() as u8;
                }
                _ => {
                    // the whole value twice, joined by a random piece
                    let copy = bytes.clone();
                    bytes.extend_from_slice(pieces[rng.below(pieces.len())]);
                    bytes.extend_from_slice(&copy);
                }
            }
        }
        let Some(map) = map_of(&[SECRET.as_bytes()], &[&bytes]) else {
            continue; // not a legal header value: it cannot arrive
        };
        if let Ok(found) = inspect(&map, &cfg, &ca.cert_pem, server, at) {
            oks += 1;
            assert_eq!(found.server_id, server);
            assert_eq!(found.serial_hex, want);
        }
    }
    eprintln!(
        "client_cert qa fuzz (header noise): {oks} of 4000 still read as the one issued certificate"
    );
}

/// Every combination of what the rules look at, signed by the backend's CA or by a CA with the
/// very same subject and another key: `Ok` exactly when the policy says so.
#[test]
fn client_cert_qa_fuzz_issued_certificates_match_the_policy_oracle() {
    use ExtendedKeyUsagePurpose as Eku;
    let ca = test_material();
    let rogue = test_material();
    let server = Uuid::new_v4();
    let other = Uuid::new_v4();
    let at = time::OffsetDateTime::now_utc();
    let mut rng = Rng(0xDEC0_DE17);
    let mut seen = std::collections::BTreeMap::<&'static str, usize>::new();
    let mut oks = 0;
    for i in 0..500 {
        // two thirds of the time a dimension takes its good value, so the ok path is hit often
        let dim = |rng: &mut Rng, n: usize| if rng.below(3) < 2 { 0 } else { rng.below(n) };
        let (cn_k, uri_k, eku_k, window_k) = (
            dim(&mut rng, 6),
            dim(&mut rng, 8),
            dim(&mut rng, 6),
            dim(&mut rng, 3),
        );
        let is_ca = rng.below(6) == 0;
        let rogue_issuer = rng.below(3) == 0;
        let mut spec = Spec::for_server(server);
        spec.cn = match cn_k {
            0 => Some(server.to_string()),
            1 => Some(other.to_string()),
            2 => None,
            3 => Some("not-a-uuid".into()),
            4 => Some(server.to_string().to_uppercase()),
            _ => Some(server.simple().to_string()),
        };
        spec.uri = match uri_k {
            0 => Some(format!("spiffe://vezha/server/{server}")),
            1 => Some(format!("spiffe://vezha/server/{other}")),
            2 => None,
            3 => Some(format!("https://vezha/server/{server}")),
            4 => Some("spiffe://vezha/server/not-a-uuid".into()),
            5 => Some(format!(
                "spiffe://vezha/server/{}",
                server.to_string().to_uppercase()
            )),
            6 => Some(format!("spiffe://vezha/server/{server}/x")),
            _ => Some(format!("spiffe://elsewhere/server/{server}")),
        };
        spec.eku = match eku_k {
            0 => vec![Eku::ClientAuth],
            1 => vec![Eku::ServerAuth],
            2 => vec![],
            3 => vec![Eku::ClientAuth, Eku::ServerAuth],
            4 => vec![Eku::CodeSigning],
            _ => vec![Eku::EmailProtection],
        };
        match window_k {
            0 => {}
            1 => {
                spec.not_before = at - time::Duration::days(40);
                spec.not_after = at - time::Duration::hours(1);
            }
            _ => {
                spec.not_before = at + time::Duration::hours(1);
                spec.not_after = at + time::Duration::days(30);
            }
        }
        spec.is_ca = is_ca;
        let issuer = if rogue_issuer { &rogue } else { &ca };
        let (pem, _) = leaf(issuer, &spec);
        let outcome = outcome_of(&ca, &proxied(&pem), server);
        *seen.entry(outcome.label()).or_default() += 1;
        let policy_ok = !rogue_issuer
            && !is_ca
            && window_k == 0
            && matches!(eku_k, 0 | 3)
            && matches!(cn_k, 0 | 4 | 5)
            && matches!(uri_k, 0 | 5);
        assert_eq!(
            outcome == Outcome::Ok,
            policy_ok,
            "iteration {i}: cn {cn_k} uri {uri_k} eku {eku_k} window {window_k} ca {is_ca} rogue {rogue_issuer} gave {outcome:?}"
        );
        if rogue_issuer {
            assert_ne!(
                outcome,
                Outcome::Expired,
                "{i}: a forged certificate is never `expired`"
            );
        }
        oks += usize::from(policy_ok);
    }
    eprintln!("client_cert qa fuzz (issued matrix): {oks} ok; {seen:?}");
    assert!(oks > 10, "the matrix must exercise the ok path");
}

/// Header forms that must never read as the one certificate the proxy forwards.
#[test]
fn client_cert_qa_header_smuggling_forms_are_refused() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let (pem, _) = leaf(&ca, &Spec::for_server(server));
    let (pem2, _) = leaf(&ca, &Spec::for_server(server));
    let good = traefik_value(&pem);
    let good2 = traefik_value(&pem2);
    let der = base64_der(&pem);
    assert_eq!(outcome_of(&ca, &proxied(&pem), server), Outcome::Ok);
    // (a header value cannot carry a newline: the blanks stand for them)
    let armoured =
        |body: &str| format!("-----BEGIN CERTIFICATE----- {body} -----END CERTIFICATE----- ");
    let raw = b64(&der);
    let second = b64(&base64_der(&pem2));
    let mut flipped = der.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let mut padded = der.clone();
    padded.push(0);
    let refuse: Vec<(&str, Vec<u8>)> = vec![
        (
            "two certificates joined by a comma",
            format!("{good},{good2}").into_bytes(),
        ),
        (
            "two certificates, escaped comma",
            format!("{good}%2C{good2}").into_bytes(),
        ),
        ("NUL escape at the end", format!("{good}%00").into_bytes()),
        ("NUL escape at the start", format!("%00{good}").into_bytes()),
        (
            "NUL escape inside the body",
            format!("{}%00{}", &good[..40], &good[40..]).into_bytes(),
        ),
        ("double encoded", good.replace('%', "%25").into_bytes()),
        (
            "an armoured certificate and a second one",
            format!("{}{}", armoured(&raw), armoured(&second)).into_bytes(),
        ),
        (
            "an armoured certificate and trailing bytes",
            format!("{}AAAA", armoured(&raw)).into_bytes(),
        ),
        (
            "a private key armour",
            armoured(&raw)
                .replace("CERTIFICATE", "PRIVATE KEY")
                .into_bytes(),
        ),
        (
            "armour with no end",
            b"-----BEGIN CERTIFICATE-----AAAA".to_vec(),
        ),
        (
            "the DER with a flipped last byte",
            b64(&flipped).into_bytes(),
        ),
        (
            "the DER with a trailing zero byte",
            b64(&padded).into_bytes(),
        ),
        (
            "base64url spelling",
            raw.replace('+', "-")
                .replace('/', "_")
                .replace('=', "")
                .into_bytes(),
        ),
        ("lower-cased base64", raw.to_lowercase().into_bytes()),
        ("a foreign byte", [raw.as_bytes(), b"\xff"].concat()),
        ("only blanks", b"   ".to_vec()),
        ("a megabyte", vec![b'A'; 1 << 20]),
        (
            "64 KiB of the real certificate",
            good.repeat(150).into_bytes(),
        ),
        (
            "the secret in the certificate header",
            SECRET.as_bytes().to_vec(),
        ),
    ];
    for (label, value) in &refuse {
        let map = map_of(&[SECRET.as_bytes()], &[value]).expect("a legal header value");
        let outcome = outcome_of(&ca, &map, server);
        assert_ne!(outcome, Outcome::Ok, "{label}");
        assert_eq!(outcome, Outcome::InvalidChain, "{label}");
    }
    // two header lines, the same or different
    let twice = map_of(&[SECRET.as_bytes()], &[good.as_bytes(), good.as_bytes()]).unwrap();
    assert_eq!(outcome_of(&ca, &twice, server), Outcome::InvalidChain);
    let mixed = map_of(&[SECRET.as_bytes()], &[b"garbage", good.as_bytes()]).unwrap();
    assert_eq!(outcome_of(&ca, &mixed, server), Outcome::InvalidChain);
    // the secret twice (a proxy that appends and a client that sent its own)
    let two_secrets = map_of(&[SECRET.as_bytes(), SECRET.as_bytes()], &[good.as_bytes()]).unwrap();
    assert_eq!(outcome_of(&ca, &two_secrets, server), Outcome::BadSecret);
    // the swapped headers
    let swapped = map_of(&[good.as_bytes()], &[SECRET.as_bytes()]).unwrap();
    assert_eq!(outcome_of(&ca, &swapped, server), Outcome::BadSecret);
    // the `-Info` header alone says nothing
    let mut info = headers(Some(SECRET), None);
    info.append(
        HeaderName::from_static("x-forwarded-tls-client-cert-info"),
        HeaderValue::from_str("Subject=CN%3D1").unwrap(),
    );
    assert_eq!(outcome_of(&ca, &info, server), Outcome::Missing);
    // the secret: empty, a prefix, with a blank, another length
    let prefix = &SECRET[..SECRET.len() - 1];
    let blank = format!("{SECRET} ");
    let longer = format!("{SECRET}x");
    for wrong in ["", prefix, blank.as_str(), longer.as_str()] {
        let map = headers(Some(wrong), Some(&good));
        assert_eq!(
            outcome_of(&ca, &map, server),
            Outcome::BadSecret,
            "{wrong:?}"
        );
    }
    // forms that are accepted, and why that is harmless (printed for the report; each is still
    // exactly the one certificate): a leading or trailing comma, blanks and newlines
    for (label, value) in [
        ("leading comma", format!(",{good}")),
        ("trailing comma", format!("{good},")),
        (
            "escaped newlines",
            format!("{}%0A{}", &good[..40], &good[40..]),
        ),
        (
            "blank inside the body",
            format!("{}%20{}", &good[..40], &good[40..]),
        ),
    ] {
        let outcome = outcome_of(&ca, &headers(Some(SECRET), Some(&value)), server);
        eprintln!("client_cert qa: {label}: {outcome:?}");
    }
}

/// The proxy secret: the floor is bytes, a configured secret is trimmed, and the certificate
/// header is never looked at without it.
#[test]
fn client_cert_qa_secret_forms() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let (pem, _) = leaf(&ca, &Spec::for_server(server));
    let value = traefik_value(&pem);
    let check_with = |config: &ClientCertConfig, secret: Option<&str>| {
        verify(
            &headers(secret, Some(&value)),
            config,
            &ca.cert_pem,
            server,
            now(),
            &|_| false,
        )
    };
    // 15 bytes: not a secret; the header that equals it is not believed
    let fifteen = "0123456789abcde";
    let cfg = ClientCertConfig::new(ClientCertMode::Observe, Some(fifteen));
    assert_eq!(check_with(&cfg, Some(fifteen)), Outcome::NotForwarded);
    let sixteen = "0123456789abcdef";
    let cfg = ClientCertConfig::new(ClientCertMode::Observe, Some(sixteen));
    assert_eq!(check_with(&cfg, Some(sixteen)), Outcome::Ok);
    assert_eq!(
        check_with(&cfg, Some("0123456789abcdeF")),
        Outcome::BadSecret
    );
    // the settings of the environment trim the value
    let env = |key: &str| match key {
        "CLIENT_CERT_MODE" => Some(" ENFORCE \t".to_string()),
        "CLIENT_CERT_PROXY_SECRET" => Some(format!("  {sixteen}\n")),
        _ => None,
    };
    let from_env = ClientCertConfig::from_lookup(&env);
    assert_eq!(from_env.mode, ClientCertMode::Enforce);
    assert_eq!(check_with(&from_env, Some(sixteen)), Outcome::Ok);
    // no secret header at all: not forwarded, even with the right certificate
    assert_eq!(check_with(&cfg, None), Outcome::NotForwarded);
    // a blank configured secret is no secret
    let blank = |key: &str| match key {
        "CLIENT_CERT_MODE" => Some("observe".to_string()),
        "CLIENT_CERT_PROXY_SECRET" => Some("   ".to_string()),
        _ => None,
    };
    assert_eq!(
        check_with(&ClientCertConfig::from_lookup(&blank), Some("")),
        Outcome::NotForwarded
    );
}

/// The log line is the evidence of a process with no scrape: once per server AND outcome, and
/// never a header or a secret in it. (Behaviour, not a source check.)
#[test]
fn client_cert_qa_the_log_line_is_once_per_server_and_outcome() {
    use crate::auth_db_outage_tests::LogBuffer;
    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let runtime = ClientCertRuntime::new(
        ClientCertConfig::new(ClientCertMode::Observe, Some(SECRET)),
        Default::default(),
    );
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let lines = || {
        buffer
            .text()
            .lines()
            .filter(|l| l.contains("forwarded client certificate"))
            .count()
    };
    for _ in 0..50 {
        runtime.record(a, Outcome::Missing, "no certificate forwarded", "Hello");
    }
    assert_eq!(lines(), 1, "50 identical outcomes of one server: one line");
    runtime.record(a, Outcome::InvalidChain, "chain does not verify", "Hello");
    assert_eq!(
        lines(),
        2,
        "another outcome of the same server is a new line"
    );
    runtime.record(b, Outcome::Missing, "no certificate forwarded", "MintCert");
    assert_eq!(
        lines(),
        3,
        "the same outcome of another server is a new line"
    );
    runtime.record(a, Outcome::Ok, "", "Hello");
    assert_eq!(lines(), 4, "an ok is a line of its own (info)");
    for _ in 0..20 {
        runtime.record(a, Outcome::Ok, "", "Hello");
        runtime.record(a, Outcome::InvalidChain, "x", "Hello");
        runtime.record(b, Outcome::Missing, "x", "Hello");
    }
    assert_eq!(lines(), 4, "nothing more within the hour");
    assert_eq!(runtime.counted(Outcome::Missing), 71);
    assert_eq!(runtime.counted(Outcome::Ok), 21);
    let text = buffer.text();
    assert!(!text.contains(SECRET) && !text.to_lowercase().contains("x-vezha-proxy-secret"));
}

/// What webpki does with a certificate that carries `anyExtendedKeyUsage` instead of
/// `clientAuth` (recorded; `required` means the usage must be in the list).
#[test]
fn client_cert_qa_any_extended_key_usage_is_not_client_auth() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let mut spec = Spec::for_server(server);
    spec.eku = vec![ExtendedKeyUsagePurpose::Any];
    let (pem, _) = leaf(&ca, &spec);
    let outcome = outcome_of(&ca, &proxied(&pem), server);
    eprintln!("client_cert qa: anyExtendedKeyUsage only: {outcome:?}");
    assert_ne!(outcome, Outcome::Ok);
}

/// A certificate with several subject common names and several URI names, signed by the CA
/// (`rcgen` keeps one entry per attribute type: a second common name is the same OID under a
/// custom type).
fn leaf_with_names(ca: &CaMaterial, cns: &[&str], uris: &[&str]) -> String {
    let key = KeyPair::generate().expect("a test key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    for (i, cn) in cns.iter().enumerate() {
        let ty = if i == 0 {
            DnType::CommonName
        } else {
            DnType::CustomDnType(vec![2, 5, 4, 3])
        };
        params.distinguished_name.push(ty, cn.to_string());
    }
    params.subject_alt_names = uris
        .iter()
        .map(|uri| SanType::URI(uri.to_string().try_into().expect("a URI")))
        .collect();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let at = time::OffsetDateTime::now_utc();
    params.not_before = at - time::Duration::hours(1);
    params.not_after = at + time::Duration::days(30);
    params.serial_number = Some(SerialNumber::from_slice(Uuid::new_v4().as_bytes()));
    params
        .signed_by(&key, &ca.ca_cert, &ca.ca_keypair)
        .expect("sign")
        .pem()
}

/// Exactly one common name and exactly one `spiffe://vezha/server/` URI; a URI of another scheme
/// beside it is not a second server name.
#[test]
fn client_cert_qa_the_name_count_rules() {
    let ca = test_material();
    let server = Uuid::new_v4();
    let other = Uuid::new_v4();
    let me = server.to_string();
    let spiffe = format!("spiffe://vezha/server/{server}");
    let spiffe_other = format!("spiffe://vezha/server/{other}");
    let other_cn = other.to_string();
    let check_names = |cns: &[&str], uris: &[&str]| {
        let pem = leaf_with_names(&ca, cns, uris);
        outcome_of(&ca, &proxied(&pem), server)
    };
    assert_eq!(check_names(&[&me], &[&spiffe]), Outcome::Ok);
    // a second, unrelated URI (another scheme) does not matter
    assert_eq!(
        check_names(&[&me], &[&spiffe, "https://vezha.example/x"]),
        Outcome::Ok
    );
    // two common names: refused whichever comes first, also when both name the server
    assert_eq!(
        check_names(&[&me, &other_cn], &[&spiffe]),
        Outcome::InvalidChain
    );
    assert_eq!(
        check_names(&[&other_cn, &me], &[&spiffe]),
        Outcome::InvalidChain
    );
    assert_eq!(check_names(&[&me, &me], &[&spiffe]), Outcome::InvalidChain);
    // two server URIs: refused, also when the second names the same server
    assert_eq!(
        check_names(&[&me], &[&spiffe, &spiffe_other]),
        Outcome::InvalidChain
    );
    assert_eq!(
        check_names(&[&me], &[&spiffe_other, &spiffe]),
        Outcome::InvalidChain
    );
    assert_eq!(
        check_names(&[&me], &[&spiffe, &spiffe]),
        Outcome::InvalidChain
    );
}
