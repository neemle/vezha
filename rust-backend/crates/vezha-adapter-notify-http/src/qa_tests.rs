//! VEZHA-208 S7a QA (independent review): an adversarial corpus against the REAL client (`HttpClient`, `check_url`, the guarded resolver)
//! with loopback stubs, written by the reviewer and not by the author of the client. Every table the review reports is printed by the
//! tests with `--nocapture` (`println!` is allowed in test files). Nothing here touches the network: the only sockets are on loopback.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vezha_application::testing::{ManualClock, sample_message};
use vezha_application::{ChannelConfig, ChannelErrorKind, SendLimits, Severity};

use crate::channels::all_channels_at;
use crate::client::{Body, HttpClient, HttpRequest, Method};
use crate::client_tests::{
    Capture, Scripted, cfg, endpoints, fixtures, kind_of, limits, post, quick,
};
use crate::ssrf::{BlockClass, Cidr, HttpPolicy, check_url, classify_ip};
use crate::stub::{Reply, Stub};

/// The tests that install a capturing tracing subscriber (this file's and `client_tests`') hold this one at a time.
pub(crate) static CAPTURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Arms a capture that was just installed with `set_default` (integration of batch 2, the flake of the two capture tests).
///
/// tracing-core computes the "interest" of a callsite when the FIRST thread meets it, from the subscribers that exist at that moment, and
/// stores it afterwards. A `set_default` that lands within microseconds of that first meeting rebuilds the interest of every callsite, and the
/// late store of the thread that met it first can overwrite the rebuild: the production `warn!` then stays at "never" for the whole process
/// and the capture reads nothing (1 run in 10 of the crate at the default thread count in the QA round, 8 runs in 20 on a loaded 24-core
/// host). All 125 tests of the crate start at once, so the window is real. The probe meets the production `warn!` through a send that fails
/// before anything leaves the process (an empty configuration), and while the capture has not seen its line it rebuilds the interest cache
/// and tries again: once the registration of the callsite has completed nothing can overwrite a rebuild any more. The probe's own lines are
/// cleared, so the assertions of the tests see exactly what they saw before.
pub(crate) async fn arm_capture(capture: &Capture) {
    let channels = all_channels_at(
        Arc::new(HttpClient::new(HttpPolicy::local_test())),
        Arc::new(ManualClock::at_unix(1_798_761_600)),
        &crate::channels::Endpoints::production(),
    );
    let probe = channels
        .iter()
        .find(|c| c.kind() == "slack")
        .expect("slack");
    for _ in 0..500 {
        capture
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let _ = probe
            .send(
                &ChannelConfig::new(),
                &sample_message(Severity::Critical),
                limits(),
            )
            .await;
        let seen =
            String::from_utf8_lossy(&capture.0.lock().unwrap_or_else(PoisonError::into_inner))
                .contains("notification delivery failed");
        if seen {
            break;
        }
        tracing::callsite::rebuild_interest_cache();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    capture
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Want {
    Refused,
    Allowed,
    ParseErr,
}

fn verdict(input: &str) -> (Want, String) {
    match Url::parse(input) {
        Err(_) => (Want::ParseErr, "parse error".to_string()),
        Ok(url) => match check_url(&url, &HttpPolicy::strict(), "url") {
            Ok(()) => (
                Want::Allowed,
                format!("ALLOWED host={}", url.host_str().unwrap_or("-")),
            ),
            Err(e) => (
                Want::Refused,
                format!(
                    "refused {:?} host={}",
                    e.kind,
                    url.host_str().unwrap_or("-")
                ),
            ),
        },
    }
}

fn show(input: &str) -> String {
    input
        .replace('\r', "\\r")
        .replace('\n', "\\n")
        .replace('\u{0}', "\\0")
}

/// Every spelling of the IPv4 address `a.b.c.d` that means EXACTLY that address under the WHATWG host parser.
fn v4_spellings(a: u8, b: u8, c: u8, d: u8) -> Vec<String> {
    let n = u32::from_be_bytes([a, b, c, d]);
    let cd = (u32::from(c) << 8) | u32::from(d);
    let bcd = (u32::from(b) << 16) | cd;
    vec![
        format!("{a}.{b}.{c}.{d}"),
        format!("{n}"),
        format!("0x{n:x}"),
        format!("0X{n:X}"),
        format!("0{n:o}"),
        format!("0x{a:x}.0x{b:x}.0x{c:x}.0x{d:x}"),
        format!("0{a:o}.0{b:o}.0{c:o}.0{d:o}"),
        format!("{a}.{b}.{c}.{d}."),
        format!("{a}.{b}.{cd}"),
        format!("{a}.{bcd}"),
        format!("0x{a:x}.{b}.{c}.{d}"),
        format!("{a}.0x{b:x}.0{c:o}.{d}"),
        format!("0x{a:x}.0x{bcd:x}"),
        format!("{a}.{b}.0x{cd:x}"),
    ]
}

#[test]
fn qa_ipv4_spellings_corpus() {
    // (address, must be refused)
    let targets: &[([u8; 4], bool)] = &[
        ([127, 0, 0, 1], true),
        ([127, 255, 255, 254], true),
        ([10, 0, 0, 1], true),
        ([172, 16, 5, 4], true),
        ([172, 31, 255, 255], true),
        ([192, 168, 1, 1], true),
        ([169, 254, 169, 254], true),
        ([169, 254, 170, 2], true), // the ECS task metadata address
        ([100, 100, 100, 200], true),
        ([100, 64, 0, 1], true),
        ([198, 18, 0, 1], true),
        ([192, 0, 0, 192], true),
        ([0, 0, 0, 0], true),
        ([0, 1, 2, 3], true),
        ([255, 255, 255, 255], true),
        ([224, 0, 0, 1], true),
        ([240, 0, 0, 1], true),
        ([192, 0, 2, 1], true),
        ([8, 8, 8, 8], false),
        ([1, 1, 1, 1], false),
        ([168, 63, 129, 16], true), // the Azure wire server: a public address, refused by name of its class (Metadata)
    ];
    let mut rows = 0;
    let mut not_refused: Vec<String> = Vec::new();
    for ([a, b, c, d], must_refuse) in targets {
        for spelling in v4_spellings(*a, *b, *c, *d) {
            let input = format!("https://{spelling}:8443/hook?x=1");
            rows += 1;
            let (got, text) = verdict(&input);
            if *must_refuse {
                if got == Want::Allowed {
                    not_refused.push(format!("{input} -> {text}"));
                }
                // the parsed host must be that very address (the parser's reading, checked independently of the table)
                if let Ok(url) = Url::parse(&input) {
                    assert_eq!(
                        url.host_str(),
                        Some(format!("{a}.{b}.{c}.{d}").as_str()),
                        "{input}"
                    );
                }
            } else if got != Want::Allowed {
                not_refused.push(format!("(a public address was refused) {input} -> {text}"));
            }
        }
    }
    println!("QA ipv4 spellings: {rows} URLs");
    assert!(not_refused.is_empty(), "{not_refused:#?}");
}

#[test]
fn qa_url_corpus() {
    use Want::*;
    let corpus: Vec<(&str, Want)> = vec![
        // ---- names that mean this machine, in every spelling
        ("https://localhost/", Refused),
        ("https://LOCALHOST/", Refused),
        ("https://localhost./", Refused),
        ("https://localhost../", Refused),
        ("https://foo.localhost/", Refused),
        ("https://a.b.LOCALHOST./", Refused),
        (
            "https://\u{24db}\u{24de}\u{24d2}\u{24d0}\u{24db}\u{24d7}\u{24de}\u{24e2}\u{24e3}/",
            Refused,
        ), // circled letters: NFKC to "localhost"
        ("https://%6c%6f%63%61%6c%68%6f%73%74/", Refused),
        ("https://local%68ost./", Refused),
        ("https://localhost%2e/", Refused),
        ("https://user@localhost/", Refused),
        ("https://metadata.google.internal./", Refused),
        ("https://METADATA.GOOGLE.INTERNAL/", Refused),
        ("https://metadata.goog/", Refused),
        ("https://instance-data/", Refused),
        ("https://instance-data.ec2.internal/", Refused),
        // ---- IDNA dot variants and full-width digits
        ("https://127\u{3002}0\u{3002}0\u{3002}1/", Refused),
        ("https://127\u{ff0e}0\u{ff0e}0\u{ff0e}1/", Refused),
        ("https://127\u{ff61}0\u{ff61}0\u{ff61}1/", Refused),
        ("https://\u{ff11}\u{ff12}\u{ff17}.0.0.1/", Refused),
        ("https://\u{ff10}x7f.1/", Refused),
        ("https://\u{2460}\u{2461}\u{2466}.0.0.1/", Refused),
        ("https://127.0.0.1%2e/", Refused),
        ("https://127.0.0.1%00/", ParseErr),
        // ---- userinfo, backslash, @ and # in odd places
        ("https://127.0.0.1@evil.example/", Refused),
        ("https://evil.example@127.0.0.1/", Refused),
        ("https://a:b@example.com/", Refused),
        ("https://:b@example.com/", Refused),
        ("https://a:@example.com/", Refused),
        ("https://127.0.0.1:80@example.com/", Refused),
        ("https://example.com%2f@127.0.0.1/", Refused),
        ("https://example.com\\@127.0.0.1/", Allowed), // host example.com, path /@127.0.0.1/
        ("https://127.0.0.1\\@example.com/", Refused),
        ("https://example.com#@127.0.0.1/", Allowed),
        ("https://example.com?@127.0.0.1/", Allowed),
        ("https://example.com/@127.0.0.1/", Allowed),
        ("https://127.0.0.1#@example.com/", Refused),
        ("https://127.0.0.1?@example.com/", Refused),
        ("https://127.0.0.1\\.example.com/", Refused),
        ("https://example.com%40127.0.0.1/", ParseErr),
        ("https://example.com\\\\@127.0.0.1/", Allowed),
        // ---- schemes
        ("http://example.com/", Refused),
        ("HTTP://example.com/", Refused),
        ("HtTpS://example.com/", Allowed),
        ("file:///etc/passwd", Refused),
        ("file://localhost/etc/passwd", Refused),
        ("gopher://example.com/_x", Refused),
        ("ftp://example.com/", Refused),
        ("data:text/plain,hi", Refused),
        ("javascript:alert(1)", Refused),
        ("ws://example.com/", Refused),
        ("wss://example.com/", Refused),
        ("ldap://example.com/", Refused),
        ("dict://example.com:11211/stats", Refused),
        ("tftp://example.com/x", Refused),
        ("jar:https://example.com/x.jar!/", Refused),
        ("view-source:https://example.com/", Refused),
        ("blob:https://example.com/uuid", Refused),
        ("https:example.com", Allowed),
        ("https:/example.com", Allowed),
        ("https:\\\\example.com", Allowed),
        ("https:///example.com", Allowed),
        ("https://", ParseErr),
        ("//example.com/", ParseErr),
        ("example.com", ParseErr),
        ("", ParseErr),
        // ---- ports
        ("https://example.com:0/", Refused),
        ("https://example.com:65535/", Allowed),
        ("https://example.com:65536/", ParseErr),
        ("https://example.com:-1/", ParseErr),
        ("https://example.com:443:80/", ParseErr),
        ("https://example.com:/", Allowed),
        ("https://example.com:6379/", Allowed), // no port policy: documented, see the findings
        // ---- CRLF, fragments, controls
        ("https://example.com/\r\nX-Injected: 1", Allowed), // the parser strips tab, CR, LF
        ("https://example.com/%0d%0aX-Injected:%201", Allowed),
        ("https://example.com/?q=a%0d%0aHost:%20evil", Allowed),
        ("https://exa%0d%0ample.com/", ParseErr),
        ("https://example.com\r\n.evil/", Allowed),
        ("https://example.com/#frag", Allowed),
        ("https://exa mple.com/", ParseErr),
        ("https://example.com\u{0}/", ParseErr),
        // ---- names that only RESOLVE to something private (the resolver judges them)
        ("https://127.0.0.1.nip.io/", Allowed),
        ("https://localtest.me/", Allowed),
        ("https://0x7f.0x0.0x0.0x1.example/", Allowed),
        ("https://xn--80ak6aa92e.com/", Allowed),
        ("https://metadata/", Allowed),
        // ---- IPv6 and its transition forms
        ("https://[::1]/", Refused),
        ("https://[0:0:0:0:0:0:0:1]/", Refused),
        ("https://[0000::0001]/", Refused),
        ("https://[::]/", Refused),
        ("https://[::2]/", Refused),
        ("https://[::ffff:127.0.0.1]/", Refused),
        ("https://[::ffff:7f00:1]/", Refused),
        ("https://[0::FFFF:7F00:1]/", Refused),
        ("https://[0:0:0:0:0:ffff:127.0.0.1]/", Refused),
        ("https://[::127.0.0.1]/", Refused),
        ("https://[::7f00:1]/", Refused),
        ("https://[64:ff9b::127.0.0.1]/", Refused),
        ("https://[64:ff9b::7f00:1]/", Refused),
        ("https://[64:ff9b:1::7f00:1]/", Refused),
        ("https://[2002:7f00:1::]/", Refused),
        ("https://[2002:a9fe:a9fe::1]/", Refused),
        ("https://[2002:c0a8:1::1]/", Refused),
        ("https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/", Refused), // Teredo
        ("https://[::ffff:169.254.169.254]/", Refused),
        ("https://[::ffff:a00:1]/", Refused),
        ("https://[::10.0.0.1]/", Refused),
        ("https://[fe80::1]/", Refused),
        ("https://[fe80::1%25eth0]/", ParseErr),
        ("https://[fe80::1%eth0]/", ParseErr),
        ("https://[fe80::1%251]/", ParseErr),
        ("https://[fc00::1]/", Refused),
        ("https://[fd00:ec2::254]/", Refused),
        ("https://[fec0::1]/", Refused),
        ("https://[ff02::1]/", Refused),
        ("https://[100::1]/", Refused),
        ("https://[2001:db8::1]/", Refused),
        ("https://[::ffff:0:7f00:1]/", Refused), // IPv4-translated (SIIT, RFC 2765): see the findings
        ("https://[::ffff:0:a9fe:a9fe]/", Refused),
        ("https://[::ffff:0:10.0.0.1]/", Refused),
        ("https://[127.0.0.1]/", ParseErr),
        ("https://[localhost]/", ParseErr),
        ("https://[::1]:443:80/", ParseErr),
        ("https://[::1/", ParseErr),
        ("https://::1/", ParseErr),
        ("https://[::ffff:8.8.8.8]/", Allowed),
        ("https://[64:ff9b::808:808]/", Allowed),
        ("https://[2002:808:808::1]/", Allowed),
        // ---- public controls
        ("https://example.com/", Allowed),
        ("https://93.184.216.34/", Allowed),
        ("https://[2606:4700:4700::1111]/", Allowed),
        ("https://exаmple.com/", Allowed), // Cyrillic a: a different public name
        ("https://1.2.3/", Allowed),       // 1.2.0.3
    ];
    let mut wrong = Vec::new();
    println!("| input | verdict |");
    for (input, want) in &corpus {
        let (got, text) = verdict(input);
        println!("| `{}` | {} |", show(input), text);
        if got != *want {
            wrong.push(format!(
                "{} -> {:?} ({}), wanted {:?}",
                show(input),
                got,
                text,
                want
            ));
        }
    }
    println!(
        "QA url corpus: {} URLs, {} differ from the expectation",
        corpus.len(),
        wrong.len()
    );
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn qa_allow_list_cannot_reopen_loopback_link_local_metadata_or_the_rest() {
    let lists = [
        "0.0.0.0/0",
        "::/0",
        "127.0.0.0/8",
        "127.0.0.1/32",
        "169.254.0.0/16",
        "0.0.0.0/1",
        "128.0.0.0/1",
        "::1/128",
        "::ffff:0:0/96",
        "::ffff:7f00:0/104",
        "64:ff9b::/96",
        "2002::/16",
        "fe80::/10",
        "fc00::/7",
        "fd00:ec2::/32",
        "100.64.0.0/10",
        "10.0.0.0/8",
        "192.168.0.0/16",
        "172.16.0.0/12",
        "0.0.0.0/32",
        "255.255.255.255/32",
    ];
    // never reopenable, whatever the list
    let hard: &[&str] = &[
        "127.0.0.1",
        "127.5.5.5",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:7f00:1",
        "::127.0.0.1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
        "169.254.169.254",
        "169.254.170.2",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::",
        "fe80::1",
        "fe80::a9fe:a9fe",
        "0.0.0.0",
        "::",
        "255.255.255.255",
        "224.0.0.1",
        "ff02::1",
        "192.0.0.192",
        "198.18.0.1",
        "192.0.2.1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "2001:db8::1",
        "100::1",
        "fec0::1",
    ];
    // metadata services that live in a RE-ALLOWABLE class: the owner's rule says "loopback/link-local/metadata stay refused"
    let metadata_in_private_class: &[&str] =
        &["100.100.100.200", "fd00:ec2::254", "::ffff:100.100.100.200"];
    let mut hard_open = Vec::new();
    let mut meta_open = Vec::new();
    for list in lists {
        let Some(cidr) = Cidr::parse(list) else {
            panic!("{list} must parse");
        };
        let policy = HttpPolicy::strict().with_allowed_private_networks(vec![cidr]);
        for a in hard {
            let ip: IpAddr = a.parse().expect("ip");
            if policy.check_ip(ip).is_ok() {
                hard_open.push(format!("{list} re-opens {a}"));
            }
        }
        for a in metadata_in_private_class {
            let ip: IpAddr = a.parse().expect("ip");
            if policy.check_ip(ip).is_ok() {
                meta_open.push(format!("{list} re-opens {a}"));
            }
        }
    }
    println!(
        "QA allow-list: {} lists x {} hard + {} metadata addresses",
        lists.len(),
        hard.len(),
        metadata_in_private_class.len()
    );
    for l in &meta_open {
        println!("QA allow-list METADATA RE-OPENED: {l}");
    }
    assert!(hard_open.is_empty(), "{hard_open:#?}");
    assert!(
        meta_open.is_empty(),
        "metadata addresses re-opened by an operator list: {meta_open:#?}"
    );
    // the list parser
    for bad in [
        "10.0.0.0/33",
        "::/129",
        "10.0.0.0",
        "10.0.0.0/",
        "/8",
        "10.0.0.0/-1",
        "10.0.0.0/ 8",
        "x/8",
        "10.0.0.0/8/8",
        "10.0.0.0/0x8",
    ] {
        assert!(Cidr::parse(bad).is_none(), "{bad}");
    }
    // a list entry with host bits set means the network around it
    let p = HttpPolicy::strict()
        .with_allowed_private_networks(vec![Cidr::parse("10.1.2.3/8").expect("cidr")]);
    assert!(p.check_ip("10.200.0.1".parse().expect("ip")).is_ok());
    assert!(p.check_ip("172.16.0.1".parse().expect("ip")).is_err());
    // the control: private stays reachable inside the list, and the class words are right
    assert_eq!(
        classify_ip("10.0.0.1".parse().expect("ip")),
        Some(BlockClass::Private)
    );
}

// ---- the resolver: mixed answers, rebinding, scripted failures --------------------------------------------------------------

#[tokio::test]
async fn qa_resolver_answers_are_all_judged_and_the_loopback_stub_is_never_touched() {
    let stub = Stub::always(Reply::ok("reached")).await;
    let port = stub.addr.port();
    let answer_sets: &[&[&str]] = &[
        &["127.0.0.1"],
        &["8.8.8.8", "127.0.0.1"],
        &["127.0.0.1", "8.8.8.8"],
        &["1.1.1.1", "8.8.8.8", "::ffff:127.0.0.1"],
        &["::ffff:127.0.0.1", "1.1.1.1"],
        &["2606:4700:4700::1111", "::1"],
        &["::1", "2606:4700:4700::1111"],
        &["8.8.8.8", "169.254.169.254"],
        &["8.8.8.8", "100.100.100.200"],
        &["8.8.8.8", "fd00:ec2::254"],
        &["8.8.8.8", "10.0.0.1"],
        &["8.8.8.8", "0.0.0.0"],
        &["8.8.8.8", "255.255.255.255"],
        &["8.8.8.8", "224.0.0.1"],
        &["::ffff:0:7f00:1"], // SIIT: a finding when it is not refused
    ];
    let mut open = Vec::new();
    for answers in answer_sets {
        let client = HttpClient::with_resolver(HttpPolicy::strict(), Scripted::always(answers));
        let url = Url::parse(&format!("https://mixed.example.test:{port}/x")).expect("url");
        let started = Instant::now();
        let kind = kind_of(&client, url, quick(1500)).await;
        if kind != ChannelErrorKind::Blocked {
            open.push(format!(
                "{answers:?} -> {kind:?} after {:?}",
                started.elapsed()
            ));
        }
    }
    assert_eq!(stub.connections(), 0);
    println!(
        "QA resolver answer sets: {} sets, not refused: {open:?}",
        answer_sets.len()
    );
    assert!(open.is_empty(), "{open:#?}");
}

#[tokio::test]
async fn qa_rebinding_one_lookup_per_request_and_the_connection_goes_to_the_checked_address() {
    let stub = Stub::always(Reply::ok("reached")).await;
    // the name answers the stub first and a metadata address on every later lookup
    let resolver = Scripted::then(vec![
        Ok(vec!["127.0.0.1".parse().expect("ip")]),
        Ok(vec!["169.254.169.254".parse().expect("ip")]),
        Ok(vec!["10.9.9.9".parse().expect("ip")]),
    ]);
    let client = HttpClient::with_resolver(HttpPolicy::local_test(), resolver.clone());
    let url = Url::parse(&format!("http://flip.example.test:{}/a", stub.addr.port())).expect("url");
    let first = client.exchange(post(url.clone()), limits()).await;
    assert!(first.is_ok(), "{first:?}");
    assert_eq!(
        resolver.asked().len(),
        1,
        "exactly one lookup for one request"
    );
    assert_eq!(stub.connections(), 1);
    // the second request meets the flipped answer: refused, no connection
    let second = kind_of(&client, url.clone(), limits()).await;
    assert_eq!(second, ChannelErrorKind::Blocked);
    let third = kind_of(&client, url, limits()).await;
    assert_eq!(third, ChannelErrorKind::Blocked);
    assert_eq!(resolver.asked().len(), 3);
    assert_eq!(stub.connections(), 1, "no connection after the flip");
}

#[tokio::test]
async fn qa_ip_literal_urls_never_ask_the_resolver_and_names_always_do() {
    let stub = Stub::always(Reply::ok("reached")).await;
    let resolver = Scripted::always(&["127.0.0.1"]);
    let client = HttpClient::with_resolver(HttpPolicy::local_test(), resolver.clone());
    let lit = Url::parse(&format!("http://127.0.0.1:{}/a", stub.addr.port())).expect("url");
    client.exchange(post(lit), limits()).await.expect("literal");
    assert!(
        resolver.asked().is_empty(),
        "a literal address has no lookup"
    );
    for host in [
        "name.example.test",
        "NAME.EXAMPLE.TEST",
        "name.example.test.",
    ] {
        let url = Url::parse(&format!("http://{host}:{}/a", stub.addr.port())).expect("url");
        client.exchange(post(url), limits()).await.expect("name");
    }
    println!("QA resolver was asked: {:?}", resolver.asked());
    assert_eq!(resolver.asked().len(), 3);
}

#[tokio::test]
async fn qa_the_real_system_resolver_refuses_names_that_point_home() {
    // the container's /etc/hosts and the libc resolver, no network: names that resolve to loopback must be refused whatever their spelling
    let stub = Stub::always(Reply::ok("reached")).await;
    let client = HttpClient::new(HttpPolicy::strict());
    let mut rows = Vec::new();
    for host in [
        "ip6-localhost",
        "ip6-loopback",
        "localhost.localdomain",
        "localhost4",
        "localhost6",
        "ip6-allnodes",
        "ip6-allrouters",
        "LocalHost",
    ] {
        let url = Url::parse(&format!("https://{host}:{}/x", stub.addr.port())).expect("url");
        let started = Instant::now();
        let kind = kind_of(&client, url, quick(3000)).await;
        rows.push(format!("{host}: {kind:?} in {:?}", started.elapsed()));
        assert!(
            matches!(kind, ChannelErrorKind::Blocked | ChannelErrorKind::Network),
            "{host}: {kind:?}"
        );
    }
    println!("QA system resolver: {rows:#?}");
    assert_eq!(stub.connections(), 0);
}

// ---- the strict client over the wire: every spelling of loopback, zero connections -------------------------------------------

#[tokio::test]
async fn qa_strict_client_makes_no_connection_for_any_spelling_of_the_stub() {
    let stub = Stub::always(Reply::ok("reached")).await;
    let port = stub.addr.port();
    let client = HttpClient::new(HttpPolicy::strict());
    let mut tried = 0;
    let mut spellings: Vec<String> = Vec::new();
    for s in v4_spellings(127, 0, 0, 1) {
        spellings.push(s);
    }
    for s in v4_spellings(127, 7, 7, 7) {
        spellings.push(s);
    }
    for h in [
        "[::1]",
        "[::ffff:127.0.0.1]",
        "[::ffff:7f00:1]",
        "[::127.0.0.1]",
        "[64:ff9b::7f00:1]",
        "[2002:7f00:1::]",
        "[0::1]",
        "localhost",
        "localhost.",
        "LOCALHOST",
        "a.localhost",
    ] {
        spellings.push(h.to_string());
    }
    for host in &spellings {
        for scheme in ["https", "http"] {
            let url = format!("{scheme}://{host}:{port}/x?k=1");
            if let Ok(parsed) = Url::parse(&url) {
                tried += 1;
                let kind = kind_of(&client, parsed, quick(1500)).await;
                assert_eq!(kind, ChannelErrorKind::Blocked, "{url}");
            }
        }
    }
    println!(
        "QA strict loopback: {tried} URLs, connections: {}",
        stub.connections()
    );
    assert_eq!(stub.connections(), 0);
    // the control: the very same stub IS reachable under the local-test override, so a zero above means something
    let local = HttpClient::new(HttpPolicy::local_test());
    let ok = local
        .exchange(
            post(Url::parse(&format!("http://127.0.0.1:{port}/x")).expect("url")),
            limits(),
        )
        .await;
    assert!(ok.is_ok(), "{ok:?}");
    assert_eq!(stub.connections(), 1);
}

// ---- redirects --------------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn qa_redirects_are_never_followed_whatever_the_target() {
    let target = Stub::always(Reply::ok("the target")).await;
    let targets = vec![
        target.url_text("/landed"),
        format!("http://127.0.0.1:{}/landed", target.addr.port()),
        "http://169.254.169.254/latest/meta-data/".to_string(),
        "https://[::1]/".to_string(),
        "file:///etc/passwd".to_string(),
        "gopher://127.0.0.1:6379/_PING".to_string(),
        "ftp://example.com/x".to_string(),
        "data:text/plain,hi".to_string(),
        "//127.0.0.1/x".to_string(),
        "/relative".to_string(),
        String::new(),
        "http://evil.example\\@127.0.0.1/".to_string(),
    ];
    for status in [300u16, 301, 302, 303, 305, 307, 308] {
        for location in &targets {
            let origin = Stub::always(Reply::with_header(status, "Location", location)).await;
            let client = HttpClient::new(HttpPolicy::local_test());
            let started = Instant::now();
            let response = client
                .exchange(post(origin.url("/hook")), quick(2000))
                .await;
            let r = response.expect("a 3xx is an answer, not an error, at this layer");
            assert_eq!(r.status, status);
            assert!(r.body.is_empty());
            assert_eq!(origin.connections(), 1, "{status} {location}");
            assert!(started.elapsed() < Duration::from_secs(2));
        }
    }
    assert_eq!(
        target.connections(),
        0,
        "no redirect was followed to the live stub"
    );
}

// ---- raw server scenarios ---------------------------------------------------------------------------------------------------

type BoxFut = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

async fn raw_server<F>(handler: F) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>)
where
    F: Fn(TcpStream) -> BoxFut + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn((handler.clone())(stream));
        }
    });
    (addr, count, task)
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let Ok(n) = stream.read(&mut chunk).await else {
            return buf;
        };
        if n == 0 {
            return buf;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            // a small POST body may follow in the same segment: good enough
            return buf;
        }
    }
}

fn local_url(addr: SocketAddr, path: &str) -> Url {
    Url::parse(&format!("http://{addr}{path}")).expect("url")
}

#[tokio::test]
async fn qa_response_cap_chunked_lying_lengths_and_compression() {
    let client = HttpClient::new(HttpPolicy::local_test());
    // (a) chunked, no length, endless chunks
    let (addr, _, _t) = raw_server(|mut s| {
        Box::pin(async move {
            let _ = read_head(&mut s).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            let chunk = format!("{:x}\r\n{}\r\n", 1000, "x".repeat(1000));
            while s.write_all(chunk.as_bytes()).await.is_ok() {}
        })
    })
    .await;
    let started = Instant::now();
    assert_eq!(
        kind_of(&client, local_url(addr, "/"), quick(3000)).await,
        ChannelErrorKind::ResponseTooLarge
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );

    // (b) chunked with ONE chunk header that declares a gigabyte
    let (addr, _, _t) = raw_server(|mut s| {
        Box::pin(async move {
            let _ = read_head(&mut s).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40000000\r\n")
                .await;
            let block = [b'y'; 4096];
            while s.write_all(&block).await.is_ok() {}
        })
    })
    .await;
    assert_eq!(
        kind_of(&client, local_url(addr, "/"), quick(3000)).await,
        ChannelErrorKind::ResponseTooLarge
    );

    // (c) Content-Length smaller than what is sent: the client reads the declared bytes only
    let (addr, _, _t) = raw_server(|mut s| {
        Box::pin(async move {
            let _ = read_head(&mut s).await;
            let mut out =
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n".to_vec();
            out.extend(std::iter::repeat_n(b'z', 200_000));
            let _ = s.write_all(&out).await;
        })
    })
    .await;
    let r = client
        .exchange(post(local_url(addr, "/")), quick(3000))
        .await
        .expect("ok");
    assert_eq!(r.body.len(), 10);

    // (d) Content-Length larger than what is sent, then the connection closes: a network error, not a hang
    let (addr, _, _t) = raw_server(|mut s| {
        Box::pin(async move {
            let _ = read_head(&mut s).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\nshort",
                )
                .await;
        })
    })
    .await;
    let started = Instant::now();
    assert_eq!(
        kind_of(&client, local_url(addr, "/"), quick(3000)).await,
        ChannelErrorKind::Network
    );
    assert!(started.elapsed() < Duration::from_secs(2));

    // (e) Content-Encoding: gzip (a "bomb" is never expanded: the client neither asks for nor decodes a compressed body)
    let recorded: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    let (addr, _, _t) = raw_server(move |mut s| {
        let rec = rec.clone();
        Box::pin(async move {
            let head = read_head(&mut s).await;
            rec.lock().unwrap_or_else(PoisonError::into_inner).push(String::from_utf8_lossy(&head).to_lowercase());
            let body = vec![0x1fu8, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0xed, 0xc1, 1, 1, 0, 0, 0, 0x80, 0x90, 0xfe, 0xaf, 0x6e];
            let mut out = format!("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
            out.extend(body.iter());
            let _ = s.write_all(&out).await;
        })
    })
    .await;
    let r = client
        .exchange(post(local_url(addr, "/")), quick(3000))
        .await
        .expect("ok");
    assert_eq!(r.body.len(), 22, "the body is the raw bytes");
    let seen = recorded
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .join("\n");
    assert!(
        !seen.contains("accept-encoding"),
        "the client must not ask for compression: {seen}"
    );
    println!(
        "QA request head as the server saw it: {}",
        seen.replace("\r\n", " | ")
    );
}

#[tokio::test]
async fn qa_slowloris_header_floods_and_endless_informational_answers() {
    let client = HttpClient::new(HttpPolicy::local_test());
    // (a) a header that never finishes: one byte every 20 ms
    let (addr, _, _t) = raw_server(|mut s| {
        Box::pin(async move {
            let _ = read_head(&mut s).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nX-Slow: ").await;
            loop {
                if s.write_all(b"a").await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    })
    .await;
    let started = Instant::now();
    assert_eq!(
        kind_of(&client, local_url(addr, "/"), quick(800)).await,
        ChannelErrorKind::Timeout
    );
    assert!(
        started.elapsed() < Duration::from_millis(2500),
        "{:?}",
        started.elapsed()
    );

    // (b) a flood of header bytes
    let (addr, _, _t) = raw_server(|mut s| {
        Box::pin(async move {
            let _ = read_head(&mut s).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nX-Big: ").await;
            let block = [b'a'; 8192];
            while s.write_all(&block).await.is_ok() {}
        })
    })
    .await;
    let started = Instant::now();
    let kind = kind_of(&client, local_url(addr, "/"), quick(3000)).await;
    println!("QA header flood: {kind:?} in {:?}", started.elapsed());
    assert!(matches!(
        kind,
        ChannelErrorKind::Network | ChannelErrorKind::Timeout | ChannelErrorKind::ResponseTooLarge
    ));
    assert!(started.elapsed() < Duration::from_millis(3500));

    // (c) an endless run of `100 Continue`
    let (addr, _, _t) = raw_server(|mut s| {
        Box::pin(async move {
            let _ = read_head(&mut s).await;
            loop {
                if s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    })
    .await;
    let started = Instant::now();
    let kind = kind_of(&client, local_url(addr, "/"), quick(800)).await;
    println!(
        "QA endless 100 Continue: {kind:?} in {:?}",
        started.elapsed()
    );
    assert!(matches!(
        kind,
        ChannelErrorKind::Timeout | ChannelErrorKind::Network
    ));
    assert!(started.elapsed() < Duration::from_millis(2500));

    // (d) a 3xx with an endless body is not read at all
    let (addr, _, _t) = raw_server(|mut s| {
        Box::pin(async move {
            let _ = read_head(&mut s).await;
            let _ = s
                .write_all(b"HTTP/1.1 301 Moved\r\nLocation: http://127.0.0.1:1/\r\n\r\n")
                .await;
            let block = [b'a'; 8192];
            while s.write_all(&block).await.is_ok() {}
        })
    })
    .await;
    let started = Instant::now();
    let r = client
        .exchange(post(local_url(addr, "/")), quick(3000))
        .await
        .expect("a 3xx");
    assert_eq!(r.status, 301);
    assert!(started.elapsed() < Duration::from_millis(1500));

    // (e) https to a server that accepts and never speaks: the total timeout (not the connect timeout) ends the TLS handshake
    let (addr, _, _t) = raw_server(|mut s| {
        Box::pin(async move {
            let _ = read_head(&mut s).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        })
    })
    .await;
    let started = Instant::now();
    let url = Url::parse(&format!("https://127.0.0.1:{}/", addr.port())).expect("url");
    let kind = kind_of(
        &client,
        url,
        SendLimits {
            connect_timeout: Duration::from_millis(300),
            total_timeout: Duration::from_millis(900),
        },
    )
    .await;
    println!(
        "QA TLS handshake that never completes: {kind:?} in {:?}",
        started.elapsed()
    );
    assert_eq!(kind, ChannelErrorKind::Timeout);
    assert!(started.elapsed() < Duration::from_millis(2500));

    // (f) https to a plaintext server: a network error, not a leak
    let (addr, _, _t) = raw_server(|mut s| {
        Box::pin(async move {
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let _ = read_head(&mut s).await;
        })
    })
    .await;
    let url = Url::parse(&format!("https://127.0.0.1:{}/SECRETPATH", addr.port())).expect("url");
    let e = client
        .exchange(post(url), quick(3000))
        .await
        .expect_err("tls fails");
    assert_eq!(e.kind, ChannelErrorKind::Network);
    assert!(!format!("{e} {e:?}").contains("SECRETPATH"));
}

// ---- no secret in any error or log; at every level the tracing subscriber may be set to ------------------------------------

#[tokio::test]
async fn qa_no_canary_in_any_error_debug_or_trace_log_on_any_failure_path_of_any_channel() {
    const CANARY: &str = "CANARY7f3a91";
    let _serial = CAPTURE_LOCK.lock().await;
    let capture = Capture(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let capture = capture.clone();
            move || capture.clone()
        })
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .without_time()
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // parallel tests meet the global callsite-interest cache: make this thread's subscriber count for the callsites already seen
    tracing::callsite::rebuild_interest_cache();
    arm_capture(&capture).await;

    let echo = Stub::scripted(|req, _| {
        let echo = format!(
            "{} {} {} {}",
            req.target,
            req.header("authorization").unwrap_or(""),
            req.header("x-gotify-key").unwrap_or(""),
            req.text()
        );
        Reply::with_body(500, &echo)
    })
    .await;
    let redirecting = Stub::always(Reply::with_header(
        302,
        "Location",
        &format!("https://hook.example.test/{CANARY}-loc"),
    ))
    .await;
    let hang = Stub::always(Reply::Hang).await;
    let big = Stub::always(Reply::Sized(1 << 20)).await;
    let dead_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let p = l.local_addr().expect("addr").port();
        drop(l);
        p
    };
    let mut errors: Vec<String> = Vec::new();
    for stub in [&echo, &redirecting, &hang, &big] {
        let channels = all_channels_at(
            Arc::new(HttpClient::new(HttpPolicy::local_test())),
            Arc::new(ManualClock::at_unix(1_798_761_600)),
            &endpoints(stub),
        );
        for fixture in fixtures(stub) {
            let channel = channels
                .iter()
                .find(|c| c.kind() == fixture.kind)
                .expect("channel")
                .clone();
            // the valid config with the canary spliced into every value that can take it (path / token), and into the message
            let mut config = ChannelConfig::new();
            for name in fixture.valid.names() {
                let value = fixture.valid.get(name).unwrap_or_default();
                let value = if value.starts_with("http") {
                    format!(
                        "{value}{}",
                        if value.contains('?') {
                            format!("&c={CANARY}")
                        } else {
                            format!("/{CANARY}")
                        }
                    )
                } else {
                    value.to_string()
                };
                config = config.with(name, &value);
            }
            let mut message = sample_message(Severity::Critical);
            message.title = format!("title {CANARY}-title");
            message.body = format!("body {CANARY}-body");
            let limits = SendLimits {
                connect_timeout: Duration::from_millis(300),
                total_timeout: Duration::from_millis(700),
            };
            if let Err(e) = channel.send(&config, &message, limits).await {
                errors.push(format!("{e} {e:?} {}", e.detail));
            }
        }
    }
    // the connect failure, the refused destination, the resolver error that carries the canary in its own text
    let local = Arc::new(HttpClient::new(HttpPolicy::local_test()));
    let strict = Arc::new(HttpClient::new(HttpPolicy::strict()));
    let canary_resolver = HttpClient::with_resolver(HttpPolicy::strict(), Arc::new(CanaryResolver));
    for (client, url) in [
        (
            &*local,
            format!("http://127.0.0.1:{dead_port}/{CANARY}-dead?t={CANARY}"),
        ),
        (
            &*strict,
            format!("https://127.0.0.1:{dead_port}/{CANARY}-blocked?t={CANARY}"),
        ),
        (
            &canary_resolver,
            format!("https://{CANARY}-host.example.test/{CANARY}-resolver"),
        ),
    ] {
        let e = client
            .exchange(post(Url::parse(&url).expect("url")), quick(1500))
            .await
            .expect_err("fails");
        errors.push(format!("{e} {e:?} {}", e.detail));
    }
    // a request whose header value cannot be sent
    let req = HttpRequest {
        method: Method::Post,
        url: Url::parse(&format!("http://127.0.0.1:{dead_port}/")).expect("url"),
        headers: vec![("X-Test", format!("bad\nvalue {CANARY}"))],
        basic_auth: Some((format!("user{CANARY}"), format!("pw{CANARY}"))),
        body: Body::Json(b"{}".to_vec()),
    };
    let dbg = format!("{req:?}");
    assert!(!dbg.contains(CANARY), "{dbg}");
    let e = local
        .exchange(req, quick(1500))
        .await
        .expect_err("bad header");
    errors.push(format!("{e} {e:?} {}", e.detail));

    let logged = String::from_utf8_lossy(&capture.0.lock().unwrap_or_else(PoisonError::into_inner))
        .into_owned();
    println!(
        "QA error strings: {}, trace log bytes: {}",
        errors.len(),
        logged.len()
    );
    assert!(
        logged.contains("notification delivery failed"),
        "the log capture saw nothing: the check below would be vacuous"
    );
    for (i, e) in errors.iter().enumerate() {
        assert!(!e.contains(CANARY), "error {i} leaks: {e}");
    }
    let leaky: Vec<&str> = logged
        .lines()
        .filter(|l| l.contains(CANARY) || l.contains("hook.example.test"))
        .collect();
    if !leaky.is_empty() {
        println!(
            "QA LOG LINES THAT CARRY THE CANARY AT TRACE LEVEL ({}):",
            leaky.len()
        );
        for l in leaky.iter().take(12) {
            println!("   {}", l.chars().take(240).collect::<String>());
        }
    }
    let targets: std::collections::BTreeSet<String> = logged
        .lines()
        .filter_map(|l| {
            l.split_whitespace()
                .find(|w| w.ends_with(':'))
                .map(str::to_string)
        })
        .collect();
    println!("QA log targets seen at TRACE: {targets:?}");
    assert!(leaky.is_empty(), "the canary reached a log line");
}

struct CanaryResolver;

#[async_trait::async_trait]
impl crate::resolver::HostResolver for CanaryResolver {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        Err(io::Error::other(format!(
            "lookup failed for {host} CANARY7f3a91"
        )))
    }
}

// ---- header and body injection through every channel -----------------------------------------------------------------------

#[tokio::test]
async fn qa_crlf_and_control_bytes_in_any_config_value_or_message_never_make_a_header() {
    let stub = Stub::always(Reply::ok("{}")).await;
    let channels = all_channels_at(
        Arc::new(HttpClient::new(HttpPolicy::local_test())),
        Arc::new(ManualClock::at_unix(1_798_761_600)),
        &endpoints(&stub),
    );
    let suffixes = [
        "\r\nX-Injected: 1",
        "\nX-Injected: 1",
        "%0d%0aX-Injected:%201",
        "\u{0}X-Injected: 1",
        "\u{2028}X-Injected: 1",
        " X-Injected: 1",
        "\tX-Injected: 1",
    ];
    let mut sends = 0;
    for fixture in fixtures(&stub) {
        let channel = channels
            .iter()
            .find(|c| c.kind() == fixture.kind)
            .expect("channel")
            .clone();
        for name in fixture
            .valid
            .names()
            .map(str::to_string)
            .collect::<Vec<_>>()
        {
            for suffix in suffixes {
                let mut config = ChannelConfig::new();
                for n in fixture.valid.names() {
                    let v = fixture.valid.get(n).unwrap_or_default();
                    config = config.with(
                        n,
                        &if n == name {
                            format!("{v}{suffix}")
                        } else {
                            v.to_string()
                        },
                    );
                }
                let mut message = sample_message(Severity::Critical);
                message.title = format!("t{suffix}");
                message.body = format!("b{suffix}");
                message.dedupe_key = format!("k{suffix}");
                message
                    .labels
                    .insert(format!("l{suffix}"), format!("v{suffix}"));
                let _ = channel.send(&config, &message, limits()).await;
                sends += 1;
            }
        }
    }
    let seen = stub.requests();
    println!(
        "QA injection: {sends} sends, {} requests reached the stub",
        seen.len()
    );
    assert!(!seen.is_empty());
    for r in &seen {
        assert!(
            r.header("x-injected").is_none(),
            "an injected header reached {} {}",
            r.method,
            r.target
        );
        assert!(
            r.headers
                .iter()
                .all(|(n, v)| !n.contains(' ') && !v.contains('\r') && !v.contains('\n')),
            "{} {}",
            r.method,
            r.target
        );
        assert!(
            !r.target.contains(' ') && !r.target.contains('\r') && !r.target.contains('\n'),
            "{}",
            r.target
        );
    }
}

#[tokio::test]
async fn qa_template_hostile_values_cannot_change_the_shape_of_the_document() {
    let stub = Stub::always(Reply::ok("{}")).await;
    let channels = all_channels_at(
        Arc::new(HttpClient::new(HttpPolicy::local_test())),
        Arc::new(ManualClock::at_unix(1_798_761_600)),
        &endpoints(&stub),
    );
    let webhook = channels
        .iter()
        .find(|c| c.kind() == "webhook")
        .expect("webhook")
        .clone();
    let config = cfg(&[
        ("url", &stub.url_text("/h")),
        (
            "body_template",
            r#"{"t":"{{title}}","b":"{{body}}","k":"{{dedupe_key}}","l":"{{labels.host}}","n":{{labels_json}},"x":{{links_json}}}"#,
        ),
    ]);
    let hostile = [
        r#"","k":"forged"#.to_string(),
        "\"}, \"forged\": {\"a\":\"".to_string(),
        "\\".to_string(),
        "\\\"".to_string(),
        "\u{2028}\u{2029}".to_string(),
        "\u{0}\u{1}\u{1f}".to_string(),
        "{{title}}".to_string(),
        "}}{{".to_string(),
        "a".repeat(100_000),
    ];
    for h in hostile {
        let mut m = sample_message(Severity::Warning);
        m.title = h.clone();
        m.body = h.clone();
        m.dedupe_key = h.clone();
        m.labels.insert("host".into(), h.clone());
        let r = webhook.send(&config, &m, limits()).await;
        println!(
            "QA template hostile len {}: {:?}",
            h.len(),
            r.as_ref().map(|_| ()).map_err(|e| e.kind)
        );
    }
    for r in stub.requests() {
        let v: serde_json::Value = serde_json::from_slice(&r.body).expect("valid JSON");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec!["b", "k", "l", "n", "t", "x"],
            "{}",
            r.text().chars().take(200).collect::<String>()
        );
    }
    assert_eq!(
        stub.requests().len(),
        9,
        "every hostile message was delivered"
    );
}

#[tokio::test]
async fn qa_documented_limits_hold_at_the_edge_for_pagerduty_and_twilio() {
    // two plants (the PagerDuty dedup_key 255 -> 256, the Twilio body 600 -> 6000) survived the author's suite
    let stub = Stub::always(Reply::ok("{}")).await;
    let channels = all_channels_at(
        Arc::new(HttpClient::new(HttpPolicy::local_test())),
        Arc::new(ManualClock::at_unix(1_798_761_600)),
        &endpoints(&stub),
    );
    let pagerduty = channels
        .iter()
        .find(|c| c.kind() == "pagerduty")
        .expect("pagerduty")
        .clone();
    let twilio = channels
        .iter()
        .find(|c| c.kind() == "twilio")
        .expect("twilio")
        .clone();
    let fx = fixtures(&stub);
    let config_of = |kind: &str| {
        fx.iter()
            .find(|f| f.kind == kind)
            .expect("fixture")
            .valid
            .clone()
    };
    for len in [254usize, 255, 256, 257] {
        let mut m = sample_message(Severity::Critical);
        m.dedupe_key = "k".repeat(len);
        pagerduty
            .send(&config_of("pagerduty"), &m, limits())
            .await
            .expect("delivered");
        let sent = stub.requests().pop().expect("request");
        let v: serde_json::Value = serde_json::from_slice(&sent.body).expect("json");
        let key = v["dedup_key"].as_str().expect("dedup_key");
        // PagerDuty's limit is 255 characters: a key that fits is kept, a longer one becomes its 64-character hash
        assert_eq!(key.len(), if len <= 255 { len } else { 64 }, "key of {len}");
    }
    let mut m = sample_message(Severity::Critical);
    m.body = "x".repeat(5000);
    twilio
        .send(&config_of("twilio"), &m, limits())
        .await
        .expect("delivered");
    let sent = stub.requests().pop().expect("request");
    let url = Url::parse(&format!("http://x/?{}", sent.text())).expect("form");
    let body = url
        .query_pairs()
        .find(|(k, _)| k == "Body")
        .expect("Body")
        .1
        .to_string();
    assert!(
        body.chars().count() <= 600,
        "{} characters",
        body.chars().count()
    );
    assert!(body.chars().count() >= 590, "cut, not emptied");
}

#[tokio::test]
async fn qa_the_cap_is_exact_for_a_body_without_a_declared_length() {
    // a plant that let ONE byte past the cap while streaming survived the author's suite (declared lengths are checked first, and the
    // endless body trips any cap): the cap is exact for an undeclared body, read to the end of the connection and chunked
    let cap = HttpPolicy::strict().max_response_bytes();
    let client = HttpClient::new(HttpPolicy::local_test());
    for (len, fits) in [
        (cap - 1, true),
        (cap, true),
        (cap + 1, false),
        (cap + 2, false),
    ] {
        for chunked in [false, true] {
            let (addr, _, _t) = raw_server(move |mut s| {
                Box::pin(async move {
                    let _ = read_head(&mut s).await;
                    let body = vec![b'q'; len];
                    if chunked {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                            .await;
                        for piece in body.chunks(1000) {
                            let _ = s.write_all(format!("{:x}\r\n", piece.len()).as_bytes()).await;
                            let _ = s.write_all(piece).await;
                            let _ = s.write_all(b"\r\n").await;
                        }
                        let _ = s.write_all(b"0\r\n\r\n").await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = s.write_all(&body).await;
                    }
                    let _ = s.shutdown().await;
                })
            })
            .await;
            let got = client
                .exchange(post(local_url(addr, "/")), quick(3000))
                .await;
            if fits {
                assert_eq!(
                    got.expect("fits").body.len(),
                    len,
                    "len {len} chunked {chunked}"
                );
            } else {
                assert_eq!(
                    got.expect_err("over the cap").kind,
                    ChannelErrorKind::ResponseTooLarge,
                    "len {len} chunked {chunked}"
                );
            }
        }
    }
}

#[test]
fn qa_webhook_signature_known_answers_from_an_independent_implementation() {
    // computed with Python's hmac / hashlib (outside this code base): HMAC-SHA256 over "<timestamp>.<body>", hex
    use crate::channels::webhook::sign;
    let cases: &[(&str, i64, &[u8], &str)] = &[
        (
            "0123456789abcdef0123456789abcdef",
            1_798_761_600,
            br#"{"a":1}"#,
            "7507f7ae780b6afbae756a89ff7fa004c41cb167082005263548246ce8aa151b",
        ),
        (
            "kkkkkkkkkkkkkkkk",
            0,
            b"",
            "ebac77380a421376b9a6f1792d4339f5d34a256efbdcfd07f7a4f92fa274ab29",
        ),
        (
            "s\u{e9}cret-not-asciis\u{e9}cret-not-ascii",
            1,
            b"x\ny",
            "b926b4ea3d836719a7dc287d8da2bc2e083dc81b885948762d9c773af0a225a5",
        ),
    ];
    for (key, ts, body, hex) in cases {
        assert_eq!(
            sign(key, *ts, body).expect("a signature"),
            format!("sha256={hex}")
        );
    }
    // the timestamp is part of the message: the same body at another moment signs differently
    assert_ne!(
        sign("kkkkkkkkkkkkkkkk", 1, b"x").expect("sig"),
        sign("kkkkkkkkkkkkkkkk", 2, b"x").expect("sig")
    );
}
