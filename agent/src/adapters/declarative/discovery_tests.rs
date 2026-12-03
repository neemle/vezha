//! The local discovery (VEZHA-208 S3): fixture `/proc` trees (the formats of `/proc/net/tcp{,6}`, `fd` links
//! and `comm`), the matching table, the container engine's answer over a fake unix socket, the collector
//! and its `suggestions.toml`, and the rules: never a scan, never a secret, never an enable.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::catalog;
use super::definition::Definition;
use super::discovery::docker::{self, ContainerHint};
use super::discovery::procfs::{self, Listener};
use super::discovery::suggest::{self, Suggestion};
use super::discovery::{DiscoveryCollector, DiscoveryConfig, LocalSources, Sources, COLLECTOR_ID};
use super::loader;
use crate::ports::collector::{CollectCtx, Collector, Platform, Platforms};
use crate::ports::config::ConfigStore;
use crate::ports::registry::CollectorRegistry;

// ── fixtures ─────────────────────────────────────────────────────────────────────────────────────

const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

fn tcp_line(i: usize, local: &str, remote: &str, state: &str, inode: u64) -> String {
    format!("{i:>4}: {local} {remote} {state} 00000000:00000000 00:00000000 00000000   999        0 {inode} 1 0000000000000000 100 0 0 10 0\n")
}

fn tcp_text(lines: &[(&str, &str, u64)]) -> String {
    let mut text = HEADER.to_string();
    for (i, (local, state, inode)) in lines.iter().enumerate() {
        text.push_str(&tcp_line(i, local, "00000000:0000", state, *inode));
    }
    text
}

struct FakeProc {
    root: tempfile::TempDir,
}

impl FakeProc {
    fn new() -> Self {
        let p = Self {
            root: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(p.root.path().join("net")).unwrap();
        p
    }
    fn path(&self) -> &Path {
        self.root.path()
    }
    fn tcp(&self, text: &str) {
        std::fs::write(self.path().join("net/tcp"), text).unwrap();
    }
    fn tcp6(&self, text: &str) {
        std::fs::write(self.path().join("net/tcp6"), text).unwrap();
    }
    /// A process with `comm` that holds the given file descriptors (name -> link target).
    fn process(&self, pid: &str, comm: &str, fds: &[(&str, &str)]) {
        let dir = self.path().join(pid);
        std::fs::create_dir_all(dir.join("fd")).unwrap();
        std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        for (fd, target) in fds {
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, dir.join("fd").join(fd)).unwrap();
            #[cfg(not(unix))]
            let _ = (fd, target);
        }
    }
}

fn def(text: &str) -> Definition {
    Definition::from_toml(text).unwrap_or_else(|e| panic!("{e}"))
}

fn hinted(id: &str, hints: &str) -> Definition {
    def(&format!(
        "schema = 1\nid = \"{id}\"\nname = \"{id}\"\n[source]\nkind = \"openmetrics\"\ndefault_path = \"/metrics\"\n[metrics.m]\nexpr = \"m\"\n[discovery]\n{hints}\n"
    ))
}

fn builtin_defs() -> Vec<Definition> {
    catalog::definitions().0
}

fn listener(port: u16, process: Option<&str>) -> Listener {
    Listener {
        addr: IpAddr::from([127, 0, 0, 1]),
        port,
        inode: u64::from(port),
        process: process.map(str::to_string),
    }
}

fn by_id<'a>(s: &'a [Suggestion], id: &str) -> Vec<&'a Suggestion> {
    s.iter().filter(|x| x.definition == id).collect()
}

// ── /proc/net/tcp ────────────────────────────────────────────────────────────────────────────────

#[test]
fn the_listening_sockets_are_read_from_the_format_of_proc_net_tcp() {
    let text = tcp_text(&[
        ("0100007F:18EB", "0A", 4242),
        ("00000000:0050", "0A", 4343),
        ("0100007F:C350", "01", 4444),
        ("0500000A:1538", "0A", 4545),
        ("00000000:0000", "0A", 4646),
    ]);
    let l = procfs::parse_net_tcp(&text);
    let got: Vec<(String, u16, u64)> = l
        .iter()
        .map(|x| (x.addr.to_string(), x.port, x.inode))
        .collect();
    assert_eq!(
        got,
        vec![
            ("127.0.0.1".to_string(), 6379, 4242),
            ("0.0.0.0".to_string(), 80, 4343),
            ("10.0.0.5".to_string(), 5432, 4545),
        ],
        "established sockets and port 0 are not listeners"
    );
    assert!(l.iter().all(|x| x.process.is_none()));
}

#[test]
fn the_ipv6_words_of_proc_net_tcp6_are_read() {
    let text = tcp_text(&[
        ("00000000000000000000000001000000:1F90", "0A", 1),
        ("00000000000000000000000000000000:0016", "0A", 2),
        ("0000000000000000FFFF00000100007F:18EB", "0A", 3),
        ("B80D0120000000000000000001000000:01BB", "0A", 4),
    ]);
    let l = procfs::parse_net_tcp(&text);
    let got: Vec<(String, u16)> = l.iter().map(|x| (x.addr.to_string(), x.port)).collect();
    assert_eq!(
        got,
        vec![
            ("::1".to_string(), 8080),
            ("::".to_string(), 22),
            ("::ffff:127.0.0.1".to_string(), 6379),
            ("2001:db8::1".to_string(), 443),
        ]
    );
}

#[test]
fn malformed_lines_are_skipped_not_fatal() {
    let mut text = tcp_text(&[("0100007F:18EB", "0A", 1)]);
    for junk in [
        "garbage\n",
        "   9: ZZZZZZZZ:18EB 00000000:0000 0A 0 0 0 0 0 7\n",
        "   9: 0100007F:ZZZZ 00000000:0000 0A 0 0 0 0 0 7\n",
        "   9: 0100007F 00000000:0000 0A 0 0 0 0 0 7\n",
        "   9: 0100007F:18EB 00000000:0000 0A 0 0 0 0 0 notanumber\n",
        "   9: 0100007F:18EB 00000000:0000 0A\n",
        "   9: 0100007F18EB:18EB 00000000:0000 0A 0 0 0 0 0 7\n",
        "\n",
        "\u{0}\u{0}\u{0}\n",
        "   9: 0100007F:10000 00000000:0000 0A 0 0 0 0 0 7\n",
    ] {
        text.push_str(junk);
    }
    let l = procfs::parse_net_tcp(&text);
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].port, 6379);
    // an empty text, a header only, and 30 000 lines (the bound is 20 000)
    assert!(procfs::parse_net_tcp("").is_empty());
    assert!(procfs::parse_net_tcp(HEADER).is_empty());
    let big = tcp_text(&vec![("0100007F:18EB", "0A", 1); 30_000]);
    assert_eq!(procfs::parse_net_tcp(&big).len(), procfs::MAX_LINES);
}

#[test]
fn a_proc_without_the_files_is_silent_no_listeners_no_error() {
    let p = FakeProc {
        root: tempfile::tempdir().unwrap(),
    };
    assert!(procfs::listeners(p.path()).is_empty());
    assert!(procfs::listeners(Path::new("/nonexistent-proc-root")).is_empty());
    let mut none: Vec<Listener> = Vec::new();
    procfs::attach_owners(
        Path::new("/nonexistent-proc-root"),
        &mut none,
        Instant::now() + Duration::from_secs(1),
    );
    let mut some = vec![listener(6379, None)];
    procfs::attach_owners(
        Path::new("/nonexistent-proc-root"),
        &mut some,
        Instant::now() + Duration::from_secs(1),
    );
    assert_eq!(some[0].process, None);
}

#[test]
fn both_files_are_read_and_a_directory_in_place_of_a_file_is_no_listener() {
    let p = FakeProc::new();
    p.tcp(&tcp_text(&[("0100007F:18EB", "0A", 1)]));
    p.tcp6(&tcp_text(&[(
        "00000000000000000000000001000000:1F90",
        "0A",
        2,
    )]));
    let l = procfs::listeners(p.path());
    assert_eq!(l.len(), 2);
    std::fs::remove_file(p.path().join("net/tcp6")).unwrap();
    std::fs::create_dir(p.path().join("net/tcp6")).unwrap();
    assert_eq!(procfs::listeners(p.path()).len(), 1);
}

#[cfg(unix)]
#[test]
fn the_owner_of_a_socket_is_found_through_the_fd_links_and_comm() {
    let p = FakeProc::new();
    p.tcp(&tcp_text(&[
        ("0100007F:18EB", "0A", 4242),
        ("00000000:0050", "0A", 4343),
        ("00000000:1538", "0A", 4545),
    ]));
    p.process(
        "100",
        "redis-server",
        &[
            ("0", "/dev/null"),
            ("3", "socket:[4242]"),
            ("4", "anon_inode:[eventpoll]"),
        ],
    );
    p.process(
        "200",
        "nginx",
        &[("6", "socket:[4343]"), ("7", "socket:[9999]")],
    );
    p.process("300", "bash", &[("0", "/dev/pts/0")]);
    std::fs::create_dir_all(p.path().join("self")).unwrap();
    std::fs::create_dir_all(p.path().join("sys")).unwrap();
    std::fs::write(p.path().join("version"), "x").unwrap();
    let mut l = procfs::listeners(p.path());
    procfs::attach_owners(p.path(), &mut l, Instant::now() + Duration::from_secs(5));
    let owners: Vec<(u16, Option<&str>)> =
        l.iter().map(|x| (x.port, x.process.as_deref())).collect();
    assert_eq!(
        owners,
        vec![
            (6379, Some("redis-server")),
            (80, Some("nginx")),
            (5432, None)
        ],
        "an owner that cannot be found is no owner"
    );
}

#[cfg(unix)]
#[test]
fn a_comm_with_control_characters_is_cleaned_and_an_empty_one_is_no_owner() {
    let p = FakeProc::new();
    p.tcp(&tcp_text(&[
        ("0100007F:18EB", "0A", 1),
        ("0100007F:1538", "0A", 2),
    ]));
    p.process("10", "re\u{1b}[31mdis\u{7}", &[("3", "socket:[1]")]);
    p.process("11", "", &[("3", "socket:[2]")]);
    let mut l = procfs::listeners(p.path());
    procfs::attach_owners(p.path(), &mut l, Instant::now() + Duration::from_secs(5));
    assert_eq!(l[0].process.as_deref(), Some("re[31mdis"));
    assert_eq!(l[1].process, None);
}

#[cfg(unix)]
#[test]
fn the_walk_of_proc_stops_at_its_deadline_and_at_its_bounds() {
    let p = FakeProc::new();
    p.tcp(&tcp_text(&[("0100007F:18EB", "0A", 4242)]));
    p.process("100", "redis-server", &[("3", "socket:[4242]")]);
    // a deadline already passed: nothing is looked at
    let mut l = procfs::listeners(p.path());
    procfs::attach_owners(p.path(), &mut l, Instant::now() - Duration::from_secs(1));
    assert_eq!(l[0].process, None);
    // a process with more descriptors than the bound: the socket after the bound is not looked at
    let q = FakeProc::new();
    q.tcp(&tcp_text(&[("0100007F:18EB", "0A", 4242)]));
    let dir = q.path().join("1");
    std::fs::create_dir_all(dir.join("fd")).unwrap();
    std::fs::write(dir.join("comm"), "late\n").unwrap();
    for i in 0..procfs::MAX_FDS_PER_PID + 50 {
        std::os::unix::fs::symlink("/dev/null", dir.join("fd").join(format!("f{i:06}"))).unwrap();
    }
    std::os::unix::fs::symlink("socket:[4242]", dir.join("fd").join("z-socket")).unwrap();
    let mut l = procfs::listeners(q.path());
    procfs::attach_owners(q.path(), &mut l, Instant::now() + Duration::from_secs(30));
    // read_dir order is the file system's: either the bound cut the socket off or it came early; both are the
    // contract, the cost is bounded, and a result that names a wrong owner is the only failure
    assert!(l[0].process.is_none() || l[0].process.as_deref() == Some("late"));
}

#[cfg(target_os = "linux")]
#[test]
fn on_the_real_proc_a_listener_of_this_process_is_found_with_this_process_as_its_owner() {
    // byte order and the real `comm` of the machine this runs on: a fixture cannot show these
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let mut l = procfs::listeners(Path::new("/proc"));
    let mine: Vec<&Listener> = l.iter().filter(|x| x.port == port).collect();
    assert_eq!(
        mine.len(),
        1,
        "the loopback listener of this test is in /proc/net/tcp"
    );
    assert_eq!(
        mine[0].addr,
        IpAddr::from([127, 0, 0, 1]),
        "the address words are read in the right byte order"
    );
    procfs::attach_owners(
        Path::new("/proc"),
        &mut l,
        Instant::now() + Duration::from_secs(5),
    );
    let owner = l.iter().find(|x| x.port == port).unwrap().process.clone();
    let comm = std::fs::read_to_string("/proc/self/comm").unwrap();
    assert_eq!(
        owner.as_deref(),
        Some(comm.trim()),
        "the owner is this very process"
    );
    drop(socket);
}

// ── matching ─────────────────────────────────────────────────────────────────────────────────────

#[test]
fn an_exporter_listening_on_its_port_is_a_ready_target() {
    let defs = builtin_defs();
    let s = suggest::suggest(&defs, &[listener(9121, Some("redis_exporter"))], &[]);
    let r = by_id(&s, "redis");
    assert_eq!(r.len(), 1, "{s:?}");
    assert_eq!(
        r[0].target.as_deref(),
        Some("http://127.0.0.1:9121/metrics")
    );
    assert_eq!(r[0].confidence, 80);
    assert!(!r[0].needs_exporter);
    assert_eq!(r[0].evidence, vec!["exporter_port"]);
}

#[test]
fn the_service_alone_points_at_the_exporter_it_does_not_have_yet() {
    let defs = builtin_defs();
    // the port alone: weak; the port and the process: 65
    let s = suggest::suggest(&defs, &[listener(6379, None)], &[]);
    let r = by_id(&s, "redis");
    assert_eq!((r[0].confidence, r[0].needs_exporter), (30, true));
    assert_eq!(
        r[0].target.as_deref(),
        Some("http://127.0.0.1:9121/metrics")
    );
    let s = suggest::suggest(&defs, &[listener(6379, Some("redis-server"))], &[]);
    let r = by_id(&s, "redis");
    assert_eq!((r[0].confidence, r[0].needs_exporter), (65, true));
    assert_eq!(r[0].evidence, vec!["port", "process"]);
    // the process alone: 50
    let s = suggest::suggest(&defs, &[listener(7777, Some("redis-server"))], &[]);
    assert_eq!(by_id(&s, "redis")[0].confidence, 50);
    // the exporter AND the service: strongest
    let s = suggest::suggest(
        &defs,
        &[listener(6379, Some("redis-server")), listener(9121, None)],
        &[],
    );
    let r = by_id(&s, "redis");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].confidence, 93);
    assert!(!r[0].needs_exporter);
    assert_eq!(r[0].evidence, vec!["exporter_port", "port", "process"]);
    // the confidence never passes 95
    let containers = [ContainerHint {
        image: "redis".into(),
        ports: vec![6379],
    }];
    let s = suggest::suggest(
        &defs,
        &[listener(6379, Some("redis-server")), listener(9121, None)],
        &containers,
    );
    assert_eq!(by_id(&s, "redis")[0].confidence, 95);
}

#[test]
fn a_service_that_serves_its_own_metrics_points_at_its_own_port() {
    let defs = builtin_defs();
    // elasticsearch has no exporter port: its own endpoint is the target
    let s = suggest::suggest(&defs, &[listener(9200, None)], &[]);
    let r = by_id(&s, "elasticsearch");
    assert_eq!(
        r[0].target.as_deref(),
        Some("http://127.0.0.1:9200/_cluster/health")
    );
    assert_eq!(r[0].confidence, 30);
    assert!(!r[0].needs_exporter);
    // the address the socket is bound to is the address of the hint (a wildcard reads as loopback)
    let wild = Listener {
        addr: IpAddr::from([0, 0, 0, 0]),
        port: 15672,
        inode: 1,
        process: Some("beam.smp".into()),
    };
    let s = suggest::suggest(&defs, &[wild], &[]);
    assert_eq!(
        by_id(&s, "rabbitmq")[0].target.as_deref(),
        Some("http://127.0.0.1:15672/api/overview")
    );
    let lan = Listener {
        addr: "10.1.2.3".parse().unwrap(),
        port: 15672,
        inode: 1,
        process: None,
    };
    let s = suggest::suggest(&defs, &[lan], &[]);
    assert_eq!(
        by_id(&s, "rabbitmq")[0].target.as_deref(),
        Some("http://10.1.2.3:15672/api/overview")
    );
    let v6 = Listener {
        addr: "::".parse().unwrap(),
        port: 8082,
        inode: 1,
        process: None,
    };
    assert_eq!(
        by_id(&suggest::suggest(&defs, &[v6], &[]), "traefik")[0]
            .target
            .as_deref(),
        Some("http://[::1]:8082/metrics")
    );
    let v6b = Listener {
        addr: "fe80::1".parse().unwrap(),
        port: 8082,
        inode: 1,
        process: None,
    };
    assert_eq!(
        by_id(&suggest::suggest(&defs, &[v6b], &[]), "traefik")[0]
            .target
            .as_deref(),
        Some("http://[fe80::1]:8082/metrics")
    );
}

#[test]
fn a_service_with_no_port_of_its_own_has_no_target_hint() {
    let defs = builtin_defs();
    // a PHP-FPM pool is reached through a web server whose address only the operator knows
    let s = suggest::suggest(&defs, &[listener(9000, Some("php-fpm8.2"))], &[]);
    let r = by_id(&s, "php_fpm");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].target, None);
    assert_eq!(r[0].confidence, 50);
}

#[test]
fn a_container_image_is_evidence_and_nothing_else_of_it_is_read() {
    let defs = builtin_defs();
    let c = [
        ContainerHint {
            image: "postgres".into(),
            ports: vec![5432],
        },
        ContainerHint {
            image: "my-private-app".into(),
            ports: vec![8080],
        },
    ];
    let s = suggest::suggest(&defs, &[], &c);
    let r = by_id(&s, "postgres");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].evidence, vec!["image"]);
    assert_eq!(r[0].confidence, 50);
    assert!(r[0].needs_exporter);
    assert!(s.iter().all(|x| x.definition != "my-private-app"));
}

#[test]
fn nothing_that_does_not_match_is_suggested_and_the_output_is_ordered_and_capped() {
    let defs = builtin_defs();
    assert!(suggest::suggest(&defs, &[], &[]).is_empty());
    assert!(suggest::suggest(
        &defs,
        &[listener(1, Some("bash")), listener(65535, Some("sshd"))],
        &[]
    )
    .is_empty());
    assert!(suggest::suggest(&[], &[listener(6379, Some("redis-server"))], &[]).is_empty());
    // a definition with no [discovery] table is never matched
    let plain = def("schema = 1\nid = \"plain\"\nname = \"plain\"\n[source]\nkind = \"openmetrics\"\n[metrics.m]\nexpr = \"m\"\n");
    assert!(suggest::suggest(&[plain], &[listener(6379, Some("plain"))], &[]).is_empty());
    // ordering: strongest first, then by id
    let s = suggest::suggest(
        &defs,
        &[
            listener(6379, Some("redis-server")),
            listener(3306, None),
            listener(11211, Some("memcached")),
        ],
        &[],
    );
    let order: Vec<(&str, u8)> = s
        .iter()
        .map(|x| (x.definition.as_str(), x.confidence))
        .collect();
    assert_eq!(order, vec![("memcached", 65), ("redis", 65), ("mysql", 30)]);
    // the cap: 100 definitions with a port each, all listening
    let many: Vec<Definition> = (0..100)
        .map(|i| hinted(&format!("svc{i:03}"), &format!("ports = [{}]", 20_000 + i)))
        .collect();
    let listeners: Vec<Listener> = (0..100).map(|i| listener(20_000 + i, None)).collect();
    let s = suggest::suggest(&many, &listeners, &[]);
    assert_eq!(s.len(), suggest::MAX_SUGGESTIONS);
}

#[test]
fn comm_names_are_compared_the_way_the_kernel_cuts_them() {
    let defs = vec![hinted(
        "longname",
        "processes = [\"a-very-long-process-name\"]",
    )];
    // the kernel's comm is 15 characters
    let s = suggest::suggest(&defs, &[listener(1, Some("a-very-long-pro"))], &[]);
    assert_eq!(s.len(), 1);
    let s = suggest::suggest(&defs, &[listener(1, Some("A-VERY-LONG-PRO"))], &[]);
    assert_eq!(s.len(), 1, "case does not matter");
    let s = suggest::suggest(&defs, &[listener(1, Some("a-very-long-prx"))], &[]);
    assert!(s.is_empty());
}

#[test]
fn a_suggestion_names_no_credential_no_file_and_never_enables_anything() {
    let defs = builtin_defs();
    let listeners: Vec<Listener> = defs
        .iter()
        .filter_map(|d| d.discovery.as_ref())
        .flat_map(|h| h.ports.iter().chain(&h.exporter_ports))
        .map(|p| listener(*p, None))
        .collect();
    let s = suggest::suggest(&defs, &listeners, &[]);
    assert!(s.len() >= 10, "{}", s.len());
    let text = suggest::render(&s);
    let table: toml::Table = text.parse().expect("the file is valid TOML");
    let entries = table["suggestion"].as_array().unwrap();
    assert_eq!(entries.len(), s.len());
    for e in entries {
        // exactly these keys: no `enabled`, no credential, no file
        let mut keys: Vec<&str> = e.as_table().unwrap().keys().map(String::as_str).collect();
        keys.sort();
        assert!(
            keys == [
                "confidence",
                "definition",
                "evidence",
                "needs_exporter",
                "target"
            ] || keys == ["confidence", "definition", "evidence", "needs_exporter"],
            "{keys:?}"
        );
    }
    for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
        for word in [
            "enabled",
            "token",
            "password",
            "secret",
            "auth",
            "credential",
            "file",
        ] {
            assert!(!line.to_lowercase().contains(word), "{line}");
        }
    }
    // the commented stanza is never `enabled = true`
    assert!(
        !text.contains("enabled = true\n#")
            && !text.lines().any(|l| l.trim() == "# enabled = true")
    );
    assert!(text.contains("# enabled = false"));
}

#[test]
fn the_text_of_suggestions_toml_is_stable() {
    let s = vec![
        Suggestion {
            definition: "redis".into(),
            target: Some("http://127.0.0.1:9121/metrics".into()),
            confidence: 65,
            evidence: vec!["port", "process"],
            needs_exporter: true,
        },
        Suggestion {
            definition: "php_fpm".into(),
            target: None,
            confidence: 50,
            evidence: vec!["process"],
            needs_exporter: false,
        },
    ];
    let text = suggest::render(&s);
    assert_eq!(
        text,
        suggest::render(&s),
        "deterministic: no time, no order of a map"
    );
    let body = text
        .split("\n[[suggestion]]")
        .skip(1)
        .collect::<Vec<_>>()
        .join("\n[[suggestion]]");
    assert_eq!(
        body,
        "\ndefinition = \"redis\"\nconfidence = 65\ntarget = \"http://127.0.0.1:9121/metrics\"\nneeds_exporter = true\nevidence = [\"port\", \"process\"]\n# [collectors.redis]\n# definition = \"redis\"\n# enabled = false\n# target = \"http://127.0.0.1:9121/metrics\"\n\n[[suggestion]]\ndefinition = \"php_fpm\"\nconfidence = 50\n# target: not known: the address of the service's status page is the operator's\nneeds_exporter = false\nevidence = [\"process\"]\n# [collectors.php_fpm]\n# definition = \"php_fpm\"\n# enabled = false\n"
    );
    assert!(text.starts_with("# Suggestions of the agent's local discovery"));
    let empty = suggest::render(&[]);
    assert!(empty.parse::<toml::Table>().unwrap().is_empty());
}

// ── the container engine's socket ────────────────────────────────────────────────────────────────

#[test]
fn image_names_are_reduced_to_the_repository_name() {
    for (image, want) in [
        ("redis", "redis"),
        ("redis:7", "redis"),
        ("redis:7-alpine", "redis"),
        ("library/redis:latest", "redis"),
        ("registry.example:5000/team/Redis:7", "redis"),
        ("ghcr.io/org/app@sha256:abcdef", "app"),
        ("postgres:17@sha256:00", "postgres"),
        ("MySQL", "mysql"),
        ("", ""),
        ("a/b/c/", ""),
    ] {
        assert_eq!(docker::repository_name(image), want, "{image}");
    }
    assert_eq!(docker::repository_name(&"x".repeat(200)).len(), 64);
}

const CONTAINERS_JSON: &str = r#"[{"Id":"8dfafdbc3a40","Names":["/cache"],"Image":"redis:7","ImageID":"sha256:b","Command":"redis-server","Created":1700000000,"Ports":[{"IP":"0.0.0.0","PrivatePort":6379,"PublicPort":6379,"Type":"tcp"},{"PrivatePort":9999,"Type":"tcp"}],"Labels":{"com.example.token":"LABELSECRET"},"State":"running","Status":"Up 2 hours","Mounts":[{"Source":"/srv/secrets"}]},{"Id":"2","Image":"registry.example:5000/team/postgres:17","Ports":[{"PublicPort":5432},{"PublicPort":5432},{"PublicPort":0},{"PublicPort":70000}]},{"Id":"3"},{"Image":7}]"#;

#[test]
fn the_engines_list_gives_images_and_published_ports_and_nothing_else() {
    let hints = docker::parse_containers(CONTAINERS_JSON.as_bytes());
    assert_eq!(
        hints,
        vec![
            ContainerHint {
                image: "redis".into(),
                ports: vec![6379]
            },
            ContainerHint {
                image: "postgres".into(),
                ports: vec![5432]
            },
        ]
    );
    let shown = format!("{hints:?}");
    for private in [
        "LABELSECRET",
        "com.example",
        "/srv/secrets",
        "cache",
        "8dfafdbc3a40",
    ] {
        assert!(!shown.contains(private), "{private} reached a hint");
    }
    for junk in [
        "",
        "{}",
        "null",
        "[1,2,3]",
        "[[]]",
        "not json",
        "[{\"Image\":null}]",
    ] {
        assert!(
            docker::parse_containers(junk.as_bytes()).is_empty(),
            "{junk}"
        );
    }
    let many = format!("[{}]", vec![r#"{"Image":"a"}"#; 1000].join(","));
    assert_eq!(
        docker::parse_containers(many.as_bytes()).len(),
        docker::MAX_CONTAINERS
    );
}

#[test]
fn http_responses_of_the_engine_are_decoded_and_anything_else_is_nothing() {
    let ok = b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]";
    assert_eq!(docker::response_body(ok).unwrap(), b"[]");
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n0\r\n\r\n";
    assert_eq!(docker::response_body(chunked).unwrap(), b"[]");
    let two =
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n3\r\n[{}\r\n2\r\n]]\r\n0\r\n\r\n";
    assert_eq!(docker::response_body(two).unwrap(), b"[{}]]");
    for bad in [
        &b"HTTP/1.1 404 Not Found\r\n\r\n[]"[..],
        b"HTTP/1.1 500 X\r\n\r\n[]",
        b"HTTP/2 200\r\n\r\n[]",
        b"garbage",
        b"HTTP/1.1 200 OK\r\n",
        b"",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFF\r\nab\r\n",
    ] {
        assert!(
            docker::response_body(bad).is_none(),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    assert!(docker::dechunk(b"0\r\n\r\n").unwrap().is_empty());
}

#[cfg(unix)]
mod socket {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    /// A fake engine on a unix socket in a temporary directory: it answers `reply` to the first request, or
    /// nothing at all when `reply` is `None` (it reads and holds the connection).
    pub struct Engine {
        pub path: PathBuf,
        _dir: tempfile::TempDir,
        pub requests: Arc<Mutex<Vec<String>>>,
    }

    pub fn engine(reply: Option<Vec<u8>>) -> Engine {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("docker.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                match &reply {
                    Some(bytes) => {
                        let _ = s.write_all(bytes);
                    }
                    None => std::thread::sleep(Duration::from_secs(30)),
                }
            }
        });
        Engine {
            path,
            _dir: dir,
            requests,
        }
    }

    pub fn http_ok(body: &str) -> Vec<u8> {
        format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{body}").into_bytes()
    }
}

#[cfg(unix)]
#[test]
fn the_engine_is_asked_one_read_only_question_over_its_socket() {
    let e = socket::engine(Some(socket::http_ok(CONTAINERS_JSON)));
    let hints = docker::containers(&e.path);
    assert_eq!(hints.len(), 2);
    let requests = e.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].starts_with("GET /containers/json HTTP/1.0\r\n"),
        "{}",
        requests[0]
    );
    assert!(!requests[0].contains("POST") && !requests[0].contains("DELETE"));
}

#[cfg(unix)]
#[test]
fn a_chunked_answer_from_the_engine_is_read_too() {
    let chunked = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        CONTAINERS_JSON.len(),
        CONTAINERS_JSON
    );
    let e = socket::engine(Some(chunked.into_bytes()));
    assert_eq!(docker::containers(&e.path).len(), 2);
}

#[cfg(unix)]
#[test]
fn no_socket_a_file_that_is_not_one_an_error_answer_and_a_silent_engine_are_all_no_containers() {
    assert!(docker::containers(Path::new("/nonexistent/docker.sock")).is_empty());
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("not-a-socket");
    std::fs::write(&file, "x").unwrap();
    assert!(docker::containers(&file).is_empty());
    assert!(docker::containers(dir.path()).is_empty());
    let refused = socket::engine(Some(b"HTTP/1.0 403 Forbidden\r\n\r\n[]".to_vec()));
    assert!(docker::containers(&refused.path).is_empty());
    let junk = socket::engine(Some(b"\x00\x01\x02 not http".to_vec()));
    assert!(docker::containers(&junk.path).is_empty());
    // an engine that never answers costs the read timeout (2 s each step) and no more
    let silent = socket::engine(None);
    let started = Instant::now();
    assert!(docker::containers(&silent.path).is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
}

#[cfg(unix)]
#[test]
fn an_answer_over_the_cap_is_dropped() {
    let huge = format!(
        "HTTP/1.0 200 OK\r\n\r\n[{}]",
        "1,".repeat(docker::MAX_BODY_BYTES)
    );
    let e = socket::engine(Some(huge.into_bytes()));
    assert!(docker::containers(&e.path).is_empty());
}

// ── the collector, its file and its points ───────────────────────────────────────────────────────

struct Fake {
    listeners: Mutex<Vec<Listener>>,
    containers: Mutex<Vec<ContainerHint>>,
    runs: Arc<Mutex<usize>>,
}

impl Sources for Fake {
    fn gather(&self) -> (Vec<Listener>, Vec<ContainerHint>) {
        *self.runs.lock().unwrap() += 1;
        (
            self.listeners.lock().unwrap().clone(),
            self.containers.lock().unwrap().clone(),
        )
    }
}

fn collector(
    listeners: Vec<Listener>,
    file: Option<PathBuf>,
    config: &DiscoveryConfig,
) -> (DiscoveryCollector, Arc<Mutex<usize>>) {
    let runs = Arc::new(Mutex::new(0));
    let sources = Fake {
        listeners: Mutex::new(listeners),
        containers: Mutex::new(Vec::new()),
        runs: Arc::clone(&runs),
    };
    (
        DiscoveryCollector::new(config, builtin_defs(), Box::new(sources), file),
        runs,
    )
}

fn enabled() -> DiscoveryConfig {
    DiscoveryConfig {
        enabled: true,
        ..DiscoveryConfig::default()
    }
}

#[test]
fn the_collector_spec_is_local_only_linux_bounded_and_slow() {
    let (c, _) = collector(
        vec![],
        None,
        &DiscoveryConfig {
            interval_secs: 120,
            ..enabled()
        },
    );
    let spec = c.describe();
    assert_eq!(spec.id, COLLECTOR_ID);
    assert_eq!(spec.interval, Duration::from_secs(120));
    assert!(
        spec.local_only,
        "the backend's feature list cannot start or stop it"
    );
    assert_eq!(spec.feature, None);
    assert_eq!(spec.platforms, Platforms::LINUX);
    assert!(!spec.platforms.contains(Platform::Windows));
    assert_eq!(spec.series_budget, Some(suggest::MAX_SUGGESTIONS + 2));
    assert!(spec.timeout <= Duration::from_secs(30));
    assert!(spec.jitter > Duration::ZERO);
}

#[test]
fn the_points_are_metadata_on_the_existing_metric_channel() {
    let (c, runs) = collector(
        vec![listener(6379, Some("redis-server")), listener(9200, None)],
        None,
        &enabled(),
    );
    let samples = c.collect(&CollectCtx::default());
    assert_eq!(*runs.lock().unwrap(), 1);
    assert!(
        samples.process_groups.is_empty()
            && samples.containers.is_empty()
            && samples.services.is_empty()
    );
    let suggestions: Vec<_> = samples
        .metrics
        .iter()
        .filter(|p| p.metric_key == "discovery.suggestion")
        .collect();
    assert_eq!(suggestions.len(), 2);
    let redis = suggestions
        .iter()
        .find(|p| p.labels["definition"] == "redis")
        .unwrap();
    assert_eq!(redis.value, 65.0);
    assert_eq!(redis.labels["target"], "http://127.0.0.1:9121/metrics");
    assert_eq!(redis.labels["evidence"], "port+process");
    assert_eq!(redis.labels["needs_exporter"], "true");
    let mut label_names: Vec<&String> = redis.labels.keys().collect();
    label_names.sort();
    assert_eq!(
        label_names,
        ["definition", "evidence", "needs_exporter", "target"]
    );
    let count = samples
        .metrics
        .iter()
        .find(|p| p.metric_key == "discovery.candidates")
        .unwrap();
    assert_eq!(count.value, 2.0);
    assert!(samples
        .metrics
        .iter()
        .any(|p| p.metric_key == "discovery.run_ms"));
    assert_eq!(samples.metrics.len(), 4);
    // every key is under the budget the spec declared
    assert!(samples.metrics.len() <= c.describe().series_budget.unwrap());
    // and nothing in a point is a path, a credential or a process name
    let shown = format!("{:?}", samples.metrics);
    assert!(
        !shown.contains("redis-server"),
        "the owner's name is evidence, not data sent"
    );
}

#[test]
fn with_nothing_to_report_the_collector_says_zero_and_writes_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("suggestions.toml");
    let (c, _) = collector(
        vec![listener(1, Some("bash"))],
        Some(file.clone()),
        &enabled(),
    );
    let samples = c.collect(&CollectCtx::default());
    assert_eq!(
        samples
            .metrics
            .iter()
            .filter(|p| p.metric_key == "discovery.suggestion")
            .count(),
        0
    );
    assert_eq!(
        samples
            .metrics
            .iter()
            .find(|p| p.metric_key == "discovery.candidates")
            .unwrap()
            .value,
        0.0
    );
    assert!(!file.exists(), "silent: nothing to say, nothing written");
}

#[test]
fn the_suggestions_file_is_written_once_rewritten_only_when_it_changes_and_never_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("suggestions.toml");
    let runs = Arc::new(Mutex::new(0));
    let fake = Arc::new(Fake {
        listeners: Mutex::new(vec![listener(6379, Some("redis-server"))]),
        containers: Mutex::new(Vec::new()),
        runs: Arc::clone(&runs),
    });
    struct Shared(Arc<Fake>);
    impl Sources for Shared {
        fn gather(&self) -> (Vec<Listener>, Vec<ContainerHint>) {
            self.0.gather()
        }
    }
    let c = DiscoveryCollector::new(
        &enabled(),
        builtin_defs(),
        Box::new(Shared(Arc::clone(&fake))),
        Some(file.clone()),
    );
    c.collect(&CollectCtx::default());
    let first = std::fs::read_to_string(&file).unwrap();
    assert!(first.contains("definition = \"redis\""));
    first.parse::<toml::Table>().unwrap();
    // The inode is what tells a rewrite from no write, and only Unix has it; the CONTENT checks run
    // everywhere (VEZHA-26 QA: the whole block was `cfg(unix)`, so on Windows the changed host was
    // never collected and the file never got `elasticsearch`).
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&file).unwrap().ino()
    };
    // without an inode the modification time says it (a rewrite renames a new file over the old one,
    // which carries the time of the write; the pause is longer than the clock's tick)
    #[cfg(not(unix))]
    let stamp = || std::fs::metadata(&file).unwrap().modified().unwrap();
    #[cfg(not(unix))]
    let written = stamp();
    #[cfg(not(unix))]
    std::thread::sleep(std::time::Duration::from_millis(60));
    c.collect(&CollectCtx::default());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().ino(),
            inode,
            "an unchanged host rewrites nothing"
        );
    }
    #[cfg(not(unix))]
    assert_eq!(stamp(), written, "an unchanged host rewrites nothing");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), first);
    // a changed host: a rewrite (a new file renamed over the old one)
    fake.listeners.lock().unwrap().push(listener(9200, None));
    c.collect(&CollectCtx::default());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_ne!(std::fs::metadata(&file).unwrap().ino(), inode);
    }
    #[cfg(not(unix))]
    assert_ne!(stamp(), written, "a changed host is a rewrite");
    assert!(std::fs::read_to_string(&file)
        .unwrap()
        .contains("elasticsearch"));
    // everything is gone from the host: the file is rewritten without suggestions (it said something before)
    fake.listeners.lock().unwrap().clear();
    c.collect(&CollectCtx::default());
    let last = std::fs::read_to_string(&file).unwrap();
    assert!(!last.contains("[[suggestion]]"));
    // no temporary file stays
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, vec!["suggestions.toml"]);
    // four collects on every platform now (the first, the unchanged host, the changed host, the empty host)
    assert_eq!(*runs.lock().unwrap(), 4);
}

#[test]
fn a_file_the_operator_changed_by_hand_is_overwritten_only_when_the_host_changes_and_a_write_failure_is_silent(
) {
    let dir = tempfile::tempdir().unwrap();
    // the file's directory is not there: the write fails, the collector goes on and says nothing wrong
    let missing = dir.path().join("no-such-dir/suggestions.toml");
    let (c, _) = collector(
        vec![listener(6379, None)],
        Some(missing.clone()),
        &enabled(),
    );
    let samples = c.collect(&CollectCtx::default());
    assert_eq!(
        samples
            .metrics
            .iter()
            .filter(|p| p.metric_key == "discovery.suggestion")
            .count(),
        1
    );
    assert!(!missing.exists());
    // write_file = false: no file is written at all
    let file = dir.path().join("suggestions.toml");
    let (c, _) = collector(
        vec![listener(6379, None)],
        Some(file.clone()),
        &DiscoveryConfig {
            write_file: false,
            ..enabled()
        },
    );
    c.collect(&CollectCtx::default());
    assert!(!file.exists());
}

#[test]
fn the_suggestions_file_is_not_configuration_the_loader_never_reads_it() {
    let dir = tempfile::tempdir().unwrap();
    struct Store(PathBuf);
    impl ConfigStore for Store {
        fn data_dir(&self) -> PathBuf {
            self.0.join("data")
        }
        fn config_path(&self) -> PathBuf {
            self.0.join("agent.toml")
        }
    }
    let store = Store(dir.path().to_path_buf());
    std::fs::write(
        dir.path().join("agent.toml"),
        "server_id = \"s\"\nendpoint = \"https://e.test\"\n",
    )
    .unwrap();
    // a suggestions file that looks as hostile as a file can: enabled tables with targets and a credential path
    // (an ABSOLUTE path on every platform: `/etc/shadow` has no drive letter, so on Windows the loader
    // would refuse it as relative and the copy in conf.d below would load nothing: VEZHA-26 QA)
    let shadow = if cfg!(windows) {
        "C:/etc/shadow"
    } else {
        "/etc/shadow"
    };
    std::fs::write(
        dir.path().join("suggestions.toml"),
        format!("[collectors.evil]\ndefinition = \"redis\"\nenabled = true\ntarget = \"http://127.0.0.1:1\"\nauth = {{ kind = \"bearer\", token_file = \"{shadow}\" }}\n[discovery]\nenabled = true\n"),
    )
    .unwrap();
    assert_eq!(
        store.suggestions_path(),
        dir.path().join("suggestions.toml")
    );
    let registry = CollectorRegistry::new(Platform::Linux);
    let loaded = loader::register(&registry, &store);
    assert!(
        loaded.collectors.is_empty(),
        "nothing in suggestions.toml became a collector"
    );
    assert!(loaded.discovery.is_none());
    assert!(loaded.rejected.is_empty());
    assert!(registry.enabled().is_empty());
    // and the same text in conf.d/ (where the operator would copy it) IS read: only that is the way in
    std::fs::create_dir_all(dir.path().join("conf.d")).unwrap();
    std::fs::copy(
        dir.path().join("suggestions.toml"),
        dir.path().join("conf.d/copied.toml"),
    )
    .unwrap();
    let loaded = loader::load(&store);
    assert_eq!(loaded.collectors.len(), 1);
    assert!(loaded.discovery.is_some());
}

// ── the [discovery] table ────────────────────────────────────────────────────────────────────────

struct DirStore(tempfile::TempDir);

impl DirStore {
    fn with(agent: &str) -> Self {
        let s = Self(tempfile::tempdir().unwrap());
        std::fs::write(s.0.path().join("agent.toml"), agent).unwrap();
        s
    }
}

impl ConfigStore for DirStore {
    fn data_dir(&self) -> PathBuf {
        self.0.path().join("data")
    }
    fn config_path(&self) -> PathBuf {
        self.0.path().join("agent.toml")
    }
}

#[test]
fn the_discovery_table_defaults_to_off_and_registers_only_when_the_operator_wrote_it() {
    // no table: nothing registered, the registry is as before S3
    let none = DirStore::with("server_id = \"s\"\nendpoint = \"https://e.test\"\n");
    let registry = CollectorRegistry::new(Platform::Linux);
    let loaded = loader::register(&registry, &none);
    assert!(loaded.discovery.is_none());
    assert!(registry.enabled().is_empty());
    // a table with enabled = false: registered, switched off
    let off = DirStore::with("[discovery]\nenabled = false\n");
    let registry = CollectorRegistry::new(Platform::Linux);
    let loaded = loader::register(&registry, &off);
    assert_eq!(loaded.discovery.as_ref().map(|d| d.1), Some(false));
    assert!(registry.enabled().is_empty());
    // an empty table is off too
    let empty = DirStore::with("[discovery]\n");
    let loaded = loader::load(&empty);
    assert_eq!(loaded.discovery.as_ref().map(|d| d.1), Some(false));
    // enabled = true: registered and switched on, and nothing else with it
    let on = DirStore::with("[discovery]\nenabled = true\ninterval_secs = 600\n");
    let registry = CollectorRegistry::new(Platform::Linux);
    let loaded = loader::register(&registry, &on);
    assert_eq!(loaded.discovery.as_ref().map(|d| d.1), Some(true));
    let enabled_now = registry.enabled();
    assert_eq!(enabled_now.len(), 1);
    assert_eq!(enabled_now[0].0.id, COLLECTOR_ID);
    assert_eq!(enabled_now[0].0.interval, Duration::from_secs(600));
    // the backend's feature list (an empty list is "every collector") does not touch it
    registry.apply_features(&[]);
    assert_eq!(registry.enabled().len(), 1);
    registry.apply_features(&[1]);
    assert_eq!(registry.enabled().len(), 1);
}

#[test]
fn a_bad_discovery_table_is_rejected_by_class_and_the_rest_loads() {
    for (table, reason) in [
        ("[discovery]\ninterval_secs = 30\n", "60..=86400"),
        ("[discovery]\ninterval_secs = 86401\n", "60..=86400"),
        (
            "[discovery]\nenabled = true\ntarget = \"http://x\"\n",
            "an unknown key `target`",
        ),
        (
            "[discovery]\nenabled = true\nsocket = \"/var/run/other.sock\"\n",
            "an unknown key `socket`",
        ),
        ("[discovery]\nenabled = \"yes\"\n", "wrong type"),
        ("[discovery]\ninterval_secs = -1\n", "wrong type"),
    ] {
        let s = DirStore::with(&format!(
            "{table}\n[collectors.ok]\ndefinition = \"redis\"\ntarget = \"http://127.0.0.1:1\"\n"
        ));
        let loaded = loader::load(&s);
        assert!(loaded.discovery.is_none(), "{table}");
        assert_eq!(loaded.rejected.len(), 1, "{table}: {:?}", loaded.rejected);
        assert!(
            loaded.rejected[0].reason.contains(reason),
            "{}",
            loaded.rejected[0].reason
        );
        assert_eq!(
            loaded.collectors.len(),
            1,
            "the collector table next to it loaded"
        );
    }
    // the first [discovery] table wins (agent.toml before conf.d)
    let s = DirStore::with("[discovery]\nenabled = false\n");
    std::fs::create_dir_all(s.0.path().join("conf.d")).unwrap();
    std::fs::write(
        s.0.path().join("conf.d/x.toml"),
        "[discovery]\nenabled = true\n",
    )
    .unwrap();
    assert_eq!(loader::load(&s).discovery.map(|d| d.1), Some(false));
}

#[test]
fn the_default_discovery_config_is_off_with_the_bounds_documented() {
    let c = DiscoveryConfig::default();
    assert!(!c.enabled && c.docker && c.write_file);
    assert_eq!(c.interval_secs, 300);
    assert!(c.validate().is_ok());
    for (secs, ok) in [
        (59, false),
        (60, true),
        (86_400, true),
        (86_401, false),
        (0, false),
    ] {
        assert_eq!(
            DiscoveryConfig {
                interval_secs: secs,
                ..c.clone()
            }
            .validate()
            .is_ok(),
            ok,
            "{secs}"
        );
    }
}

#[test]
fn the_real_sources_read_the_roots_they_are_given_and_the_docker_socket_only_when_asked() {
    let p = FakeProc::new();
    p.tcp(&tcp_text(&[("0100007F:18EB", "0A", 1)]));
    let src = LocalSources {
        proc_root: p.path().to_path_buf(),
        docker_socket: None,
    };
    let (l, c) = src.gather();
    assert_eq!(l.len(), 1);
    assert!(c.is_empty());
    let real = LocalSources::host(false);
    assert_eq!(real.proc_root, PathBuf::from("/proc"));
    assert!(real.docker_socket.is_none());
    assert_eq!(
        LocalSources::host(true).docker_socket,
        Some(PathBuf::from("/var/run/docker.sock"))
    );
}

#[test]
fn discovery_scans_nothing_the_text_of_the_module_opens_no_connection() {
    // the production text of the discovery names no network type but the address type of a parsed line, and
    // opens no socket of any kind but the engine's unix socket (a file of this machine)
    for (name, text) in [
        ("mod.rs", include_str!("discovery/mod.rs")),
        ("procfs.rs", include_str!("discovery/procfs.rs")),
        ("suggest.rs", include_str!("discovery/suggest.rs")),
        ("docker.rs", include_str!("discovery/docker.rs")),
    ] {
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for banned in [
            "TcpStream",
            "TcpListener",
            "UdpSocket",
            "connect_timeout",
            "ToSocketAddrs",
            "reqwest",
            "hyper",
            "tokio::net",
            "resolve",
            "lookup_host",
        ] {
            assert!(!code.contains(banned), "{name} names {banned}");
        }
        // it does not name the registry: it cannot enable a collector
        for banned in ["set_enabled", "CollectorRegistry", "crate::ports::registry"] {
            assert!(!code.contains(banned), "{name} names {banned}");
        }
    }
}
