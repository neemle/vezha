//! VEZHA-61 slice B at the binary's entry point: the CLI flag, the start-up gate and the real
//! `run_agent`. The pure policy is in `enrol/run_tests.rs`, the config round trip in `config.rs`,
//! the dial paths in `grpc/stream/transport_tests.rs`.
//!
//! Planted failures (each makes a test below red): `run_agent` without the gate call; the gate
//! after the first background loop; the gate without the WARN; `join` / `reconnect` without the
//! persisted value.

use crate::{config, run_agent, start_transport_gate, Cli, Commands};
use clap::Parser;

fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
    let mut v = vec!["vezha-agent"];
    v.extend_from_slice(args);
    Cli::try_parse_from(v)
}

/// One flag, two spellings (`--insecure-http` is the old name, kept as an alias), on `join` and
/// `reconnect` only: `run` has no such flag (the opt-in is persisted at enrolment or written into
/// the file).
#[test]
fn the_enrol_flag_has_one_name_and_an_alias_and_run_has_none() {
    for cmd in [
        ["join", "--cluster-id", "c1"],
        ["reconnect", "--server-id", "s1"],
    ] {
        for name in ["--allow-insecure-transport", "--insecure-http"] {
            let mut args = cmd.to_vec();
            args.push(name);
            match parse(&args).unwrap().command {
                Commands::Join {
                    allow_insecure_transport,
                    ..
                }
                | Commands::Reconnect {
                    allow_insecure_transport,
                    ..
                } => assert!(allow_insecure_transport, "{name}"),
                _ => panic!("wrong command"),
            }
        }
    }
    assert!(parse(&["run", "--allow-insecure-transport"]).is_err());
    assert!(parse(&["run", "--insecure-http"]).is_err());
}

/// The `--help` of `join` and `reconnect` describes the merged behaviour (VEZHA-61 integration
/// item 3): the old text said `http:// only for localhost`, which stopped being the whole story
/// when `run` began to refuse every `http://` endpoint without the persisted key. Planted failure:
/// put the old text back.
#[test]
fn the_help_of_join_and_reconnect_describes_the_plaintext_rules_of_the_merged_code() {
    use clap::CommandFactory;
    for sub in ["join", "reconnect"] {
        let mut cli = Cli::command();
        let cmd = cli.find_subcommand_mut(sub).expect("subcommand");
        let help = cmd.render_long_help().to_string();
        // clap wraps lines: compare on single-spaced text
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for needle in [
            "--allow-insecure-transport",
            "(alias --insecure-http)",
            "allow_insecure_transport = true",
            "at the top of agent.toml",
            "`run` refuses an http:// endpoint (localhost too) unless that key is true",
            "warns at every start",
            "(no key) keeps running on http:// with a warning for one release only",
            "and `run` then also needs that option",
        ] {
            assert!(help.contains(needle), "{sub} --help lost: {needle}\n{help}");
        }
        assert!(
            !help.contains("http:// only for localhost)"),
            "{sub} --help still has the old text"
        );
    }
}

/// `join` / `reconnect` write the persisted value (`enrol::persisted_flag`, tested in
/// `enrol/run_tests.rs`) into the saved config. They need a live enrolment server to run, so this
/// is a source tripwire: both saved configs take the value computed from the operator's flag and
/// the endpoints. Planted failure: delete one of the two lines.
#[test]
fn join_and_reconnect_persist_the_computed_flag_into_the_saved_config() {
    // A checkout with CRLF line endings must not defeat the multi-line needle: compare on LF.
    let src = include_str!("main.rs").replace("\r\n", "\n");
    let end = src.find("#[cfg(test)]\nmod cli_tests").unwrap();
    let production = &src[..end];
    assert_eq!(
        production
            .matches("allow_insecure_transport: Some(persist_insecure),")
            .count(),
        2,
        "join and reconnect"
    );
    assert_eq!(
        production.matches("enrol::persisted_flag(").count(),
        2,
        "both arms compute it from the flag and the endpoints"
    );
}

#[derive(Clone)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn capture_logs() -> (tracing::subscriber::DefaultGuard, LogBuf) {
    // the one global subscriber of the test process first (E-CONT-10: see process/docker_econt4_body_tests.rs)
    crate::config::install_global_log_capture();
    let buf = LogBuf(Default::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (tracing::subscriber::set_default(subscriber), buf)
}

fn cfg_with(endpoint: &str, ingress: &str, key: Option<bool>) -> config::AgentConfig {
    let mut cfg = config::AgentConfig::new_for_join(endpoint);
    cfg.server_id = "srv-1".to_string();
    cfg.ingress_endpoint = ingress.to_string();
    cfg.allow_insecure_transport = key;
    cfg
}

/// The gate `run_agent` calls first: refuses on an explicit `false`, passes with `true` and logs
/// the WARN at every start (three starts, three WARNs); an ABSENT key (a legacy config) passes
/// with the LOUD legacy WARN at every start (QA-fix batch, finding 1).
#[test]
fn the_start_gate_refuses_on_false_and_warns_at_every_start_on_true_and_on_an_absent_key() {
    let err = start_transport_gate(&cfg_with("http://203.0.113.5:50051", "", Some(false)))
        .unwrap_err()
        .to_string();
    assert!(err.contains("allow_insecure_transport"), "{err}");
    assert!(start_transport_gate(&cfg_with("https://e.example", "", Some(false))).is_ok());
    let (_guard, log) = capture_logs();
    for start in 1..=3 {
        start_transport_gate(&cfg_with("http://203.0.113.5:50051", "", Some(true))).unwrap();
        let text = log.text();
        assert_eq!(
            text.matches("This transport is INSECURE").count(),
            start,
            "{text}"
        );
    }
    for start in 1..=3 {
        start_transport_gate(&cfg_with("http://203.0.113.5:50051", "", None)).unwrap();
        let text = log.text();
        // the structured field and the message text both carry the marker
        assert_eq!(
            text.matches(crate::enrol::LEGACY_HTTP_MARKER).count(),
            start * 2,
            "{text}"
        );
        assert!(text.contains("WARN"), "{text}");
        assert!(text.contains("refused in a future release"), "{text}");
    }
    // an absent key over https: nothing to say
    let before = log.text().len();
    start_transport_gate(&cfg_with("https://e.example", "", None)).unwrap();
    assert_eq!(log.text().len(), before);
}

fn quiet_listener() -> (std::net::TcpListener, u16) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn nobody_connected(listener: &std::net::TcpListener) -> bool {
    matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
}

/// What `run_agent` returns for the config at `path`. It must return at once with an error: if it
/// does not, it is running the agent (it never returns), and the timeout turns that into a
/// failure instead of a hang.
async fn run_agent_error(path: &str, text: &str) -> String {
    let started = run_agent(Some(path.to_string()));
    match tokio::time::timeout(std::time::Duration::from_secs(5), started).await {
        Ok(Err(e)) => e.to_string(),
        Ok(Ok(())) => panic!("{text}: run_agent returned Ok"),
        Err(_) => panic!("{text}: run_agent did not refuse, it started running"),
    }
}

/// The real `run_agent`, started on a config that points at plaintext http without the flag (a
/// deployed agent whose `agent.toml` predates the key, an enrol-time config, a ws:// typo): it
/// returns an error that names the key, before any background loop starts and before a single
/// connection to the endpoint is made.
#[tokio::test]
async fn run_agent_refuses_plaintext_http_before_any_connection() {
    let (listener, port) = quiet_listener();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.toml");
    let p = path.to_string_lossy().to_string();
    let files = [
        // (an old config with no key at all is NOT refused any more: the legacy grace, see
        // `the_start_gate_...` and the real-binary test)
        // the key present and false
        format!(
            "server_id = \"srv-1\"\nendpoint = \"http://127.0.0.1:{port}\"\n\
             allow_insecure_transport = false\n"
        ),
        // https enrolment endpoint, plaintext ingress
        format!(
            "server_id = \"srv-1\"\nendpoint = \"https://e.example\"\n\
             ingress_endpoint = \"http://127.0.0.1:{port}\"\nallow_insecure_transport = false\n"
        ),
        // the scheme in another case is the same scheme
        format!(
            "server_id = \"srv-1\"\nendpoint = \"HTTP://127.0.0.1:{port}\"\n\
             allow_insecure_transport = false\n"
        ),
    ];
    for text in files {
        std::fs::write(&path, &text).unwrap();
        let err = run_agent_error(&p, &text).await;
        assert!(err.contains("refusing to start"), "{text}: {err}");
        assert!(err.contains("allow_insecure_transport"), "{text}: {err}");
    }
    // not an http URL at all: refused too, even with the opt-in
    for bad in ["ws", "ftp", "grpc"] {
        let text = format!(
            "server_id = \"srv-1\"\nendpoint = \"{bad}://127.0.0.1:{port}\"\n\
             allow_insecure_transport = true\n"
        );
        std::fs::write(&path, &text).unwrap();
        let err = run_agent_error(&p, &text).await;
        assert!(err.contains("https://"), "{text}: {err}");
    }
    assert!(nobody_connected(&listener), "run connected to the endpoint");
}
