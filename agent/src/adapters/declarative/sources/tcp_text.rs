//! The `tcp_text` source (VEZHA-208 S4a): a line protocol that needs a COMMAND before it answers (Redis
//! `INFO`, memcached `stats`), read with the text extractors of `text.rs`. The operator's table names the
//! address (`target = "host:port"`); the definition holds the command, the one thing a pack publisher
//! gets to say.
//!
//! THIS IS NOT A SHELL AND NOT AN EXEC. Nothing here starts a program, and nothing here is interpreted:
//! the bytes of the command are written to a socket the operator named, and what comes back is read as
//! text. The command is data of a definition, which may come from a signed pack, so it is held to two
//! rules, both checked when the definition is read (and again when the source is built):
//!
//! 1. the CHARSET: letters, digits, blanks and line ends, at most 64 bytes, no binary, no quotes, no
//!    escapes, no `;`, no `$`, no `|`: a command cannot carry a payload, a second protocol or a pipeline;
//! 2. the VERBS: every line of the command is one of a CLOSED READ-ONLY LIST ([`COMMANDS`]): Redis `INFO`
//!    (with an optional section from the documented list), memcached `stats` (with an optional one of
//!    `settings`, `items`, `slabs`, `sizes`, `conns`), `version`, `PING` and `QUIT`. A charset alone is no
//!    safety here: `FLUSHALL`, `SHUTDOWN`, `DEBUG`, `CONFIG`, `SLAVEOF`, `flush_all` (underscore) and `delete`
//!    are all made of letters; a definition that names any of them is refused, and adding a verb to the
//!    list is a reviewed change of this file, never of a definition.
//!
//! Sent as `<line>\r\n`, one after the other, at once. `INFO\r\nQUIT\r\n` asks and ends the session, so that
//! the server closes the connection and the answer ends at end of file; for a protocol that has no such
//! thing the definition names `until = "END"`: the read stops at the first complete line that is exactly
//! that word.
//!
//! CREDENTIALS. A protocol with a login (`login = "redis_auth"` in the definition) logs in when the
//! operator's table has `auth = { kind = "password", password_file = ".." }` (or `kind = "basic"` with a user
//! name for a Redis ACL user): `AUTH <password>` / `AUTH <user> <password>` before the command, answered
//! `+OK`. The secret is read from its file at every run by `net::read_secret` (at most 4 KiB, one line,
//! and on Unix owned by root or the agent and not readable by the group or others: S2 QA F-9), must be
//! letters, digits and punctuation with no blank and no quote (an inline command has no way to carry one),
//! and is sent ONLY to a loopback address: a password does not cross a network in the clear (reach a
//! remote service through a local forwarder that does TLS). It is in no log, no error and no label.
//!
//! BOUNDS: the whole run, lookup, connect, login and read, takes at most the collector's timeout (the
//! lookup is `net::Lookups`, abandoned at the deadline: S4a F-8); the answer is at most the binding's
//! `max_response_bytes` (default 1 MiB) and the run fails with `too_large` over it; every failure is a class
//! (`connect`, `timeout`, `auth`, `io`, `too_large`, `parse`), never the text of the server.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::probe::split_host_port;
use super::text::{TextEngine, TextFormat};
use super::{check_secret_paths, Source, SourceError};
use crate::adapters::declarative::binding::{AuthSpec, Plan, DEFAULT_MAX_RESPONSE_BYTES};
use crate::adapters::declarative::definition::{Login, SourceDef};
use crate::adapters::declarative::emit::Emitter;
use crate::adapters::declarative::net::{self, Lookups};

pub const MAX_COMMAND_BYTES: usize = 64;
pub const MAX_COMMAND_LINES: usize = 4;
/// The longest answer to a login that is read.
const MAX_LOGIN_REPLY: usize = 128;

/// The closed list of verbs, each with the arguments it takes (none, or one of a closed set). Every one
/// reads and changes nothing on the server (`stats reset`, `stats detail`, `INFO` with a free argument,
/// `config`, `debug` are not here on purpose).
pub const COMMANDS: &[(&str, &[&str])] = &[
    (
        "info",
        &[
            "server",
            "clients",
            "memory",
            "persistence",
            "stats",
            "replication",
            "cpu",
            "modules",
            "commandstats",
            "errorstats",
            "cluster",
            "keyspace",
            "latencystats",
            "all",
            "default",
            "everything",
        ],
    ),
    ("stats", &["settings", "items", "slabs", "sizes", "conns"]),
    ("version", &[]),
    ("ping", &[]),
    ("quit", &[]),
];

/// The lines of a command, or why it is refused (see the module text for the two rules).
pub fn parse_command(command: &str) -> Result<Vec<String>, String> {
    if command.is_empty() || command.len() > MAX_COMMAND_BYTES {
        return Err("a tcp_text command is 1 to 64 bytes".into());
    }
    if !command
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'\r' | b'\n'))
    {
        return Err(
            "a tcp_text command is letters, digits, blanks and line ends only (no quotes, escapes, ; | $ or binary)"
                .into(),
        );
    }
    let unified = command.replace("\r\n", "\n");
    if unified.contains('\r') {
        return Err("a tcp_text command ends its lines with CRLF or LF".into());
    }
    let body = unified.strip_suffix('\n').unwrap_or(&unified);
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.is_empty() || lines.len() > MAX_COMMAND_LINES {
        return Err("a tcp_text command has 1 to 4 lines".into());
    }
    let mut out = Vec::new();
    for line in lines {
        let words: Vec<&str> = line.split(' ').collect();
        if words.iter().any(|w| w.is_empty()) {
            return Err("a tcp_text command line has no leading, trailing or double blanks".into());
        }
        let verb = words[0].to_ascii_lowercase();
        let args = &words[1..];
        let Some((_, allowed)) = COMMANDS.iter().find(|(v, _)| *v == verb) else {
            return Err(
                "a tcp_text command line is one verb of the read-only list: INFO [section], stats [settings|items|slabs|sizes|conns], version, PING, QUIT"
                    .into(),
            );
        };
        let ok = match args {
            [] => true,
            [one] => allowed.contains(&one.to_ascii_lowercase().as_str()),
            _ => false,
        };
        if !ok {
            return Err("a tcp_text verb takes none or one argument of its closed list".into());
        }
        out.push(line.to_string());
    }
    Ok(out)
}

/// The definition's side of the checks: the command and the `until` word.
pub fn check_definition(command: &str, until: Option<&str>) -> Result<(), String> {
    parse_command(command)?;
    if let Some(word) = until {
        if word.is_empty()
            || word.len() > 32
            || !word
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err("until is a word of 1 to 32 of letters, digits, _ . -".into());
        }
    }
    Ok(())
}

pub struct TcpTextSource {
    host: String,
    port: u16,
    commands: Vec<String>,
    until: Option<String>,
    login: Option<Login>,
    auth: Option<AuthSpec>,
    timeout: Duration,
    max_bytes: usize,
    lookups: Lookups,
    engine: TextEngine,
}

impl TcpTextSource {
    pub fn new(plan: &Plan) -> Result<Self, String> {
        let SourceDef::TcpText {
            command,
            until,
            login,
            ..
        } = &plan.definition.source
        else {
            return Err("not a tcp_text definition".into());
        };
        check_definition(command, until.as_deref())?;
        let commands = parse_command(command)?;
        let target = plan.binding.target.as_deref().ok_or(
            "a tcp_text collector needs target = \"host:port\" in its [collectors.<id>] table",
        )?;
        let (host, port) = split_host_port(target)?;
        if let Some(auth) = &plan.binding.auth {
            check_secret_paths(auth)?;
            if let AuthSpec::Basic { username, .. } = auth {
                if !username
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                {
                    return Err(
                        "a user name for a line protocol login is letters, digits, _ . -".into(),
                    );
                }
            }
        }
        let format = match TextFormat::of(&plan.definition.source) {
            Some(f) => f?,
            None => return Err("not a text source".into()),
        };
        Ok(Self {
            host,
            port,
            commands,
            until: until.clone(),
            login: *login,
            auth: plan.binding.auth.clone(),
            timeout: plan.timeout,
            max_bytes: plan
                .binding
                .max_response_bytes
                .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES),
            lookups: Lookups::system(),
            engine: TextEngine::new(plan, format)?,
        })
    }

    /// The lookups of this source, replaced (a test gives it a resolver that hangs).
    #[cfg(test)]
    pub fn with_lookups(mut self, lookups: Lookups) -> Self {
        self.lookups = lookups;
        self
    }

    /// The text of the answer, or the class of the failure.
    pub fn exchange(&self) -> Result<Vec<u8>, SourceError> {
        let deadline = Instant::now() + self.timeout;
        let left = || deadline.saturating_duration_since(Instant::now());
        let mut addrs = self.lookups.resolve(&self.host, self.port, self.timeout)?;
        // a password goes to this machine only
        if self.auth.is_some() {
            addrs.retain(|a| a.ip().is_loopback());
            if addrs.is_empty() {
                return Err(SourceError("target"));
            }
        }
        // the secret is read BEFORE a connection is opened: a refused file (its mode, its owner) never
        // makes the agent connect, let alone send anything
        let login_line = match (&self.auth, self.login) {
            (Some(auth), Some(Login::RedisAuth)) => Some(auth_line(auth)?),
            _ => None,
        };
        let mut stream = connect(&addrs, deadline)?;
        let _ = stream.set_nodelay(true);
        if let Some(line) = login_line {
            write_all(&mut stream, line.as_bytes(), left())?;
            let reply = read_line(&mut stream, deadline)?;
            if !reply.starts_with(b"+OK") {
                return Err(SourceError("auth"));
            }
        }
        let mut sent = Vec::new();
        for command in &self.commands {
            sent.extend_from_slice(command.as_bytes());
            sent.extend_from_slice(b"\r\n");
        }
        write_all(&mut stream, &sent, left())?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let remaining = left();
            if remaining.is_zero() {
                return Err(SourceError("timeout"));
            }
            let _ = stream.set_read_timeout(Some(remaining));
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > self.max_bytes {
                        return Err(SourceError("too_large"));
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if self
                        .until
                        .as_deref()
                        .is_some_and(|word| ends_with_line(&buf, word))
                    {
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(SourceError("timeout"));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(SourceError("io")),
            }
        }
        Ok(buf)
    }
}

/// `AUTH <password>` or `AUTH <user> <password>` with its CRLF; the class `auth` when the secret cannot
/// be sent on an inline command line.
fn auth_line(auth: &AuthSpec) -> Result<String, SourceError> {
    let (user, file) = match auth {
        AuthSpec::Password { password_file } => (None, password_file),
        AuthSpec::Basic {
            username,
            password_file,
        } => (Some(username), password_file),
        AuthSpec::Bearer { .. } => return Err(SourceError("auth")),
    };
    let password = net::read_secret(file)?;
    if password
        .bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'\\'))
    {
        return Err(SourceError("auth"));
    }
    Ok(match user {
        Some(user) => format!("AUTH {user} {password}\r\n"),
        None => format!("AUTH {password}\r\n"),
    })
}

fn connect(addrs: &[SocketAddr], deadline: Instant) -> Result<TcpStream, SourceError> {
    for addr in addrs.iter().take(4) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(SourceError("timeout"));
        }
        if let Ok(stream) = TcpStream::connect_timeout(addr, left) {
            return Ok(stream);
        }
    }
    Err(SourceError("connect"))
}

fn write_all(stream: &mut TcpStream, bytes: &[u8], left: Duration) -> Result<(), SourceError> {
    if left.is_zero() {
        return Err(SourceError("timeout"));
    }
    let _ = stream.set_write_timeout(Some(left));
    stream.write_all(bytes).map_err(|e| {
        SourceError(
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                "timeout"
            } else {
                "io"
            },
        )
    })
}

/// One line of at most [`MAX_LOGIN_REPLY`] bytes, read byte by byte so that nothing after it is taken.
fn read_line(stream: &mut TcpStream, deadline: Instant) -> Result<Vec<u8>, SourceError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < MAX_LOGIN_REPLY {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(SourceError("timeout"));
        }
        let _ = stream.set_read_timeout(Some(left));
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(SourceError("timeout"));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(SourceError("io")),
        }
    }
    Ok(line)
}

/// The buffer ends with a COMPLETE line that is exactly `word`.
pub fn ends_with_line(buf: &[u8], word: &str) -> bool {
    if buf.last() != Some(&b'\n') {
        return false;
    }
    let body = &buf[..buf.len() - 1];
    let start = body.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    body[start..].trim_ascii() == word.as_bytes()
}

impl Source for TcpTextSource {
    fn run(&self, em: &mut Emitter, started: Instant) -> Result<(), SourceError> {
        let body = self.exchange()?;
        self.engine.map(&body, em, started)
    }

    fn stop(&self) {
        self.engine.clear();
    }
}
