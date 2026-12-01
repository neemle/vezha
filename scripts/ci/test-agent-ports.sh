#!/usr/bin/env bash
# Self-test of scripts/ci/check-agent-ports.sh (VEZHA-208 S0): the dependency rule of the host agent's ports and adapters against
# PLANTED violations. The real tree must pass; every plant below must make the script fail with the named rule; the harmless variants
# (a path in a comment, in a string, a `'static` lifetime, a test module declared the allowed way) must keep it green.
#
#   test-agent-ports.sh
#
# Runs on a copy (mktemp directory, removed on exit) of the layer's files (agent/src/ports, adapters, wire.rs, sampling.rs,
# grpc/stream.rs), so the working tree is never touched; no compile, no cargo. Needs bash, awk, sed, grep, find. Exit 0 when every
# case behaves as expected.
#
# What the script does NOT see (documented, not asserted here): a violation of MEANING (a handler that does too much), a banned path
# built by a macro, a path in a raw string literal that hides code from the comment stripper.
# shellcheck disable=SC2016
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -uo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script=${AGENT_PORTS_SCRIPT:-$root/scripts/ci/check-agent-ports.sh} # the override is for the mutation run of this self-test
[ -f "$script" ] && [ -d "$root/agent/src/ports" ] || { echo "test-agent-ports: the script or the layer is missing" >&2; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

p="$tmp/tree"
src="$p/agent/src"
fail=0
total=0

reset() {
  rm -rf "$p"
  mkdir -p "$src/grpc"
  cp -r "$root/agent/src/ports" "$src/ports"
  cp -r "$root/agent/src/adapters" "$src/adapters"
  cp "$root/agent/src/wire.rs" "$root/agent/src/sampling.rs" "$src/"
  cp "$root/agent/src/grpc/stream.rs" "$src/grpc/stream.rs"
}

# append a line to a file of the copy
plant() { printf '%s\n' "$2" >>"$src/$1"; }
# replace a fixed text of a file of the copy; fails the self-test loudly when nothing matched (the layout moved)
subst() {
  local f="$src/$1" before after
  before=$(cat "$f")
  after=${before//"$2"/"$3"}
  if [ "$before" = "$after" ]; then
    echo "FAIL: the plant '$2' in $1 changed nothing (the layout moved?)"
    exit 2
  fi
  printf '%s\n' "$after" >"$f"
}

run() {
  out=$(bash "$script" "$p" 2>&1)
  rc=$?
}
# check NAME green|red [needle]
check() {
  local name=$1 want=$2 needle=${3:-}
  total=$((total + 1))
  run
  if [ "$want" = green ]; then
    if [ "$rc" -eq 0 ]; then echo "ok   green: $name"; else echo "FAIL green: $name (exit $rc): $(printf '%s' "$out" | head -n 3)"; fail=$((fail + 1)); fi
  elif [ "$rc" -eq 1 ] && { [ -z "$needle" ] || printf '%s' "$out" | grep -qF -- "$needle"; }; then
    echo "ok   red:   $name"
  else
    echo "FAIL red:   $name (exit $rc, needle '$needle'): $(printf '%s' "$out" | head -n 3)"
    fail=$((fail + 1))
  fi
}

reset
check "the real tree" green

# ── rule 1: the layer exists ────────────────────────────────────────────────────────────────────
for f in ports/mod.rs ports/command.rs ports/metric.rs adapters/mod.rs adapters/sink.rs adapters/commands/mod.rs wire.rs sampling.rs grpc/stream.rs; do
  reset
  rm "$src/$f"
  check "rule 1: $f deleted" red "agent/src/$f is missing"
done
reset
rm -r "$src/ports"
check "rule 1: the whole ports/ directory deleted" red "is missing (rule 1"

# ── rule 2: ports/ ──────────────────────────────────────────────────────────────────────────────
for path in adapters::sink::ChannelSink grpc::proto::Command process::docker metrics::webstats terminal::TerminalManager vnc::VncManager \
  mcp::McpFsConfig integrity::cmd_watch_list upgrade::perform_upgrade_scoped events::watch_events config::AgentConfig tls::load_credentials \
  sampling::run clock::unix_now service::run enrol::is_https; do
  reset
  plant ports/command.rs "use crate::$path;"
  check "rule 2: ports/command.rs names crate::$path" red "rule 2"
done
reset; plant ports/metric.rs 'use crate::{wire::Command};'; check "rule 2: a brace import of crate" red "crate::{"
reset; plant ports/metric.rs 'use crate as c;'; check "rule 2: use crate as" red "use crate as"
reset; plant ports/metric.rs 'use super::super::adapters::sink;'; check "rule 2: super::super" red "super::super"
reset; plant ports/command.rs 'use tonic::Status;'; check "rule 2: tonic" red "transport or network"
reset; plant ports/command.rs 'use tonic::transport::Channel;'; check "rule 2: tonic::transport" red "transport or network"
reset; plant ports/command.rs 'use tokio::net::TcpStream;'; check "rule 2: tokio::net" red "transport or network"
reset; plant ports/command.rs 'use std::net::TcpStream;'; check "rule 2: std::net" red "transport or network"
reset; plant ports/command.rs 'use hyper::Body;'; check "rule 2: hyper" red "transport or network"
reset; plant ports/command.rs 'use reqwest::Client;'; check "rule 2: reqwest" red "transport or network"
reset; plant ports/command.rs 'fn f() -> reqwest::Client { todo!() }'; check "rule 2: reqwest in a signature" red "transport or network"
reset; plant ports/command.rs '#[path = "../grpc/stream.rs"] mod stream;'; check "rule 2: #[path]" red "#[path]"
reset; plant ports/command.rs 'include!("../adapters/sink.rs");'; check "rule 2: include!" red "include!"
reset; plant ports/command.rs 'extern crate tonic;'; check "rule 2: extern crate" red "extern crate"
reset; plant ports/command.rs 'static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);'; check "rule 2: a static" red "process-wide state"
reset; plant ports/metric.rs 'fn cell() -> &'"'"'static std::sync::OnceLock<u8> { todo!() }'; check "rule 2: OnceLock" red "process-wide state"
reset; plant ports/metric.rs 'thread_local! { static X: u8 = 0; }'; check "rule 2: thread_local" red "process-wide state"
reset; plant ports/metric.rs 'use std::sync::LazyLock;'; check "rule 2: LazyLock" red "process-wide state"
reset; plant ports/metric.rs 'lazy_static::lazy_static! { }'; check "rule 2: lazy_static" red "process-wide state"
reset; plant ports/doubles.rs 'use crate::grpc::proto::Command;'; check "rule 2: the test doubles obey the rule too" red "rule 2"
reset; printf 'use crate::process::docker;\n' >"$src/ports/extra.rs"; check "rule 2: a NEW file in ports/ is scanned" red "ports/extra.rs"
reset; mkdir "$src/ports/sub"; printf 'use crate::vnc::VncManager;\n' >"$src/ports/sub/deep.rs"; check "rule 2: a file in a subdirectory of ports/ is scanned" red "ports/sub/deep.rs"
reset; plant ports/command.rs 'use crate :: grpc :: proto;'; check "rule 2: spaces in the path" red "rule 2"
reset; plant ports/command.rs 'use crate::
grpc::proto;'; check "rule 2: a path split over two lines" red "crate::grpc"
reset; plant ports/command.rs 'let _ = 1; use crate::adapters::sink::ChannelSink; // trailing comment'; check "rule 2: code before a comment on the same line" red "crate::adapters"
reset; plant ports/command.rs '/* closed */ use crate::grpc::proto;'; check "rule 2: code after a closed block comment" red "crate::grpc"
reset; plant ports/command.rs '/* a block
that spans lines */ use crate::terminal::TerminalManager;'; check "rule 2: code after a block comment that spans lines" red "crate::terminal"

# harmless variants: not code
reset; plant ports/command.rs '// use crate::grpc::proto::Command;'; check "harmless: a banned path in a line comment" green
reset; plant ports/command.rs '/// the adapter in crate::adapters::sink'; check "harmless: a banned path in a doc comment" green
reset; plant ports/command.rs '/* use crate::grpc::proto; */'; check "harmless: a banned path in a block comment" green
reset; plant ports/command.rs '/* a block
use crate::grpc::proto;
that spans lines */'; check "harmless: a banned path inside a block comment over several lines" green
reset; plant ports/command.rs 'const NOTE: &str = "see crate::grpc::proto and tonic::Status and static";'; check "harmless: a banned path in a string literal" green
reset; plant ports/command.rs 'pub type Later = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '"'"'static>>;'; check "harmless: a 'static lifetime" green
reset; plant ports/command.rs 'use crate::wire::CommandType as T;'; check "harmless: crate::wire with an alias" green
reset; plant ports/metric.rs 'use super::command::BoxFuture as B;'; check "harmless: super:: inside ports/" green
reset; plant ports/command.rs 'use tokio::sync::mpsc;'; check "harmless: tokio::sync is allowed" green

# ── rule 3: adapters/ ───────────────────────────────────────────────────────────────────────────
reset; plant adapters/commands/docker.rs 'use crate::grpc::stream;'; check "rule 3: an adapter names crate::grpc::stream" red "rule 3"
reset; plant adapters/sink.rs 'use crate::grpc::proto::AgentToServer;'; check "rule 3: an adapter names crate::grpc::proto (the messages are crate::wire)" red "rule 3"
reset; plant adapters/commands/mod.rs 'use crate::{grpc::proto};'; check "rule 3: a brace import of crate in an adapter" red "rule 3"
reset; plant adapters/commands/fs.rs 'use crate as c;'; check "rule 3: use crate as in an adapter" red "rule 3"
reset; plant adapters/commands/fs.rs '#[path = "../../grpc/stream.rs"] mod s;'; check "rule 3: #[path] in an adapter" red "rule 3"
reset; plant adapters/commands/fs.rs 'include!("../../grpc/stream.rs");'; check "rule 3: include! in an adapter" red "rule 3"
reset; printf 'use crate::grpc::reconnect::StreamEnd;\n' >"$src/adapters/commands/newfamily.rs"; check "rule 3: a NEW adapter file is scanned" red "newfamily.rs"
reset; plant adapters/commands/docker.rs '// use crate::grpc::stream;'; check "harmless: crate::grpc in an adapter's comment" green
reset; plant adapters/commands/docker.rs 'use crate::process::docker as d;'; check "harmless: an adapter names a subsystem (that is its job)" green

# ── rule 4: grpc/stream.rs ──────────────────────────────────────────────────────────────────────
for path in process::docker::docker_action integrity::cmd_watch_list terminal::TerminalManager vnc::VncManager upgrade::perform_upgrade_scoped \
  metrics::webstats::start_forensic_scan mcp::handle_command_async mcp::McpFsConfig mcp::live::follow mcp::pin_startup; do
  reset
  plant grpc/stream.rs "fn extra() { let _ = crate::$path; }"
  check "rule 4: stream.rs names crate::$path" red "rule 4"
done
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::mcp::capabilities(&Default::default()); }'; check "harmless: stream.rs names crate::mcp::capabilities (the Hello)" green
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::metrics::collect_telemetry_sample; }'; check "harmless: stream.rs names the sampler (S1 moves it)" green
reset; plant grpc/stream.rs 'use crate::{terminal::TerminalManager};'; check "rule 4: a brace import hides a subsystem" red "rule 4"
reset; plant grpc/stream.rs 'use crate as c;'; check "rule 4: use crate as" red "rule 4"
reset; plant grpc/stream.rs 'use super::super::process::docker;'; check "rule 4: super::super" red "rule 4"
reset; plant grpc/stream.rs 'fn extra(c: &Command) { match c.command_type() { CommandType::TerminalStart => {} _ => {} } }'; check "rule 4: a match on CommandType in stream.rs" red "CommandType::"
reset; subst grpc/stream.rs 'CommandExecutor' 'CommandRunner'; check "rule 4: stream.rs no longer names CommandExecutor" red "does not name CommandExecutor"
reset; plant grpc/stream.rs '#[cfg(test)]
mod late_tests {
    use crate::process::docker;
}'; check "rule 4: an inline #[cfg(test)] module" red "inline #[cfg(test)]"
reset; plant grpc/stream.rs '#[cfg(test)]
fn helper() { let _ = crate::vnc::VncManager::new; }'; check "rule 4: an inline #[cfg(test)] function" red "inline #[cfg(test)]"
reset; plant grpc/stream.rs '#[cfg(test)]'; check "rule 4: a dangling #[cfg(test)] at the end" red "inline #[cfg(test)]"
reset; plant grpc/stream.rs '#[cfg(test)]
mod more_tests;'; check "harmless: a test module declared the allowed way" green
reset; plant grpc/stream.rs '#[cfg(test)]
  mod more_tests ;'; check "harmless: the same, with other spacing" green
reset; plant grpc/stream.rs '// crate::process::docker::docker_action(&cid, action)'; check "harmless: a subsystem in a comment of stream.rs" green
reset; plant grpc/stream.rs 'const NOTE: &str = "crate::vnc::VncManager";'; check "harmless: a subsystem in a string of stream.rs" green
reset; plant grpc/stream.rs '#[cfg(test)]
mod tests_that_name_a_subsystem;'; check "harmless: tests are in stream/*.rs, not scanned as production" green
# a subsystem named from a stream/ test file is not stream.rs production
reset; mkdir -p "$src/grpc/stream"; printf 'use crate::process::docker;\nuse crate::vnc::VncManager;\n' >"$src/grpc/stream/dispatch_tests.rs"; check "harmless: a test file under stream/ names subsystems" green

echo
if [ "$fail" -ne 0 ]; then
  echo "test-agent-ports: $fail of $total cases FAILED" >&2
  exit 1
fi
echo "test-agent-ports: OK ($total cases)"
