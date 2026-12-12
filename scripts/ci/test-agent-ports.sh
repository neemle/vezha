#!/usr/bin/env bash
# Self-test of scripts/ci/check-agent-ports.sh (VEZHA-208 S0): the dependency rule of the host agent's ports and adapters against
# PLANTED violations. The real tree must pass; every plant below must make the script fail with the named rule; the harmless variants
# (a path in a comment, in a string, a `'static` lifetime, a test module declared the allowed way) must keep it green.
#
#   test-agent-ports.sh [GROUP...]
#
# GROUP is one of the case groups below (agent_ports_groups: the rules of the guard, in the order of the file); no GROUP runs them all.
# CI runs ONE group per step (.github/workflows/ci.yml, job lint-rust, check-ci-guards.sh item 15 demands every group): the whole
# self-test (about 350 cases, 20 to 40 minutes at the load of a shared builder) does not fit one step's limit; a red step names its rules.
# AGENT_PORTS_FILTER (a regex on the case name) still selects single cases, for the mutation runs of the guard.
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

# the case groups, one `#@group NAME` ... `#@endgroup` block of this file each (check-ci-guards.sh item 15 reads this line: one CI step per name)
agent_ports_groups="rules_1_2 rules_3_4 rules_3b_3e rules_4_6 rules_3f_3g rules_3i"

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
  # (S2) the engine's test files are most of its text (about 8 000 lines) and the guard reads them only for a few tokens: the copy leaves them
  # out, the cases that are about a test file plant their own (the first self-test with them in the copy took 6 min 43 s against 3 min)
  find "$src/adapters/declarative" -name '*_tests.rs' -delete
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
  # (the mutation runs of the guard itself name the cases that must kill a mutant: AGENT_PORTS_FILTER is a regex on the case name)
  if [ -n "${AGENT_PORTS_FILTER:-}" ] && ! grep -qE -- "$AGENT_PORTS_FILTER" <<<"$name"; then return; fi
  total=$((total + 1))
  run
  if [ "$want" = green ]; then
    if [ "$rc" -eq 0 ]; then echo "ok   green: $name"; else echo "FAIL green: $name (exit $rc): $(printf '%s' "$out" | head -n 3)"; fail=$((fail + 1)); fi
  # (a here-string, not `printf | grep -q`: under pipefail `grep -q` leaves at the first match and the printf that is still writing the
  # second line gets SIGPIPE, which failed one case in about 3000 matches, QA F-10 of VEZHA-208 S0)
  elif [ "$rc" -eq 1 ] && { [ -z "$needle" ] || grep -qF -- "$needle" <<<"$out"; }; then
    echo "ok   red:   $name"
  else
    echo "FAIL red:   $name (exit $rc, needle '$needle'): $(printf '%s' "$out" | head -n 3)"
    fail=$((fail + 1))
  fi
}

reset
check "the real tree" green

# ── the groups (batch integration 3) ──────────────────────────────────────────────────────────────────────────────────────
# The cases BELOW this dispatcher are in blocks between `#@group NAME` and `#@endgroup` lines (comment lines; the dispatcher ends in `exit`, so
# bash never reads the blocks as script lines). Only the blocks of the groups asked for are run: each is read out of this file and evaluated here, after the
# preamble (the helpers and the real-tree case, which every group runs). No argument runs ALL groups in the order of agent_ports_groups.
# Three checks keep the split from losing a case: every name of agent_ports_groups has exactly one block, there is no block that the list
# does not name, and no `check "..."` call sits outside the blocks (it would run in no group); a group that ran no case fails.
self=${BASH_SOURCE[0]}
[ "$#" -gt 0 ] || set -- $agent_ports_groups
for g in "$@"; do
  case " $agent_ports_groups " in
    *" $g "*) ;;
    *)
      echo "usage: test-agent-ports.sh [GROUP...]   (no GROUP runs all; the groups are: $agent_ports_groups)" >&2
      exit 2
      ;;
  esac
done
marked=$(grep -c '^#@group ' "$self" || true)
listed=0
for g in $agent_ports_groups; do
  listed=$((listed + 1))
  [ "$(grep -cx "#@group $g" "$self" || true)" = 1 ] || { echo "test-agent-ports: FAIL: the group $g has no block, or more than one, in $self" >&2; exit 2; }
done
[ "$marked" = "$listed" ] || { echo "test-agent-ports: FAIL: $marked '#@group' blocks in $self for $listed names in agent_ports_groups" >&2; exit 2; }
[ "$(grep -c '^#@endgroup$' "$self" || true)" = "$marked" ] || { echo "test-agent-ports: FAIL: a '#@group' block of $self is not closed by '#@endgroup'" >&2; exit 2; }
stray=$(awk '/^#@group /{b=1} /^#@endgroup$/{b=0; next} !b && !/^[[:space:]]*#/ && /(^|[;[:space:]])check "/ && !/check "the real tree" green/' "$self")
[ -z "$stray" ] || { echo "test-agent-ports: FAIL: a case outside every group block (it would run in no group): $stray" >&2; exit 2; }
for g in "$@"; do
  block=$(awk -v g="$g" '$0 == "#@group " g { on = 1; next } on && $0 == "#@endgroup" { exit } on { print }' "$self")
  [ -n "$block" ] || { echo "test-agent-ports: FAIL: the block of the group $g is empty" >&2; exit 2; }
  before=$total
  echo "== group $g"
  eval "$block"
  [ "$total" -gt "$before" ] || [ -n "${AGENT_PORTS_FILTER:-}" ] || { echo "test-agent-ports: FAIL: the group $g ran no case" >&2; exit 2; }
done

echo
if [ "$fail" -ne 0 ]; then
  echo "test-agent-ports: $fail of $total cases FAILED (groups: $*)" >&2
  exit 1
fi
echo "test-agent-ports: OK ($total cases, groups: $*)"
exit 0


#@group rules_1_2
# ── rule 1: the layer exists ────────────────────────────────────────────────────────────────────
for f in ports/mod.rs ports/command.rs ports/metric.rs ports/collector.rs ports/registry.rs ports/scheduler.rs ports/clock.rs ports/platform.rs \
  ports/config.rs adapters/mod.rs adapters/sink.rs adapters/commands/mod.rs adapters/collectors/mod.rs adapters/platform/mod.rs adapters/declarative/mod.rs \
  wire.rs sampling.rs grpc/stream.rs; do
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

#@endgroup
#@group rules_3_4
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
# (S1 flipped this one: it was "harmless" while the sampler was still `crate::metrics::collect_telemetry_sample`; the collectors are behind the
# port now and stream.rs may not name crate::metrics at all)
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::metrics::collect_telemetry_sample; }'; check "rule 4 (S1): stream.rs names the old sampler" red "names crate::metrics"
reset; plant grpc/stream.rs 'use crate::{terminal::TerminalManager};'; check "rule 4: a brace import hides a subsystem" red "rule 4"
reset; plant grpc/stream.rs 'use crate as c;'; check "rule 4: use crate as" red "rule 4"
reset; plant grpc/stream.rs 'use super::super::process::docker;'; check "rule 4: super::super" red "rule 4"
reset; plant grpc/stream.rs 'fn extra(c: &Command) { match c.command_type() { CommandType::TerminalStart => {} _ => {} } }'; check "rule 4: a match on CommandType in stream.rs" red "names CommandType"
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

# ── the QA round (VEZHA-208 S0 QA, F-9): shapes that were not seen before the scanner was made a character scanner and the glob, ──
# ── `super` of a mod.rs, brace-net, `use tonic as`, cfg_attr(path) and symlink rules were added ────────────────────────────────────
# a `//` or `/*` inside a string literal is part of the string, not a comment that hides the rest of the line or of the file
reset; plant ports/command.rs 'fn f() { let _u = "http://x"; let _g = crate::process::docker::docker_logs; }'; check "QA: a // in a string, then a banned path on the same line (ports)" red "rule 2"
reset; plant adapters/commands/docker.rs 'fn f() { let _u = "http://x"; let _g = crate::grpc::reconnect::StreamEnd::Closed; }'; check "QA: a // in a string, then crate::grpc (adapters)" red "rule 3"
reset; plant grpc/stream.rs 'fn f() { let _u = "http://x"; let _g = crate::process::docker::docker_logs; }'; check "QA: a // in a string, then a subsystem (stream.rs)" red "rule 4"
reset; plant ports/command.rs 'fn f() { let _s = "/*"; }
use crate::process::docker;
static X: u8 = 1;'; check "QA: a \"/*\" string does not swallow the lines after it (ports)" red "rule 2"
reset; plant adapters/commands/docker.rs 'fn f() { let _s = "/*"; }
use crate::grpc::reconnect::StreamEnd;'; check "QA: a \"/*\" string does not swallow the lines after it (adapters)" red "rule 3"
reset; plant grpc/stream.rs 'fn f() { let _s = "/*"; }
use crate::process::docker;'; check "QA: a \"/*\" string does not swallow the lines after it (stream.rs)" red "rule 4"
reset; plant adapters/commands/docker.rs 'fn f() { let _r = r#"//"#; let _g = crate::grpc::reconnect::StreamEnd::Closed; }'; check "QA: a raw string with //, then crate::grpc" red "rule 3"
reset; plant adapters/commands/docker.rs 'fn f() { let _c = '"'"'"'"'"'; let _g = crate::grpc::reconnect::StreamEnd::Closed; }'; check "QA: a char literal of a double quote does not open a string" red "rule 3"
# the glob import and `super` of a mod.rs (the crate root there)
reset; plant ports/command.rs 'use crate::*;
fn f() { let _ = process::docker::docker_logs; }'; check "QA: use crate::* in ports/" red "glob import"
reset; plant adapters/commands/docker.rs 'use crate::*;
fn f() { let _ = grpc::reconnect::StreamEnd::Closed; }'; check "QA: use crate::* in an adapter" red "glob import"
reset; plant grpc/stream.rs 'use crate::*;
fn f() { let _ = process::docker::docker_logs; }'; check "QA: use crate::* in stream.rs" red "glob import"
reset; plant ports/mod.rs 'use super::process::docker;'; check "QA: ports/mod.rs reaches a subsystem by super::" red "crate root"
reset; plant ports/mod.rs 'use super::*;'; check "QA: ports/mod.rs glob-imports super" red "crate root"
reset; plant adapters/mod.rs 'use super::grpc::reconnect::StreamEnd;'; check "QA: adapters/mod.rs reaches grpc by super::" red "rule 3"
reset; plant adapters/mod.rs 'use super::*;'; check "QA: adapters/mod.rs glob-imports super" red "crate root"
# network and transport types spelled in other ways
reset; plant ports/command.rs 'use tokio::{net::TcpStream, sync::mpsc};'; check "QA: tokio::{net::..} in ports/" red "transport or network"
reset; plant ports/command.rs 'use std::{collections::HashMap, net::IpAddr};'; check "QA: std::{.., net::..} in ports/" red "transport or network"
reset; plant ports/command.rs 'use tonic as t;'; check "QA: use tonic as t in ports/" red "transport or network"
# a module pulled in by a path attribute behind cfg_attr, and a symlinked file
reset; plant ports/mod.rs '#[cfg_attr(all(), path = "../grpc/reconnect.rs")]
mod g;'; check "QA: cfg_attr(path) in ports/" red "#[path]"
reset; plant adapters/mod.rs '#[cfg_attr(all(), path = "../grpc/reconnect.rs")]
mod g;'; check "QA: cfg_attr(path) in adapters/" red "rule 3"
reset; plant grpc/stream.rs '#[path = "../process/docker.rs"]
mod d;'; check "QA: #[path] in stream.rs production" red "rule 4"
reset; printf 'use crate::process::docker;\n' >"$src/leak.rs"; ln -s ../leak.rs "$src/ports/leak.rs"; check "QA: a symlinked file in ports/ is scanned" red "ports/leak.rs"
# harmless: what the scanner must still not mind
reset; plant ports/command.rs 'const URL: &str = "http://example.test/*glob*/ crate::grpc";'; check "QA harmless: // and /* in a string, with a banned path in it" green
reset; plant ports/command.rs 'const RAW: &str = r#"crate::grpc::proto "quoted" tonic::Status static"#;'; check "QA harmless: a raw string with quotes and banned words" green
reset; plant ports/command.rs 'const Q: char = '"'"'"'"'"'; const L: &str = "crate::grpc";'; check "QA harmless: a double-quote char literal, then a string" green
reset; plant ports/command.rs 'const Q: char = '"'"'\'"'"''"'"'; const L: &str = "crate::grpc";'; check "QA harmless: an escaped single-quote char literal, then a string" green
reset; plant ports/command.rs '/* outer /* inner crate::grpc */ still a comment crate::process */'; check "QA harmless: a nested block comment" green
reset; plant ports/command.rs 'const MULTI: &str = "first line
crate::grpc::proto and tonic::Status
last line";'; check "QA harmless: a string that spans lines" green
reset; plant adapters/commands/docker.rs 'fn f<'"'"'a>(x: &'"'"'a str) -> &'"'"'a str { x } // crate::grpc'; check "QA harmless: lifetimes are not char literals" green

#@endgroup
#@group rules_3b_3e
# ── S1 (VEZHA-208 S1): the collector layer, the six probes the S0 QA left open, and rules 5 and 6 ──────────────────────────────────
# rule 3b: the collector adapters hold no process-wide state
reset; plant adapters/collectors/cpu.rs 'static CACHE: std::sync::Mutex<u8> = std::sync::Mutex::new(0);'; check "rule 3b: a static in a collector" red "process-wide state"
reset; plant adapters/collectors/memory.rs 'fn s() -> &'"'"'static std::sync::OnceLock<u8> { todo!() }'; check "rule 3b: OnceLock in a collector" red "process-wide state"
reset; plant adapters/collectors/network.rs 'thread_local! { static X: u8 = 0; }'; check "rule 3b: thread_local in a collector" red "process-wide state"
reset; plant adapters/collectors/disk.rs 'use std::sync::LazyLock;'; check "rule 3b: LazyLock in a collector" red "process-wide state"
reset; plant adapters/collectors/web.rs 'lazy_static::lazy_static! { }'; check "rule 3b: lazy_static in a collector" red "process-wide state"
reset; plant adapters/platform/mod.rs 'static HANDLE: std::sync::Mutex<u8> = std::sync::Mutex::new(0);'; check "rule 3b: a static in the platform adapters" red "process-wide state"
reset; plant adapters/platform/linux.rs 'static ROOT: std::sync::OnceLock<u8> = std::sync::OnceLock::new();'; check "rule 3b: a static in the Linux adapter" red "process-wide state"
reset; printf 'static X: u8 = 0;\n' >"$src/adapters/collectors/helper.rs"; check "rule 3b: a NEW file in adapters/collectors is scanned" red "collectors/helper.rs"
reset; mkdir "$src/adapters/collectors/sub"; printf 'static X: u8 = 0;\n' >"$src/adapters/collectors/sub/deep.rs"; check "rule 3b: a file in a subdirectory of adapters/collectors is scanned" red "sub/deep.rs"
reset; printf 'static X: u8 = 0;\n' >"$src/adapters/collectors/tests.rs"; check "rule 3b harmless: a static in tests.rs (test code)" green
reset; printf 'static SERIAL: u8 = 0;\n' >"$src/adapters/collectors/golden_tests.rs"; check "rule 3b harmless: a static in *_tests.rs (test code)" green
reset; plant adapters/collectors/mod.rs 'mod fake_tests;'; check "rule 3c: a test module declared without #[cfg(test)]" red "without #[cfg(test)]"
reset; plant adapters/collectors/mod.rs 'mod tests;'; check "rule 3c: mod tests; without #[cfg(test)]" red "without #[cfg(test)]"
reset; plant adapters/platform/mod.rs '#[allow(dead_code)]
mod more_tests;'; check "rule 3c: an attribute that is not cfg(test) in between" red "without #[cfg(test)]"
reset; plant adapters/collectors/mod.rs '#[cfg(test)]
mod fake_tests;'; check "rule 3c harmless: a test module declared under #[cfg(test)]" green
reset; plant adapters/platform/mod.rs '#[cfg(all(test, target_os = "linux"))]
mod linux_tests;'; check "rule 3c harmless: cfg(all(test, ..))" green
# QA of S1: the four shapes of a test module that the line-by-line check of 3c did not see, so that a file named *_tests.rs got the exemption
# although it was compiled into the agent
reset; printf 'static HIDDEN: u8 = 0;\n' >"$src/adapters/collectors/state_tests.rs"; plant adapters/collectors/mod.rs 'pub mod state_tests;'; check "rule 3c: pub mod NAME_tests; without cfg(test)" red "without #[cfg(test)]"
reset; printf 'static HIDDEN: u8 = 0;\n' >"$src/adapters/collectors/state_tests.rs"; plant adapters/collectors/mod.rs 'pub(crate) mod state_tests;'; check "rule 3c: pub(crate) mod NAME_tests; without cfg(test)" red "without #[cfg(test)]"
reset; printf 'static HIDDEN: u8 = 0;\n' >"$src/adapters/collectors/state_tests.rs"; plant adapters/collectors/mod.rs '#[cfg(not(test))]
mod state_tests;'; check "rule 3c: a test module declared under cfg(not(test))" red "without #[cfg(test)]"
reset; printf 'static HIDDEN: u8 = 0;\n' >"$src/adapters/collectors/state_tests.rs"; plant adapters/collectors/mod.rs 'mod
state_tests;'; check "rule 3c: the module name on the line after mod" red "without #[cfg(test)]"
reset; plant adapters/collectors/mod.rs '#[cfg(test)]
pub mod fake_tests;'; check "rule 3c harmless: pub mod under #[cfg(test)]" green
reset; plant adapters/collectors/mod.rs '#[cfg(test)]
#[allow(dead_code)]
mod fake_tests;'; check "rule 3c harmless: #[cfg(test)] and another attribute" green
reset; plant adapters/collectors/cpu.rs '// static CACHE: u8 = 0;'; check "rule 3b harmless: a static in a comment" green
reset; plant adapters/collectors/cpu.rs 'const NOTE: &str = "static OnceLock thread_local";'; check "rule 3b harmless: the words in a string" green
reset; plant adapters/collectors/cpu.rs 'pub fn f(x: &'"'"'static str) -> &'"'"'static str { x }'; check "rule 3b harmless: a 'static lifetime" green
reset; plant adapters/commands/docker.rs 'static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);'; check "rule 3b scope: a static in the command adapters is not this rule's" green
# rule 3d (S1b): the host collectors read the machine through the PlatformProbe
for c in cpu memory network disk filesystem cpu_detail memory_detail network_detail disk_detail network_state inodes system rate spec descriptors; do
  reset; plant "adapters/collectors/$c.rs" 'use std::fs;'; check "rule 3d: $c.rs names std::fs" red "rule 3d"
done
reset; plant adapters/collectors/cpu_detail.rs 'fn f() { let _ = std::fs::read_to_string("/proc/stat"); }'; check "rule 3d: std::fs in a body" red "rule 3d"
reset; plant adapters/collectors/cpu_detail.rs 'use std::{collections::HashMap, fs};'; check "rule 3d: std::{.., fs}" red "rule 3d"
reset; plant adapters/collectors/memory_detail.rs 'use tokio::fs::read;'; check "rule 3d: tokio::fs" red "rule 3d"
reset; plant adapters/collectors/network_state.rs 'use std::net::TcpStream;'; check "rule 3d: std::net" red "rule 3d"
reset; plant adapters/collectors/network_state.rs 'use tokio::process::Command;'; check "rule 3d: tokio::process" red "rule 3d"
reset; plant adapters/collectors/disk_detail.rs 'use std::process::Command;'; check "rule 3d: std::process" red "rule 3d"
reset; plant adapters/collectors/disk_detail.rs 'use sysinfo::System;'; check "rule 3d: sysinfo" red "rule 3d"
reset; plant adapters/collectors/inodes.rs 'fn f() -> i64 { unsafe { libc::sysconf(0) } }'; check "rule 3d: libc" red "rule 3d"
reset; plant adapters/collectors/inodes.rs 'use nix::sys::statvfs::statvfs;'; check "rule 3d: nix" red "rule 3d"
reset; plant adapters/collectors/system.rs 'use reqwest::Client;'; check "rule 3d: reqwest" red "rule 3d"
reset; plant adapters/collectors/system.rs 'use crate::process::docker;'; check "rule 3d: a subsystem (crate::process)" red "rule 3d"
reset; plant adapters/collectors/rate.rs 'use crate::metrics::ssl::SslScanner;'; check "rule 3d: a subsystem (crate::metrics)" red "rule 3d"
reset; plant adapters/collectors/spec.rs 'use crate::config::AgentConfig;'; check "rule 3d: a subsystem (crate::config)" red "rule 3d"
reset; plant adapters/collectors/cpu.rs 'use crate::clock::unix_now;'; check "rule 3d: crate::clock" red "rule 3d"
reset; plant adapters/collectors/cpu.rs '// use std::fs; sysinfo::System; crate::process'; check "rule 3d harmless: the names in a comment" green
reset; plant adapters/collectors/cpu.rs 'const NOTE: &str = "std::fs sysinfo:: libc:: crate::process";'; check "rule 3d harmless: the names in a string" green
reset; plant adapters/collectors/cpu_detail.rs 'use crate::ports::platform::PlatformProbe;'; check "rule 3d harmless: the ports" green
reset; plant adapters/collectors/process.rs 'use std::fs;'; check "rule 3d scope: the process collector is not in the list" green
reset; plant adapters/collectors/services.rs 'use sysinfo::System;'; check "rule 3d scope: the service collector is not in the list" green
reset; plant adapters/collectors/ssl.rs 'use crate::metrics::ssl::SslScanner;'; check "rule 3d scope: the ssl collector calls its subsystem" green
reset; plant adapters/collectors/cpu_detail.rs 'use std::fs;'; check "rule 3d: names a banned API in a file of the list, nothing else wrong" red "names an operating-system API"
# rule 3e (S1b): where a Collector and a PlatformProbe are implemented
reset; plant adapters/commands/fs.rs 'impl crate::ports::collector::Collector for X {}'; check "rule 3e: a collector in the command adapters" red "rule 3e"
reset; plant adapters/commands/fs.rs 'impl<T> Collector for T {}'; check "rule 3e: a generic impl Collector" red "rule 3e"
reset; plant adapters/sink.rs 'impl Collector for Sink { fn describe(&self) {} }'; check "rule 3e: a collector in sink.rs" red "rule 3e"
reset; plant adapters/platform/mod.rs 'impl Collector for X {}'; check "rule 3e: a collector in the platform adapters" red "rule 3e"
reset; plant adapters/collectors/cpu.rs 'impl PlatformProbe for X {}'; check "rule 3e: a probe in the collectors" red "rule 3e"
reset; plant adapters/commands/mod.rs 'impl crate::ports::platform::PlatformProbe for X {}'; check "rule 3e: a probe in the command adapters" red "rule 3e"
reset; plant ports/command.rs 'impl Collector for X {}'; check "rule 3e: a collector in ports/" red "rule 3e"
reset; plant ports/command.rs 'impl PlatformProbe for X {}'; check "rule 3e: a probe in ports/" red "rule 3e"
reset; plant ports/registry.rs 'impl super::collector::Collector for X {}'; check "rule 3e: a collector in ports/registry.rs" red "rule 3e"
reset; plant ports/doubles.rs 'impl Collector for X {}'; check "rule 3e harmless: the doubles" green
reset; plant ports/doubles.rs 'impl PlatformProbe for X {}'; check "rule 3e harmless: a probe in the doubles" green
reset; plant ports/registry_tests.rs 'impl Collector for X {}'; check "rule 3e harmless: a test file of ports/" green
reset; plant adapters/commands/tests.rs 'impl Collector for X {}'; check "rule 3e harmless: a test file of the adapters" green
reset; plant adapters/collectors/cpu_detail.rs 'impl Collector for X {}'; check "rule 3e harmless: a collector in adapters/collectors" green
reset; plant adapters/platform/mod.rs 'impl PlatformProbe for X {}'; check "rule 3e harmless: a probe in adapters/platform" green
reset; plant adapters/collectors/tests.rs 'impl PlatformProbe for X {}'; check "rule 3e harmless: a probe in a collector test file" green
reset; plant adapters/commands/fs.rs '// impl Collector for X {}'; check "rule 3e harmless: in a comment" green
reset; plant adapters/commands/fs.rs 'const NOTE: &str = "impl Collector for X {}";'; check "rule 3e harmless: in a string" green
reset; plant adapters/commands/fs.rs 'impl CollectorHandle for X {}'; check "rule 3e harmless: another trait whose name ends in Collector" green
reset; plant adapters/commands/fs.rs 'impl MyCollector for X {}'; check "rule 3e harmless: MyCollector is not Collector" green
reset; plant adapters/collectors/cpu.rs 'use crate::grpc::stream;'; check "rule 3: the collector adapters obey rule 3 too" red "rule 3"
reset; plant adapters/platform/linux.rs 'use crate::grpc::proto::Command;'; check "rule 3: the platform adapters obey rule 3 too" red "rule 3"
reset; plant adapters/collectors/process.rs 'use crate::process::docker as d;'; check "rule 3 harmless: a collector names a subsystem (that is its job)" green
reset; plant adapters/collectors/ssl.rs 'use crate::metrics::ssl::SslScanner as S;'; check "rule 3 harmless: a collector names crate::metrics" green

#@endgroup
#@group rules_4_6
# rule 4: the collectors, the other adapters, the alias (probes 3 and 4 of the S0 QA)
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::metrics::ssl::SslScanner::new(); }'; check "rule 4 (S1): stream.rs names crate::metrics::ssl" red "names crate::metrics"
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::metrics::streamweb::discovery(); }'; check "rule 4 (S1): stream.rs names crate::metrics::streamweb" red "names crate::metrics"
reset; plant grpc/stream.rs 'fn extra() { let _ = crate :: metrics :: webstats :: WebStatsCache::default(); }'; check "rule 4 (S1): crate :: metrics with spaces" red "names crate::metrics"
reset; plant grpc/stream.rs 'use crate::metrics;'; check "rule 4 (S1): use crate::metrics" red "names crate::metrics"
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::adapters::commands::docker::DockerHandler::new(); }'; check "rule 4 (S1): stream.rs names another command adapter" red "composition points"
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::adapters::collectors::cpu::CpuCollector::new; }'; check "rule 4 (S1): stream.rs names a collector adapter" red "composition points"
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::adapters::platform::linux::ProcfsCounters::at; }'; check "rule 4 (S1): stream.rs names a platform adapter internals" red "composition points"
reset; plant grpc/stream.rs 'use crate::adapters::{commands, sink};'; check "rule 4 (S1): a brace import of adapters" red "rule 4"
reset; plant grpc/stream.rs 'use crate::adapters::commands;
fn extra() { let _ = commands::docker::DockerHandler::new(); }'; check "rule 4 (S1): the module imported, the adapter named through it" red "composition points"
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::adapters::sink::ChannelSink::new; }'; check "rule 4 (S1) harmless: the sink adapter is a composition point" green
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::adapters::collectors::native_registry; }'; check "rule 4 (S1) harmless: native_registry is a composition point" green
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::adapters::platform::HostProbe::native; }'; check "rule 4 (S1) harmless: HostProbe is a composition point" green
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::adapters::scheduling::MonotonicClock::new; }'; check "rule 4 (S1) harmless: MonotonicClock is a composition point" green
reset; plant grpc/stream.rs 'fn extra() { let _ = crate::adapters::config::FileConfigStore; }'; check "rule 4 (S1) harmless: FileConfigStore is a composition point" green
reset; plant grpc/stream.rs '// crate::adapters::commands::docker::DockerHandler and crate::metrics::ssl'; check "rule 4 (S1) harmless: both in a comment" green
reset; plant grpc/stream.rs 'const NOTE: &str = "crate::adapters::commands::docker::DockerHandler crate::metrics";'; check "rule 4 (S1) harmless: both in a string" green
reset; plant grpc/stream.rs 'use crate::wire::CommandType as T;'; check "rule 4 (S1): CommandType behind an alias (crate::wire)" red "names CommandType"
reset; plant grpc/stream.rs 'use super::proto::CommandType as Kind;'; check "rule 4 (S1): CommandType behind an alias (proto)" red "names CommandType"
reset; plant grpc/stream.rs 'fn extra(c: &Command) -> bool { matches!(c.command_type(), CommandType::TerminalStart) }'; check "rule 4 (S1): CommandType:: still seen" red "names CommandType"
reset; plant grpc/stream.rs 'fn extra() { let _ = "CommandType"; } // CommandType'; check "rule 4 (S1) harmless: the word in a string and a comment" green
reset; plant grpc/stream.rs 'fn command_type_of(c: &Command) -> i32 { c.command_type() as i32 }'; check "rule 4 (S1) harmless: command_type() is a method, not the type" green

# rule 5: sampling.rs (probe 1 of the S0 QA)
for path in grpc::stream::run_stream metrics::ssl::SslScanner process::docker::collect_docker_groups terminal::TerminalManager vnc::VncManager \
  integrity::cmd_watch_list upgrade::perform_upgrade_scoped mcp::McpFsConfig adapters::sink::ChannelSink adapters::collectors::native_registry \
  config::AgentConfig events::watch_events; do
  reset
  plant sampling.rs "fn extra() { let _ = crate::$path; }"
  check "rule 5: sampling.rs names crate::$path" red "rule 5"
done
reset; plant sampling.rs 'use crate::{ports::metric::MetricSink};'; check "rule 5: a brace import of crate" red "rule 5"
reset; plant sampling.rs 'use crate::*;'; check "rule 5: a glob import of crate" red "rule 5"
reset; plant sampling.rs 'use crate as c;'; check "rule 5: use crate as" red "rule 5"
reset; plant sampling.rs 'use super::grpc::stream::run_stream;'; check "rule 5: super:: reaches the crate root" red "rule 5"
reset; plant sampling.rs '#[path = "../grpc/stream.rs"]
mod s;'; check "rule 5: #[path]" red "rule 5"
reset; plant sampling.rs 'use tonic::Status;'; check "rule 5: tonic" red "rule 5"
reset; plant sampling.rs 'use tokio::net::TcpStream;'; check "rule 5: tokio::net" red "rule 5"
reset; plant sampling.rs 'fn f() { let _u = "http://x"; let _g = crate::grpc::reconnect::StreamEnd::Closed; }'; check "rule 5: a // in a string, then crate::grpc" red "rule 5"
reset; plant sampling.rs 'fn f() { let _s = "/*"; }
use crate::process::docker;'; check "rule 5: a \"/*\" string does not swallow the lines after it" red "rule 5"
reset; plant sampling.rs 'crate :: grpc :: proto :: Command;'; check "rule 5: spaces in the path" red "rule 5"
reset; plant sampling.rs '#[cfg(test)]
mod late_tests {
    use crate::process::docker;
}'; check "rule 5: an inline #[cfg(test)] module" red "inline #[cfg(test)]"
reset; plant sampling.rs '#[cfg(test)]'; check "rule 5: a dangling #[cfg(test)]" red "inline #[cfg(test)]"
reset; plant sampling.rs '#[cfg(test)]
mod more_tests;'; check "rule 5 harmless: a test module declared the allowed way" green
reset; plant sampling.rs '// crate::grpc::stream::run_stream and crate::metrics'; check "rule 5 harmless: paths in a comment" green
reset; plant sampling.rs 'const NOTE: &str = "crate::grpc::proto crate::metrics tonic::Status";'; check "rule 5 harmless: paths in a string" green
reset; plant sampling.rs 'use crate::ports::collector::CollectCtx as C; use crate::wire::TelemetrySample as T;'; check "rule 5 harmless: ports and wire with aliases" green
reset; mkdir -p "$src/sampling"; printf 'use crate::process::docker;\nuse crate::adapters::sink::ChannelSink;\n' >"$src/sampling/tests.rs"; check "rule 5 harmless: sampling/tests.rs names adapters and subsystems" green

# rule 6: wire.rs (probe 2 of the S0 QA)
reset; plant wire.rs 'pub use crate::process::docker::*;'; check "rule 6: wire.rs re-exports a subsystem" red "rule 6"
reset; plant wire.rs 'pub fn helper() { let _ = crate::grpc::reconnect::StreamEnd::Closed; }'; check "rule 6: wire.rs holds a function" red "rule 6"
reset; plant wire.rs 'mod extra;'; check "rule 6: wire.rs declares a module" red "rule 6"
reset; plant wire.rs 'include!("../grpc/stream.rs");'; check "rule 6: wire.rs includes a file" red "rule 6"
reset; plant wire.rs '#[path = "../process/docker.rs"]
mod docker;'; check "rule 6: wire.rs takes a module by path" red "rule 6"
reset; printf '//! only a comment\n' >"$src/wire.rs"; check "rule 6: wire.rs without the generated include" red "rule 6"
reset; plant wire.rs '// pub use crate::process::docker::*;'; check "rule 6 harmless: a comment" green
reset; plant wire.rs 'const _NOTE: &str = "";'; check "rule 6: a constant is code too" red "rule 6"
reset; printf '//! the contract\n\ntonic :: include_proto!(\n    "vezha.v1"\n);\n' >"$src/wire.rs"; check "rule 6 harmless: the include spelled over lines" green

# QA of S1: the crate root under another name, a symlinked directory, and a module file that the production text of stream.rs and sampling.rs
# would not have scanned
reset; plant adapters/collectors/cpu.rs 'extern crate self as c;'; check "rule 3: extern crate self as c; in an adapter" red "extern crate"
reset; plant grpc/stream.rs 'extern crate self as k;'; check "rule 4: extern crate self as k; in stream.rs" red "extern crate"
reset; plant sampling.rs 'extern crate self as k;'; check "rule 5: extern crate self as k; in sampling.rs" red "extern crate"
reset; mkdir -p "$tmp/outside"; printf 'use crate::grpc::proto::Command;\n' >"$tmp/outside/mod.rs"; ln -s "$tmp/outside" "$src/adapters/collectors/ext"; plant adapters/collectors/mod.rs 'mod ext;'; check "rule 3: a symlinked directory is scanned" red "names crate::grpc"
reset; mkdir -p "$tmp/outside2"; printf 'use crate::process::docker;\n' >"$tmp/outside2/mod.rs"; ln -s "$tmp/outside2" "$src/ports/ext"; plant ports/mod.rs 'mod ext;'; check "rule 2: a symlinked directory is scanned" red "rule 2"
reset; plant grpc/stream.rs 'mod helper;'; check "rule 4: a production submodule of stream.rs (its file would not be scanned)" red "not under #[cfg(test)]"
reset; plant grpc/stream.rs '#[cfg(not(test))]
mod helper;'; check "rule 4: a submodule of stream.rs under cfg(not(test))" red "not under #[cfg(test)]"
reset; plant grpc/stream.rs 'pub mod
helper;'; check "rule 4: the name of a submodule on the next line" red "not under #[cfg(test)]"
reset; plant sampling.rs 'mod helper;'; check "rule 5: a production submodule of sampling.rs" red "not under #[cfg(test)]"
reset; plant grpc/stream.rs '#[cfg(test)]
mod more_tests;'; check "rule 4 harmless: a test submodule of stream.rs" green

#@endgroup
#@group rules_3f_3g
# VEZHA-208 S2: the declarative collector engine (rules 1, 3b, 3c, 3f, 3g and the composition call of rule 4)
reset; rm "$src/adapters/declarative/mod.rs"; check "rule 1: adapters/declarative/mod.rs deleted" red "adapters/declarative/mod.rs is missing"
reset; plant adapters/declarative/emit.rs 'static CACHE: std::sync::Mutex<u8> = std::sync::Mutex::new(0);'; check "rule 3b: a static in the declarative engine" red "process-wide state"
reset; plant adapters/declarative/sources/statsd.rs 'fn s() -> &'"'"'static std::sync::OnceLock<u8> { todo!() }'; check "rule 3b: OnceLock in a declarative source" red "process-wide state"
reset; plant adapters/declarative/net.rs 'thread_local! { static X: u8 = 0; }'; check "rule 3b: thread_local in the declarative engine" red "process-wide state"
reset; printf 'static X: u8 = 0;\n' >"$src/adapters/declarative/helper.rs"; check "rule 3b: a NEW file in adapters/declarative is scanned" red "declarative/helper.rs"
reset; mkdir "$src/adapters/declarative/sources/more"; printf 'static X: u8 = 0;\n' >"$src/adapters/declarative/sources/more/deep.rs"; check "rule 3b: a file two levels down in adapters/declarative is scanned" red "more/deep.rs"
reset; printf 'static X: u8 = 0;\n' >"$src/adapters/declarative/foo_tests.rs"; check "rule 3b harmless: a static in a *_tests.rs of the engine (test code)" green
reset; printf 'static X: u8 = 0;\n' >"$src/adapters/declarative/testkit.rs.new"; check "rule 3b harmless: a file that is not .rs is not code" green
reset; plant adapters/declarative/mod.rs 'mod fake_tests;'; check "rule 3c: a test module of the engine declared without #[cfg(test)]" red "without #[cfg(test)]"
reset; plant adapters/declarative/mod.rs 'mod testkit;'; check "rule 3c: mod testkit; of the engine without #[cfg(test)]" red "without #[cfg(test)]"
reset; plant adapters/declarative/mod.rs '#[cfg(test)]
mod fake_tests;'; check "rule 3c harmless: a test module of the engine under #[cfg(test)]" green
for path in process::docker metrics::webstats terminal::TerminalManager vnc::VncManager mcp::McpFsConfig config::AgentConfig tls::load_credentials \
  grpc::proto::Command adapters::sink::ChannelSink adapters::commands::docker adapters::collectors::native_registry adapters::scheduling::MonotonicClock \
  integrity::cmd_watch_list upgrade::perform_upgrade_scoped clock::unix_now adapters::platform::HostProbe; do
  reset; plant adapters/declarative/emit.rs "use crate::$path;"; check "rule 3f: the engine names crate::$path" red "rule 3f"
done
reset; plant adapters/declarative/sources/scrape.rs 'use crate::process::docker;'; check "rule 3f: a source names a subsystem" red "rule 3f"
reset; plant adapters/declarative/collector.rs 'use crate :: process :: docker;'; check "rule 3f: spaces in the path" red "rule 3f"
reset; plant adapters/declarative/emit.rs 'use super::super::commands::docker;'; check "rule 3f: super::super out of the engine from a file of declarative/" red "super::super (rule 3f)"
reset; plant adapters/declarative/sources/scrape.rs 'use super::super::super::commands::docker;'; check "rule 3f: super::super::super out of the engine from a source" red "super::super::super (rule 3f)"
reset; plant adapters/declarative/emit.rs 'use crate::ports::collector::Samples; use crate::wire::MetricPoint; use crate::ports::registry::CollectorRegistry;'; check "rule 3f harmless: ports and wire" green
reset; plant adapters/declarative/emit.rs 'use super::naming::MAX_KEY_BYTES; use crate::adapters::declarative::naming::MAX_LABELS;'; check "rule 3f harmless: the engine's own paths" green
reset; plant adapters/declarative/net.rs 'let h = crate::thread_heap::spawn_named("x", || ()); use crate::thread_heap;'; check "rule 3f harmless: crate::thread_heap (E-VIEW-6: the threads of the engine give their heap back)" green
reset; plant adapters/declarative/net.rs 'use crate::thread_heap_extra::spawn;'; check "rule 3f: a module that only starts with thread_heap is not crate::thread_heap" red "rule 3f"
reset; plant adapters/declarative/net.rs 'use crate::thread_heap::spawn; use crate::process::docker;'; check "rule 3f: crate::thread_heap does not let a subsystem through beside it" red "rule 3f"
reset; plant adapters/declarative/sources/statsd.rs 'use crate::thread_heap::{spawn, runtime_builder}; use crate::thread_heap as t;'; check "rule 3f harmless (E-VIEW-6 QA): crate::thread_heap from a source file, with braces below it and an alias" green
reset; plant adapters/declarative/net.rs 'use crate::vnc::thread_heap;'; check "rule 3f (E-VIEW-6 QA): the name thread_heap later in a path is not crate::thread_heap" red "rule 3f"
reset; plant adapters/declarative/net.rs 'use crate::{thread_heap};'; check "rule 3 (E-VIEW-6 QA): a brace import of crate is refused for thread_heap too" red "brace import of crate"
reset; plant adapters/declarative/net.rs 'use crate::thread_heap as t; use crate::vnc::x as y;'; check "rule 3f (E-VIEW-6 QA): an alias of crate::thread_heap does not let a second path through" red "rule 3f"
reset; plant adapters/declarative/sources/scrape.rs 'use super::super::emit::Emitter;'; check "rule 3f harmless: super::super inside the engine from a source" green
reset; plant adapters/declarative/emit.rs '// use crate::process::docker;'; check "rule 3f harmless: a path in a comment" green
reset; plant adapters/declarative/emit.rs 'const N: &str = "crate::process::docker";'; check "rule 3f harmless: a path in a string" green
reset; printf 'use crate::process::docker;\n' >"$src/adapters/declarative/foo_tests.rs"; check "rule 3f harmless: a *_tests.rs file of the engine names a subsystem (test code)" green
reset; plant adapters/declarative/emit.rs 'use crate::{ports::collector::Samples};'; check "rule 3f: a brace import in the engine" red "brace import"
reset; printf 'use crate::grpc::proto::Command;\n' >"$src/adapters/declarative/foo_tests.rs"; check "rule 3: a test file of the engine names crate::grpc" red "names crate::grpc"
reset; printf '#[path = "../../grpc/stream.rs"]\nmod stream;\n' >"$src/adapters/declarative/foo_tests.rs"; check "rule 3: a test file of the engine takes a module by #[path]" red "#[path]"
reset; printf '// crate::grpc in a comment of a test file\nconst N: &str = "crate::grpc";\n' >"$src/adapters/declarative/foo_tests.rs"; check "rule 3 harmless: crate::grpc in a comment and a string of a test file" green
reset; plant adapters/commands/docker.rs 'use crate::adapters::declarative::register;'; check "rule 3g: a command handler names the engine" red "rule 3g"
reset; plant adapters/commands/mod.rs 'fn x() { let _ = declarative::register; }'; check "rule 3g: the command registry names the engine" red "rule 3g"
reset; plant adapters/collectors/cpu.rs 'use crate::adapters::declarative::collector::DeclarativeCollector;'; check "rule 3g: another adapter names the engine" red "rule 3g"
reset; plant adapters/sink.rs 'use crate::adapters::declarative::register;'; check "rule 3g: the sink adapter names the engine" red "rule 3g"
reset; plant ports/command.rs 'use crate::adapters::declarative::register;'; check "rule 3g: a port names the engine" red "rule 3g"
reset; plant sampling.rs 'use crate::adapters::declarative::register;'; check "rule 3g: the sampling loop names the engine" red "rule 3g"
reset; plant adapters/commands/docker.rs '// the declarative engine starts no command'; check "rule 3g harmless: the word in a comment" green
reset; plant adapters/commands/docker.rs 'const N: &str = "declarative";'; check "rule 3g harmless: the word in a string" green
reset; plant adapters/commands/docker.rs 'fn declarative_thing() {}'; check "rule 3g harmless: a longer identifier" green
reset; printf 'use crate::adapters::declarative::register;\n' >"$src/adapters/commands/helper_tests.rs"; check "rule 3g harmless: a test file" green
reset; plant adapters/mod.rs 'pub mod declarative;'; check "rule 3g harmless: the module list names it" green
reset; plant grpc/stream.rs 'fn x() { crate::adapters::declarative::collector::DeclarativeCollector::new; }'; check "rule 4: the stream names more of the engine than register" red "rule 4"
reset; plant grpc/stream.rs 'fn x() { crate::adapters::declarative::loader::load; }'; check "rule 4: the stream names the loader of the engine" red "rule 4"
reset; plant grpc/stream.rs 'fn x() { let _ = crate::adapters::declarative::register; }'; check "rule 4 harmless: the composition point" green
# batch integration 3: the rules of S1b (3d, 3e) and of S2 (3f, 3g) side by side
reset; plant adapters/declarative/collector.rs 'impl Collector for X {}'; check "rule 3e harmless: a collector in adapters/declarative (the engine is a collector adapter)" green
reset; plant adapters/declarative/sources/probe.rs 'impl crate::ports::collector::Collector for X {}'; check "rule 3e harmless: a collector in a source of the engine" green
reset; plant adapters/declarative/collector.rs 'impl PlatformProbe for X {}'; check "rule 3e: a probe in the declarative engine" red "rule 3e"
reset; plant adapters/declarative/emit.rs 'use std::fs;'; check "rule 3d scope: the declarative engine is not in the list of the host collectors (it reads files through its own sources)" green
reset; plant adapters/collectors/cpu.rs 'use crate::adapters::declarative::register;'; check "rule 3g and 3d together: a host collector naming the engine is red for the engine" red "rule 3g"
# VEZHA-208 S3: signed packs, the catalog and the discovery (rule 3h, and 3b, 3f, 3g, 4 on their directories)
reset; plant adapters/declarative/pack/store.rs 'fn x(r: &u8) { r.set_enabled("a", true); }'; check "rule 3h: a file of the pack store names set_enabled" red "rule 3h"
reset; plant adapters/declarative/pack/format.rs 'fn x() { set_enabled(); }'; check "rule 3h: the pack format names set_enabled" red "rule 3h"
reset; plant adapters/declarative/pack/policy.rs 'fn x(r: &u8) { r.set_enabled("a", true); }'; check "rule 3h: the pack policy names set_enabled" red "rule 3h"
reset; plant adapters/declarative/discovery/mod.rs 'fn x(r: &u8) { r.set_enabled("a", true); }'; check "rule 3h: the discovery names set_enabled" red "rule 3h"
reset; plant adapters/declarative/discovery/suggest.rs 'fn x(r: &u8) { r.set_enabled("a", true); }'; check "rule 3h: the suggestions name set_enabled" red "rule 3h"
reset; plant adapters/declarative/catalog/mod.rs 'fn x(r: &u8) { r.set_enabled("a", true); }'; check "rule 3h: the catalog names set_enabled" red "rule 3h"
reset; plant adapters/declarative/collector.rs 'fn x(r: &u8) { r.set_enabled("a", true); }'; check "rule 3h: the declarative collector names set_enabled" red "rule 3h"
reset; plant adapters/declarative/sources/scrape.rs 'fn x(r: &u8) { r.set_enabled("a", true); }'; check "rule 3h: a source names set_enabled" red "rule 3h"
reset; printf 'fn x(r: &u8) { r.set_enabled("a", true); }\n' >"$src/adapters/declarative/helper.rs"; check "rule 3h: a NEW file of the engine names set_enabled" red "declarative/helper.rs"
reset; plant adapters/declarative/loader.rs 'fn y(r: &u8) { r.set_enabled("a", true); }'; check "rule 3h harmless: the loader names set_enabled (its job)" green
reset; plant adapters/declarative/pack/mod.rs '// the pack never calls set_enabled'; check "rule 3h harmless: the word in a comment of the pack" green
reset; plant adapters/declarative/pack/mod.rs 'const N: &str = "set_enabled";'; check "rule 3h harmless: the word in a string of the pack" green
reset; plant adapters/declarative/pack/mod.rs 'fn set_enabled_count() {}'; check "rule 3h harmless: a longer identifier" green
reset; printf 'fn x(r: &u8) { r.set_enabled("a", true); }\n' >"$src/adapters/declarative/pack_more_tests.rs"; check "rule 3h harmless: a *_tests.rs file of the engine" green
reset; plant adapters/declarative/discovery/mod.rs 'use crate::ports::registry::CollectorRegistry;'; check "rule 3h: the discovery names CollectorRegistry" red "rule 3h"
reset; plant adapters/declarative/discovery/suggest.rs 'use crate::ports::registry::Registered;'; check "rule 3h: the suggestions name the registry module" red "rule 3h"
reset; plant adapters/declarative/pack/store.rs 'use crate::ports::registry::CollectorRegistry;'; check "rule 3h: the pack store names the registry" red "rule 3h"
reset; plant adapters/declarative/pack/mod.rs 'fn x(r: &crate::ports::registry::CollectorRegistry) {}'; check "rule 3h: the pack module names the registry by a path" red "rule 3h"
reset; plant adapters/declarative/catalog/descriptors.rs 'use crate::ports::registry::CollectorRegistry;'; check "rule 3h: the catalog descriptors name the registry" red "rule 3h"
reset; plant adapters/declarative/loader.rs 'use crate::ports::registry::Registered;'; check "rule 3h harmless: the loader names the registry" green
reset; plant adapters/declarative/discovery/mod.rs 'use crate::ports::collector::Samples;'; check "rule 3h harmless: the discovery names the collector port" green
reset; plant adapters/declarative/pack/format.rs '// crate::ports::registry in a comment'; check "rule 3h harmless: the registry in a comment of the pack" green
reset; plant adapters/declarative/pack/store.rs 'use crate::process::docker;'; check "rule 3f: the pack store names a subsystem" red "rule 3f"
reset; plant adapters/declarative/pack/format.rs 'use crate::upgrade::signing::DOMAIN;'; check "rule 3f: the pack format names the update signing (it is its own pure file)" red "rule 3f"
reset; plant adapters/declarative/discovery/docker.rs 'use crate::process::docker::list_running_containers;'; check "rule 3f: the discovery names the docker subsystem" red "rule 3f"
reset; plant adapters/declarative/discovery/procfs.rs 'use crate::adapters::platform::HostProbe;'; check "rule 3f: the discovery names a platform adapter" red "rule 3f"
reset; plant adapters/declarative/catalog/mod.rs 'use crate::config::AgentConfig;'; check "rule 3f: the catalog names the agent's config" red "rule 3f"
reset; plant adapters/declarative/pack/store.rs 'use super::super::super::commands::docker;'; check "rule 3f: super::super::super out of the engine from the pack store" red "super::super::super (rule 3f)"
reset; plant adapters/declarative/pack/store.rs 'use super::super::definition::Definition;'; check "rule 3f harmless: super::super inside the engine from the pack store" green
reset; plant adapters/declarative/pack/policy.rs 'use crate::adapters::declarative::definition::Definition;'; check "rule 3f harmless: the engine's own path from the pack policy" green
reset; plant adapters/declarative/pack/format.rs 'static KEYS: &str = "";'; check "rule 3b: a static in the pack format" red "process-wide state"
reset; plant adapters/declarative/discovery/mod.rs 'static LAST: std::sync::Mutex<u8> = std::sync::Mutex::new(0);'; check "rule 3b: a static in the discovery" red "process-wide state"
reset; plant adapters/declarative/catalog/mod.rs 'static CATALOG: std::sync::OnceLock<u8> = std::sync::OnceLock::new();'; check "rule 3b: a OnceLock in the catalog" red "process-wide state"
reset; plant adapters/declarative/pack/store.rs 'thread_local! { static X: u8 = 0; }'; check "rule 3b: thread_local in the pack store" red "process-wide state"
reset; plant adapters/declarative/pack/format.rs 'const K: &str = include_str!("../../../../collectors/pack-keys.txt");'; check "rule 3 harmless: include_str! of the key list is not include!" green
reset; plant adapters/declarative/pack/format.rs 'include!("elsewhere.rs");'; check "rule 3: include! in the pack format" red "#[path], include!"
reset; plant adapters/declarative/discovery/mod.rs '#[path = "../../../grpc/stream.rs"] mod stream;'; check "rule 3: #[path] in the discovery" red "#[path]"
reset; plant adapters/commands/docker.rs 'use crate::adapters::declarative::pack::load_with_keys;'; check "rule 3g: a command handler names the pack loader" red "rule 3g"
reset; plant adapters/commands/mod.rs 'fn x() { let _ = declarative::discovery::LocalSources::host; }'; check "rule 3g: the command registry names the discovery" red "rule 3g"
reset; plant adapters/collectors/containers.rs 'use crate::adapters::declarative::catalog::BUILTIN;'; check "rule 3g: another adapter names the catalog" red "rule 3g"
reset; plant grpc/stream.rs 'fn x() { crate::adapters::declarative::pack::load_with_keys; }'; check "rule 4: the stream names the pack loader" red "rule 4"
reset; plant grpc/stream.rs 'fn x() { crate::adapters::declarative::discovery::LocalSources::host; }'; check "rule 4: the stream names the discovery" red "rule 4"
reset; plant adapters/declarative/discovery/mod.rs 'impl Collector for Extra {}'; check "rule 3e harmless: the discovery is a collector of the engine" green
reset; plant adapters/declarative/discovery/procfs.rs 'impl PlatformProbe for X {}'; check "rule 3e: a probe in the discovery" red "rule 3e"

#@endgroup
#@group rules_3i
# VEZHA-208 S4a: the declarative engine starts no program (rule 3i). Planted in production files of the engine at every depth; the
# harmless ones are what the engine really names (libc::O_NONBLOCK, geteuid), a word that only looks like it, a comment, a string, a test file.
reset; plant adapters/declarative/sources/scrape.rs 'use std::process::Command;'; check "rule 3i: use std::process::Command in a source" red "rule 3i"
reset; plant adapters/declarative/net.rs 'fn x() { let _ = std::process::Command::new("sh"); }'; check "rule 3i: std::process::Command::new inline" red "rule 3i"
reset; plant adapters/declarative/emit.rs 'use std::process;'; check "rule 3i: use std::process" red "rule 3i"
reset; plant adapters/declarative/emit.rs 'use std::{fs, process};'; check "rule 3i: process in a std brace import" red "rule 3i"
reset; plant adapters/declarative/emit.rs 'use std::{io, process::Command};'; check "rule 3i: process::Command in a std brace import" red "rule 3i"
reset; plant adapters/declarative/sources/probe.rs 'use tokio::process::Command;'; check "rule 3i: tokio::process::Command" red "rule 3i"
reset; plant adapters/declarative/sources/probe.rs 'use tokio::{net, process};'; check "rule 3i: process in a tokio brace import" red "rule 3i"
reset; plant adapters/declarative/sources/probe.rs 'use async_std::process::Command;'; check "rule 3i: async_std::process" red "rule 3i"
reset; plant adapters/declarative/collector.rs 'use std :: process :: Command ;'; check "rule 3i: spaces in the path" red "rule 3i"
reset; plant adapters/declarative/collector.rs 'use std::
process::Command;'; check "rule 3i: the path split over two lines" red "rule 3i"
reset; plant adapters/declarative/binding.rs 'use Command as C; fn x() { let _ = Command::new("sh"); }'; check "rule 3i: a bare Command::new" red "rule 3i"
reset; plant adapters/declarative/binding.rs 'use std::os::unix::process::CommandExt;'; check "rule 3i: CommandExt" red "rule 3i"
reset; plant adapters/declarative/binding.rs 'fn x<T: CommandExt>(t: &mut T) {}'; check "rule 3i: CommandExt named after a glob import" red "rule 3i"
reset; plant adapters/declarative/binding.rs 'use process::Command;'; check "rule 3i: process::Command after a use of the module" red "rule 3i"
reset; plant adapters/declarative/binding.rs 'fn x() { let f = Command::new; }'; check "rule 3i: Command::new as a function value" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { unsafe { libc::system(std::ptr::null()); } }'; check "rule 3i: libc::system" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { unsafe { libc::fork(); } }'; check "rule 3i: libc::fork" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { unsafe { libc::vfork(); } }'; check "rule 3i: libc::vfork" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { unsafe { libc::execvp(a, b); } }'; check "rule 3i: libc::execvp" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { unsafe { libc::execve(a, b, c); } }'; check "rule 3i: libc::execve" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { unsafe { libc::posix_spawn(a, b, c, d, e, f); } }'; check "rule 3i: libc::posix_spawn" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { unsafe { libc::popen(a, b); } }'; check "rule 3i: libc::popen" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { let _ = nix::unistd::fork(); }'; check "rule 3i: nix::unistd::fork" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'use nix::unistd::{getpid, execv};'; check "rule 3i: execv in a nix brace import" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'extern "C" { fn system(c: *const u8) -> i32; }'; check "rule 3i: an extern C block that could declare system itself" red "rule 3i"
reset; plant adapters/declarative/pack/format.rs 'use std::process::Command;'; check "rule 3i: the pack format" red "rule 3i"
reset; plant adapters/declarative/pack/policy.rs 'use std::process::Command;'; check "rule 3i: the pack policy" red "rule 3i"
reset; plant adapters/declarative/discovery/docker.rs 'use std::process::Command;'; check "rule 3i: the discovery" red "rule 3i"
reset; plant adapters/declarative/catalog/mod.rs 'use std::process::Command;'; check "rule 3i: the catalog" red "rule 3i"
reset; plant adapters/declarative/loader.rs 'use std::process::Command;'; check "rule 3i: the loader" red "rule 3i"
reset; plant adapters/declarative/mod.rs 'use std::process::Command;'; check "rule 3i: the module file of the engine" red "rule 3i"
reset; printf 'use std::process::Command;\n' >"$src/adapters/declarative/helper.rs"; check "rule 3i: a NEW file in adapters/declarative is scanned" red "declarative/helper.rs"
reset; mkdir "$src/adapters/declarative/sources/more"; printf 'use std::process::Command;\n' >"$src/adapters/declarative/sources/more/deep.rs"; check "rule 3i: a file two levels down is scanned" red "more/deep.rs"
reset; plant adapters/declarative/sources/tcp_text.rs 'fn x() { let _ = std::process::Command::new("redis-cli"); }'; check "rule 3i: the tcp_text source cannot call redis-cli" red "rule 3i"
reset; plant adapters/declarative/sources/http_text.rs 'fn x() { let _ = std::process::Command::new("curl"); }'; check "rule 3i: the http_text source cannot call curl" red "rule 3i"
reset; plant adapters/declarative/emit.rs 'fn x() { let o = libc::O_NONBLOCK; let u = unsafe { libc::geteuid() }; }'; check "rule 3i harmless: libc::O_NONBLOCK and geteuid are what the engine uses" green
reset; plant adapters/declarative/emit.rs 'fn process(x: u8) -> u8 { let process = x; process } fn exec_plan() {} fn spawn_lookup() {}'; check "rule 3i harmless: names that contain process, exec and spawn" green
reset; plant adapters/declarative/emit.rs 'fn x() { let _ = MyCommand::new(); let _ = Commands::new(); let _ = crate::wire::Command::default; }'; check "rule 3i harmless: other types whose names end in Command" green
reset; plant adapters/declarative/emit.rs 'use std::os::unix::fs::OpenOptionsExt; use std::io::{Read, Write};'; check "rule 3i harmless: the file and io extension traits" green
reset; plant adapters/declarative/emit.rs '// use std::process::Command; Command::new("sh") libc::system'; check "rule 3i harmless: a comment" green
reset; plant adapters/declarative/emit.rs 'const N: &str = "std::process::Command::new libc::fork extern";'; check "rule 3i harmless: a string" green
reset; plant adapters/declarative/emit.rs '/* use std::process::Command; */ fn x() {}'; check "rule 3i harmless: a block comment" green
reset; printf 'use std::process::Command;\n' >"$src/adapters/declarative/foo_tests.rs"; check "rule 3i harmless: a *_tests.rs file of the engine starts openssl for a fixture (test code)" green
reset; printf 'use std::process::Command;\n' >"$src/adapters/declarative/testkit.rs.new"; check "rule 3i harmless: a file that is not .rs is not code" green
reset; plant adapters/sink.rs 'use std::process::Command;'; check "rule 3i harmless: outside the engine (the command handlers call programs on purpose)" green
reset; plant adapters/collectors/containers.rs 'fn x() { let _ = std::process::Command::new("docker"); }'; check "rule 3i harmless: a native collector outside the engine" green
# S4a QA: the ways round a list of names (each of these passed the guard of the first S4a text: 10 of the 25 variants tried): a brace import of libc, an alias,
# a raw system call, raw identifiers, a nix glob, an extern block with no ABI string, dlsym, a SYS_ constant; the engine's own four names stay green
reset; plant adapters/declarative/pattern.rs 'use libc::{fork, execv}; fn x() { unsafe { fork(); } }'; check "rule 3i: a brace import of libc" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'use libc::{self, geteuid}; fn x() {}'; check "rule 3i: libc::{self, ..} is a brace import too" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'use libc::*; fn x() { unsafe { fork(); } }'; check "rule 3i: a glob import of libc" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'use libc as l; fn x() { unsafe { l::system(std::ptr::null()); } }'; check "rule 3i: libc under another name" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { unsafe { libc::syscall(libc::SYS_execve, 0, 0, 0); } }'; check "rule 3i: libc::syscall with SYS_execve" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { let _ = libc::SYS_clone; }'; check "rule 3i: a SYS_ constant" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { unsafe { libc::dlsym(libc::RTLD_DEFAULT, std::ptr::null()); } }'; check "rule 3i: libc::dlsym finds system by its name" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'use nix::{unistd::{fork}}; fn x() { let _ = fork(); }'; check "rule 3i: nested braces of nix" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'use nix::unistd::*; fn x() { let _ = fork(); }'; check "rule 3i: a glob import of nix::unistd" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'fn x() { let _ = std::r#process::r#Command::r#new("sh"); }'; check "rule 3i: raw identifiers spell the path without the words" red "rule 3i"
reset; plant adapters/declarative/pattern.rs 'extern { fn system(c: *const u8) -> i32; }'; check "rule 3i: an extern block with no ABI string" red "rule 3i"
reset; plant adapters/declarative/emit.rs 'fn x() { let _ = libc::O_NOFOLLOW | libc::O_NONBLOCK; let e = libc::ELOOP; let u = unsafe { libc::geteuid() }; }'; check "rule 3i harmless: the four names of libc the engine uses" green
reset; plant adapters/declarative/emit.rs 'fn x() { let r = 1; let br = 2; let _ = r + br; let s = "r#process and libc::{fork} and extern"; }'; check "rule 3i harmless: r, br, a string that names the tricks" green
reset; plant adapters/declarative/emit.rs 'fn x() { let external = 1; let my_libc = 2; let _ = (external, my_libc, crate::wire::nix_like()); }'; check "rule 3i harmless: words that only contain extern, libc and nix" green
# batch 6 integration: S3b's unix socket client (discovery/docker.rs) and pack store (pack/store.rs) are in the engine tree and name libc and nix;
# their names are allowed in those two files ONLY (the real tree is the first control: it passes), and nothing else is
reset; plant adapters/declarative/net.rs 'fn x() { let _ = libc::AF_UNIX; }'; check "rule 3i batch 6: a unix socket name of libc in another file of the engine" red "rule 3i"
reset; plant adapters/declarative/sources/probe.rs 'fn x() { let _ = unsafe { libc::connect(0, std::ptr::null(), 0) }; }'; check "rule 3i batch 6: libc::connect in a source" red "rule 3i"
reset; plant adapters/declarative/pack/store.rs 'fn x() { let _ = libc::SOCK_STREAM; }'; check "rule 3i batch 6: a socket name in the pack store (the file of the other allowance)" red "rule 3i"
reset; plant adapters/declarative/discovery/docker.rs 'fn x() { let _ = unsafe { libc::syscall(libc::SYS_execve, 0, 0, 0) }; }'; check "rule 3i batch 6: libc::syscall in the discovery client" red "rule 3i"
reset; plant adapters/declarative/discovery/docker.rs 'fn x() { let _ = unsafe { libc::execvp(a, b) }; }'; check "rule 3i batch 6: libc::execvp in the discovery client" red "rule 3i"
reset; plant adapters/declarative/discovery/docker.rs 'fn x() { let _ = libc::dup2; }'; check "rule 3i batch 6: a name of libc that is on no list, in the discovery client" red "rule 3i"
reset; plant adapters/declarative/discovery/docker.rs 'use nix::unistd::geteuid;'; check "rule 3i batch 6: nix in the discovery client (nix is the pack store's alone)" red "rule 3i"
reset; plant adapters/declarative/pack/store.rs 'fn x() { let _ = nix::unistd::getpid(); }'; check "rule 3i batch 6: another name of nix::unistd in the pack store" red "rule 3i"
reset; plant adapters/declarative/pack/store.rs 'use nix::unistd::{geteuid, getpid};'; check "rule 3i batch 6: a brace import of nix::unistd in the pack store" red "rule 3i"
reset; plant adapters/declarative/pack/store.rs 'use nix::unistd::*;'; check "rule 3i batch 6: a glob import of nix::unistd in the pack store" red "rule 3i"
reset; plant adapters/declarative/pack/store.rs 'fn x() { let _ = nix::unistd::fork(); }'; check "rule 3i batch 6: nix::unistd::fork in the pack store" red "rule 3i"
reset; plant adapters/declarative/pack/policy.rs 'fn x() { let _ = nix::unistd::geteuid(); }'; check "rule 3i batch 6: nix::unistd::geteuid in another file than the pack store" red "rule 3i"
reset; plant adapters/declarative/discovery/docker.rs 'fn x() { let _ = libc::AF_UNIX | libc::SOCK_CLOEXEC; }'; check "rule 3i batch 6 harmless: the socket names again in the discovery client" green
reset; plant adapters/declarative/pack/store.rs 'fn x() { let _ = nix::unistd::geteuid().as_raw(); }'; check "rule 3i batch 6 harmless: nix::unistd::geteuid again in the pack store" green

#@endgroup
