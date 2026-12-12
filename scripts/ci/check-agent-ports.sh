#!/usr/bin/env bash
# The dependency rule of the host agent's ports and adapters (VEZHA-208 S0; rulebook 201, 201.1).
#
#   check-agent-ports.sh [ROOT]
#
# ROOT is the repository root (default: the one this script is in; the self-test runs it on planted copies). The agent is one crate,
# so the layers are directories of agent/src, and this script is their rule, in the TEXT of the source (comments and string literals
# dropped), like the other guards of this directory:
#
#   1. The layer exists: agent/src/ports/{mod,command,metric,collector,registry,scheduler,clock,platform,config}.rs,
#      agent/src/adapters/{mod,sink}.rs and agent/src/adapters/{commands,collectors,platform}/mod.rs, agent/src/wire.rs,
#      agent/src/sampling.rs. Deleting the layer is not a way past the rule.
#   2. ports/ (every .rs file below it, tests included) names, with `crate::`, only `crate::ports` and `crate::wire` (the generated
#      contract messages: plain data); `super::` never leaves it (no `super::super`); no `crate::{...}` or `use crate as`; no
#      `tonic`, `tokio::net`, `std::net`, `hyper`, `reqwest`; no `#[path`, `include!`, `extern crate`; no process-wide state
#      (`static`, `OnceLock`, `LazyLock`, `lazy_static`, `thread_local`): a port is a trait and its data, not a singleton.
#   3. adapters/ never names `crate::grpc` (the transport calls the ports; an adapter that called back into it would be a cycle) or
#      `super::super::` out of the layer by a path that reaches it, nor `#[path`, `include!`.
#      (S1) adapters/collectors and adapters/platform hold no process-wide state (`static`, `OnceLock`, `LazyLock`, `lazy_static`,
#      `thread_local`): a collector owns its caches and library handles in its instance. Files named tests.rs or *_tests.rs are test code
#      and exempt from that, but a `mod NAME_tests;` / `mod tests;` there must be declared under `#[cfg(test)]`.
#      (S1b, 3d) the host collectors (cpu, memory, network, disk, filesystem, cpu_detail, memory_detail, network_detail, disk_detail,
#      network_state, inodes, system and the helpers rate, spec, descriptors) name no operating-system API (`std::fs`, `tokio::fs`,
#      `std::process`, `tokio::process`, `std::net`, `tokio::net`, `sysinfo`, `libc`, `nix`, `reqwest`, `hyper`) and no subsystem of the
#      agent: they read the machine through the PlatformProbe, whose readers are in adapters/platform.
#      (S1b, 3e) `impl Collector for` is written in adapters/collectors (and, S2, adapters/declarative) only and `impl PlatformProbe for` in adapters/platform only (the
#      doubles in ports/doubles.rs and the test files, tests.rs and *_tests.rs, are the exceptions); ports/ has no other implementation.
#      (S2) adapters/declarative (the declarative collector engine) is a collector adapter: it holds no process-wide state either (3b), and (3f)
#      its production files name, of the rest of the agent, only `crate::ports`, `crate::wire`, itself (`crate::adapters::declarative`) and, since
#      VEZHA-26 E-VIEW-6, `crate::thread_heap` (the leaf module that starts every thread and runtime of the agent so that its allocator heap goes
#      back when it ends: std + tokio, no subsystem; a thread the engine started by itself leaked its heap on windows-gnu), and
#      never climb out of it with `super::super` (a file of declarative/) or `super::super::super` (a file of declarative/sources/); (3g) no file
#      outside it names `declarative` but adapters/mod.rs (the module list) and grpc/stream.rs (the one composition call, rule 4), so no command
#      handler, no other adapter and no message of the backend can start a collector or give it a target: a target comes from the operator's
#      local configuration, which only the engine reads.
#      (S4a, 3i) the declarative engine STARTS NO PROGRAM: no production file of adapters/declarative (any depth; the test files, tests.rs,
#      *_tests.rs and testkit.rs, are exempt) names `std::process`, `tokio::process` or `async_std::process` (also inside a brace import),
#      `process::Command`, `Command::new`, `CommandExt`, the C library's `system`, `fork`, `vfork`, `exec*`, `posix_spawn*` and `popen`
#      (`libc::` or `nix::`), or declares an `extern "C"` block (which could declare them itself). A definition has no `exec` kind (the schema
#      refuses it) and no source of the engine writes anything but bytes to a socket; this rule keeps the code from growing one. Of libc only
#      O_NONBLOCK, O_NOFOLLOW, ELOOP and geteuid are named, plus (batch 6 integration, S3b) the unix socket names of the discovery's engine client in
#      discovery/docker.rs alone, and of nix only `unistd::geteuid` in pack/store.rs alone.
#   4. grpc/stream.rs (production text: everything outside `#[cfg(test)] mod NAME;` declarations; an inline `#[cfg(test)]` item is
#      refused, the tests live in stream/*.rs) does not call the command families, the collectors or the subsystems behind them: no
#      `crate::process`, `crate::integrity`, `crate::terminal`, `crate::vnc`, `crate::upgrade`, no `crate::metrics` at all (S1: the
#      registry comes from `crate::adapters::collectors::native_registry`); of `crate::mcp` only `capabilities` (the Hello); of
#      `crate::adapters` only the composition points (`commands::build`, `commands::fs::arm`, `collectors::native_registry`,
#      `platform::HostProbe`, `sink::ChannelSink`, `scheduling::MonotonicClock`, `config::FileConfigStore`), not another adapter module; no
#      `crate::{...}`, `use crate as`, `super::super`; no `CommandType` at all (the types are the registry's; an alias would hide the
#      match); and it does name `CommandExecutor` (the dispatch goes through the port).
#   5. (S1) sampling.rs, production text, names only `crate::ports` and `crate::wire` (no subsystem, no adapter, no transport, no `super::`;
#      its collectors come through the scheduler it is given); an inline `#[cfg(test)]` item is refused.
#   6. (S1) wire.rs holds `tonic::include_proto!(..)` and nothing else (every layer may name it; no subsystem may hide behind it).
#
# (QA of VEZHA-208 S0, F-9: the text is read by a character scanner, so `//` or `/*` in a string literal is not a comment; `crate::*`
# is refused in all three places; `super::` is refused in ports/mod.rs and adapters/mod.rs, where it is the crate root; `tokio::{net..}`,
# `std::{net..}` and a bare `tonic` / `hyper` / `reqwest` are transport names; `cfg_attr(.., path = ..)` is `#[path]`; a symlinked
# .rs file in ports/ or adapters/ is scanned; rule 4 refuses `#[path]` and `include!` in stream.rs.)
#
# What it does not do: a rule about MEANING (a handler that does too much) is review's; `cargo tree` has nothing to say about the
# directories of one crate; `crate::wire` is generated into the same file as the gRPC client, so "no tonic in ports/" is true of the
# text and not of the dependency (a text rule cannot see it; only a split of the generated module would). (The three gaps of the S0 QA
# that S1 closed: sampling.rs and wire.rs unchecked, stream.rs naming an adapter other than the composition points, `CommandType` behind an
# alias.) check-ci-guards.sh (item 13d) runs this script in every Rust job when the agent has the layer, and item 14
# keeps the block and the self-test step in place; scripts/ci/test-agent-ports.sh is the self-test (planted violations).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

if [ "$#" -gt 1 ]; then
  echo "usage: $0 [ROOT]" >&2
  exit 2
fi
root=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
src="$root/agent/src"
status=0
report() {
  echo "check-agent-ports: $1" >&2
  status=1
}

# Source text without comments (`//` to the end of the line, `/* ... */` over lines) and without the contents of ordinary string
# literals, so that a path in a comment or a message is not code.
code_of() {
  # A character scanner, left to right, so that what comes first decides what the text is: a `//` or `/*` inside a string literal is
  # part of the string (a URL, a glob), not the start of a comment that would hide the rest of the line or of the file (QA F-9 of
  # VEZHA-208 S0); block comments nest; raw strings (r"..", r#".."#, br"..") and char literals ('"', '\'') are skipped; a lifetime
  # ('static) is left alone. Strings may span lines. \047 is the single quote (this program is in single quotes).
  awk '
    function hashes(n,   s) { s = ""; while (n-- > 0) s = s "#"; return s }
    function isident(ch) { return ch ~ /^[A-Za-z0-9_]$/ }
    BEGIN { depth = 0; instr = 0; raw = -1; rh = ""; q = "\047" }
    {
      line = $0
      n = length(line)
      out = ""
      i = 1
      while (i <= n) {
        c = substr(line, i, 1)
        c2 = substr(line, i, 2)
        if (depth > 0) {
          if (c2 == "*/") { depth--; i += 2; if (depth == 0) out = out " "; continue }
          if (c2 == "/*") { depth++; i += 2; continue }
          i++
          continue
        }
        if (instr) {
          if (c == "\\") { i += 2; continue }
          if (c == "\"") { instr = 0; out = out "\"\"" }
          i++
          continue
        }
        if (raw >= 0) {
          if (c == "\"" && substr(line, i + 1, raw) == rh) { out = out "\"\""; i += 1 + raw; raw = -1; continue }
          i++
          continue
        }
        if (c2 == "//") break
        if (c2 == "/*") { depth = 1; i += 2; continue }
        if (c == "\"") { instr = 1; i++; continue }
        if (c == "r") {
          p = (i > 1) ? substr(line, i - 1, 1) : ""
          pp = (i > 2) ? substr(line, i - 2, 1) : ""
          if (!isident(p) || (p == "b" && !isident(pp))) {
            j = i + 1
            h = 0
            while (substr(line, j, 1) == "#") { h++; j++ }
            if (substr(line, j, 1) == "\"") { raw = h; rh = hashes(h); i = j + 1; continue }
          }
        }
        if (c == q) {
          if (substr(line, i + 1, 1) == "\\") {
            k = index(substr(line, i + 3), q)
            if (k > 0) { out = out q q; i += 3 + k; continue }
          } else if (substr(line, i + 2, 1) == q) { out = out q q; i += 3; continue }
        }
        out = out c
        i++
      }
      print out
    }
  ' "$1"
}

# The text on one line with the blanks around `::` gone, so that a path split over lines or spelled `crate :: grpc` is the path.
flat() {
  tr '\n' ' ' | sed -E 's/[[:space:]]+/ /g; s/ ?:: ?/::/g'
}

# has REGEX TEXT: does TEXT match the extended regular expression (the shell's own matcher: no process per check; the self-test runs this
# script about 220 times, and a `grep` per check was most of its cost: QA of VEZHA-208 S1)
has() { [[ $2 =~ $1 ]]; }

# The production text of a file: the code, with each `#[cfg(test)]` that is directly followed by `mod NAME;` dropped (the tests live in
# files of their own); any other `#[cfg(test)]` item is marked @@INLINE-CFG-TEST@@ (an inline test module would hide the production code
# after it from the checks below).
prod_of() {
  code_of "$1" | awk '
    /^[[:space:]]*#\[cfg\(test\)\][[:space:]]*$/ { held = $0; next }
    held != "" {
      if ($0 ~ /^[[:space:]]*mod[[:space:]]+[A-Za-z_][A-Za-z_0-9]*[[:space:]]*;[[:space:]]*$/) { held = ""; next }
      print "@@INLINE-CFG-TEST@@"; print held; held = ""
    }
    { print }
    END { if (held != "") print "@@INLINE-CFG-TEST@@" }
  '
}

# 1. the layer is there
for f in ports/mod.rs ports/command.rs ports/metric.rs ports/collector.rs ports/registry.rs ports/scheduler.rs ports/clock.rs ports/platform.rs ports/config.rs \
  adapters/mod.rs adapters/sink.rs adapters/commands/mod.rs adapters/collectors/mod.rs adapters/platform/mod.rs adapters/declarative/mod.rs \
  wire.rs sampling.rs grpc/stream.rs; do
  [ -f "$src/$f" ] || report "agent/src/$f is missing (rule 1: the ports and adapters layer must exist)"
done
[ "$status" -eq 0 ] || exit 1

# 2. ports/
while IFS= read -r f; do
  rel=${f#"$root"/}
  text=$(code_of "$f" | flat)
  # every `crate::name` is ports or wire
  while IFS= read -r p; do
    name=${p#crate::}
    case "$name" in
      ports | wire) ;;
      *) report "$rel names crate::$name (rule 2: ports/ may name only crate::ports and crate::wire)" ;;
    esac
  done < <(grep -oE 'crate::[A-Za-z_][A-Za-z_0-9]*' <<<"$text" | sort -u || true)
  has 'crate::[[:space:]]*\{' "$text" && report "$rel uses crate::{...} (rule 2: a brace import hides the module names)"
  has '(^|[^A-Za-z_])use[[:space:]]+crate[[:space:]]+as[[:space:]]' "$text" && report "$rel uses 'use crate as' (rule 2)"
  has 'super[[:space:]]*::[[:space:]]*super' "$text" && report "$rel uses super::super (rule 2: super:: never leaves ports/)"
  # `crate::*` brings every module name of the agent in scope (the names are then used bare)
  has 'crate[[:space:]]*::[[:space:]]*\*' "$text" && report "$rel uses a glob import of crate (rule 2: it would hide the subsystems it names)"
  # in ports/mod.rs `super` is the crate root (QA F-9: `use super::process::docker;` was not seen)
  if [ "$f" = "$src/ports/mod.rs" ]; then
    has '(^|[^A-Za-z_0-9])super[[:space:]]*::' "$text" && report "$rel uses super:: (rule 2: in ports/mod.rs super is the crate root)"
  fi
  has '(^|[^A-Za-z_0-9])(tonic|hyper|reqwest)([^A-Za-z_0-9]|$)|tokio[[:space:]]*::[[:space:]]*net|std[[:space:]]*::[[:space:]]*net|(tokio|std)[[:space:]]*::[[:space:]]*\{([^}]*[^A-Za-z_0-9])?net[[:space:]]*(::|,|\})' "$text" && report "$rel names a transport or network type (rule 2: tonic, hyper, reqwest, tokio::net, std::net)"
  has '#[[:space:]]*\[[[:space:]]*path|include[[:space:]]*!|extern[[:space:]]+crate|cfg_attr[^]]*[^A-Za-z_]path[[:space:]]*=' "$text" && report "$rel uses #[path], include! or extern crate (rule 2)"
  # (a `'static` lifetime is not state: the quote before the word excludes it)
  has "(^|[^A-Za-z_0-9'])(static|OnceLock|LazyLock|lazy_static|thread_local)([^A-Za-z_0-9]|\$)" "$text" && report "$rel holds process-wide state: static, OnceLock, LazyLock, lazy_static or thread_local (rule 2)"
  # (S1b, rule 3e) a port has implementations only in the doubles and the tests: a collector or a probe written in ports/ would be one
  # outside the adapters' directories
  case "${f##*/}" in
    doubles.rs | tests.rs | *_tests.rs) ;;
    *) has '(^|[^A-Za-z_0-9])impl[^{;]*[[:space:]:](Collector|PlatformProbe)[[:space:]]+for[[:space:]]' "$text" && report "$rel implements Collector or PlatformProbe (rule 3e: the ports have implementations in the doubles and the tests only)" ;;
  esac
done < <(find -L "$src/ports" \( -type f -o -type l \) -name '*.rs' | sort) # -L: a symlinked directory is scanned (QA of S1), a broken link fails closed

# 3. adapters/ (and 3b, 3c below, on the same scan of each file: the text of a file is read once)
while IFS= read -r f; do
  rel=${f#"$root"/}
  base=${f##*/}
  # (S2) a test file of the declarative engine is large (the engine's tests are most of its text): the character scanner runs on it only when a
  # raw word search finds a token that rule 3 is about (a comment or a string that has one gets the scan, and is then judged by the code)
  case "$f" in
    "$src/adapters/declarative/"*)
      case "$base" in
        tests.rs | *_tests.rs | testkit.rs)
          grep -qE 'crate[[:space:]]*::[[:space:]]*(grpc|\*|\{)|use[[:space:]]+crate[[:space:]]+as[[:space:]]|#[[:space:]]*\[[[:space:]]*path|include[[:space:]]*!|extern[[:space:]]+crate|cfg_attr|super(::super)*::grpc' "$f" || continue
          ;;
      esac
      ;;
  esac
  code=$(code_of "$f")
  text=$(flat <<<"$code")
  has 'crate[[:space:]]*::[[:space:]]*grpc' "$text" && report "$rel names crate::grpc (rule 3: an adapter does not import the transport that calls the ports; the messages are crate::wire)"
  has 'crate::[[:space:]]*\{|(^|[^A-Za-z_])use[[:space:]]+crate[[:space:]]+as[[:space:]]' "$text" && report "$rel uses a brace import of crate or 'use crate as' (rule 3: it would hide crate::grpc)"
  # (`extern crate self as c;` names the crate root under another name: `c::grpc::..` was not seen; QA of S1)
  has '#[[:space:]]*\[[[:space:]]*path|include[[:space:]]*!|extern[[:space:]]+crate|cfg_attr[^]]*[^A-Za-z_]path[[:space:]]*=' "$text" && report "$rel uses #[path], include! or extern crate (rule 3)"
  # `super::super::...::grpc`: a chain that climbs out of adapters/ to the transport; `super::grpc` is the same in adapters/mod.rs
  # (QA F-9), where super is the crate root
  has '(^|[^A-Za-z_0-9])super(::super)*::grpc' "$text" && report "$rel reaches grpc by super:: (rule 3)"
  has 'crate[[:space:]]*::[[:space:]]*\*' "$text" && report "$rel uses a glob import of crate (rule 3: it would hide crate::grpc)"
  if [ "$f" = "$src/adapters/mod.rs" ]; then
    has '(^|[^A-Za-z_0-9])super[[:space:]]*::' "$text" && report "$rel uses super:: (rule 3: in adapters/mod.rs super is the crate root)"
  fi
  # 3b. the collector adapters own their state (VEZHA-208 S1): adapters/collectors and adapters/platform hold no process-wide state (the
  # caches and library handles of the old collectors were statics: they are fields of the collector instances now). A file named tests.rs or
  # *_tests.rs is test code and is exempt from this, on the condition (3c) that it is declared under #[cfg(test)].
  case "$f" in
    "$src/adapters/collectors/"* | "$src/adapters/platform/"* | "$src/adapters/declarative/"*)
      # (3c, on the flat text, so that `pub mod`, `pub(crate) mod`, a name on the next line and a stack of attributes are one shape; the
      # attribute must be exactly `#[cfg(test)]`: `#[cfg(not(test))]` is production code. QA of S1: the line-by-line check saw none of those four)
      while IFS= read -r decl; do
        case "$decl" in
          *'#[cfg(test)]'* | *'#[cfg(all(test,'*) ;;
          *) report "$rel declares a test module without #[cfg(test)]: $decl (rule 3: the files named *tests.rs are exempt from the static rule only as test-only code)" ;;
        esac
      done < <(grep -oE '(#\[[^]]*\] ?)*(pub(\([a-z: ]+\))? )?mod [A-Za-z_0-9]*(tests|testkit) ?;' <<<"$text" || true)
      case "$base" in
        tests.rs | *_tests.rs | testkit.rs) ;;
        *) has "(^|[^A-Za-z_0-9'])(static|OnceLock|LazyLock|lazy_static|thread_local)([^A-Za-z_0-9]|\$)" "$text" && report "$rel holds process-wide state: static, OnceLock, LazyLock, lazy_static or thread_local (rule 3: a collector owns its state in its instance)" ;;
      esac
      ;;
  esac
  # 3d. (S1b) the host collectors read the operating system only through the PlatformProbe: the five of S1 and the seven of the host-metric
  # breadth, and the shared helpers beside them, name no OS API (`std::fs`, `tokio::fs`, `std::process`, `tokio::process`, `std::net`,
  # `tokio::net`, `sysinfo`, `libc`, `nix`, `reqwest`, `hyper`) and no subsystem of the agent. A collector that opened /proc itself would
  # work on Linux and be a second, untested reader there and nothing at all on macOS and Windows; the readers are in adapters/platform.
  # (The process, container, service, ssl and web collectors call the subsystems they always called and are not in the list.)
  case "$f" in
    "$src/adapters/collectors/"*)
      case "$base" in
        cpu.rs | memory.rs | network.rs | disk.rs | filesystem.rs | cpu_detail.rs | memory_detail.rs | network_detail.rs | disk_detail.rs | \
          network_state.rs | inodes.rs | system.rs | rate.rs | spec.rs | descriptors.rs)
          has '(^|[^A-Za-z_0-9])(std|tokio)::(fs|process|net)([^A-Za-z_0-9]|$)|(std|tokio)::\{([^}]*[^A-Za-z_0-9])?(fs|process|net)[[:space:]]*(::|,|\})|(^|[^A-Za-z_0-9:])(sysinfo|libc|nix|reqwest|hyper)::' "$text" \
            && report "$rel names an operating-system API (rule 3d: the host collectors read the machine through the PlatformProbe; the readers are in adapters/platform)"
          has 'crate::(process|metrics|terminal|vnc|mcp|integrity|upgrade|events|tls|service|enrol|config|clock|grpc)([^A-Za-z_0-9]|$)' "$text" \
            && report "$rel names a subsystem of the agent (rule 3d: the host collectors know the ports, the wire messages and their siblings only)"
          ;;
      esac
      ;;
  esac
  # 3f. the declarative engine (VEZHA-208 S2) imports of the rest of the agent only the ports and the contract, and does not climb out of its
  # own directory (the test files are exempt, like the static rule: they may build a registry and a scheduler to test the collector)
  case "$f" in
    "$src/adapters/declarative/"*)
      case "$base" in
        tests.rs | *_tests.rs | testkit.rs) ;;
        *)
          while IFS= read -r dp; do
            case "$dp" in
              crate::ports | crate::ports::* | crate::wire | crate::wire::* | crate::adapters::declarative | crate::adapters::declarative::*) ;;
              crate::thread_heap | crate::thread_heap::*) ;; # E-VIEW-6: the one allocator-plumbing leaf (see the header)
              *) report "$rel names $dp (rule 3f: the declarative engine imports of the agent only crate::ports, crate::wire and crate::thread_heap)" ;;
            esac
          done < <(grep -oE 'crate::[A-Za-z_][A-Za-z_0-9]*(::[A-Za-z_][A-Za-z_0-9]*)*' <<<"$text" | sort -u || true)
          if [[ ${f#"$src/adapters/declarative/"} == */* ]]; then
            has '(^|[^A-Za-z_0-9])super::super::super' "$text" && report "$rel climbs out of adapters/declarative by super::super::super (rule 3f)"
          else
            has '(^|[^A-Za-z_0-9])super::super' "$text" && report "$rel climbs out of adapters/declarative by super::super (rule 3f)"
          fi
          ;;
      esac
      ;;
  esac
  # 3e. (S1b) an `impl Collector for` is an adapter of adapters/collectors and an `impl PlatformProbe for` one of adapters/platform; the doubles
  # and the test files (tests.rs, *_tests.rs) are the exceptions. A collector written anywhere else would be outside the registry's
  # directory and the rules above (statics, OS APIs).
  case "$base" in
    tests.rs | *_tests.rs) ;;
    *)
      case "$f" in
        "$src/adapters/collectors/"* | "$src/adapters/declarative/"*) ;;
        *) has '(^|[^A-Za-z_0-9])impl[^{;]*[[:space:]:]Collector[[:space:]]+for[[:space:]]' "$text" && report "$rel implements Collector outside adapters/collectors and adapters/declarative (rule 3e: a collector is an adapter of adapters/collectors, or of the declarative engine, S2)" ;;
      esac
      case "$f" in
        "$src/adapters/platform/"*) ;;
        *) has '(^|[^A-Za-z_0-9])impl[^{;]*[[:space:]:]PlatformProbe[[:space:]]+for[[:space:]]' "$text" && report "$rel implements PlatformProbe outside adapters/platform (rule 3e: the probe of a machine is an adapter of adapters/platform)" ;;
      esac
      ;;
  esac
done < <(find -L "$src/adapters" \( -type f -o -type l \) -name '*.rs' | sort)

# 3g. (VEZHA-208 S2) only adapters/mod.rs (the module list) and grpc/stream.rs (the one composition call, checked in rule 4) name `declarative`
# outside the engine itself: no command handler, no other adapter, no port and no message of the backend can start a declarative collector or
# give it a target. (A word search finds the few candidate files first, so that the text scan stays cheap.)
while IFS= read -r f; do
  case "$f" in "$src/adapters/declarative/"*) continue ;; esac
  case "${f##*/}" in tests.rs | *_tests.rs) continue ;; esac
  if has '(^|[^A-Za-z_0-9])declarative([^A-Za-z_0-9]|$)' "$(code_of "$f" | flat)"; then
    case "$f" in
      "$src/adapters/mod.rs" | "$src/grpc/stream.rs") ;;
      *) report "${f#"$root"/} names declarative (rule 3g: only adapters/mod.rs and grpc/stream.rs may name the declarative engine)" ;;
    esac
  fi
done < <(grep -rlw --include='*.rs' declarative "$src" 2>/dev/null | sort || true)

# 3h. (VEZHA-208 S3) a signed definition pack, the built-in catalog and the local discovery can never enable a collector: in the production text
# of adapters/declarative only loader.rs names `set_enabled` (the one place that switches on what an operator's `[collectors.<id>]` table
# says is enabled), and the files of adapters/declarative/{pack,catalog,discovery}/ name neither `CollectorRegistry` nor the registry's module
# at all. A pack and a discovery answer are data for the loader; a file of those directories that could reach the registry could turn a
# definition or a suggestion into a running collector. (The test files are exempt: they build registries to test the loader.)
while IFS= read -r f; do
  case "${f##*/}" in tests.rs | *_tests.rs | testkit.rs) continue ;; esac
  rel=${f#"$root"/}
  text=$(code_of "$f" | flat)
  case "$f" in
    "$src/adapters/declarative/loader.rs") ;;
    *) has '(^|[^A-Za-z_0-9])set_enabled([^A-Za-z_0-9]|$)' "$text" && report "$rel names set_enabled (rule 3h: only the loader of the declarative engine switches a collector on; a pack, the catalog and the discovery enable nothing)" ;;
  esac
  case "$f" in
    "$src/adapters/declarative/pack/"* | "$src/adapters/declarative/catalog/"* | "$src/adapters/declarative/discovery/"*)
      has '(^|[^A-Za-z_0-9])CollectorRegistry([^A-Za-z_0-9]|$)|crate::ports::registry|ports::registry' "$text" && report "$rel names the collector registry (rule 3h: a pack, the catalog and the discovery cannot reach the registry that enables collectors)" ;;
  esac
done < <(find -L "$src/adapters/declarative" \( -type f -o -type l \) -name '*.rs' | sort)

# 3i. (VEZHA-208 S4a) the declarative engine starts no program. The S3 handover said "refuse any exec source before adding one": the schema
# has no such kind (a definition that names `exec`, `command`, `shell` or `script` as a kind is refused by deny_unknown_fields and the closed
# kind list, tested in s4a_tests.rs and in the pack policy), and this rule is the second line: no production file of adapters/declarative may
# name a process API at all, so no later source can run a command without this check going red first. The text is the comment-and-string-free
# flat text of the file (code_of, flat), so a path in a message or a comment explaining the rule is not a use; the test files are exempt (they
# start `openssl` for a TLS fixture and the like). Only adapters/declarative is covered: the command handlers of adapters/commands are the
# agent's remote operations (docker, services) and call programs on purpose.
while IFS= read -r f; do
  case "${f##*/}" in tests.rs | *_tests.rs | testkit.rs) continue ;; esac
  rel=${f#"$root"/}
  text=$(code_of "$f" | flat)
  has '(^|[^A-Za-z_0-9])(std|tokio|async_std)::process([^A-Za-z_0-9]|$)|(std|tokio|async_std)::\{([^}]*[^A-Za-z_0-9])?process([^A-Za-z_0-9]|$)|(^|[^A-Za-z_0-9])process::Command|(^|[^A-Za-z_0-9:])Command::new|(^|[^A-Za-z_0-9])CommandExt([^A-Za-z_0-9]|$)|(^|[^A-Za-z_0-9])(libc|nix)::(unistd::)?(system|fork|vfork|exec[a-z]*|posix_spawn[a-z]*|popen)([^A-Za-z_0-9]|$)|(^|[^A-Za-z_0-9])nix::unistd::\{([^}]*[^A-Za-z_0-9])?(fork|exec[a-z]*)([^A-Za-z_0-9]|$)|(^|[^A-Za-z_0-9])extern[[:space:]]+""' "$text" \
    && report "$rel names a process API or declares an extern block (rule 3i: the declarative engine starts no program: no std::process, tokio::process, Command::new, exec*, fork, system, popen, posix_spawn, extern \"C\")"
  # (S4a QA, the ways round a list of names) a raw identifier (`std::r#process::r#Command::r#new` names none of the words above), any `extern`
  # item (`extern { fn system(..); }` has no ABI string) and an alias of libc or nix (`use libc as l; l::system(..)`) are refused, and so is every
  # path of libc or nix but the four the engine uses (`use libc::{fork, execv};`, `libc::syscall(libc::SYS_execve, ..)`, `use nix::unistd::*;`,
  # `libc::dlsym` are not on a deny list of names, they are simply not on the allow list: O_NONBLOCK, O_NOFOLLOW, ELOOP, geteuid)
  has '(^|[^A-Za-z_0-9])r#[A-Za-z_]|(^|[^A-Za-z_0-9])extern([^A-Za-z_0-9]|$)|(^|[^A-Za-z_0-9])(libc|nix)[[:space:]]+as[[:space:]]' "$text" \
    && report "$rel uses a raw identifier, an extern item or an alias of libc or nix (rule 3i: the engine's text must say what it calls, so no r#name, no extern, no use libc as ..)"
  if has '(^|[^A-Za-z_0-9])(libc|nix)::' "$text"; then
    while IFS= read -r used; do
      # (batch 6 integration) S3b, merged after S4a's QA, put two more users of libc and nix in the engine tree, and the list above did not
      # know them: the discovery's engine client (discovery/docker.rs: a UNIX SOCKET client, bounded in connect, read and total: the socket
      # constants and calls below, none starts a program) and the pack store's owner check (pack/store.rs: `nix::unistd::geteuid`). They are
      # allowed IN THOSE FILES ONLY, so a second file that names them is still refused, and `nix::unistd::` in the store only for geteuid
      case "${used#*::}:$used" in
        O_NONBLOCK:* | O_NOFOLLOW:* | ELOOP:* | geteuid:*) ;;
        AF_UNIX:libc::* | EAGAIN:libc::* | EINTR:libc::* | FD_CLOEXEC:libc::* | F_GETFL:libc::* | F_SETFD:libc::* | F_SETFL:libc::* | SOCK_CLOEXEC:libc::* | SOCK_NONBLOCK:libc::* | SOCK_STREAM:libc::* | c_char:libc::* | connect:libc::* | fcntl:libc::* | sa_family_t:libc::* | sockaddr:libc::* | sockaddr_un:libc::* | socket:libc::* | socklen_t:libc::*)
          [ "$rel" = agent/src/adapters/declarative/discovery/docker.rs ] \
            || report "$rel names $used (rule 3i: the unix socket names of libc are the discovery's engine client's alone, in discovery/docker.rs; the engine otherwise uses of libc only O_NONBLOCK, O_NOFOLLOW, ELOOP and geteuid)" ;;
        unistd:nix::unistd)
          if [ "$rel" = agent/src/adapters/declarative/pack/store.rs ] \
            && ! grep -oE '(^|[^A-Za-z_0-9])nix::unistd::[{*A-Za-z_][A-Za-z_0-9]*' <<<"$text" | sed -E 's/^[^A-Za-z]+//' | grep -qvx 'nix::unistd::geteuid'; then :; else
            report "$rel names $used (rule 3i: of nix only nix::unistd::geteuid in the pack store, pack/store.rs; a brace import, a glob and every other name are refused)"
          fi ;;
        *) report "$rel names $used (rule 3i: the engine uses of libc only O_NONBLOCK, O_NOFOLLOW, ELOOP and geteuid (and the discovery's unix socket names in discovery/docker.rs), and of nix only unistd::geteuid in pack/store.rs: a brace import, a glob, syscall, SYS_*, dlsym and the rest are refused)" ;;
      esac
    done < <(grep -oE '(^|[^A-Za-z_0-9])(libc|nix)::[{*A-Za-z_][A-Za-z_0-9]*' <<<"$text" | sed -E 's/^[^A-Za-z]+//' | sort -u || true)
  fi
done < <(find -L "$src/adapters/declarative" \( -type f -o -type l \) -name '*.rs' | sort)

# 4. grpc/stream.rs
stream="$src/grpc/stream.rs"
srel=agent/src/grpc/stream.rs
# the production text: drop each `#[cfg(test)]` that is directly followed by `mod NAME;`; any other `#[cfg(test)]` is refused
prod=$(prod_of "$stream")
if [[ $prod == *@@INLINE-CFG-TEST@@* ]]; then
  report "$srel has an inline #[cfg(test)] item (rule 4: its tests live in stream/*.rs; production code after an inline test module would not be checked)"
fi
prod=$(flat <<<"$prod")
# a `mod NAME;` that is left in the production text is not a test module: its file is never scanned (QA of S1: stream/helper.rs named
# crate::metrics and the guard said OK)
has '(^|[^A-Za-z_0-9])mod [A-Za-z_][A-Za-z_0-9]* ?;' "$prod" && report "$srel declares a module that is not under #[cfg(test)] (rule 4: the production code of the stream is this file; a module file of its own would not be scanned)"
for family in process integrity terminal vnc upgrade; do
  has "crate[[:space:]]*::[[:space:]]*$family([^A-Za-z_0-9]|\$)" "$prod" && report "$srel names crate::$family (rule 4: stream.rs does not call the command families; they are behind the CommandExecutor port)"
done
has 'crate[[:space:]]*::[[:space:]]*metrics[[:space:]]*::[[:space:]]*webstats' "$prod" && report "$srel names crate::metrics::webstats (rule 4: the forensic commands are a handler)"
# of crate::mcp only `capabilities` (the Hello)
while IFS= read -r m; do
  case "$m" in
    "crate::mcp::capabilities") ;;
    *) report "$srel names $m (rule 4: of crate::mcp the stream may name only capabilities)" ;;
  esac
done < <(grep -oE 'crate[[:space:]]*::[[:space:]]*mcp([[:space:]]*::[[:space:]]*[A-Za-z_][A-Za-z_0-9]*)?' <<<"$prod" | tr -d ' \t' | sort -u || true)
has 'crate::[[:space:]]*\{|(^|[^A-Za-z_])use[[:space:]]+crate[[:space:]]+as[[:space:]]|super[[:space:]]*::[[:space:]]*super' "$prod" && report "$srel uses a brace import of crate, 'use crate as' or super::super (rule 4: it would hide a subsystem)"
has 'crate[[:space:]]*::[[:space:]]*\*' "$prod" && report "$srel uses a glob import of crate (rule 4: it would hide a subsystem)"
has '#[[:space:]]*\[[[:space:]]*path|include[[:space:]]*!|extern[[:space:]]+crate|cfg_attr[^]]*[^A-Za-z_]path[[:space:]]*=' "$prod" && report "$srel uses #[path], include! or extern crate (rule 4: it would pull a subsystem in without naming it)"
# (S1: any `CommandType`, not only `CommandType::`: `use ..::CommandType as T;` hid the match from the old check)
has '(^|[^A-Za-z_0-9])CommandType([^A-Za-z_0-9]|$)' "$prod" && report "$srel names CommandType (rule 4: the command types are the registry's)"
has '(^|[^A-Za-z_0-9])CommandExecutor([^A-Za-z_0-9]|$)' "$prod" || report "$srel does not name CommandExecutor (rule 4: the dispatch goes through the port)"
# the collectors (VEZHA-208 S1): the stream does not call them; it builds the registry through the adapters' composition point and gives it
# to the sampling loop. No crate::metrics at all (the web forensics are a handler, the web collectors an adapter), and of crate::adapters
# only the composition points, not another adapter module (QA of S0: `crate::adapters::commands::docker::DockerHandler` was not seen).
has 'crate[[:space:]]*::[[:space:]]*metrics([^A-Za-z_0-9]|$)' "$prod" && report "$srel names crate::metrics (rule 4: the collectors are behind the Collector port; the registry comes from crate::adapters::collectors::native_registry)"
while IFS= read -r a; do
  case "$a" in
    crate::adapters::commands::build | crate::adapters::commands::fs::arm | crate::adapters::collectors::native_registry | \
      crate::adapters::platform::HostProbe | crate::adapters::platform::HostProbe::* | \
      crate::adapters::sink::ChannelSink | crate::adapters::sink::ChannelSink::* | \
      crate::adapters::scheduling::MonotonicClock | crate::adapters::scheduling::MonotonicClock::* | \
      crate::adapters::config::FileConfigStore | crate::adapters::config::FileConfigStore::* | \
      crate::adapters::declarative::register) ;;
    *) report "$srel names $a (rule 4: of crate::adapters the stream may name only the composition points: commands::build, commands::fs::arm, collectors::native_registry, declarative::register, platform::HostProbe, sink::ChannelSink, scheduling::MonotonicClock, config::FileConfigStore)" ;;
  esac
done < <(grep -oE 'crate[[:space:]]*::[[:space:]]*adapters([[:space:]]*::[[:space:]]*[A-Za-z_][A-Za-z_0-9]*)*' <<<"$prod" | tr -d ' \t' | sort -u || true)

# 5. sampling.rs (VEZHA-208 S1; it was only checked for existence): the loop knows the ports and the contract messages, no subsystem, no
# adapter, no transport: its collectors come through the scheduler it is given.
sampling="$src/sampling.rs"
sprel=agent/src/sampling.rs
sprod=$(prod_of "$sampling")
if [[ $sprod == *@@INLINE-CFG-TEST@@* ]]; then
  report "$sprel has an inline #[cfg(test)] item (rule 5: its tests live in sampling/*.rs; production code after an inline test module would not be checked)"
fi
sprod=$(flat <<<"$sprod")
has '(^|[^A-Za-z_0-9])mod [A-Za-z_][A-Za-z_0-9]* ?;' "$sprod" && report "$sprel declares a module that is not under #[cfg(test)] (rule 5: the loop is this file; a module file of its own would not be scanned)"
while IFS= read -r p; do
  name=${p#crate::}
  case "$name" in
    ports | wire) ;;
    *) report "$sprel names crate::$name (rule 5: the sampling loop may name only crate::ports and crate::wire; the collectors reach it through the scheduler)" ;;
  esac
done < <(grep -oE 'crate::[A-Za-z_][A-Za-z_0-9]*' <<<"$sprod" | sort -u || true)
has 'crate::[[:space:]]*\{|(^|[^A-Za-z_])use[[:space:]]+crate[[:space:]]+as[[:space:]]|crate[[:space:]]*::[[:space:]]*\*' "$sprod" && report "$sprel uses a brace import, a glob or 'use crate as' of crate (rule 5: it would hide a subsystem)"
has '(^|[^A-Za-z_0-9])super[[:space:]]*::' "$sprod" && report "$sprel uses super:: (rule 5: in sampling.rs super is the crate root)"
has '#[[:space:]]*\[[[:space:]]*path|include[[:space:]]*!|extern[[:space:]]+crate|cfg_attr[^]]*[^A-Za-z_]path[[:space:]]*=' "$sprod" && report "$sprel uses #[path], include! or extern crate (rule 5)"
has '(^|[^A-Za-z_0-9])(tonic|hyper|reqwest)([^A-Za-z_0-9]|$)|tokio[[:space:]]*::[[:space:]]*net|std[[:space:]]*::[[:space:]]*net' "$sprod" && report "$sprel names a transport or network type (rule 5)"

# 6. wire.rs (VEZHA-208 S1; it was only checked for existence): it is the generated contract and nothing else. Any other code would let a
# subsystem hide behind the module that every layer is allowed to name.
wire="$src/wire.rs"
wrel=agent/src/wire.rs
wtext=$(code_of "$wire" | flat | tr -d ' ')
[ "$wtext" = 'tonic::include_proto!("");' ] || report "$wrel holds code other than tonic::include_proto!(...) (rule 6: wire.rs is the generated contract and nothing else; the code it holds is: ${wtext:-nothing})"

if [ "$status" -ne 0 ]; then
  echo "check-agent-ports: FAILED" >&2
  exit 1
fi
echo "check-agent-ports: OK ($(find "$src/ports" -type f -name '*.rs' | wc -l | tr -d ' ') port files, $(find "$src/adapters" -type f -name '*.rs' | wc -l | tr -d ' ') adapter files, stream.rs production text checked)"
