#!/usr/bin/env bash
# The dependency rule of the host agent's ports and adapters (VEZHA-208 S0; rulebook 201, 201.1).
#
#   check-agent-ports.sh [ROOT]
#
# ROOT is the repository root (default: the one this script is in; the self-test runs it on planted copies). The agent is one crate,
# so the layers are directories of agent/src, and this script is their rule, in the TEXT of the source (comments and string literals
# dropped), like the other guards of this directory:
#
#   1. The layer exists: agent/src/ports/{mod,command,metric}.rs, agent/src/adapters/{mod,sink}.rs and agent/src/adapters/commands/mod.rs,
#      agent/src/wire.rs, agent/src/sampling.rs. Deleting the layer is not a way past the rule.
#   2. ports/ (every .rs file below it, tests included) names, with `crate::`, only `crate::ports` and `crate::wire` (the generated
#      contract messages: plain data); `super::` never leaves it (no `super::super`); no `crate::{...}` or `use crate as`; no
#      `tonic`, `tokio::net`, `std::net`, `hyper`, `reqwest`; no `#[path`, `include!`, `extern crate`; no process-wide state
#      (`static`, `OnceLock`, `LazyLock`, `lazy_static`, `thread_local`): a port is a trait and its data, not a singleton.
#   3. adapters/ never names `crate::grpc` (the transport calls the ports; an adapter that called back into it would be a cycle) or
#      `super::super::` out of the layer by a path that reaches it, nor `#[path`, `include!`.
#   4. grpc/stream.rs (production text: everything outside `#[cfg(test)] mod NAME;` declarations; an inline `#[cfg(test)]` item is
#      refused, the tests live in stream/*.rs) does not call the command families or the subsystems behind them: no `crate::process`,
#      `crate::integrity`, `crate::terminal`, `crate::vnc`, `crate::upgrade`, `crate::metrics::webstats`; of `crate::mcp` only
#      `capabilities` (the Hello); no `crate::{...}`, `use crate as`, `super::super`; no `CommandType::` (the types are the registry's);
#      and it does name `CommandExecutor` (the dispatch goes through the port).
#
# (QA of VEZHA-208 S0, F-9: the text is read by a character scanner, so `//` or `/*` in a string literal is not a comment; `crate::*`
# is refused in all three places; `super::` is refused in ports/mod.rs and adapters/mod.rs, where it is the crate root; `tokio::{net..}`,
# `std::{net..}` and a bare `tonic` / `hyper` / `reqwest` are transport names; `cfg_attr(.., path = ..)` is `#[path]`; a symlinked
# .rs file in ports/ or adapters/ is scanned; rule 4 refuses `#[path]` and `include!` in stream.rs.)
#
# What it does not do: a rule about MEANING (a handler that does too much) is review's; `cargo tree` has nothing to say about the
# directories of one crate; it does not look at sampling.rs and wire.rs (only the existence of both), does not stop stream.rs from naming
# an adapter module other than the registry (`crate::adapters::commands::docker::..`), and does not see `use ..::CommandType as X`. check-ci-guards.sh (item 13d) runs this script in every Rust job when the agent has the layer, and item 14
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

# 1. the layer is there
for f in ports/mod.rs ports/command.rs ports/metric.rs adapters/mod.rs adapters/sink.rs adapters/commands/mod.rs wire.rs sampling.rs grpc/stream.rs; do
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
  grep -qE 'crate::[[:space:]]*\{' <<<"$text" && report "$rel uses crate::{...} (rule 2: a brace import hides the module names)"
  grep -qE '(^|[^A-Za-z_])use[[:space:]]+crate[[:space:]]+as[[:space:]]' <<<"$text" && report "$rel uses 'use crate as' (rule 2)"
  grep -qE 'super[[:space:]]*::[[:space:]]*super' <<<"$text" && report "$rel uses super::super (rule 2: super:: never leaves ports/)"
  # `crate::*` brings every module name of the agent in scope (the names are then used bare)
  grep -qE 'crate[[:space:]]*::[[:space:]]*\*' <<<"$text" && report "$rel uses a glob import of crate (rule 2: it would hide the subsystems it names)"
  # in ports/mod.rs `super` is the crate root (QA F-9: `use super::process::docker;` was not seen)
  if [ "$f" = "$src/ports/mod.rs" ]; then
    grep -qE '(^|[^A-Za-z_0-9])super[[:space:]]*::' <<<"$text" && report "$rel uses super:: (rule 2: in ports/mod.rs super is the crate root)"
  fi
  grep -qE '(^|[^A-Za-z_0-9])(tonic|hyper|reqwest)([^A-Za-z_0-9]|$)|tokio[[:space:]]*::[[:space:]]*net|std[[:space:]]*::[[:space:]]*net|(tokio|std)[[:space:]]*::[[:space:]]*\{([^}]*[^A-Za-z_0-9])?net[[:space:]]*(::|,|\})' <<<"$text" && report "$rel names a transport or network type (rule 2: tonic, hyper, reqwest, tokio::net, std::net)"
  grep -qE '#[[:space:]]*\[[[:space:]]*path|include[[:space:]]*!|extern[[:space:]]+crate|cfg_attr[^]]*[^A-Za-z_]path[[:space:]]*=' <<<"$text" && report "$rel uses #[path], include! or extern crate (rule 2)"
  # (a `'static` lifetime is not state: the quote before the word excludes it)
  grep -qE "(^|[^A-Za-z_0-9'])(static|OnceLock|LazyLock|lazy_static|thread_local)([^A-Za-z_0-9]|\$)" <<<"$text" && report "$rel holds process-wide state: static, OnceLock, LazyLock, lazy_static or thread_local (rule 2)"
done < <(find "$src/ports" \( -type f -o -type l \) -name '*.rs' | sort)

# 3. adapters/
while IFS= read -r f; do
  rel=${f#"$root"/}
  text=$(code_of "$f" | flat)
  grep -qE 'crate[[:space:]]*::[[:space:]]*grpc' <<<"$text" && report "$rel names crate::grpc (rule 3: an adapter does not import the transport that calls the ports; the messages are crate::wire)"
  grep -qE 'crate::[[:space:]]*\{|(^|[^A-Za-z_])use[[:space:]]+crate[[:space:]]+as[[:space:]]' <<<"$text" && report "$rel uses a brace import of crate or 'use crate as' (rule 3: it would hide crate::grpc)"
  grep -qE '#[[:space:]]*\[[[:space:]]*path|include[[:space:]]*!|cfg_attr[^]]*[^A-Za-z_]path[[:space:]]*=' <<<"$text" && report "$rel uses #[path] or include! (rule 3)"
  # `super::super::...::grpc`: a chain that climbs out of adapters/ to the transport; `super::grpc` is the same in adapters/mod.rs
  # (QA F-9), where super is the crate root
  grep -qE '(^|[^A-Za-z_0-9])super(::super)*::grpc' <<<"$text" && report "$rel reaches grpc by super:: (rule 3)"
  grep -qE 'crate[[:space:]]*::[[:space:]]*\*' <<<"$text" && report "$rel uses a glob import of crate (rule 3: it would hide crate::grpc)"
  if [ "$f" = "$src/adapters/mod.rs" ]; then
    grep -qE '(^|[^A-Za-z_0-9])super[[:space:]]*::' <<<"$text" && report "$rel uses super:: (rule 3: in adapters/mod.rs super is the crate root)"
  fi
done < <(find "$src/adapters" \( -type f -o -type l \) -name '*.rs' | sort)

# 4. grpc/stream.rs
stream="$src/grpc/stream.rs"
srel=agent/src/grpc/stream.rs
# the production text: drop each `#[cfg(test)]` that is directly followed by `mod NAME;`; any other `#[cfg(test)]` is refused
prod=$(code_of "$stream" | awk '
  /^[[:space:]]*#\[cfg\(test\)\][[:space:]]*$/ { held = $0; next }
  held != "" {
    if ($0 ~ /^[[:space:]]*mod[[:space:]]+[A-Za-z_][A-Za-z_0-9]*[[:space:]]*;[[:space:]]*$/) { held = ""; next }
    print "@@INLINE-CFG-TEST@@"; print held; held = ""
  }
  { print }
  END { if (held != "") print "@@INLINE-CFG-TEST@@" }
')
if grep -q '@@INLINE-CFG-TEST@@' <<<"$prod"; then
  report "$srel has an inline #[cfg(test)] item (rule 4: its tests live in stream/*.rs; production code after an inline test module would not be checked)"
fi
prod=$(flat <<<"$prod")
for family in process integrity terminal vnc upgrade; do
  grep -qE "crate[[:space:]]*::[[:space:]]*$family([^A-Za-z_0-9]|\$)" <<<"$prod" && report "$srel names crate::$family (rule 4: stream.rs does not call the command families; they are behind the CommandExecutor port)"
done
grep -qE 'crate[[:space:]]*::[[:space:]]*metrics[[:space:]]*::[[:space:]]*webstats' <<<"$prod" && report "$srel names crate::metrics::webstats (rule 4: the forensic commands are a handler)"
# of crate::mcp only `capabilities` (the Hello)
while IFS= read -r m; do
  case "$m" in
    "crate::mcp::capabilities") ;;
    *) report "$srel names $m (rule 4: of crate::mcp the stream may name only capabilities)" ;;
  esac
done < <(grep -oE 'crate[[:space:]]*::[[:space:]]*mcp([[:space:]]*::[[:space:]]*[A-Za-z_][A-Za-z_0-9]*)?' <<<"$prod" | tr -d ' \t' | sort -u || true)
grep -qE 'crate::[[:space:]]*\{|(^|[^A-Za-z_])use[[:space:]]+crate[[:space:]]+as[[:space:]]|super[[:space:]]*::[[:space:]]*super' <<<"$prod" && report "$srel uses a brace import of crate, 'use crate as' or super::super (rule 4: it would hide a subsystem)"
grep -qE 'crate[[:space:]]*::[[:space:]]*\*' <<<"$prod" && report "$srel uses a glob import of crate (rule 4: it would hide a subsystem)"
grep -qE '#[[:space:]]*\[[[:space:]]*path|include[[:space:]]*!|cfg_attr[^]]*[^A-Za-z_]path[[:space:]]*=' <<<"$prod" && report "$srel uses #[path] or include! (rule 4: it would pull a subsystem file in without naming it)"
grep -qE '(^|[^A-Za-z_0-9])CommandType[[:space:]]*::' <<<"$prod" && report "$srel names CommandType:: (rule 4: the command types are the registry's)"
grep -qE '(^|[^A-Za-z_0-9])CommandExecutor([^A-Za-z_0-9]|$)' <<<"$prod" || report "$srel does not name CommandExecutor (rule 4: the dispatch goes through the port)"

if [ "$status" -ne 0 ]; then
  echo "check-agent-ports: FAILED" >&2
  exit 1
fi
echo "check-agent-ports: OK ($(find "$src/ports" -type f -name '*.rs' | wc -l | tr -d ' ') port files, $(find "$src/adapters" -type f -name '*.rs' | wc -l | tr -d ' ') adapter files, stream.rs production text checked)"
