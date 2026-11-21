#!/usr/bin/env bash
# Guard: no file hard-codes a Rust version that differs from ci/RUST_VERSION (VEZHA-190).
#
#   check-toolchain-pin.sh
#
# ci/RUST_VERSION is the single source of the toolchain. The workflows read it
# (scripts/ci/rust-version.sh); the Dockerfiles and the README stack table cannot run a script,
# so they keep a literal (`rust:1.100-alpine`, `ARG RUST_VERSION=1.100`, `Rust 1.100`) and this
# guard fails when one of them is not the same version:
#
#   1. every Rust version literal in .github/workflows/*.y*ml, .github/actions/*/action.y*ml, every
#      Dockerfile in the tree (Dockerfile, Dockerfile.*, *.Dockerfile) and README.md (`rust:1.x`,
#      `RUST_VERSION=1.x` / `RUST_VERSION: 1.x`, `RUSTUP_TOOLCHAIN=1.x`, `rustup toolchain install
#      1.x`, `rust-toolchain@1.x`, `toolchain: 1.x` also quoted or in `[ ]`, and `Rust 1.x` in a
#      README.md table row) must equal ci/RUST_VERSION: MAJOR.MINOR.PATCH literals the full version,
#      MAJOR.MINOR literals (the Docker tags, the patch floats) its MAJOR.MINOR;
#   2. every `uses: dtolnay/rust-toolchain@<ref>` step of a workflow must get the version from
#      the `rust-version` step (`toolchain: ${{ steps.rust-version.outputs.version }}`, and a step
#      with `id: rust-version` must exist for each such step), and its ref must not select a
#      toolchain itself (`@1.100.0`, `@stable`, ...: the ref of that action is a branch that
#      names the toolchain, a second source of the version);
#   3. no tracked `*.sh` is CRLF in the index (`git ls-files --eol`; a working-tree scan outside a
#      git checkout): .gitattributes converts on `git add`, this catches a script that arrives
#      by another route (a rule change, a file added with the attribute bypassed);
#   4. no Dockerfile is CRLF (the same two modes) and, in a git checkout, .gitattributes gives
#      every tracked Dockerfile `text` and `eol=lf` (VEZHA-246): without it a Windows checkout with
#      core.autocrlf=true could restage one as CRLF. The version literals of 1. are read with
#      `grep -o` and are the same in CRLF and LF files, so this is what notices a CRLF Dockerfile.
#
# Fails closed: no file to scan, or no version literal found at all, is an error. Exit 0 and a
# summary line otherwise. Needs bash, grep and awk only (the Linux runner, a Linux container).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

full=$(bash scripts/ci/rust-version.sh)
minor=${full%.*}

status=0
report() {
  echo "check-toolchain-pin: $*" >&2
  status=1
}

files=()
# workflows, composite actions and the README by name; every Dockerfile in the tree (Dockerfile,
# Dockerfile.*, *.Dockerfile, in any directory, not under .git, node_modules, target or dist)
for f in .github/workflows/*.yml .github/workflows/*.yaml .github/actions/*/action.yml .github/actions/*/action.yaml README.md; do
  if [ -f "$f" ]; then
    files+=("$f")
  fi
done
while IFS= read -r f; do
  files+=("${f#./}")
done < <(find . \( -name .git -o -name node_modules -o -name target -o -name dist \) -prune -o \
  -type f \( -name Dockerfile -o -name 'Dockerfile.*' -o -name '*.Dockerfile' \) -print | LC_ALL=C sort)
if [ "${#files[@]}" -eq 0 ]; then
  report "no workflow, Dockerfile or README.md found under $root (nothing was checked)"
  exit 1
fi

# 1. version literals (a quote, a space or a `[` between the key and the number is tolerated:
# `toolchain: "1.99.0"` is the natural spelling in YAML, where a bare 1.100 would be the float 1.1)
quote="[\"']"
pattern="(rust:|rust-toolchain@|RUST_VERSION[=:] *${quote}?|RUSTUP_TOOLCHAIN[=:] *${quote}?|toolchain: *[][\"' ]*|rustup (toolchain install|default) +)1\\.[0-9]+(\\.[0-9]+)?"
# `Rust 1.x` is read only in a README.md table row (the stack table: `| Backend | Rust 1.100 | ...`):
# prose such as "Rust 1.75 added async fn in traits" or a Dockerfile comment is not a pin and must
# not block an unrelated documentation edit.
table='^\|.*Rust 1\.[0-9]+(\.[0-9]+)?'
checked=0
while IFS= read -r hit; do
  [ -n "$hit" ] || continue
  loc=$(printf '%s' "$hit" | cut -d: -f1,2)
  ver=$(printf '%s' "$hit" | grep -oE '1\.[0-9]+(\.[0-9]+)?$')
  if [[ $ver =~ ^1\.[0-9]+\.[0-9]+$ ]]; then
    want=$full
  else
    want=$minor
  fi
  checked=$((checked + 1))
  if [ "$ver" != "$want" ]; then
    report "$loc: Rust $ver, but ci/RUST_VERSION is $full (expected $want here)"
  fi
done < <(
  grep -noE "$pattern" "${files[@]}" /dev/null || true
  if [ -f README.md ]; then grep -noE "$table" README.md /dev/null || true; fi
)
if [ "$checked" -eq 0 ]; then
  report "no Rust version literal found in ${#files[@]} files (nothing was checked; was the format changed?)"
fi

# 2. the dtolnay/rust-toolchain steps of the workflows
steps=0
for f in .github/workflows/*.yml .github/workflows/*.yaml .github/actions/*/action.yml .github/actions/*/action.yaml; do
  [ -f "$f" ] || continue
  out=$(awk -v F="$f" -v SQ="'" '
    BEGIN {
      q = "[\"" SQ "]?"
      re_uses = "uses:[[:space:]]*" q "dtolnay/rust-toolchain@"
      re_input = "toolchain:[[:space:]]*" q "[$][{][{][[:space:]]*steps[.]rust-version[.]outputs[.]version[[:space:]]*[}][}]"
      re_refend = "[[:space:]#\"" SQ "].*$"
    }
    function flush() {
      if (need) { printf "%s:%d: dtolnay/rust-toolchain step without toolchain: ${{ steps.rust-version.outputs.version }}\n", F, ln; bad = 1 }
      need = 0
    }
    /^[[:space:]]*-[[:space:]]/ { flush() }
    $0 ~ re_uses {
      ref = $0
      sub(/.*rust-toolchain@/, "", ref)
      sub(re_refend, "", ref)
      n++
      if (ref ~ /^(stable|beta|nightly|1\.[0-9]+(\.[0-9]+)?)$/) {
        printf "%s:%d: dtolnay/rust-toolchain@%s selects the toolchain by its ref (use a revision and the toolchain input)\n", F, NR, ref
        bad = 1
      }
      need = 1; ln = NR
    }
    $0 ~ re_input { need = 0 }
    /^[[:space:]-]*id:[[:space:]]*rust-version[[:space:]]*$/ { ids++ }
    END {
      flush()
      if (ids < n) { printf "%s: %d dtolnay/rust-toolchain steps but %d steps with `id: rust-version` (the toolchain input needs that step before it)\n", F, n, ids; bad = 1 }
      print "STEPS " n + 0
      exit bad
    }
  ' "$f") && rc=0 || rc=$?
  steps=$((steps + $(printf '%s\n' "$out" | sed -n 's/^STEPS //p')))
  if [ "$rc" -ne 0 ]; then
    printf '%s\n' "$out" | grep -v '^STEPS ' | while IFS= read -r line; do echo "check-toolchain-pin: $line" >&2; done
    status=1
  fi
done

# 3. shell scripts are LF (a CRLF script fails `bash -n` with `in\r` and shellcheck with SC1017)
crlf=""
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  crlf=$(git ls-files --eol -- '*.sh' | { grep -E '^i/(crlf|mixed) ' || true; } | cut -f2)
else
  cr=$(printf '\r')
  nl=$(printf '\nx'); nl=${nl%x}
  while IFS= read -r f; do
    if grep -q "$cr" "$f"; then crlf="$crlf${crlf:+$nl}$f"; fi
  done < <(find . \( -name .git -o -name node_modules -o -name target -o -name dist \) -prune -o -type f -name '*.sh' -print | LC_ALL=C sort)
fi
if [ -n "$crlf" ]; then
  while IFS= read -r f; do
    report "$f: a shell script with CRLF line endings (renormalise: git add --renormalize, see .gitattributes)"
  done <<<"$crlf"
fi

# 4. Dockerfiles are LF, and .gitattributes keeps them LF (VEZHA-246). Dockerfile.services, Dockerfile.tests
# and docker/Dockerfile.agent-{macos,windows} were committed with CRLF; with core.autocrlf=true a Windows
# `git add --renormalize` would restage any of them as CRLF unless an `eol=lf` attribute wins. The version
# literals above are read with `grep -o` and tolerate CRLF, so this is the only thing that notices a CRLF
# Dockerfile. In a git checkout: no tracked Dockerfile is crlf/mixed in the index, and `git check-attr`
# gives every one of them `text: set` and `eol: lf` (a later `-text` or `eol=crlf` rule is caught as well);
# outside git (an archive): no Dockerfile contains a CR.
dockerfiles=()
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  while IFS= read -r f; do
    if [ -n "$f" ]; then dockerfiles+=("$f"); fi
  done < <(git ls-files | awk -F/ '$NF == "Dockerfile" || $NF ~ /^Dockerfile\./ || $NF ~ /\.Dockerfile$/')
  if [ "${#dockerfiles[@]}" -gt 0 ]; then
    while IFS= read -r f; do
      if [ -n "$f" ]; then
        report "$f: a Dockerfile with CRLF line endings in the index (convert it to LF; .gitattributes keeps it LF)"
      fi
    done < <(git ls-files --eol -- "${dockerfiles[@]}" | { grep -E '^i/(crlf|mixed) ' || true; } | cut -f2)
    for f in "${dockerfiles[@]}"; do
      t=$(git check-attr text -- "$f" | sed 's/^.*: //')
      e=$(git check-attr eol -- "$f" | sed 's/^.*: //')
      if [ "$t" != "set" ] || [ "$e" != "lf" ]; then
        report "$f: .gitattributes gives text=$t eol=$e, expected 'text eol=lf' (a Windows checkout with core.autocrlf=true could restage it as CRLF; see the Dockerfile rules in .gitattributes)"
      fi
    done
  fi
else
  cr=$(printf '\r')
  while IFS= read -r f; do
    dockerfiles+=("$f")
    if grep -q "$cr" "$f"; then
      report "${f#./}: a Dockerfile with CRLF line endings (convert it to LF)"
    fi
  done < <(find . \( -name .git -o -name node_modules -o -name target -o -name dist \) -prune -o \
    -type f \( -name Dockerfile -o -name 'Dockerfile.*' -o -name '*.Dockerfile' \) -print | LC_ALL=C sort)
fi

if [ "$status" -ne 0 ]; then
  echo "check-toolchain-pin: FAILED (ci/RUST_VERSION is $full)" >&2
  exit 1
fi
echo "check-toolchain-pin: OK: $checked version literals in ${#files[@]} files agree with ci/RUST_VERSION ($full); $steps dtolnay/rust-toolchain steps read it; no CRLF shell script; ${#dockerfiles[@]} Dockerfiles are LF"
