#!/usr/bin/env bash
# Third-party licence report, policy check and NOTICE skeleton for the agent (public export, licence tooling).
#
#   licences.sh [options]
#
# Options
#   --manifest PATH      Cargo manifest, relative to the repository root (default agent/Cargo.toml)
#   --policy FILE        policy (default ci/public-export/licence-policy.toml)
#   --metadata FILE      use a saved `cargo metadata --format-version 1` JSON instead of running cargo
#                        (offline; this is how the self-test runs)
#   --out-dir DIR        also write licences.tsv (every crate), licence-report.txt and NOTICE (skeleton)
#   --all                list every crate in the printed report, not only the flagged ones
#   --strict             dev-only crates and stale policy exceptions fail the run too
#   --docker             run cargo and the report inside the build container even if cargo is installed here
#   --image IMAGE        container image (default vezha165-live:1)
#   --network NET        docker network (default vezha165-net)
#   --cargo-volume VOL   docker volume holding the cargo registry (default vezha-shared-cargo)
#
# How: `cargo metadata --format-version 1 --locked --all-features` resolves every crate of the lockfile
# (all targets and all features, so the Windows and macOS crates and optional ones count too), then licence_report.py evaluates the SPDX expression of
# each crate against the policy (allow list, deny list, per-crate exceptions, duties such as the MPL
# file-level copyleft). cargo needs the registry: it is fetched on first use (network) and cached in
# the cargo volume. Without cargo on the host the whole run happens in the container: the repository
# is mounted read-only, no container outlives the run (--rm, and a trap stops it on interrupt).
#
# Exit 0 = no DENY/UNKNOWN among normal and build crates, 1 = at least one, 2 = usage/setup error.
# Needs bash, and either (cargo, python3 >= 3.11) or docker.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

manifest=agent/Cargo.toml
policy="$root/ci/public-export/licence-policy.toml"
metadata=""
outdir=""
all=0
strict=0
usedocker=0
image=vezha165-live:1
network=vezha165-net
volume=vezha-shared-cargo

die() { echo "licences.sh: $*" >&2; exit 2; }
usage() { sed -n '2,/^# Needs bash/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --manifest) shift; [ $# -gt 0 ] || die "--manifest needs a path"; manifest=$1 ;;
    --policy) shift; [ $# -gt 0 ] || die "--policy needs a file"; policy=$1 ;;
    --metadata) shift; [ $# -gt 0 ] || die "--metadata needs a file"; metadata=$1 ;;
    --out-dir) shift; [ $# -gt 0 ] || die "--out-dir needs a directory"; outdir=$1 ;;
    --all) all=1 ;;
    --strict) strict=1 ;;
    --docker) usedocker=1 ;;
    --image) shift; [ $# -gt 0 ] || die "--image needs a value"; image=$1 ;;
    --network) shift; [ $# -gt 0 ] || die "--network needs a value"; network=$1 ;;
    --cargo-volume) shift; [ $# -gt 0 ] || die "--cargo-volume needs a value"; volume=$1 ;;
    -h | --help) usage ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done
[ -f "$policy" ] || die "policy not found: $policy"
[ -z "$metadata" ] || [ -f "$metadata" ] || die "metadata file not found: $metadata"

tmp=$(mktemp -d)
cname="licences-$$"
cleanup() {
  if [ "$usedocker" = 1 ]; then docker stop "$cname" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

# a host path in the form docker wants (Git Bash on Windows: C:/...; elsewhere unchanged)
hostpath() { (cd "$1" && { pwd -W 2>/dev/null || pwd; }); }
export MSYS_NO_PATHCONV=1

have_local_python() { command -v python3 >/dev/null 2>&1 && python3 -c 'import tomllib' >/dev/null 2>&1; }

if [ -z "$metadata" ]; then
  [ -f "$root/$manifest" ] || die "manifest not found: $root/$manifest"
  if [ "$usedocker" = 0 ] && command -v cargo >/dev/null 2>&1; then
    (cd "$root" && cargo metadata --format-version 1 --locked --all-features --manifest-path "$manifest") >"$tmp/metadata.json" ||
      die "cargo metadata failed (see above)"
  else
    command -v docker >/dev/null 2>&1 || die "neither cargo nor docker is available"
    usedocker=1
    docker run --rm --name "$cname" --network "$network" -v "$volume:/usr/local/cargo/registry" \
      -v "$(hostpath "$root"):/work:ro" -w /work "$image" \
      cargo metadata --format-version 1 --locked --all-features --manifest-path "/work/$manifest" >"$tmp/metadata.json" ||
      die "cargo metadata failed in the container (see above)"
  fi
  metadata="$tmp/metadata.json"
fi

mkdir -p "$tmp/io"
cp "$metadata" "$tmp/io/metadata.json"
cp "$policy" "$tmp/io/policy.toml"
args=(--metadata IO/metadata.json --policy IO/policy.toml --manifest "$manifest"
  --tsv IO/licences.tsv --notice IO/NOTICE)
[ "$all" = 0 ] || args+=(--all)
[ "$strict" = 0 ] || args+=(--strict)

rc=0
if have_local_python; then
  io=$tmp/io
  python3 "$here/licence_report.py" "${args[@]//IO\//$io/}" >"$tmp/report.txt" || rc=$?
else
  command -v docker >/dev/null 2>&1 || die "python3 >= 3.11 is not available here and neither is docker"
  usedocker=1
  docker run --rm --name "$cname" -v "$(hostpath "$root"):/work:ro" -v "$(hostpath "$tmp/io"):/io" -w /work "$image" \
    python3 /work/scripts/public-export/licence_report.py "${args[@]//IO\//\/io/}" >"$tmp/report.txt" || rc=$?
fi
cat "$tmp/report.txt"
if [ "$rc" -gt 1 ]; then die "the report step failed (exit $rc)"; fi

if [ -n "$outdir" ]; then
  mkdir -p "$outdir"
  cp "$tmp/io/licences.tsv" "$outdir/licences.tsv"
  cp "$tmp/io/NOTICE" "$outdir/NOTICE"
  cp "$tmp/report.txt" "$outdir/licence-report.txt"
  echo "wrote $outdir/licences.tsv, $outdir/NOTICE, $outdir/licence-report.txt" >&2
fi
exit "$rc"
