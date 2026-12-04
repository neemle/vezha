#!/usr/bin/env bash
# Shared settings of the e2e-local scripts (sourced, never run). Nothing here is a secret: every
# credential of the local stack is generated at run time into $E2E_STATE_DIR/stack.env (mode 0600
# where the file system has modes) and never committed.

set -euo pipefail

# Git Bash on Windows rewrites /src style paths; harmless elsewhere.
export MSYS_NO_PATHCONV=1

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$E2E_DIR/../.." && pwd)"
# A path the Docker daemon can mount: Git Bash on Windows needs the drive-letter form.
if pwd -W >/dev/null 2>&1; then
  SRC="$(cd "$REPO_ROOT" && pwd -W)"
else
  SRC="$REPO_ROOT"
fi

# Where the generated env, the built binaries and the SPA live. Outside git by default.
E2E_STATE_DIR="${E2E_STATE_DIR:-$E2E_DIR/.state}"
mkdir -p "$E2E_STATE_DIR"
if STATE_DIR_WIN="$(cd "$E2E_STATE_DIR" && pwd -W 2>/dev/null)"; then :; else STATE_DIR_WIN="$(cd "$E2E_STATE_DIR" && pwd)"; fi
STATE="$STATE_DIR_WIN"

# Every container, network and volume of this harness carries this prefix (down.sh only ever touches it).
E2E_PREFIX="${E2E_PREFIX:-e2e}"
COMPOSE_PROJECT="${E2E_PREFIX}"
CARGO_VOLUME="${E2E_CARGO_VOLUME:-e2e-cargo}"

# Toolchain images. The Rust version is the pin of ci/RUST_VERSION; any glibc image with it works.
RUST_VERSION="$(tr -d '[:space:]' < "$REPO_ROOT/ci/RUST_VERSION")"
RUST_IMAGE="${RUST_IMAGE:-rust:${RUST_VERSION}-bookworm}"
RUST_ALPINE_IMAGE="${RUST_ALPINE_IMAGE:-rust:${RUST_VERSION}-alpine}"
NODE_IMAGE="${NODE_IMAGE:-node:24}"

# Host ports (loopback only). 8080 and 8180 are what docker/keycloak/vezha-realm.json allows as
# redirect URIs of the public client, so the browser must see the SPA at http://localhost:8080 and
# Keycloak at http://localhost:8180 (tests/e2e/README.md, "What the stack must look like").
API_PORT="${E2E_API_PORT:-8080}"
KC_PORT="${E2E_KC_PORT:-8180}"
ENROLL_PORT="${E2E_ENROLL_PORT:-15101}"
INGRESS_PORT="${E2E_INGRESS_PORT:-15102}"

# Memory budget of one build container (the Docker VM is shared with other agents).
BUILD_MEMORY="${E2E_BUILD_MEMORY:-12g}"
BUILD_JOBS="${E2E_BUILD_JOBS:-8}"

E2E_DIR_WIN="$(cd "$E2E_DIR" && { pwd -W 2>/dev/null || pwd; })"
c() {
  local extra=()
  [ -f "$E2E_STATE_DIR/agents.env" ] && extra=(--env-file "$STATE/agents.env")
  docker compose -p "$COMPOSE_PROJECT" -f "$E2E_DIR_WIN/compose.yml" --env-file "$STATE/stack.env" "${extra[@]}" "$@"
}

log() { printf '[e2e-local %s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { printf '[e2e-local] ERROR: %s\n' "$*" >&2; exit 1; }

# Refuse to start a heavy job while the Docker VM is already busy (the VM is shared).
require_free_memory() {
  local limit_gib="${1:-16}" used
  used="$(docker stats --no-stream --format '{{.MemUsage}}' 2>/dev/null | awk '
    { v=$1; if (v ~ /GiB$/) { sub(/GiB/,"",v); s+=v } else if (v ~ /MiB$/) { sub(/MiB/,"",v); s+=v/1024 } else if (v ~ /KiB$/) { sub(/KiB/,"",v); s+=v/1048576 } }
    END { printf "%.1f", s+0 }')"
  log "Docker memory in use by running containers: ${used} GiB (limit ${limit_gib})"
  awk -v u="$used" -v l="$limit_gib" 'BEGIN { exit !(u+0 > l+0) }' && die "more than ${limit_gib} GiB in use: wait for the other containers" || true
}
