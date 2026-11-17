#!/usr/bin/env bash
# Start the DISPOSABLE Postgres for the backend DB tier (VEZHA-50) and print its URL.
#
#   start-postgres.sh
#
# The image is neemle/pg.lite:18 (PostgreSQL 18.6, one static executable, no shell), pinned
# by digest. The server has no password: trust authentication, user `postgres`, and it is
# reachable ONLY through the loopback interface of the host (or, for local verification
# with PG_NETWORK set, only from that Docker network). The container holds no data of ours
# and is thrown away with the runner.
#
# Environment (all optional):
#   PG_CONTAINER  container name                           (default vezha-ci-pg)
#   PG_PORT       published port on 127.0.0.1              (default 54330)
#   PG_NETWORK    Docker network to attach to; when set, nothing is published on the
#                 host and the URL names the container (local verification only)
#
# Prints the VEZHA_TEST_DATABASE_URL value on stdout.
#
# Update the digest here, in scripts/test-db.sh, scripts/test-db.ps1 and rust-backend/TESTING.md
# together (see section 4 there).
set -euo pipefail

IMAGE='neemle/pg.lite@sha256:a35ad90536c2666dd382c780ff51fcb3ff5d45be926ea2e1b868dbeb72159193'
name=${PG_CONTAINER:-vezha-ci-pg}
port=${PG_PORT:-54330}

args=(run -d --name "$name" -e POSTGRES_HOST_AUTH_METHOD=trust)
if [ -n "${PG_NETWORK:-}" ]; then
  args+=(--network "$PG_NETWORK")
  host=$name
  port=5432
else
  args+=(-p "127.0.0.1:${port}:5432")
  host=127.0.0.1
fi
args+=("$IMAGE")

echo "start-postgres: docker ${args[*]}" >&2
docker "${args[@]}" >/dev/null

url="postgres://postgres@${host}:${port}/postgres"
echo "start-postgres: container ${name} started; URL ${url}" >&2
echo "$url"
