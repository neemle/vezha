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
#   PG_CONTAINER  container name; unique per run so a re-run on a reused (self-hosted) runner
#                 never fails with "name in use"; the workflow sets it once at job level and
#                 stops that same name at the end   (default vezha-ci-pg-<run id or pid>-<attempt>)
#   PG_PORT       published port on 127.0.0.1              (default 54330)
#                 `auto` (VEZHA-184, optional): publish 127.0.0.1::5432, let Docker pick a free
#                 host port and read it back with `docker port`, so concurrent jobs on one
#                 (self-hosted) runner cannot collide on 54330. Use the URL printed on stdout
#                 (url=$(bash scripts/ci/start-postgres.sh)): the port is not known beforehand.
#                 The default is unchanged, and so is the fixed port every existing caller reads.
#   PG_NETWORK    Docker network to attach to; when set, nothing is published on the
#                 host and the URL names the container (local verification only; PG_PORT is ignored)
#   PG_TRIES      attempts of `docker pull` and of `docker run`                    (default 3)
#   PG_RETRY_SLEEP  seconds between two attempts                                  (default 5)
#   DOCKER        the docker command, only for the self-test (test-start-postgres.sh) (default docker)
#
# The pull and the run are retried (VEZHA-184, F9): the image comes anonymously from Docker Hub, which
# rate-limits and has short outages; a failed run first removes the (never started) container of the
# same name so the next attempt does not stop on "name in use". Before the repository goes public,
# mirror the image to ghcr under the org or switch to the official postgres image pinned by digest
# (owner step: it changes IMAGE here and in scripts/test-db.sh, scripts/test-db.ps1 and TESTING.md).
#
# Prints the VEZHA_TEST_DATABASE_URL value on stdout.
#
# Update the digest here, in scripts/test-db.sh, scripts/test-db.ps1 and rust-backend/TESTING.md
# together (see section 4 there).
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

IMAGE='neemle/pg.lite@sha256:a35ad90536c2666dd382c780ff51fcb3ff5d45be926ea2e1b868dbeb72159193'
# GITHUB_RUN_ID is set on Actions runners; the pid is the fallback for local runs.
name=${PG_CONTAINER:-vezha-ci-pg-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}}
port=${PG_PORT:-54330}
docker_cmd=${DOCKER:-docker}
tries=${PG_TRIES:-3}
retry_sleep=${PG_RETRY_SLEEP:-5}
case "$tries" in '' | *[!0-9]* | 0) echo "start-postgres: PG_TRIES must be a positive number (got '$tries')" >&2; exit 2 ;; esac
case "$retry_sleep" in '' | *[!0-9]*) echo "start-postgres: PG_RETRY_SLEEP must be a number of seconds (got '$retry_sleep')" >&2; exit 2 ;; esac
auto_port=0

# --rm: `docker stop` also removes the container, nothing is left behind on a reused runner.
args=(run -d --rm --name "$name" -e POSTGRES_HOST_AUTH_METHOD=trust)
if [ -n "${PG_NETWORK:-}" ]; then
  args+=(--network "$PG_NETWORK")
  host=$name
  port=5432
elif [ "$port" = auto ]; then
  auto_port=1
  args+=(-p "127.0.0.1::5432")
  host=127.0.0.1
else
  args+=(-p "127.0.0.1:${port}:5432")
  host=127.0.0.1
fi
# Everything after the image goes to postgres itself (pg.lite's entrypoint passes it on). The DB
# tier needs max_connections >= 200 (VEZHA-238 sized it at 100 for a peak of about 60; VEZHA-35 PG2c-1
# and PG2c-1b put pools of 2 and 8 connections on the repositories of every test fixture that builds a
# state, and the hosted tier met `FATAL: sorry, too many clients already` on a server of 100; the
# peak measured at 8 threads is in rust-backend/TESTING.md, `## VEZHA-35 PG2c-1b`). A run must not
# depend on a default, so it is set here. The harness (pg_test_harness::REQUIRED_MAX_CONNECTIONS)
# refuses a server below it, and a test pins that this value, scripts/test-db.sh and
# scripts/test-db.ps1 stay at or above it. The PRODUCTION accounting is another thing: a business-api
# replica holds 20 connections of the stack's own Postgres (TESTING.md, PG2c-1b section 6).
args+=("$IMAGE" -c max_connections=200)

# pull only when the image is not local: a local image still starts offline, as before this change
#
# The exit code of the LAST failed docker call is the exit code of this script (VEZHA-184 QA fix): docker's
# own 125 (daemon error), 126 / 127 (command not executable / not found) and 1 stay distinguishable in the
# job log instead of all becoming 1. The checks that are not docker's (a bad PG_TRIES, an unreadable port)
# keep their own codes (2 and 1).
attempt=1
while true; do
  docker_rc=0
  if "$docker_cmd" image inspect "$IMAGE" >/dev/null 2>&1; then break; fi
  "$docker_cmd" pull --quiet "$IMAGE" >/dev/null || docker_rc=$?
  if [ "$docker_rc" -eq 0 ]; then break; fi
  if [ "$attempt" -ge "$tries" ]; then
    echo "start-postgres: docker pull failed ${attempt} time(s) (last exit ${docker_rc}); giving up" >&2
    exit "$docker_rc"
  fi
  echo "start-postgres: docker pull failed (attempt ${attempt} of ${tries}); retrying in ${retry_sleep} s" >&2
  attempt=$((attempt + 1))
  sleep "$retry_sleep"
done

echo "start-postgres: docker ${args[*]}" >&2
attempt=1
while true; do
  docker_rc=0
  "$docker_cmd" "${args[@]}" >/dev/null || docker_rc=$?
  if [ "$docker_rc" -eq 0 ]; then break; fi
  # a container that was created but did not start (a port in use) is not removed by --rm
  "$docker_cmd" rm "$name" >/dev/null 2>&1 || true
  if [ "$attempt" -ge "$tries" ]; then
    echo "start-postgres: docker run failed ${attempt} time(s) (last exit ${docker_rc}); giving up" >&2
    exit "$docker_rc"
  fi
  echo "start-postgres: docker run failed (attempt ${attempt} of ${tries}); retrying in ${retry_sleep} s" >&2
  attempt=$((attempt + 1))
  sleep "$retry_sleep"
done

if [ "$auto_port" -eq 1 ]; then
  # `docker port NAME 5432/tcp` prints one line per binding, e.g. 127.0.0.1:49153
  published=$("$docker_cmd" port "$name" 5432/tcp | head -n 1)
  port=${published##*:}
  case "$port" in
    '' | *[!0-9]*)
      echo "start-postgres: could not read the published port of ${name} (docker port said '${published}')" >&2
      "$docker_cmd" stop "$name" >/dev/null 2>&1 || true
      exit 1
      ;;
  esac
fi

url="postgres://postgres@${host}:${port}/postgres"
echo "start-postgres: container ${name} started; URL ${url}" >&2
echo "$url"
