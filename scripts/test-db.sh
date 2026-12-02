#!/usr/bin/env bash
# Disposable Postgres for the Vezha backend tests (VEZHA-42).
#
# Manages one local container, `vezha-test-db`, published on 127.0.0.1:54330
# only. See rust-backend/TESTING.md.
#
#   start   create the container if needed (or start it), wait until it accepts
#           connections, print the VEZHA_TEST_DATABASE_URL line
#   stop    docker stop (the container and its data are kept)
#   status  state of the container and whether it accepts connections
#   url     print the URL only
#
# Removing the container is deliberately not offered: do it by hand with
# `docker rm vezha-test-db` when you want a clean slate.
set -euo pipefail

# Git Bash on Windows rewrites arguments that look like paths; none of ours are.
export MSYS_NO_PATHCONV=1

CONTAINER=vezha-test-db
# neemle/pg.lite:18 = PostgreSQL 18.6 as one static executable (Alpine/musl).
# Pinned by digest so the tag cannot move under the tests.
IMAGE='neemle/pg.lite@sha256:a35ad90536c2666dd382c780ff51fcb3ff5d45be926ea2e1b868dbeb72159193'
HOST_ADDR=127.0.0.1
# 54330 unless that port is taken: set VEZHA_TEST_DB_PORT (the printed URL follows).
PORT="${VEZHA_TEST_DB_PORT:-54330}"
URL="postgres://postgres@${HOST_ADDR}:${PORT}/postgres"

# Docker Desktop's CLI is not always on PATH for non-interactive shells.
if ! command -v docker >/dev/null 2>&1; then
  for dir in '/c/Program Files/Docker/Docker/resources/bin' '/mnt/c/Program Files/Docker/Docker/resources/bin'; do
    if [ -d "$dir" ]; then PATH="$PATH:$dir"; break; fi
  done
fi
if ! command -v docker >/dev/null 2>&1; then
  echo 'docker CLI not found. Install Docker or add its bin directory to PATH.' >&2
  exit 2
fi

usage() {
  echo "usage: $0 start|stop|status|url" >&2
  exit 2
}

# Empty when there is no such container, else created/running/exited/paused/...
container_state() {
  docker ps -a --filter "name=^${CONTAINER}\$" --format '{{.State}}' | head -n 1
}

# An existing container keeps the port it was created with, whatever
# VEZHA_TEST_DB_PORT says now: adopt it so the readiness check and the printed
# URL match the container.
adopt_container_port() {
  local bound
  bound=$(docker inspect -f '{{(index (index .HostConfig.PortBindings "5432/tcp") 0).HostPort}}' "$CONTAINER" 2>/dev/null) || return 0
  if [ -n "$bound" ]; then
    PORT="$bound"
    URL="postgres://postgres@${HOST_ADDR}:${PORT}/postgres"
  fi
}

port_open() {
  (exec 3<>"/dev/tcp/${HOST_ADDR}/${PORT}") 2>/dev/null
}

# Protocol-level readiness check, no psql needed: send a StartupMessage for
# user postgres and expect AuthenticationOk ('R', length 8, code 0). While the
# server is still initialising or starting up it answers with an error ('E')
# or drops the connection instead.
# macOS has no `timeout` by default: without it the read is unbounded, but a
# Postgres server always answers or closes the connection.
with_timeout() {
  if command -v timeout >/dev/null 2>&1; then timeout 2 "$@"; else "$@"; fi
}

pg_ready() {
  local reply
  reply=$(
    {
      exec 3<>"/dev/tcp/${HOST_ADDR}/${PORT}" || exit 1
      # length 41 = 4 + 4 (protocol 3.0) + "user\0postgres\0database\0postgres\0\0"
      printf '\x00\x00\x00\x29\x00\x03\x00\x00user\x00postgres\x00database\x00postgres\x00\x00' >&3
      with_timeout head -c 9 <&3 | od -An -v -tx1 | tr -d ' \n'
      printf '\x58\x00\x00\x00\x04' >&3 # Terminate
    } 2>/dev/null
  ) || return 1
  [ "$reply" = '520000000800000000' ]
}

wait_ready() {
  local i
  for i in $(seq 1 120); do
    if pg_ready; then return 0; fi
    sleep 0.5
  done
  echo "Postgres in container ${CONTAINER} did not become ready within 60 s. See: docker logs ${CONTAINER}" >&2
  return 1
}

print_url() {
  echo "export VEZHA_TEST_DATABASE_URL=${URL}"
}

[ $# -eq 1 ] || usage

case "$1" in
  start)
    state=$(container_state)
    [ -z "$state" ] || adopt_container_port
    case "$state" in
      '')
        # Fail before `docker run`: a failed run leaves a dead container
        # behind that would then have to be removed by hand.
        if port_open; then
          echo "Port ${HOST_ADDR}:${PORT} is already in use by something else. Free it, or set VEZHA_TEST_DB_PORT to another port." >&2
          exit 1
        fi
        echo "Creating ${CONTAINER} from ${IMAGE} ..."
        # `-c max_connections=200` is passed to postgres: the DB tier needs at least 200 since the
        # repositories' pools (VEZHA-238 sized it at 100; VEZHA-35 PG2c-1b measured the peak, see
        # rust-backend/TESTING.md; the harness refuses a server below it). A container made by an
        # older version of this script has 100 and is too small: remove it and run the script again.
        docker run -d --name "$CONTAINER" \
          -p "${HOST_ADDR}:${PORT}:5432" \
          -e POSTGRES_HOST_AUTH_METHOD=trust \
          "$IMAGE" -c max_connections=200 >/dev/null
        ;;
      running)
        echo "${CONTAINER} is already running."
        ;;
      exited | created)
        echo "Starting existing container ${CONTAINER} ..."
        docker start "$CONTAINER" >/dev/null
        ;;
      *)
        echo "Container ${CONTAINER} is in state '${state}'; fix it by hand (docker ps -a)." >&2
        exit 1
        ;;
    esac
    wait_ready
    echo "${CONTAINER} is ready on ${HOST_ADDR}:${PORT}."
    print_url
    ;;
  stop)
    state=$(container_state)
    if [ "$state" != running ]; then
      echo "${CONTAINER} is not running (state: '${state}')."
      exit 0
    fi
    docker stop "$CONTAINER" >/dev/null
    echo "${CONTAINER} stopped (not removed; remove it by hand with: docker rm ${CONTAINER})."
    ;;
  status)
    state=$(container_state)
    if [ -z "$state" ]; then
      echo "${CONTAINER} does not exist. Run: scripts/test-db.sh start"
      exit 3
    fi
    adopt_container_port
    echo "${CONTAINER} state: ${state}"
    if [ "$state" = running ]; then
      if pg_ready; then
        echo "accepting connections on ${HOST_ADDR}:${PORT}"
        print_url
        exit 0
      fi
      echo "running, but not accepting connections yet on ${HOST_ADDR}:${PORT}"
      exit 1
    fi
    exit 3
    ;;
  url)
    # Same as start/status: an existing container's own port wins.
    if [ -n "$(container_state)" ]; then adopt_container_port; fi
    echo "$URL"
    ;;
  *)
    usage
    ;;
esac
