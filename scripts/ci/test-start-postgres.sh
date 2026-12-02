#!/usr/bin/env bash
# Self-test of scripts/ci/start-postgres.sh (VEZHA-184, F9): the retry around docker pull / docker run and the
# optional PG_PORT=auto mode, with the DEFAULT behaviour pinned exactly.
#
#   test-start-postgres.sh                      fake docker only (what CI runs: no daemon needed)
#   START_POSTGRES_REAL=1 test-start-postgres.sh  also against a real Docker daemon: two PG_PORT=auto containers
#                                               at once (different ports, both reachable), an explicit port, and a
#                                               real container behind a docker that fails its first `run`; every
#                                               container is named r8ci184fix-pg-* and stopped (--rm removes it) on exit
#
# The fake docker logs every call and fails on request, so each PLANTED case shows red for a named reason.
# Needs bash, sed, grep (and for the real part docker). Exit 0 when every case behaves as expected.
[ -n "${BASH_VERSION:-}" ] || { echo "$0: this script needs bash (run it as: bash $0)" >&2; exit 2; }
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
script="$root/scripts/ci/start-postgres.sh"
tmp=$(mktemp -d)
real_names=()
cleanup() {
  local n
  for n in ${real_names[@]+"${real_names[@]}"}; do
    docker stop "$n" >/dev/null 2>&1 || true
  done
  rm -rf "$tmp"
}
trap cleanup EXIT

failures=0
cases=0
planted=0
rc=0
out=""
err=""

check() { # check NAME EXPECTED-RC PATTERN-IN-STDERR-OR-STDOUT ('' = none)
  local name=$1 want=$2 pattern=${3:-}
  cases=$((cases + 1))
  if [ "$rc" -ne "$want" ]; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc, expected $want"
    printf '%s\n%s\n' "$out" "$err" | sed 's/^/    | /'
  elif [ -n "$pattern" ] && ! printf '%s\n%s\n' "$out" "$err" | grep -Eq -- "$pattern"; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $rc as expected, but no output matches /$pattern/"
    printf '%s\n%s\n' "$out" "$err" | sed 's/^/    | /'
  elif [ "$want" -ne 0 ]; then
    planted=$((planted + 1))
    echo "ok (red as planted, exit $rc): $name"
  else
    echo "ok (exit 0): $name"
  fi
}
calls_have() { grep -Fq -- "$1" "$tmp/fake/calls"; }
calls_count() { grep -c -- "^$1" "$tmp/fake/calls" || true; }

# The fake docker: logs "<args>" to $FAKE_DIR/calls. `image inspect` succeeds unless inspect.rc says otherwise;
# `pull` and `run` fail while pull.fail / run.fail (a count) is above 0; `port` prints port.out.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/docker" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$FAKE_DIR/calls"
dec() { # dec FILE: 0 (fail this call) while the counter is above 0, counting it down
  local n
  n=$(cat "$FAKE_DIR/$1" 2>/dev/null || echo 0)
  if [ "$n" -gt 0 ]; then echo $((n - 1)) >"$FAKE_DIR/$1"; return 0; fi
  return 1
}
case "$1" in
  image) exit "$(cat "$FAKE_DIR/inspect.rc" 2>/dev/null || echo 0)" ;;
  pull) if dec pull.fail; then echo "Error response from daemon: toomanyrequests" >&2; exit "$(cat "$FAKE_DIR/pull.rc" 2>/dev/null || echo 1)"; fi ;;
  run) if dec run.fail; then echo "docker: Error response from daemon: port is already allocated" >&2; exit "$(cat "$FAKE_DIR/run.rc" 2>/dev/null || echo 125)"; fi; echo fakecontainerid ;;
  port) cat "$FAKE_DIR/port.out" 2>/dev/null || echo "127.0.0.1:49153" ;;
  rm | stop) ;;
  *) echo "fake docker: unexpected $*" >&2; exit 9 ;;
esac
EOF
chmod +x "$tmp/bin/docker"
# a fake sleep: logs its argument (the retry pause) and returns at once, so the retry cases are fast and the pause is
# observable (VEZHA-184 QA fix: PG_RETRY_SLEEP is honoured)
cat >"$tmp/bin/sleep" <<'EOF'
#!/usr/bin/env bash
echo "$1" >>"$FAKE_DIR/sleeps"
EOF
chmod +x "$tmp/bin/sleep"

fresh() {
  rm -rf "$tmp/fake"
  mkdir -p "$tmp/fake"
  : >"$tmp/fake/calls"
  : >"$tmp/fake/sleeps"
}
script_under_test=""
start() { # start [VAR=value...]: run the script against the fake docker and the fake sleep; fast retries
  rc=0
  out=$(env PATH="$tmp/bin:$PATH" DOCKER="$tmp/bin/docker" FAKE_DIR="$tmp/fake" PG_RETRY_SLEEP=0 PG_CONTAINER=r8ci184fix-pg-fake "$@" bash "${script_under_test:-$script}" 2>"$tmp/stderr") || rc=$?
  err=$(cat "$tmp/stderr")
}
image=$(sed -n "s/^IMAGE='\\(.*\\)'\$/\\1/p" "$script")
[ -n "$image" ] || { echo "no IMAGE= line in $script" >&2; exit 2; }

# --- the default stays exactly what it was
fresh; start
default_run="run -d --rm --name r8ci184fix-pg-fake -e POSTGRES_HOST_AUTH_METHOD=trust -p 127.0.0.1:54330:5432 $image -c max_connections=200"
check "PASS default: URL on the fixed port 54330" 0 ''
if [ "$out" != "postgres://postgres@127.0.0.1:54330/postgres" ]; then rc=1; fi
check "PASS default: stdout is exactly the 54330 URL" 0 ''
rc=0; calls_have "$default_run" || rc=1; out=""; err=""
check "PASS default: the docker run arguments are byte-for-byte those of before this change" 0 ''
rc=0; { ! calls_have "pull" && ! calls_have "port"; } || rc=1
check "PASS default: no pull of a local image, no docker port call" 0 ''
rc=0; [ "$(calls_count run)" = 1 ] || rc=1
check "PASS default: exactly one docker run" 0 ''

fresh; start PG_PORT=54999
rc=0; calls_have "-p 127.0.0.1:54999:5432" || rc=1; out=""; err=""
check "PASS an explicit PG_PORT is published as given" 0 ''

fresh; start PG_NETWORK=r8ci184fix-pg-net
if [ "$out" != "postgres://postgres@r8ci184fix-pg-fake:5432/postgres" ]; then rc=1; fi
check "PASS PG_NETWORK: the URL names the container, port 5432" 0 ''
rc=0; { calls_have "--network r8ci184fix-pg-net" && ! calls_have " -p "; } || rc=1; out=""; err=""
check "PASS PG_NETWORK: attached to the network, nothing published" 0 ''

# --- PG_PORT=auto
fresh; start PG_PORT=auto
if [ "$out" != "postgres://postgres@127.0.0.1:49153/postgres" ]; then rc=1; fi
check "PASS auto: the URL carries the port that docker port reported (49153)" 0 ''
rc=0; { calls_have " -p 127.0.0.1::5432 " && calls_have "port r8ci184fix-pg-fake 5432/tcp" && ! calls_have "54330"; } || rc=1; out=""; err=""
check "PASS auto: publishes 127.0.0.1::5432 and reads the port back, 54330 is not used" 0 ''

fresh; start PG_PORT=auto PG_NETWORK=r8ci184fix-pg-net
if [ "$out" != "postgres://postgres@r8ci184fix-pg-fake:5432/postgres" ]; then rc=1; fi
check "PASS auto with PG_NETWORK: the network wins, as for any port" 0 ''

fresh; echo "" >"$tmp/fake/port.out"; start PG_PORT=auto
check "PLANTED auto: docker port prints nothing -> fails, no URL" 1 'could not read the published port'
rc=0; calls_have "stop r8ci184fix-pg-fake" || rc=1; out=""; err=""
check "PASS auto: the container that has no readable port is stopped again" 0 ''

# --- retry
fresh; echo 2 >"$tmp/fake/run.fail"; start
check "PASS run fails twice, the third try works (3 tries)" 0 'attempt 2 of 3'
rc=0; [ "$(calls_count run)" = 3 ] && [ "$(calls_count 'rm r8ci184fix-pg-fake')" = 2 ] || rc=1; out=""; err=""
check "PASS 3 docker run calls, the never-started container removed between them" 0 ''

fresh; echo 5 >"$tmp/fake/run.fail"; start
check "PLANTED run keeps failing: gives up after 3 tries (docker's 125 is the exit)" 125 'docker run failed 3 time'
rc=0; [ "$(calls_count run)" = 3 ] || rc=1; out=""; err=""
check "PASS exactly 3 attempts, not more" 0 ''

fresh; echo 1 >"$tmp/fake/run.fail"; start PG_TRIES=1
check "PLANTED PG_TRIES=1: the first failure is final (exit 125, docker's)" 125 'docker run failed 1 time'

fresh; echo 1 >"$tmp/fake/inspect.rc"; echo 1 >"$tmp/fake/pull.fail"; start
check "PASS image absent: one failed pull is retried, then the run" 0 'docker pull failed \(attempt 1 of 3\)'
rc=0; [ "$(calls_count pull)" = 2 ] || rc=1; out=""; err=""
check "PASS two pull calls" 0 ''

fresh; echo 1 >"$tmp/fake/inspect.rc"; echo 9 >"$tmp/fake/pull.fail"; start
check "PLANTED image absent and the registry keeps refusing: gives up after 3 pulls, never runs" 1 'docker pull failed 3 time'
rc=0; [ "$(calls_count run)" = 0 ] || rc=1; out=""; err=""
check "PASS no docker run after a failed pull" 0 ''

# --- VEZHA-184 QA fix: docker's own exit code survives (it used to become 1), and the pause between tries is PG_RETRY_SLEEP
fresh; echo 5 >"$tmp/fake/run.fail"; start
check "PLANTED docker run fails 3 times with docker's 125: the script exits 125, not 1" 125 'docker run failed 3 time.*last exit 125'

fresh; echo 5 >"$tmp/fake/run.fail"; echo 7 >"$tmp/fake/run.rc"; start
check "PLANTED docker run fails with exit 7: exit 7 is passed on" 7 'last exit 7'

fresh; echo 5 >"$tmp/fake/run.fail"; echo 126 >"$tmp/fake/run.rc"; start PG_TRIES=1
check "PLANTED docker run fails once (PG_TRIES=1) with 126: exit 126" 126 'last exit 126'

fresh; echo 1 >"$tmp/fake/inspect.rc"; echo 9 >"$tmp/fake/pull.fail"; echo 3 >"$tmp/fake/pull.rc"; start
check "PLANTED docker pull keeps failing with exit 3: exit 3 is passed on (no docker run)" 3 'docker pull failed 3 time.*last exit 3'

fresh; echo 2 >"$tmp/fake/run.fail"; echo 5 >"$tmp/fake/run.rc"; start
check "PASS docker run fails twice and then works: exit 0 (an earlier failure code does not leak)" 0 'attempt 2 of 3'

fresh; echo 2 >"$tmp/fake/run.fail"; start PG_RETRY_SLEEP=7
rc=0; [ "$(tr '\n' ' ' <"$tmp/fake/sleeps")" = "7 7 " ] || rc=1; out="sleeps: $(tr '\n' ' ' <"$tmp/fake/sleeps")"; err=""
check "PASS PG_RETRY_SLEEP=7: two failed runs sleep 7 s twice, and not after the success" 0 ''

fresh; echo 1 >"$tmp/fake/inspect.rc"; echo 2 >"$tmp/fake/pull.fail"; start PG_RETRY_SLEEP=4
rc=0; [ "$(tr '\n' ' ' <"$tmp/fake/sleeps")" = "4 4 " ] || rc=1; out="sleeps: $(tr '\n' ' ' <"$tmp/fake/sleeps")"; err=""
check "PASS PG_RETRY_SLEEP=4: two failed pulls sleep 4 s twice" 0 ''

fresh; start PG_RETRY_SLEEP=7
rc=0; [ ! -s "$tmp/fake/sleeps" ] || rc=1; out=""; err=""
check "PASS no failure, no sleep" 0 ''

# the mutant that drops the pause: the assertion above must see it (a self-test that cannot fail proves nothing)
sed '/^  sleep "\$retry_sleep"$/d' "$script" >"$tmp/mutant-nosleep.sh"
if cmp -s "$script" "$tmp/mutant-nosleep.sh"; then echo "FAIL: the sleep-removal mutant changed nothing (the script format moved?)"; exit 2; fi
script_under_test="$tmp/mutant-nosleep.sh"
fresh; echo 2 >"$tmp/fake/run.fail"; start PG_RETRY_SLEEP=7
rc=0; [ "$(tr '\n' ' ' <"$tmp/fake/sleeps")" = "7 7 " ] || rc=1; out="sleeps: '$(tr '\n' ' ' <"$tmp/fake/sleeps")'"; err=""
check "PLANTED the retry sleep removed from the script: the PG_RETRY_SLEEP assertion goes red" 1 "sleeps: ''"
# the mutant that turns docker's code into 1 again (the behaviour of before this fix)
sed 's/exit "\$docker_rc"/exit 1/' "$script" >"$tmp/mutant-exit1.sh"
if cmp -s "$script" "$tmp/mutant-exit1.sh"; then echo "FAIL: the exit-1 mutant changed nothing (the script format moved?)"; exit 2; fi
script_under_test="$tmp/mutant-exit1.sh"
fresh; echo 5 >"$tmp/fake/run.fail"; start
got=$rc; rc=0; [ "$got" = 125 ] || rc=1; out="the mutant exited $got"; err=""
check "PLANTED docker's code replaced by a plain 1 again: the 125 assertion goes red" 1 'the mutant exited 1'
script_under_test=""

fresh; start PG_TRIES=0
check "PLANTED PG_TRIES=0 is refused" 2 'PG_TRIES must be a positive number'
fresh; start PG_TRIES=abc
check "PLANTED PG_TRIES=abc is refused" 2 'PG_TRIES must be a positive number'

# ---------------------------------------------------------------- a real Docker daemon (opt-in)
if [ "${START_POSTGRES_REAL:-0}" = 1 ]; then
  echo "--- real Docker (containers r8ci184fix-pg-*)"
  tcp_open() { # tcp_open PORT: a TCP connect to 127.0.0.1 works
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
  }
  real() { # real NAME [VAR=value...]: run the real script
    local n=$1
    shift
    real_names+=("$n")
    rc=0
    out=$(env PG_CONTAINER="$n" "$@" bash "$script" 2>"$tmp/stderr") || rc=$?
    err=$(cat "$tmp/stderr")
  }
  port_of() { printf '%s\n' "$out" | sed -n 's#^postgres://postgres@127\.0\.0\.1:\([0-9]*\)/postgres$#\1#p'; }

  real r8ci184fix-pg-auto1 PG_PORT=auto
  check "PASS real: PG_PORT=auto starts a container" 0 'postgres://postgres@127\.0\.0\.1:[0-9]+/postgres'
  p1=$(port_of)
  real r8ci184fix-pg-auto2 PG_PORT=auto
  p2=$(port_of)
  check "PASS real: a second PG_PORT=auto container starts at the same time" 0 ''
  rc=0; [ -n "$p1" ] && [ -n "$p2" ] && [ "$p1" != "$p2" ] || rc=1; out="ports $p1 and $p2"; err=""
  check "PASS real: the two containers got different host ports ($p1, $p2)" 0 ''
  # the server needs a moment before it speaks; wait-for-tcp.sh is the production waiter
  rc=0; out=$(bash "$root/scripts/ci/wait-for-tcp.sh" 127.0.0.1 "$p1" 60 --postgres 2>&1) || rc=$?; err=""
  check "PASS real: the first server answers the Postgres handshake on its port" 0 ''
  rc=0; tcp_open "$p2" || rc=1; out=""; err=""
  check "PASS real: the second port accepts a TCP connection" 0 ''

  real r8ci184fix-pg-fixed PG_PORT=54931
  check "PASS real: an explicit PG_PORT is published" 0 'postgres://postgres@127\.0\.0\.1:54931/postgres'
  rc=0; tcp_open 54931 || rc=1; out=""; err=""
  check "PASS real: the explicit port accepts a TCP connection" 0 ''

  # a real `docker run` that fails (the port is taken by the container above): docker's own 125 is the exit code
  real r8ci184fix-pg-clash PG_PORT=54931 PG_TRIES=1
  check "PLANTED real: a real docker run on a published port fails: the script exits with docker's 125" 125 'last exit 125'

  # a docker whose first `run` fails, delegating to the real one afterwards
  cat >"$tmp/flaky" <<EOF
#!/usr/bin/env bash
if [ "\$1" = run ] && [ ! -f "$tmp/flaky.done" ]; then touch "$tmp/flaky.done"; echo "flaky: simulated registry failure" >&2; exit 125; fi
exec docker "\$@"
EOF
  chmod +x "$tmp/flaky"
  real r8ci184fix-pg-retry PG_PORT=auto DOCKER="$tmp/flaky" PG_RETRY_SLEEP=1
  check "PASS real: the first docker run fails, the retry starts a real container" 0 'attempt 1 of 3'
  rc=0; [ -n "$(docker ps --filter name=r8ci184fix-pg-retry --format '{{.Names}}')" ] || rc=1; out=""; err=""
  check "PASS real: that container is running" 0 ''

  for n in r8ci184fix-pg-auto1 r8ci184fix-pg-auto2 r8ci184fix-pg-fixed r8ci184fix-pg-retry; do docker stop "$n" >/dev/null 2>&1 || true; done
  sleep 2
  rc=0; [ -z "$(docker ps -a --filter name=r8ci184fix-pg- --format '{{.Names}}')" ] || rc=1; out=""; err=""
  check "PASS real: after docker stop nothing named r8ci184fix-pg-* is left (--rm)" 0 ''
fi

echo
echo "test-start-postgres: $cases cases, $planted planted failures went red as expected, $failures unexpected"
if [ "$failures" -ne 0 ]; then
  echo "test-start-postgres: FAILED" >&2
  exit 1
fi
echo "test-start-postgres: OK"
