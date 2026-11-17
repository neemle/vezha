# CI (VEZHA-50, VEZHA-54)

Workflow: `.github/workflows/ci.yml`. All logic of the Rust jobs lives in `scripts/ci/`, so
every step can be run (and was verified) outside GitHub, in a clean Linux container.

## Jobs

| Job | What it does | Script |
|-----|--------------|--------|
| `test-backend` | pinned toolchain; **plain tier** (`cargo test --workspace`, no database); starts the disposable Postgres, waits for it; **DB tier** (`cargo test -p vezha-backend -- --ignored --test-threads 8`, the `#[ignore]`d integration tests) with `VEZHA_TEST_DATABASE_URL`; after each tier, the snapshot drift check | `setup-rust.sh`, `backend-tests.sh`, `start-postgres.sh`, `wait-for-tcp.sh` |
| `lint-rust` | `cargo fmt` (backend strict, agent against a baseline) and `cargo clippy --all-targets` (backend and agent, against baselines) | `fmt-gate.sh`, `clippy-gate.sh` |
| `audit-rust` | `cargo audit` of both lockfiles against committed, owner-accepted baselines | `audit-gate.sh` |
| `test-frontend`, `audit-node`, `build*`, `build-agent-*` | unchanged | |

VEZHA-54 (no backend test ever ran in CI): the old job built `Dockerfile.tests`, but BuildKit skipped
its `test` stage (nothing in the final stage depended on it), and the context needed `.docker-certs/`.
`ci.yml` no longer uses that path: the tests run natively in `test-backend`, which also covers the
database tier (a `docker build` cannot reach a database). `Dockerfile.tests` is kept because
`release.yml` and the docker-compose `test` profile still build it: its final stage now copies a
marker out of the `test` stage, so building it really runs the plain tier on Alpine/musl and fails
when a test fails. `release.yml` itself is not touched.

The toolchain is pinned in `ci/RUST_VERSION` (the baselines are only valid for it; it matches
the `rust:1.93` of `Dockerfile.tests`). The workflow has `permissions: contents: read`, uses no
secret and no production credential or data; the only database is a throw-away container.

### The database tier

`start-postgres.sh` runs `neemle/pg.lite:18` **pinned by digest** (PostgreSQL 18.6, one static
executable, no shell), `POSTGRES_HOST_AUTH_METHOD=trust`, published on `127.0.0.1:54330` only.
The image has no `pg_isready`, so `wait-for-tcp.sh 127.0.0.1 54330 60 --postgres` waits by TCP
and then performs a Postgres protocol handshake (the port can be open while the server is still
starting); it fails with a clear message after the timeout and never hangs.
`backend-tests.sh` refuses to run when an environment switch that changes what the tests record
is set (`VEZHA_UPDATE_SNAPSHOTS`, `VEZHA_UPDATE_SNAPSHOT`, `VEZHA_CASE`, `VEZHA_TOPN_DEFAULT`,
`VEZHA_PROCESS_ENTRY_LIMIT`, `INSECURE_DEV_COOKIES`, `ALLOW_SELF_SERVE_REGISTRATION`,
`PROMETHEUS_BEARER_TOKEN`, `VEZHA_TIMESCALE_RETENTION_DAYS`), sets `NO_PROXY=127.0.0.1,localhost`,
uses plain `cargo test` (never nextest, see `rust-backend/TESTING.md`) and, at the end, fails if
`git diff -- '*.snap'` shows a change or a `.snap` file was created: update mode makes every
comparison pass, so a green run alone proves nothing about snapshots.

## Baselines (`ci/baselines/`)

A gate fails on anything **new**; it tolerates (and prints) anything that got better.

| File | Content | Fails when |
|------|---------|-----------|
| `clippy-backend.txt`, `clippy-agent.txt` | `<count> <lint> <file>`: warnings of `cargo clippy --all-targets` on Linux (unique locations; line numbers dropped) | a (lint, file) group is new or has more warnings |
| `fmt-agent.txt` | `<diff lines> rustfmt <file>`: the agent is not formatted yet | a file gets more diff lines in `cargo fmt --check`, or a clean file becomes unformatted |
| `audit-backend.txt`, `audit-agent.txt` | `<RUSTSEC id> <crate>` plus the **reason** as comment lines above it; vulnerabilities, unmaintained, unsound and yanked | an (id, crate) pair is not listed |

The backend is formatted (strict `cargo fmt --all --check`). Limitations: a fix and a new
warning of the same lint in the same file cancel out in the clippy count; the baselines
describe Linux only (code under `cfg(windows)` / `cfg(target_os = "macos")` of the agent is not
linted). The accepted advisories are tracked for remediation in VEZHA-52.

### Refreshing a baseline

Only when the owner accepts the new finding, or to lock in an improvement:

```sh
scripts/ci/clippy-gate.sh --refresh backend    # or: agent
scripts/ci/fmt-gate.sh   --refresh agent
scripts/ci/audit-gate.sh --refresh backend     # or: agent / all
git diff ci/baselines                           # review
```

`audit-gate.sh --refresh` keeps the reason of every retained entry and writes a `TODO(owner)`
comment for each new one: replace it with the reason before committing. A toolchain bump
(`ci/RUST_VERSION`) needs a refresh of the clippy and fmt baselines in the same commit.
Refresh with the pinned toolchain (see "Running locally") so the result matches CI.

## Running the scripts locally

They need bash, `cargo` (pinned toolchain), `python3` (standard library only) and, for the
agent clippy, `protoc` (`apt-get install protobuf-compiler`). The scripts are written for
Linux; on Windows run them in a Linux container:

```sh
# 1. a disposable Postgres on a Docker network
docker network create vezha-ci
PG_CONTAINER=vezha-ci-pg PG_NETWORK=vezha-ci scripts/ci/start-postgres.sh
# prints postgres://postgres@vezha-ci-pg:5432/postgres

# 2. the COMMITTED tree (autocrlf off: a Windows checkout would bring CRLF) streamed into a
#    clean container, which makes it a git work tree (the drift check needs one) and runs the job
git -c core.autocrlf=false archive HEAD | docker run -i --rm --network vezha-ci \
  -e VEZHA_TEST_DATABASE_URL=postgres://postgres@vezha-ci-pg:5432/postgres \
  rust:1.93 bash -c '
    mkdir /work && tar -x -C /work && cd /work &&
    git init -q && git add -A && git -c user.name=ci -c user.email=ci@example.invalid commit -qm checkout &&
    scripts/ci/setup-rust.sh &&
    scripts/ci/wait-for-tcp.sh vezha-ci-pg 5432 60 --postgres &&
    scripts/ci/backend-tests.sh all'

# 3. clean up: stop the Postgres container (the owner of the machine removes it)
docker stop vezha-ci-pg
```

Without Docker networks (Linux/macOS host): `scripts/test-db.sh start` (a long-lived container
on 127.0.0.1:54330, see `rust-backend/TESTING.md`), then
`VEZHA_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:54330/postgres scripts/ci/backend-tests.sh all`.
The gates (`fmt-gate.sh`, `clippy-gate.sh`, `audit-gate.sh`) need no database; run them the same
way (replace the last two lines of the container command, `clippy-gate.sh agent` needs
`apt-get install -y protobuf-compiler` first).

## What is NOT proven without a real GitHub run

Everything below was not (and cannot be) exercised without pushing; it was verified only as far
as noted. The scripts themselves were run in a Linux container (`rust:1.93`, Debian) against a
Postgres container on a Docker network, and `actionlint` / `shellcheck` pass.

- **Triggers and concurrency**: the unchanged `push` (every branch) and `pull_request` triggers,
  the `ci-${{ github.ref }}` concurrency group (the double run push + PR is VEZHA-62).
- **Hosted-runner behaviour of `docker run`**: that `docker` is present and can pull the image
  anonymously from Docker Hub, that `127.0.0.1:54330` is free, that the container gets the
  pinned digest on the runner's architecture (the digest is the linux/amd64 one; an arm64
  digest is unconfirmed; `ubuntu-latest` is amd64), and the startup time on that machine.
- **Permissions**: that `permissions: contents: read` is enough for every job (the macOS and
  Windows jobs pass `secrets.GITHUB_TOKEN` to `arduino/setup-protoc`; read access to releases of
  a public repo needs no extra scope).
- **Caches**: `Swatinem/rust-cache@v2` keys and hit rates (`workspaces`, `key`), the effect of
  the cache on timing; `cargo install cargo-audit` is not cached (compile time on a 4-core runner
  is unmeasured, about 70 s on the 24-core development machine).
- **Runner timing**: the DB tier took about 87 s of test time (86-93 s over four runs, plain
  tier 5-10 s warm) in the container on a 24-core machine;
  a hosted runner has fewer cores. The job limit is 30 minutes (`timeout-minutes`).
- **Ubuntu specifics**: `sudo apt-get install protobuf-compiler` on `ubuntu-latest` (verified
  on Debian only), the preinstalled `rustup`, `python3`, `timeout`.
- **Advisory database**: `cargo audit` fetches the RustSec database from GitHub at run time; a
  new advisory published after the baseline date fails the job by design.
- **Branch protection**: which of these checks are *required* is repository configuration.
- **`release.yml`** was not changed and not run: its `test-backend` job still builds
  `Dockerfile.tests` (now meaningful, verified here only by a local `docker build`; it still does not
  run the database tier). The pre-existing `actionlint` style note SC2129 in `release.yml` remains.
- **Docker Hub**: anonymous pull of `neemle/pg.lite` (rate limits, availability) on the runner.
- **`${{ !cancelled() }}` step conditions and `if: failure()` / `if: always()`** behave as intended
  (actionlint accepts them; their runtime effect is GitHub's).
