# CI (VEZHA-50, VEZHA-54)

Workflow: `.github/workflows/ci.yml`. All logic of the Rust jobs lives in `scripts/ci/`, so
every step can be run (and was verified) outside GitHub, in a clean Linux container.

## Jobs

| Job | What it does | Script |
|-----|--------------|--------|
| `test-backend` | pinned toolchain (`setup-rust.sh` first runs the pin guard and the guard meta-check, so this job fails on drift too, VEZHA-243); **plain tier** (`cargo test --workspace`, no database); starts the disposable Postgres, waits for it; **DB tier** (`cargo test -p vezha-backend -- --ignored --test-threads 8 --skip real_keycloak --skip real_redis --skip real_nats --skip mail_e2e --skip real_netfault`, the `#[ignore]`d integration tests; the backend tests that need a real Keycloak are the Keycloak runner's, the real-Redis ones the Redis runner's, the end-to-end mail tests the SMTP runner's) with `VEZHA_TEST_DATABASE_URL`; after each tier, the snapshot drift check | `setup-rust.sh`, `backend-tests.sh`, `start-postgres.sh`, `wait-for-tcp.sh` |
| `lint-rust` | first, the toolchain-pin guard (no workflow, Dockerfile or README says another Rust version than `ci/RUST_VERSION`), the meta-check that the guards themselves are still wired in (VEZHA-243) and the self-test of both; the self-test of the agent test gate (a fake `cargo`, no compile); then `cargo fmt` (backend strict, agent against a baseline) and `cargo clippy --all-targets` (backend and agent, against baselines) | `check-toolchain-pin.sh`, `check-ci-guards.sh`, `test-toolchain-pin.sh`, `test-agent-tests.sh`, `test-backend-tests.sh` (VEZHA-193, the floor check of `backend-tests.sh` against a fake `cargo`), `test-unused-deps.sh` (VEZHA-244, a fake `cargo-machete`), `test-audit-gate.sh` and `test-audit-gate-qa.sh` (VEZHA-224, the audit gate, its waiver expiry, Approval, horizon and Record checks against a fake `cargo`), `test-waiver-scope.sh` (the waiver scope check against a fake `cargo tree`), `test-baseline-guard.sh`, `test-check-rust-version.sh`, `test-start-postgres.sh`, `test-ci-paths.sh`, `test-agent-ports.sh` (VEZHA-208 S0: the planted violations of the host agent's ports-and-adapters guard `check-agent-ports.sh`, see "Agent ports and adapters" below), `test-ci-guard-calls.sh` (VEZHA-184, one step: the planted-failure self-tests of the baseline guard and the no-slack check, the Dockerfile Rust-tag check, the start-postgres retry / random port with a fake `docker`, the agent-build path filter with the audit cache key, and the check that `ci.yml` still calls `audit-gate.sh`, `check-waiver-scope.sh` and `test-waiver-scope.sh` without `continue-on-error`), `fmt-gate.sh`, `clippy-gate.sh` |
| `test-agent` | pinned toolchain, `protoc`; the host agent's unit tests (`cargo test --locked` in `agent/`, the Unix-only ones included: no Docker daemon, no database) with a time bound and a floor on the passed count (VEZHA-223) | `setup-rust.sh`, `agent-tests.sh` |
| `Agent tests (Windows)` (`test-agent-windows`, VEZHA-26 R1) | `cargo test --locked` for the agent on `windows-latest` (default features, not `enigo`), then the checks of the log: a `test result:` line, no failure, a passing test of `vnc::rdp::wire_tests::` and of `vnc::rdp_host::tests::`, and a floor on the number of passing `vnc::rdp::` plus `vnc::rdp_host::` tests (the `agent-windows-rdp` line of `test-floor.txt`). **Guarded by `if: github.event_name != 'pull_request'`**: it has never run on a Windows runner (it could not be run where it was written), so it is skipped on pull requests and cannot block one; it runs on pushes to branches and on main. **Not a required check until it has been green once on `windows-latest`**; then delete the `if:` line and add it to the required checks (see "Owner decisions" below). Windows runners count 2x against the quota | `windows-agent-tests-check.sh` (self-test: `test-agent-tests.sh`, in `lint-rust`) |
| `audit-rust` | the banned-crates check of both lockfiles, then `cargo audit` of both against committed, owner-accepted baselines; the `cargo-audit` binary is cached by its pinned version (VEZHA-184, see "cargo-audit cache and when the audit runs") | `audit-gate.sh` |
| `arch-gate` (VEZHA-39 A2) | pinned toolchain (`setup-rust.sh`); the self-test of the architecture gate (`test-arch-gate.sh`: unit tests and build of `tools/arch-check`, a planted dependency violation, a planted SQL literal and a planted raw-query call each shown red, the modes, no slack, the waiver and allowlist rules); then the gate on the repository: the dependency-direction check and the raw-SQL-outside-the-adapter check against `ci/arch/baseline.txt`, a NEW violation fails (see "Architecture gate" below) | `arch-gate.sh`, `test-arch-gate.sh` (and, by hand, `test-arch-gate-qa.sh`, `test-arch-gate-mutants.sh`) |
| `export-standalone` (VEZHA-59 M3) | pinned toolchain (`setup-rust.sh`); `scripts/ci/export-standalone.sh`: the allow-list export of the committed tree (export, overlay, secret and identity scan, workflow validator) into a temp directory outside the checkout, its structure and floors (the exported `ci/baselines/test-floor.txt` has the agent lines only, equal to the private ones), the self-tests of the exported tooling, then `cargo build --locked` and `agent-tests.sh` in the export alone, with `PROTOC` unset and a failing `protoc` first on `PATH` | `setup-rust.sh`, `export-standalone.sh` |
| `unused-deps` | **report only** (VEZHA-244): pinned toolchain, `cargo-machete` 0.10.1 installed `--locked`, then a source-text scan of `rust-backend/` and `agent/`; findings go to the log and the step summary and never fail the workflow (see "Unused dependencies (report only)" below) | `setup-rust.sh`, `unused-deps.sh` |
| `baseline-guard` | **pull requests only** (VEZHA-184): diffs `ci/baselines/*`, `ci/arch/baseline.txt` and the config `ci/arch/architecture.toml` against the base branch and fails when any of them got weaker (see "Baseline governance" and "Architecture gate" below); the PR label `baseline-accepted` is the owner's override | `baseline-guard.sh`, `baseline_guard.py` |
| `changes` | **pull requests only** (VEZHA-184): says whether the PR touches what the macOS / Windows agent builds depend on; both builds `need` it and run only on `agent=true` (see "Path filter and the `Dockerfile.tests` decision" below) | `changed-paths.sh` |
| `build-agent-macos`, `build-agent-windows` | pull requests that touch `agent/`, `proto/`, `ci/RUST_VERSION`, the `rust-version.sh` reader, `ci.yml` or an agent Dockerfile (VEZHA-184); never on a push, as before | `changed-paths.sh` (via `changes`), `rust-version.sh` |
| `agent-builds-ok` | **always runs** (VEZHA-184 QA fix): the ONE check to require for the macOS / Windows builds. Green when the builds ran green or were skipped because `changes` said no agent file changed (or on a push, where they never run); red when a build failed or was cancelled, when `changes` did not succeed, or when agent files changed and a build did not run green (see "Required checks and skipped matrix jobs" below) | inline `run:` of the job (no script of the pull request) |
| `test-frontend`, `audit-node`, `build`, `build-agent-linux`, `build-production` | unchanged | |

VEZHA-54 (no backend test ever ran in CI): the old job built `Dockerfile.tests`, but BuildKit skipped
its `test` stage (nothing in the final stage depended on it), and the context needed `.docker-certs/`.
`ci.yml` no longer uses that path: the tests run natively in `test-backend`, which also covers the
database tier (a `docker build` cannot reach a database). `Dockerfile.tests` is kept because
`release.yml` and the docker-compose `test` profile still build it: its final stage now copies a
marker out of the `test` stage, so building it really runs the plain tier on Alpine/musl and fails
when a test fails. `release.yml` itself is not touched.

The toolchain is pinned in `ci/RUST_VERSION` (the baselines are only valid for it). The workflow
has `permissions: contents: read`, uses no secret and no production credential or data; the only
database is a throw-away container. Every script is bash (`#!/usr/bin/env bash`, `set -euo
pipefail`, and a guard that says so when it is started with `sh`); the workflow calls them as
`bash scripts/ci/<name>.sh`. `.gitattributes` checks out every `*.sh` with LF (VEZHA-190:
`scripts/build-agent-*.sh` had been committed with CRLF, which fails `bash -n` and `shellcheck`), also
on a Windows machine with `core.autocrlf=true`.

**Rust version drift.** `ci/RUST_VERSION` (1.100.0) pins what these scripts run: tests,
fmt, clippy and audit. Since VEZHA-52 the other pins follow it: the Dockerfiles use `rust:1.100`
(`Dockerfile.production` and `docker/Dockerfile.agent-linux` through `ARG RUST_VERSION=1.100`;
the patch version floats), and the macOS and Windows agent jobs of `ci.yml` and `release.yml`
no longer float with `@stable`, so a new stable cannot change what those builds compile.
A toolchain bump changes the clippy and rustfmt baselines, see below.

**One source (VEZHA-190).** The workflows do not carry the version: the four agent jobs have a step
`bash scripts/ci/rust-version.sh` (prints and validates `ci/RUST_VERSION`, the same script
`setup-rust.sh` uses) and pass its output to `dtolnay/rust-toolchain` as `with: toolchain:`. That
action is pinned by revision (`@df2a88e9...`, its `master`): with the old `@1.100.0` form the ref is
a branch of the action repository whose only difference to `master` is a hard-coded toolchain, i.e. a
second place for the version. The Dockerfiles (`FROM rust:1.100-...`, `ARG RUST_VERSION=1.100`) and
the `README.md` stack table cannot run a script, so they keep a literal, and
`scripts/ci/check-toolchain-pin.sh` (first step of `lint-rust`, no Rust needed) fails when any
literal in `.github/workflows`, `.github/actions`, any `Dockerfile` / `Dockerfile.*` / `*.Dockerfile`
or `README.md` differs from `ci/RUST_VERSION` (MAJOR.MINOR for the Docker tags, the full version
otherwise) or when a `dtolnay/rust-toolchain` step does not take its version from the `rust-version`
step (the literal forms it reads: `rust:1.x`, `RUST_VERSION=1.x` / `: 1.x`, `RUSTUP_TOOLCHAIN`,
`rustup toolchain install|default 1.x`, `toolchain: 1.x` plain, quoted or in `[ ]`, and `Rust 1.x` in a
`README.md` table row only; it does not read a list with other entries, prose like `rustc 1.x` or `Rust 1.75`
(a README sentence or a Dockerfile comment is not a pin and does not block an unrelated documentation edit),
or `docker-compose.yml` / `stack/stack.yml` images). The same script also fails when a tracked `*.sh` is
CRLF in the index (`.gitattributes` converts on `git add`; the check catches what arrives by another route),
or when a Dockerfile is CRLF (in a git checkout: in the index, and `git check-attr` must give every tracked
Dockerfile `text` and `eol=lf`, so a later `-text` / `eol=crlf` rule is caught too; outside git: a CR in the
file; VEZHA-246: `Dockerfile.services`, `Dockerfile.tests` and `docker/Dockerfile.agent-{macos,windows}` were
CRLF, and a Windows `git add --renormalize` with `core.autocrlf=true` would have restaged them),
and `scripts/ci/test-toolchain-pin.sh` (the next step of `lint-rust`) plants a dozen mismatches in a copy of the
tree and checks that the guard fails on each (and stays green on the innocuous ones). The action revision
is `master` of 2026-11-15 (merge of PR #190); re-verify with `gh api repos/dtolnay/rust-toolchain/commits/<sha>`. The
Dockerfile ARGs are deliberately NOT fed from the file by the `docker/build-push-action` steps:
the ARG is MAJOR.MINOR (the patch floats), the file is MAJOR.MINOR.PATCH, and the local builds
(`docker compose`, `scripts/build-*.sh`) use the defaults anyway, so the guard is what keeps them
in step. A bump is: edit `ci/RUST_VERSION`, then the guard lists every other file to change.

**Guarding the guards (VEZHA-243).** A guard only protects while something runs it, and deleting
the `check-toolchain-pin.sh` / `test-toolchain-pin.sh` steps from `lint-rust` was invisible to
`actionlint` and to every other check (a drifted Dockerfile then passed CI). Two mechanisms, both
in plain scripts so they can be run in a container:

- `scripts/ci/setup-rust.sh` runs `check-toolchain-pin.sh` and `check-ci-guards.sh` before it
  installs anything, and it is the first step of `test-backend`, `lint-rust`, `test-agent` and
  `audit-rust`: a drifted pin fails every one of those jobs (the failing step is the toolchain
  install, the job is red, nothing else of it runs on the wrong toolchain). The two macOS /
  Windows agent build jobs do not call `setup-rust.sh` (they use `dtolnay/rust-toolchain`); the
  pin guard of the other jobs covers them, they have none of their own.
- `scripts/ci/check-ci-guards.sh` item 14 (VEZHA-36 O1a QA) holds the dependency-rule guards and the conformance guard of the
  same script (domain, application, adapter-postgres, adapter-nats, adapter-redis, adapter-keycloak, adapter-smtp, agent-ports, adapter-notify-http, adapter-crypto, conformance): the block that runs each is still there
  (`<var>=scripts/ci/<guard>` at column 0 and a `bash "$<var>"` call within 14 lines), the guard and its self-test are on disk,
  `ci.yml` has the plain line `bash scripts/ci/<self-test>`, no `exit` / `return` at column 0 hides the blocks, and **every
  `scripts/ci/check-*-deps.sh` and `check-*-ports.sh` on disk is in the table of that item: a new adapter slice adds its guard's row there** (and its block
  above and its self-test line in `ci.yml`), or the item says which one is missing. Before it, the self-tests of the guards ran
  on partial copies without a crate manifest, where each block does nothing, so a deleted block was green.
- `scripts/ci/check-ci-guards.sh` item 15 (VEZHA-36 O2 / O3 integration) holds the **self-test steps of `lint-rust`**. The self-tests
  of the CI scripts (baseline guard, Dockerfile Rust tag, start-postgres, agent-build path filter, guard-call checks, the six
  dependency-rule guards, the conformance guard) used to be one `run: |` block in one step; they are fork-bound shell of about 700 CPU
  seconds in all, so no single step limit could hold them, and a red step did not name the guard. Each one is now a step of its own
  (`run: bash scripts/ci/test-<name>.sh`, a limit of at least three times its measured CPU seconds, see `rust-backend/TESTING.md`,
  `## VEZHA-36 O2 and O3 integration`) and item 15 requires each of the thirteen in the job, unconditional, fatal and called once
  (the rule of the waiver-scope self-test: no `continue-on-error`, `if`, `|| true`, `exit`), so deleting or weakening a split step is
  red. Several scripts in one step stay legal (a `run: |` block of plain `bash scripts/ci/<name>` lines); item 14's plain line may be
  `bash scripts/ci/<self-test>` or `run: bash scripts/ci/<self-test>`. The job `lint-rust` has a limit of 60 minutes (it was 40).
- `scripts/ci/check-ci-guards.sh` (the meta-check; also its own step in `lint-rust`) fails when
  `ci.yml` job `lint-rust` has no step `run: bash scripts/ci/<name>` for each of
  `check-toolchain-pin.sh`, `test-toolchain-pin.sh` and `check-ci-guards.sh` (one line, no
  `|| true`, trailing comment or continuation line). A guard step may carry only the keys `name`,
  `id` and `timeout-minutes`: any other key (`if`, `continue-on-error`, `shell`, `working-directory`,
  `env`, `with`, a second `run`, in any spelling or quoting) and any job-level `if`,
  `continue-on-error`, `needs`, `strategy`, `container` or `defaults` (or top-level `defaults`)
  counts as a deleted guard, so a deleted, commented-out, skipped, non-fatal or re-shelled guard
  all fail. The same holds for the `run: bash scripts/ci/setup-rust.sh` step of each of
  `test-backend`, `lint-rust`, `test-agent` and `audit-rust` (a Rust job that stops calling it no
  longer runs the guards). The scan reads plain block-style YAML of any indentation width, LF or
  CRLF; a flow-style step (`- {run: ...}`), an anchor/alias or a step that is not a one-line
  `run: bash scripts/ci/<name>` is treated as missing (fails closed). It also fails when
  `setup-rust.sh` does not START (after its bash check, `set -euo pipefail` and `root=...`, which
  are the only lines allowed ahead) with the exact lines that run the two guards, one per line:
  they cannot sit in an `if false`, a function or a heredoc, behind an `exit`, `set +e` or a
  shadowing `bash()`; or when a clippy canary is gone: `rust-backend/clippy.toml` must have one
  `large-error-threshold = N` line and
  `crates/vezha-backend/tests/clippy_threshold_canary.rs` must keep `#[expect(clippy::result_large_err)]`
  above `pub fn canary() -> Result<(), [u8; N]>` with the same `N`, with no `cfg` / `ignore`
  attribute that compiles it out (the canary is the only thing that notices a raised threshold;
  a deliberate change moves both files, and the check follows, it holds no copy of the number).
  The host agent's `agent/clippy.toml` and `agent/tests/clippy_threshold_canary.rs` (VEZHA-246)
  are checked the same way, and are required (`require_agent_canary=1` at the top of the script;
  the switch is kept so the self-test can show both states: 0 would let a tree without both pass).
  The two thresholds are each pinned to their own canary, not to each other. It also fails on any
  `uses:` under `.github/` that is not pinned by a 40-hex commit SHA (VEZHA-245, "GitHub Actions pins"),
  and when the frontend dependency audit gate is weakened (VEZHA-23 QA-fix batch 2, section 5 of its
  header): `ci.yml` must hold exactly one `npm audit` step, a one-line `run: [cd DIR && ]npm audit`
  with `--omit=dev` and `--audit-level=high`, nothing after the command that could make it pass
  (`|| true`, `; true`, a pipe) and no `if` / `continue-on-error` on the step or its job.
  **Call requirement (VEZHA-184 and its QA fix).** `audit-gate.sh` and `check-waiver-scope.sh` (job `audit-rust`)
  and `test-waiver-scope.sh` (job `lint-rust`) must be CALLED, and the check is a whitelist, not a list of known
  bypasses: every line of the `run:` text of the step that holds the call must be `set -e` / `set -eu` /
  `set -euo pipefail` / `set -o pipefail` or `bash scripts/ci/<name>.sh [plain words]` (words are `[A-Za-z0-9_.]+`,
  so no `--refresh`); the step has no key besides `name` / `id` / `timeout-minutes` / `run`, exactly one `run:`, no
  folded `run: >` scalar, and no `exit` in any spelling (`exit  0`, `exit "0"`, `:; exit 0`, `false || exit 0`),
  `trap`, `set +e`, trailing backslash or a line that starts with `||` / `&&` / `|`; an `if false; then`, `if :`,
  heredoc or any other construct fails the whole step. The job has no job-level `continue-on-error` or `if`, and the
  script is INVOKED exactly once in the job (`bash` / `sh` / `source` / `. ` / a command position; reading it with
  `sed` does not count), so a clean decoy step next to a `continue-on-error` step that does the real run is red.
  `test-ci-guard-calls.sh` plants each of these. **The three pull-request jobs** (`baseline-guard`, `changes`,
  `agent-builds-ok`) must exist once, without `continue-on-error`, with their job-level `if:`, with `needs:` that
  keep the aggregate wired, with no `${{ }}` in a `run:` text and the labels read only through `env:` (see
  "Baseline governance" and "Required checks and skipped matrix jobs").
- `verify-action-pins.sh` (VEZHA-245, run by hand, **not** in CI) re-checks every pin against upstream
  with `gh`; `test-verify-action-pins.sh` is its self-test (the parsing and the judging of the API
  answers, with a fake `gh`: no network).
- `test-toolchain-pin.sh` covers both scripts: it plants each of those deletions and mismatches in
  a copy of the tree, and it runs `setup-rust.sh` in the copy with a fake `rustup`/`rustc`/`cargo`
  (no install, no network) to show that a bumped Dockerfile, a deleted `ci.yml` step or a deleted
  canary stops the job before the toolchain install. It blanks `GITHUB_ENV` for those runs (on a
  runner it names the real environment file, and the fake install would append
  `RUSTUP_TOOLCHAIN=...` to it). It needs GNU `sed` (`\n` in a replacement): `ubuntu-latest` has
  it, a macOS developer needs `gsed` first on the `PATH`. Neither guard script is run by the macOS
  or Windows jobs.

The self-test step is the one thing a `setup-rust.sh` run does not execute (it runs once per CI run,
in `lint-rust`): `check-ci-guards.sh` is what makes its removal fail every Rust job. What
this cannot stop: a change that removes a guard AND the meta-check's own checks in one commit; that
is review (a CODEOWNERS rule on `scripts/ci/`, `ci/` and `.github/workflows/` would make it
mandatory) and the required status checks, which are GitHub repository settings, not files here.
Also outside its reach: a guard script whose content was emptied (the self-test then fails, unless
it was emptied too), an `env: PATH` trick on a step other than the guard steps, and a `runs-on:`
label that no runner serves (the job hangs, it does not pass).

`if: always()` on the later `lint-rust` steps was considered and not adopted. After a failed guard,
`always()` would RUN `rustfmt` and `clippy` on the runner's preinstalled Rust (the toolchain install
did not happen), and their baseline diffs would bury the one real failure. The agent fmt and the
clippy steps already used `!cancelled()` so that one gate's failure does not hide the next; they now
read `!cancelled() && steps.setup-rust.outcome == 'success'`: still independent of each other, but
skipped when the toolchain step (which runs the guards) failed or was skipped. The guard failure is
then the only red step.

**Owner decisions and actions left by VEZHA-243 / VEZHA-246** (nothing here is enforced by a file):

- GitHub repository settings: make `lint-rust`, `test-backend`, `test-agent` and `audit-rust` required
  status checks, and add a CODEOWNERS rule for `scripts/ci/`, `ci/` and `.github/workflows/`. Without
  them one commit that removes a guard together with the meta-check's own checks is caught only by review.
- `Agent tests (Windows)` (VEZHA-26 R1) is deliberately NOT in that list: it is skipped on pull requests
  (`if: github.event_name != 'pull_request'`) and has never passed on `windows-latest`, and a required
  check that is skipped or red on every PR would block the repository. The rule: not a required check
  until it has been green once on `windows-latest`. After that: delete the `if:` line of the job in
  `ci.yml`, run it on a pull request, and only then add `Agent tests (Windows)` to the required checks.
  If its first run fails for a reason outside the RDP code, fix or exclude that test; do not weaken the
  checks of `windows-agent-tests-check.sh`. The floor (`agent-windows-rdp` in `test-floor.txt`) was read
  from a Linux run of the same modules; if the first Windows run counts differently, set the Windows
  count (a lower number is only right if tests are compiled out on Windows on purpose).
- Agent clippy threshold: keep `large-error-threshold = 177` in `agent/clippy.toml` (the backend's value,
  one number in both crates; the agent's `Status` is 8 bytes, so 177 is looser than the default 128 for
  the agent), or delete `agent/clippy.toml` and `agent/tests/clippy_threshold_canary.rs` and fall back to
  the default 128 (then also set `require_agent_canary=0` in `check-ci-guards.sh`; the case count of the
  self-test changes with it).
- Agent thread guard (VEZHA-26 E-VIEW-7): `agent/clippy.toml` lists `disallowed-methods` (every raw
  `std::thread` spawn and every tokio runtime builder) and `agent/Cargo.toml` denies the lint
  (`[lints.clippy] disallowed_methods = "deny"`): a thread or a runtime of the agent must be started through
  `agent/src/thread_heap.rs`, which hands the thread's heap back on the windows-gnu build. `clippy-gate.sh agent`
  runs it for Linux (a hit is an error, not a baseline entry); `scripts/ci/check-agent-thread-lint.sh` runs the
  one lint on the code that only exists on Windows (the step of the `Agent tests (Windows)` job; locally
  `bash scripts/ci/check-agent-thread-lint.sh --target x86_64-pc-windows-gnu` in a container with mingw). Since
  E-VIEW-8 it runs clippy twice: with `-D` (an error), and with `--force-warn`, a level no attribute in the source
  can lower (a group allow, `#[allow(clippy::disallowed_methods)]` or `#[expect]` over a raw spawn hides it from
  the `-D` run, not from this one): every report of the second run must be in `src/thread_heap.rs`, and a run that
  reports nothing is a failure. Its preconditions require every path of the list (the script, `clippy.toml` and
  the canary hold the same 11; the self-test compares the three). The list also holds `on_thread_stop` (it
  REPLACES the heap hook of a helper's runtime builder) and two raw OS thread starters (`libc::pthread_create`,
  `winapi::um::processthreadsapi::CreateThread`: foreign functions, `allow-invalid = true`); the text scan knows
  the names of those two and of `_beginthread[ex]` (no crate of the lockfile declares the CRT ones).
  `agent/tests/clippy_disallowed_canary.rs` has one `#[expect(clippy::disallowed_methods)]` per listed path: a
  path deleted from the list makes an unfulfilled expectation, a new warning the clippy gate rejects. A text scan
  in `thread_heap_tests.rs` backs it up for code of another `cfg`. Do not add `#[allow(clippy::disallowed_methods)]`
  outside `thread_heap.rs` (a test pins the list of allowances), and no `allow(clippy::all)` / `allow(clippy::style)`
  anywhere: a group allow hides `disallowed_methods` too (`no_clippy_group_is_allowed_anywhere_in_the_agent`).
  `check-ci-guards.sh` item 16 holds the Windows step (exactly one `bash scripts/ci/check-agent-thread-lint.sh` in
  job `test-agent-windows`, no `continue-on-error`, no step-level `if`, no `|| true`) and item 15 the self-test of
  the script (`scripts/ci/test-check-agent-thread-lint.sh`, a fake `cargo`, in `lint-rust`).
- `rust-backend/crates/vezha-backend/src/swagger.json` is CRLF in git. Its pin does NOT need that: `snapshot.rs` hashes the
  LF-normalised body, so an LF file gives the same digest. Left untouched; normalising it to LF (and
  adding it to `.gitattributes`) would stop a Windows `git add --renormalize` from restaging about 3,400
  lines. The other CRLF files in the index (`.gitignore`, `agent/Cargo.toml`, `agent/src/process/docker.rs`
  and five frontend files) are not scripts and break no tooling.
- The `ci/baselines/` floors are refreshed at the train gate, not by these tickets (the agent clippy
  baseline 28/22 is stale against the real 27/21, and the agent test floor 116 was below the 119 tests of
  the merged tree; the agent test floor was then 121, the 121 tests measured at the train-2 gate; it was 127 at the train-3 gate and is 147 since the train-4 gate).
- Optional: `.gitattributes` `eol` rules for `.github/**`, `*.toml` and `*.rs` (the meta-check tolerates
  CRLF there, so it is hygiene only).

### The agent tests (VEZHA-223)

Until VEZHA-223 no job ran the agent's `cargo test`: `ci.yml` built the agent and ran its fmt and clippy
baselines, so its 58 tests (14 of them added by VEZHA-196: the `docker_input` validators and the tests
that serve a fake Docker API on a unix socket) ran by hand only. The job `test-agent` runs
`bash scripts/ci/agent-tests.sh` (toolchain from `ci/RUST_VERSION` through `setup-rust.sh`, `protoc` from apt,
`Swatinem/rust-cache` with `key: agent-tests`, a cache written by `main` only, like the neighbours). The
script is built like `backend-tests.sh`:

- it runs `cargo test --locked` in `agent/` under GNU `timeout` (`VEZHA_CI_AGENT_TIMEOUT`, 900 s; the step limit
  is 20 minutes, the job 35), so a hanging test fails with "TIMED OUT after N s" instead of at the job limit;
- the run is green only when `test result:` lines exist, none reports a failed test, and the summed `passed`
  count reaches the `agent` line of `ci/baselines/test-floor.txt` (58, the true count at the introduction; 87 since the 11 tests, the 14 QA tests and the 4 TL tests of the agent upgrade download of VEZHA-225; 116 measured at the TRAIN 1 gate of 403d8c2; 121 measured at the train-2 gate of d2e46ee; 127 measured at the train-3 gate of 9d477b2; 147 measured at the train-4 gate of e62bd37, the current floor).
  Zero tests, no `test result:` line, or a count under the floor fail with the reason; a higher count passes and
  prints the line to raise the floor to ("raise it: set 'agent <n>'"). Lower the floor only in the commit that
  removes tests on purpose. The `agent` line must be there exactly once with 1 to 9 digits (two lines, or a 20-digit
  number, would make the comparison fail with status 2, which an `if` reads as "not below the floor": the check
  would be skipped; this is stricter than `floor_of` in `backend-tests.sh`, see "NOT proven");
- `RUST_TEST_NOCAPTURE` must be unset (the script refuses to start): it makes passing tests print their output into
  the stream the `test result:` lines are counted from. Exit 124 or 137 is called a timeout only when the bound
  has run out; 137 earlier (the out-of-memory killer) is reported as a failure of its own;
- Linux (or macOS) only: on another system the Unix-only tests are compiled out and the script refuses to run.
  The tests need no Docker daemon (the fake socket lives in a temp directory), no network and no root; they pass as
  root and as an ordinary user. `backend-tests.sh` reads only the `plain` and `db` lines of the floor file, so the
  `agent` line does not touch the backend tiers (the awk of its `floor_of` matches the first word exactly).

`test-agent` is not a `needs` of any other job, like `lint-rust` and `audit-rust`: it is a check of its own, and it blocks
a merge only if it is a required status check of the branch protection (a repository setting, not in this tree).
`release.yml` does not run the agent tests either (its `test-backend` is the only gate of its agent builds); making
the release wait for them is a separate change.

`scripts/ci/test-agent-tests.sh` is the self-test of the script. It runs in `lint-rust`, next to the pin guard's
self-test, because it needs no compile: it runs the script against a fake `cargo` that prints canned
`test result:` lines and checks the exit status and the message for the floor met exactly (no notice),
above the floor (the notice), counts summed over several test binaries, one test below the floor, zero tests
(also only ignored ones), no `test result:` line, a failing test and a compile error (`cargo` exits 101), a failed
count with exit 0, a hanging `cargo` (the timeout), an invalid timeout, a missing or non-numeric `agent` line,
a missing floor file and a missing `agent/` directory. The QA round (VEZHA-223) added: two `agent` lines, a 20-digit
floor, trailing blanks, CRLF line ends (fails closed), `058` (decimal), comment lines that name the tier, result
lines with `measured` / `filtered out` counts, a failed count in one of several binaries, a doc-tests binary with
no test, indented and mid-line `test result:` text (not counted), a result line on stderr, a 150000-line log,
`RUST_TEST_NOCAPTURE` and an argument (refused), exit 124 / 137 before the bound (a failure, not a timeout), a
`cargo` that ignores SIGTERM (ended by `--kill-after`, exit 137 after the bound), and that no temp directory is left
after a normal run, a failed run and a SIGTERM. It also checks that `cargo` is called as `cargo test --locked` in
`agent/` (and is not started at all on a bad floor or a refused variable), and that `test-floor.txt` has exactly one
`plain`, `db` and `agent` line as read by the real `floor_of` cut out of `backend-tests.sh`. It takes about 25 s
(one case waits for the 15 s `--kill-after`). It needs GNU `timeout` and refuses to start without it (on macOS:
`brew install coreutils`, gnubin first in `PATH`), because a `cargo` that ignores SIGTERM would otherwise hang it.

`scripts/ci/test-backend-tests.sh` (VEZHA-193) is the same for the floor check of `backend-tests.sh`, in `lint-rust` as well
(about 30 s, no compile, no database). It runs the real script in a throw-away git repository with its own floor file
(`plain 120`, `db 40`) and a fake `cargo` that prints canned `test result:` lines: a count equal to the floor passes, ONE test above it
fails ("the floor lags", and the message names the exact line to set), a count below it fails, counts summed over binaries (equal and
one above), zero tests, no `test result:` line, a failing test, both tiers (a lagging db floor is not excused by the plain tier; a lagging
plain floor stops the run before the db tier starts), a missing plain line or floor file, and the `agent` line (not this script's
business), every malformed floor file (a duplicated, non-numeric, zero-padded or 20-digit value fails; CRLF is read), and the slack switch: `FLOOR_SLACK` unset or 0 is strict, with 3 and 25 floor + slack passes and floor + slack + 1 fails, below the floor always fails, a non-number or three digits is refused before cargo runs. It pins that the script's default is `FLOOR_SLACK:-0`.

Locally (Linux, or a Linux container with `protoc`; see "Running the scripts locally" for the container form):

```sh
bash scripts/ci/test-agent-tests.sh   # the self-test, about 25 seconds
bash scripts/ci/agent-tests.sh        # the real run
```

### The database tier

`start-postgres.sh` runs `neemle/pg.lite:18` **pinned by digest** (PostgreSQL 18.6, one static
executable, no shell; the digest is the manifest list, i.e. the multi-arch index, with a
linux/amd64 and a linux/arm64 manifest), `POSTGRES_HOST_AUTH_METHOD=trust`, published on
`127.0.0.1:$PG_PORT` only, with `--rm`. The workflow names the container once, at job level:
`PG_CONTAINER=vezha-ci-pg-<run id>-<attempt>` and `PG_PORT=54330`; the start, the wait, the test
URL, the log step and the `docker stop` at the end (`if: always()`) all read those two values, and
a re-run or a reused self-hosted runner cannot hit "name in use". Without `PG_CONTAINER` the script
uses `vezha-ci-pg-<run id or pid>-<attempt>`.
The server is started with `-c max_connections=200` (VEZHA-238 sized it at 100 for a peak of about 60
connections at 8 threads; VEZHA-35 PG2c-1b measured the peak again after the repositories' pools came
into the test fixtures, 105 with 5165 samples at 200 ms, and the hosted tier met `too many clients` at
100: the value is the peak 110 plus 90 of headroom and a run must not depend on a default). The
harness checks `SHOW max_connections` once per process and fails every test database creation with
one message that names the fix when it is below 200 (`pg_test_harness::REQUIRED_MAX_CONNECTIONS`; `backend-tests.sh` repeats the message once at the end of the tier; a
test pins that `start-postgres.sh`, `scripts/test-db.sh` and `scripts/test-db.ps1` stay at or above
it). A test database that the harness could not remove after retries is logged as `pg_test_harness:
LEAKED DATABASE <name>` and `backend-tests.sh` fails the tier on that line (even when a later
cleanup of the same run recovered the database: deliberately strict). Plain tests in
`pg_test_harness.rs` run the real `backend-tests.sh` on canned logs (leak line, refusal, clean) and
a child test process (the leak line reaches the raw stderr of a passing test);
`scripts/ci/test-db-capacity.sh [CAP]` runs the whole tier against a real pg.lite started with a low
`max_connections` (default 20) and checks one message, no bare `FATAL: sorry, too many clients` (one without the harness's pointer), no leak
and no database left (not in the workflow: it needs a second Postgres).
**Retry and random port (VEZHA-184, F9).** The pull of the image from Docker Hub (anonymous, so rate-limited)
and the `docker run` are tried up to 3 times (`PG_TRIES`, `PG_RETRY_SLEEP` seconds apart, default 5); the pull
happens only when the image is not already local, so a cached image still starts offline; a failed `run` first removes
its never-started container (a plain `docker rm`, never `-f`) so the next attempt does not stop on "name in
use". When all tries fail the script exits with DOCKER'S OWN exit code (125 daemon error, 126 / 127 command not
executable or not found, 1), not a flat 1 (QA fix; `test-start-postgres.sh` pins 125, 7, 126 and a pull failing with 3,
including a real `docker run` that collides on a published port, and that `PG_RETRY_SLEEP` is honoured by a fake
`sleep`, with a mutant that drops the sleep). The default is unchanged: port 54330, the same `docker run` arguments (a test pins them). The optional
`PG_PORT=auto` publishes `127.0.0.1::5432` and reads the port Docker picked with `docker port`, so concurrent jobs
on one self-hosted runner cannot collide; the port is then not known beforehand, so take it from the URL that
the script prints (`url=$(bash scripts/ci/start-postgres.sh)`), the workflow keeps the fixed port. Before the
repository goes public the image still has to move to ghcr under the org or to the official `postgres` image pinned
by digest (an owner step: it changes `IMAGE` here, in `scripts/test-db.sh`, `scripts/test-db.ps1` and `TESTING.md`
together). `scripts/ci/test-start-postgres.sh` is the self-test (a fake `docker`; `START_POSTGRES_REAL=1` adds
real containers).
The image has no `pg_isready`, so `wait-for-tcp.sh 127.0.0.1 "$PG_PORT" 60 --postgres` waits by TCP
and then performs a Postgres protocol handshake (the port can be open while the server is still
starting); it fails with a clear message after the timeout and never hangs.

**Zero-test floor and time bound.** A tier only counts as green when it really ran tests: the
`test result:` lines must exist and the summed `passed` count must reach the committed floor in
`ci/baselines/test-floor.txt` (`plain 755`, `db 527`, `agent 116`, measured at the TRAIN 1 gate of 403d8c2; the train-2 gate measured `plain 1053`, `db 751`, `agent 121` at d2e46ee; the train-3 gate measured `plain 1167`, `db 901`, `agent 127` at 9d477b2; the train-4 gate measured `plain 1288` (1286 passed and the 2 failures of VEZHA-144, fixed in the gate fix: 1288), `db 977`, `agent 147` at e62bd37, which are the floors now committed; since VEZHA-193 a count ABOVE the floor fails the backend tiers too: the floor is raised in the commit that adds tests, the allowance is `FLOOR_SLACK` (default 0, strict), and the failure prints the line to set. THE RULE: on main (and the integration / gate branches) the floor equals the exact count; the integrator re-sets the floors in the merge commit after the last merge; any other branch or pull request may lag by at most FLOOR_SLACK (25 per tier, set in `ci.yml`, job `test-backend`), and a tier BELOW its floor fails everywhere. The agent script still only prints the line to raise the floor to). Each tier runs under GNU `timeout`
(`VEZHA_CI_PLAIN_TIMEOUT`, 1200 s, and `VEZHA_CI_DB_TIMEOUT`, 5400 s since 2026-12-04 (3900 s from 2026-12-01; 2071 tests: 2078 s on the first full hosted run, a timeout at 2400 s on the second; 2199 tests: 1975 s on the hosted run of 542cb7c5; 2220 tests: 4350 s in a container limited to 4 CPUs on a loaded host; the step limit of `ci.yml` is 95 min and the job limit 130 min): the database tier passed 1100 tests and took about 22 minutes on a hosted runner, which is why 1200 s timed it out on the run of 1794e329), so a Postgres that accepts TCP
and never answers fails the step with "TIMED OUT after N s" instead of hanging until the job limit;
the workflow also sets `timeout-minutes` on every long step.
`backend-tests.sh` refuses to run when an environment switch that changes what the tests record
is set (`VEZHA_UPDATE_SNAPSHOTS`, `VEZHA_UPDATE_SNAPSHOT`, `VEZHA_CASE`, `VEZHA_TOPN_DEFAULT`,
`VEZHA_PROCESS_ENTRY_LIMIT`, `INSECURE_DEV_COOKIES`, `ALLOW_SELF_SERVE_REGISTRATION`,
`PROMETHEUS_BEARER_TOKEN`, `VEZHA_TIMESCALE_RETENTION_DAYS`), sets `NO_PROXY=127.0.0.1,localhost`,
uses plain `cargo test` (never nextest, see `rust-backend/TESTING.md`) and, at the end, fails if
`git diff -- '*.snap'` shows a change or a `.snap` file was created: update mode makes every
comparison pass, so a green run alone proves nothing about snapshots.

## Unused dependencies (report only)

VEZHA-244. Neither the compiler's `unused-crate-dependencies` lint nor cargo notices a crate that is
declared and never used (VEZHA-190: QA planted an unused `itoa` and nothing warned; `async-trait` and
`thiserror` of the agent were found by grep only). The job `unused-deps` runs
[cargo-machete](https://github.com/bnjbvr/cargo-machete) over both workspaces so such crates show up
in a list.

**How it runs.** `scripts/ci/unused-deps.sh` takes `cargo-machete` from `PATH` (it installs nothing),
runs it once in `rust-backend/` and once in `agent/` (a scan per workspace root), prints one table
(root, crate, dependency, manifest) and a last line `unused-deps: N findings (report-only)`, and
appends the same table to the GitHub step summary (`GITHUB_STEP_SUMMARY`). The job installs the tool
with `cargo install cargo-machete --locked --version =0.10.1` (the `CARGO_MACHETE_VERSION` of the job
is the one place to bump; 0.10.1 is the current stable release on crates.io, published 2026-11-16,
not yanked) after `setup-rust.sh`, so it uses the pinned toolchain. Install and scan took 13 s and
under 3 s on the 24-core development machine; on a hosted runner the install is expected to take
about a minute, so it is not cached (the same choice as `cargo install cargo-audit` in `audit-rust`:
no cache key to keep right, nothing to poison). The job has `timeout-minutes: 15`.

**Report-only, three ways.** Findings never fail the script (it exits 0 whatever machete found).
Both tool steps and the job itself are `continue-on-error: true`, no other job `needs:` it, and it
is not a required status check, so a finding, a crates.io outage or a broken install cannot turn the
workflow red. The script exits 2 when the tool itself cannot run (not on `PATH`, crashed or killed,
or exit 1 with output it cannot read as a finding), so a broken tool shows as a failed (but
non-blocking) step instead of a clean "0 findings". `scripts/ci/test-unused-deps.sh`, a step of
`lint-rust`, proves each of these against a fake `cargo-machete` (findings, none, tool missing,
crash, killed, odd output, CRLF, odd names, an unwritable step summary). Its last section (VEZHA-244
TL) also keeps the workflow itself non-blocking: it reads `.github/workflows/ci.yml` and fails
`lint-rust` when the job `unused-deps` is missing or duplicated, loses its job-level or its scan
step's `continue-on-error: true`, or when any other job lists it in `needs:` (checked on the real
file and on planted drifts of a copy; block-style YAML only, anything it cannot place counts as
missing). Neither actionlint nor `check-ci-guards.sh` looks at this job, so without it a later edit
could turn the report into a gate by accident.

`continue-on-error` at the job level is the backstop for what the step flags cannot cover (checkout
or `setup-rust.sh` failing, a runner lost, the job timeout); GitHub documents it as preventing a
workflow run from failing when the job fails. In the normal case (a finding, a broken tool, a failed
install) only a step fails and the job itself is green. What the checks list shows for a job that
fails through the backstop was not observable outside GitHub (VEZHA-244 QA); no branch protection
should name this job as required either way. The price of the backstop is that a checkout or
toolchain failure confined to this one job does not turn the workflow red; that is accepted for a
report (the other jobs run the same checkout and `setup-rust.sh`, so a real CI-infra fault shows
there), and it is the reason to drop the backstop together with the step flags when the job becomes a
gate.

**What it sees.** machete is a text scan, not a compile: a dependency is reported when its crate
name appears in none of the crate's `*.rs` files (a mention in a comment alone does not count: QA
planted an unused `itoa` named only in a comment and it was reported). So it sees every `cfg`-gated
mention whatever the target: `scrap` (macOS only) is used in `agent/src/vnc/capture.rs` under
`cfg(target_os = "macos")` and is not reported on Linux; `wmi` (Windows) was dropped by VEZHA-52; the
other target-specific crates (`nix`, `winapi`) are not reported either. **The cfg blind spot:** the
scan does not evaluate `cfg`, so a target-specific dependency (say a `cfg(windows)` one) whose only
mention sits in code gated for another target (`#[cfg(unix)]`) is not reported (QA planted exactly
that with `smallvec`). It also reports, falsely, a crate that only generated code uses (the three findings below), and QA proved those by compiling a copy of `mock-agent` without `prost` and without `tonic-prost` (E0433 in the generated `vezha.v1.rs`). It is deliberately run
without `--with-metadata` (that needs `cargo metadata`, may rewrite `Cargo.lock`, and then reports the
build-dependencies `protoc-bin-vendored` and `tonic-prost-build` as unused, which they are not).

**Findings at the date of VEZHA-244 (2026-11-23, tree `fbc21d47`).** 3 findings, 0 true positives:

| Root | Crate | Dependency | Verdict | Reason |
|------|-------|------------|---------|--------|
| `rust-backend` | `mock-agent` | `prost` | false positive | the code generated by `tonic::include_proto!("vezha.v1")` (built by `build.rs` into `OUT_DIR`) derives `::prost::Message`; the text of `src/main.rs` only names `prost_types` and `proto::...` |
| `rust-backend` | `mock-agent` | `tonic-prost` | false positive | the generated gRPC client names `tonic_prost::ProstCodec` (`codec_path` of `tonic-prost-build` 0.14); `src/main.rs` never writes `tonic_prost` |
| `agent` | `vezha-agent` | `tonic-prost` | false positive | the same generated client code (`tonic::include_proto!` in `src/grpc/mod.rs`) |

`async-trait` and `thiserror` (the two true positives that motivated the ticket) are gone since
VEZHA-190, and `scrap` / `wmi` are not findings (above). So the list to act on today is empty: the
three lines above show in every run until an ignore entry exists, and a **new** line is the signal.
`vezha-backend` and the `agent`'s own `prost` (used by tests) are clean.

**Owner notes.**
- The false positives can be silenced with `[package.metadata.cargo-machete] ignored = ["prost",
  "tonic-prost"]` in `rust-backend/crates/mock-agent/Cargo.toml` and `ignored = ["tonic-prost"]` in
  `agent/Cargo.toml`. VEZHA-244 did not add them: it may not touch a product manifest, and a
  report that is red by design on three known lines is only a nuisance while nothing gates on it.
  Do it in a ticket that may edit those manifests, before any gate.
- To promote it to a gate later: first add the ignore entries above (so the baseline is empty), then
  make `unused-deps.sh` exit 1 when `total` is greater than 0 (keep exit 2 for a broken tool), drop
  `continue-on-error` from the job and from both tool steps (a gate that can be skipped is no gate),
  update `test-unused-deps.sh` (its case 1, the "no `exit 1`" check and the section that keeps the
  workflow non-blocking state today's report-only contract), and add the job to the required status
  checks. An allow-list in
  `ci/baselines/` is not the way: the ignore list lives next to the crate in its `Cargo.toml`, where
  the reason is reviewed with the dependency.
- The findings are **not** in `ci/baselines/` (no file there, no refresh): a baseline file is for
  gates that compare against it, and this job compares with nothing.
- A machete bump is a one-line change of `CARGO_MACHETE_VERSION`; re-run the script in a container
  (`cargo install cargo-machete --locked --version =X`, then `bash scripts/ci/unused-deps.sh`) and update
  the findings table above.

## GitHub Actions pins (VEZHA-245)

**Policy.** Every `uses:` in `.github/` (the three workflows, and any composite action added later)
names a third-party action by the full 40-hex lowercase commit SHA, never by a tag or a branch:
`uses: actions/checkout@<40 hex> # v4.4.0 (v4), 2026-07-16`. A tag such as `@v4` is a pointer its
owner can move at any time, and every run would then execute the moved code with this repo's token
(and, in `release.yml`, with `packages: write` and the release secrets). The trailing comment is the
convention for humans: `# <exact release> (<floating major the old line used>), <commit date>`;
`dtolnay/rust-toolchain` has no releases and is pinned to a dated `master` commit (VEZHA-190).
`scripts/ci/check-ci-guards.sh` (section 4 of its header; run by every Rust job through
`setup-rust.sh` and as a `lint-rust` step, so it is guarded like the other checks) fails on anything
else: a tag, a branch, a 39- or 41-char or uppercase ref, a missing `@`, an expression, an alias, a
flow-style `{uses: ...}` or a multi-line value (these cannot be read, so they fail closed). Exempt:
`uses: ./.github/...` (a local action or reusable workflow of this repo: it is scanned like the rest
and reviewed in the same commit); a local path elsewhere, or with a `..` segment, fails, because the
steps of such an action would not be scanned. Symlinked `*.yml` under `.github/` are scanned; a
dangling one fails. `docker://image` is not exempt, it passes only with `@sha256:<64 hex>`. A line
that only looks like `uses:` inside a `run: |` script (a heredoc that writes a workflow) is flagged
too: the scan is line based and fails closed, so rename it. The self-test (`test-toolchain-pin.sh`,
the `pins:` cases) plants each of these in a copy of the tree. **The guard checks the form of the pin
only.** It cannot tell a SHA with one wrong nibble, or the SHA of another commit, from the right one:
that is proven by the first CI run (the job's "Set up job" step fails on a SHA that resolves nowhere,
which catches a typo) and, for the tag-to-commit and fork questions, by
`scripts/ci/verify-action-pins.sh` (below).

**Re-verifying the pins.** `bash scripts/ci/verify-action-pins.sh` (by hand, needs `gh auth login`, not
in CI) checks every distinct pin: the commit exists, its committer date is the date in the comment, the
tag or branch named first in the comment resolves (an annotated tag dereferenced) to exactly that
commit, and `compare/<tag>...<sha>` is `identical` (`identical` or `behind` for a branch pin such as
`dtolnay`). It reports whether the floating major in the comment still points at the pinned commit (a
moved major is not a failure: that is what Dependabot bumps). Its self-test is
`scripts/ci/test-verify-action-pins.sh`. The same by hand, with OWNER/REPO and TAG from the pinned line
and its comment:

```bash
# 1. the commit the tag points to (a lightweight tag points at the commit, an annotated one at a tag object)
gh api repos/OWNER/REPO/git/ref/tags/TAG --jq '.object.type + " " + .object.sha'
# 2. only when the type is `tag`: dereference it to the commit
gh api repos/OWNER/REPO/git/tags/<sha from 1> --jq .object.sha
# 3. the commit exists, and its date (the date in the comment). NOT sufficient alone: see below
gh api repos/OWNER/REPO/commits/<commit sha> --jq '.sha + " " + .commit.committer.date'
# 4. the commit sha must equal the pinned one; for a floating major (v4), which release is it?
gh api "repos/OWNER/REPO/git/matching-refs/tags/v4." --paginate --jq '.[] | .ref + " " + .object.sha'
#    (compare each sha, dereferenced as in 2 when annotated, with the pinned commit)
# 5. REQUIRED: the pinned commit is part of the upstream history of the tag
gh api repos/OWNER/REPO/compare/TAG...<pinned sha> --jq '.status'   # identical (behind, for a branch)
```

**A fork-network commit resolves too.** GitHub answers `repos/OWNER/REPO/commits/<sha>` and runs
`uses: OWNER/REPO@<sha>` for a commit that exists only in a FORK of OWNER/REPO (checked on 2026-11-23
with a commit of a fork of `actions/checkout`: the upstream commits API returned it, while `compare`
against the upstream tag said `diverged`). So "the commit exists in the upstream repo" (step 3, and the
"Set up job" step of a CI run) does not prove that the SHA is upstream code; step 5 does. Anyone can
open a fork, push a commit and hand out its SHA: run `verify-action-pins.sh` on every pin that a person
or Dependabot changes. `arduino/setup-protoc` publishes `v3` as a **branch** (equal to the `v3.0.0` tag
today), so check it with `git/matching-refs/heads/v3` as well; the script looks for a tag first and
then for a branch of that name.

**How Dependabot moves them.** `.github/dependabot.yml` (ecosystem `github-actions`, directory `/`,
weekly, all updates in one grouped pull request, at most 5 open) proposes the bump of the SHA and its
trailing comment together. A pull request from Dependabot is reviewed like code: run
`verify-action-pins.sh` on its branch, read the upstream release notes and diff (`compare/OLD...NEW`),
and fix the comment by hand when Dependabot leaves the date or the `(vN)` part stale (the comment here
is richer than the plain `# v4.4.0` that Dependabot writes; how it rewrites it was not observed: no
Dependabot run happened in this verification). The guard keeps passing, because a Dependabot pin is
again a 40-hex SHA; a pull request that puts a tag back fails `lint-rust` and every other Rust job.
`directory: "/"` covers `.github/workflows`; a composite action added later under `.github/actions/<x>`
needs its own `directories` entry. Dependabot needs the repository's "Dependabot version updates"
setting enabled (a repository setting, not a file: not proven by this tree). `dtolnay/rust-toolchain`
is pinned to a dated `master` commit, not to a release: Dependabot is not expected to propose a bump
for it (not observed), so move it by hand (`verify-action-pins.sh` checks it as a branch pin). Run
`release.yml` or `cleanup-ghcr.yml` by `workflow_dispatch` only on purpose: both act for real (the
first builds and pushes images to GHCR, including `latest`, and may create a release; the second
deletes package versions).

## Baselines (`ci/baselines/`)

A gate fails on anything **new**; it tolerates (and prints) anything that got better.

| File | Content | Fails when |
|------|---------|-----------|
| `clippy-backend.txt`, `clippy-agent.txt` | `<count> <lint> <file>`: warnings of `cargo clippy --all-targets` on Linux (unique locations; line numbers dropped) | a (lint, file) group is new or has more warnings |
| `fmt-agent.txt` | `<diff lines> rustfmt <file>`: the agent is not formatted yet | a file gets more diff lines in `cargo fmt --check`, or a clean file becomes unformatted |
| `audit-backend.txt`, `audit-agent.txt` | `<RUSTSEC id> <crate>` plus the **waiver record** (rulebook 5.3.3: `# Waiver`, `# Scope`, `# Rationale`, `# Risk`, `# Controls`, `# Expires`, `# Approval`, `# Record`, `# Follow-up`, one line each, plus `# Scope-targets` (below); entries with no blank line between them share one record) as comment lines above it; vulnerabilities, unmaintained, unsound and yanked | an (id, crate) pair is not listed, a reported pair has an incomplete record, its `Expires` date is today or past (UTC) or more than 180 days away, its `Approval` is a placeholder (pending, tbd, todo, x, n/a, none), shorter than 20 characters or names no source, or its `Record` is not a tracker comment id (UUID) (VEZHA-224; `test-audit-gate.sh` and `test-audit-gate-qa.sh` are the self-tests) |

**Waiver scope (`# Scope-targets:`, `check-waiver-scope.sh`).** A waiver's prose says where its crate is compiled; the audit gate keys on `(id, crate)` and cannot see that. Each waiver therefore declares, in one machine-readable line, the target triples where the crate is expected (`x86_64-pc-windows-msvc, x86_64-pc-windows-gnu; features=enigo`) or `none` (a crate in no shipped target). Job `audit-rust` runs `check-waiver-scope.sh` after the gate: for every waiver crate (version from `agent/Cargo.lock`, which must hold exactly one) and each of the eight targets of `SHIPPED_TARGETS` it runs `cargo tree --locked --features <f> --target <t> -i <crate>@<version> --manifest-path agent/Cargo.toml` and fails when the crate is in a target the waiver does not declare (its reachability argument does not cover it), is missing from a declared one (stale waiver), or when a workflow names a target that is not in the list. It needs the network. The backend baseline holds one waiver (RUSTSEC-2026-0620, curve25519-dalek 4.1.3, expires 2027-02-23) and has no scope check. `WAIVER_TODAY=YYYY-MM-DD` overrides today's date for the self-tests only and is ignored when `CI=true` unless the test script also sets `WAIVER_TODAY_TEST_OK=1`.
| `banned-crates.txt` | one crate name per line, the reason in the comment lines above it (required) | `Cargo.lock` of the backend or the agent lists the crate (checked by `audit-gate.sh` before `cargo audit`, no network needed) |
| `test-floor.txt` | `plain <n>` / `db <n>` (backend tiers), `agent <n>` (the host agent) and `agent-windows-rdp <n>` (VEZHA-26 R1 QA-fix: the passing `vnc::rdp::` and `vnc::rdp_host::` tests that the `Agent tests (Windows)` job must see, read by `windows-agent-tests-check.sh` only): the passed tests of the tier, raised in the commit that adds tests | a backend tier ran fewer tests than the floor, or more than the floor plus `FLOOR_SLACK` (0 on main, 25 on a branch, VEZHA-193), none, or printed no `test result:` line; the agent tier fails only below its floor |

### Policy for `banned-crates.txt` (VEZHA-193)

The list is a decision, not a scan result, so it has its own rules (the file's header says the same in short):

- **Who may add an entry.** Any developer, in the commit that needs it, with a reason (below). It needs no
  owner approval, because a new entry only makes the gate stricter. The gate fails when a lockfile lists the
  crate, so the commit that adds the entry must already be free of it (`cargo tree -i <crate>` is empty in
  `rust-backend/` and in `agent/`) or must remove the dependency in the same commit.
- **Who may remove an entry.** Only the owner. A removal takes a crate back, which is the decision the list
  exists to keep; it is not cleanup, and a dependency that "needs it again" is not a reason (that dependency
  has to go, or the owner decides). The commit that removes a line names the owner's decision in its message
  and in the tracker item.
- **The reason is required and has a format.** Comment lines directly above the crate name, no blank line
  between them (`baseline.py` refuses a name with no comment lines above it, and a blank line drops the
  block): first the cause (an advisory id, or the decision: unmaintained, licence, a replacement), then what
  replaced the crate and where (so a reader knows what to use instead), then what must not pull it in again or
  who decides to take it back. One crate name per line, nothing else on the line, no duplicates. The gate
  prints the reason lines in its failure message, so write them for the developer whose build just failed.
- **Do not list the dependencies of a banned crate "to be safe".** `chrono` is banned; its own dependencies
  (`iana-time-zone`, `android-tzdata`, ...) are not, because they cannot enter a lockfile without a crate
  that needs them, and the chrono entry already stops chrono's route. Add such a crate only when it has come
  back by another route. `iana-time-zone` is the case in point: it left both lockfiles with chrono
  (VEZHA-52; none today). If a later change brings it back without chrono (another crate depending on it, a
  driver feature), the developer either removes that dependency or adds `iana-time-zone` with a reason line
  saying who pulled it in and why that is not accepted. A list that bans everything chrono once touched would
  fail for crates that are fine on their own.
- **Reason format, an example:**

  ```
  # <crate>: <RUSTSEC id or the decision> (<why>). Replaced by <what> (<where>).
  # <what must not pull it in again / who decides to take it back>.
  <crate>
  ```

The gates fail closed: a missing baseline file or a duplicated baseline entry is an error with one
clear line, and `clippy-gate.sh` rejects a report that is empty, not cargo JSON, or has no successful
`build-finished` / any `compiler-artifact` message (an exit-0 run that checked nothing is not "all
warnings fixed").

The backend is formatted (strict `cargo fmt --all --check`). Limitations: a fix and a new
warning of the same lint in the same file cancel out in the clippy count (a NOTICE for "same
count, different lines" would need a per-warning fingerprint in the baseline that changes with
every edit of the offending line, so it was deliberately not built); the baselines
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

`audit-gate.sh --refresh` keeps the waiver record of every retained entry and writes a `TODO(owner)`
comment for each new one: replace it with the reason before committing. A toolchain bump
(`ci/RUST_VERSION`) needs a refresh of the clippy and fmt baselines in the same commit.
Refresh with the pinned toolchain (see "Running locally") so the result matches CI.

### Known limits of the baselines (TL review of VEZHA-50)

- **Churn during refactors** (VEZHA-184: handled). The clippy and agent-fmt baselines are still keyed by
  `(lint, file)`. When code moves to another file (VEZHA-33..39) its warnings become new groups in the new
  file: refresh the baseline in the same commit; `baseline-guard` accepts such a refresh because it compares
  per-(lint, crate) totals, which a pure move leaves unchanged ("Baseline governance" below). A move into a
  NEW crate is a rise there and needs the label.
- **Slack** (VEZHA-184: closed). An improvement used to be tolerated and printed only. `clippy-gate.sh` and
  `fmt-gate.sh` now also FAIL when a group is better than the baseline records (`baseline_guard.py no-slack`),
  so the baseline is refreshed in the same change and no room is left for a later regression.
  `BASELINE_NO_SLACK=0` switches it off for local runs. Where several branches merge, whoever merges
  second re-runs `--refresh` (the same as the floors of `test-floor.txt`).
- **Equal count, different warnings.** A fix and a new warning of the same lint in the same
  file cancel out.
- **No guard on baseline edits** (VEZHA-184: the `baseline-guard` job and `.github/CODEOWNERS` are the guard; see
  "Baseline governance"). A new audit entry gets a `TODO(owner)` line, which the audit gate rejects since VEZHA-224
  as an incomplete waiver record, and `baseline-guard` rejects a new `TODO(owner)` and a new advisory pair on its
  own. What remains: nothing checks that a waiver record is true, that the owner approved it, or that a later
  `Expires` date is justified (the guard reads the pairs, not the record fields); and the guard only sees the diff
  against the base branch, so one commit that weakens a baseline AND carries the label, or that edits
  `baseline_guard.py` and `ci.yml` together, passes it; only a code-owner review (CODEOWNERS, below) reads that.
- **Audit key is `(RUSTSEC id, crate)`, not the version:** a second vulnerable version of an
  already accepted crate is invisible, and so is a second yanked version.
- **Test floors** (`test-floor.txt`, `agent` included) sum every `test result:` line (doc-tests and multiple
  binaries included). An equal count with different tests is not detected, and the "raise
  the floor" notice did not fail, so the floors lagged; since VEZHA-193 the backend tiers FAIL when the count is
  more than `FLOOR_SLACK` above the floor: 0 on main, 25 on a branch or pull request (see "Zero-test floor" above).
- **Agent lint coverage** is Linux without the `enigo` feature and without
  `cfg(windows/macos)` code.
- **Rust version.** `ci/RUST_VERSION` also pins the lint set: a bump changes the clippy and fmt
  results, refresh both baselines in the same commit. Every Dockerfile that builds Rust
  (`Dockerfile.production`, `Dockerfile.services`, `Dockerfile.tests`, `docker/Dockerfile.agent-*`)
  and the `README.md` stack table use the same major.minor (`rust:1.100`); the `dtolnay/rust-toolchain`
  steps of `ci.yml` / `release.yml` read `ci/RUST_VERSION` themselves. `scripts/ci/check-toolchain-pin.sh`
  (see "One source" above) fails when they drift apart.
- **`clippy::result_large_err` and `tonic::Status`** (VEZHA-190). `rust-backend/clippy.toml` sets
  `large-error-threshold = 177`: `tonic::Status` is 176 bytes (clippy flags an Err variant of `>=` the
  threshold; the default is 128), and boxing it would change the signatures the generated gRPC service
  traits fix. That replaces the module-wide `#![allow(clippy::result_large_err)]` of `grpc_modes.rs` (23
  sites), which also hid every future large error type of that module; now anything larger than a Status
  is flagged everywhere in the backend, `mock-agent` included. The agent has the same setup since VEZHA-246:
  `agent/clippy.toml` (threshold 177) and `agent/tests/clippy_threshold_canary.rs`; its allow on the generated
  client module (`agent/src/grpc/mod.rs`) is gone (it silenced nothing: the generated client methods are
  `async fn` under `#[allow(clippy::all)]`, and the agent's tonic 0.14 boxes `Status` to 8 bytes, so no
  agent function trips the lint even at the default 128; the 177 is the backend's value, kept for one
  threshold in both crates, and is looser than the default for the agent). The agent canary and
  `agent/clippy.toml` are covered by the meta-check `scripts/ci/check-ci-guards.sh` (VEZHA-243; see "Guarding
  the guards" above): both files are required there (`require_agent_canary=1`), so deleting either fails every
  Rust job. Owner decision: keep 177 for both crates, or delete `agent/clippy.toml` and the agent canary
  (and set `require_agent_canary=0`, or drop the agent line of the meta-check) to fall back to the stricter
  default 128, which needs no workaround for the agent.
  The former allows in
  `fake_agent.rs` and in `mock-agent`'s generated `proto` module were redundant under the threshold and are
  gone (QA of VEZHA-190: clippy unchanged at 171 in 26). A per-site allow on the 23 sites was not chosen: it would touch the
  file in 23 places while VEZHA-33..39 (the file moves) are still pending. The baseline is unchanged
  (backend 171 in 26; the train-2 gate measured 162 in 24, and the baseline file was deliberately not refreshed). Creating a `clippy.toml` is not tracked by cargo's fingerprint until a
  source file changes (a warm `target/` keeps the old result); editing or deleting an existing one is (QA of
  VEZHA-190, Rust 1.100). Touch a source file or run `cargo clean -p vezha-backend` when experimenting.
  `crates/vezha-backend/tests/clippy_threshold_canary.rs` pins the value: a 177-byte error under
  `#[expect(clippy::result_large_err)]`, so a threshold raised above 177 makes the gate fail on
  `unfulfilled_lint_expectations` instead of silently hiding larger errors; change the array length with
  the threshold.
- **Held-back dependency update: backend tonic 0.12 / prost 0.13** (VEZHA-52 phase 2). The agent
  moved to tonic 0.14 / prost 0.14 (it clears the rustls 0.22, webpki 0.102, h2 0.3 and pemfile
  advisories); the backend stays on 0.12 / 0.13 because 0.14 changes the `Debug` text of
  `tonic::Status`, which the ingress returns to the caller inside "failed to read first message: ..."
  (three rows of `grpc/handshake_first_message_matrix.snap`, a recorded, client-visible text). Everything else
  builds and passes with 0.14 (plain 205 and DB 151 of 152, at the time of VEZHA-52, long before the train-1 and train-2 counts above). No advisory is open on tonic 0.12 in the backend.
  Decision for the owner: accept the new text and re-record, or map the status ourselves. The wire
  contract does not depend on it: a real agent on tonic 0.14 and one on 0.11 both enrolled and streamed
  against the backend binary (plaintext h2c, as deployed behind Traefik, and TLS through nginx), and
  both against a backend built on tonic 0.14, kept on the local branch vezha52-p2-candidate-backend-tonic014 (commit 4f88e91, not for merge).
- **Held-back dependency update: reqwest 0.12 -> 0.13** (backend and agent, VEZHA-52 phase 2). No advisory is
  open on reqwest 0.12. By its feature definitions 0.13 replaces `rustls-tls` with `rustls`, which selects the
  aws-lc-rs provider (a C build; the Alpine / musl images and the Windows / macOS jobs would need a C toolchain
  or cmake) and `rustls-platform-verifier`, i.e. the operating system's trust store instead of the bundled
  webpki roots (a runtime image without a CA bundle would stop trusting the IdP, Telegram, the agent's upgrade
  server). That needs a deployment decision, so it was not tried. async-nats was bumped 0.47 -> 0.53 (no
  advisory, no source change); axum, hyper, lettre and tokio-postgres are already on their latest versions.
- **Agent TLS trust set across the tonic 0.11 -> 0.14 upgrade.** tonic 0.11 added the webpki roots
  implicitly and kept ONE `ca_certificate` slot (a second call replaced the first); 0.14 needs
  `.with_webpki_roots()` and accumulates CAs. `agent/src/grpc/{client,stream}.rs` keep the old trust set
  explicitly: webpki roots, plus the custom CA when configured, otherwise plus the CA chain minted at
  enrollment. Do not "simplify" this to two `ca_certificate` calls. A configured `custom_ca_path` that
  cannot be read is logged (warning) and treated as not configured: tonic 0.11 then used the default
  webpki roots for an `https://` endpoint, while tonic 0.14 refuses `https://` without any TLS config
  ("Connecting to HTTPS without TLS enabled"), which would cut a fleet agent off after the upgrade
  (`read_custom_ca`, `enrollment_tls` and `stream_tls`, covered by unit tests and a channel-level
  regression test in `agent/src/grpc/`).
- **Dates and instants (VEZHA-52 phase 3: chrono replaced).** chrono (RUSTSEC-2026-0543, unmaintained) is gone from
  both lockfiles. The backend talks to `time` 0.3 through `crates/vezha-domain/src/datetime.rs` (`Timestamp`,
  `Day`, `to_rfc3339`, the parsers, `add_months`, ...; VEZHA-34 D1 moved it there, and `crates/vezha-backend/src/datetime.rs` is
  the facade that re-exports it and adds the clock: `now`, `unix_now`; `ca.rs` is a known exception: it reads
  `time::OffsetDateTime::now_utc()` directly for certificate dates): the API output of every date-time field is the text chrono
  produced (`+00:00`, never `Z`; a fraction of 0, 3, 6 or 9 digits; a signed year outside 0..=9999) and the snapshots
  could never pin that (the normaliser turns every timestamp into `<ts>` and every date into `<date>`), so
  `datetime_tests.rs` does. Do not call `time` (or any date crate) outside that module. `time` has the `large-dates`
  feature on so that the facade can keep chrono's year range (-262143..=262142); the facade, not `time`, enforces it.
  The one recorded difference: a leap second (`:60`) is read as the first instant of the next minute (chrono kept it
  distinct and printed `:60` back). The agent has the same seam in `agent/src/clock.rs` (`Timestamp`, the access-log
  reader, the snapshot names, and the JSON of the watch configuration, which stays RFC 3339 with `Z` so that a
  `watch.json` written by an older agent still loads); `agent/src/clock/tests.rs` pins it. The agent no longer
  depends on `wmi` either (it was never used, and it was the other crate that pulled chrono in). `RUSTSEC-2026-0543`
  must not come back: `cargo tree -i chrono` is empty in both lockfiles, and `audit-gate.sh` fails when either
  lockfile lists a crate of `ci/baselines/banned-crates.txt` (chrono), with or without an open advisory.
- **Landing the formatting commit** `c975708`: land it on its own (merge or fast-forward,
  never squashed with the CI commits) and keep it listed in `.git-blame-ignore-revs`; a later
  in-flight branch can be replayed with
  `git rebase -x "cargo fmt --all && git commit -a --amend --no-edit"`.

## Baseline governance (VEZHA-184)

Findings F1, F2 and F3 of the TL review of VEZHA-50. Three pieces, none of them re-keys a baseline.

**1. `baseline-guard` (job of `ci.yml`, pull requests only; `scripts/ci/baseline-guard.sh` + `baseline_guard.py`).**
It compares every file of `ci/baselines/` in the working tree with the same file at the merge base of
`BASE_REF` (default `origin/main`; the job sets `origin/<base branch>`; it needs the history: `fetch-depth: 0`)
and fails when a baseline got WEAKER:

| File | Weaker means | Passes |
|------|--------------|--------|
| `clippy-*.txt`, `fmt-agent.txt` | the total of a lint in a crate rose (`crates/<name>/...` is a crate, the agent is one crate; a lint that is new in a crate rises from 0) | any change that leaves every (lint, crate) total equal or lower: a MOVE of warnings between files (new groups, higher and lower counts), a clean-up, a renamed file |
| `audit-*.txt` | a new `(RUSTSEC id, crate)` pair | removing a pair |
| `banned-crates.txt` | a removed crate (the policy above wants the owner's decision) | a new crate |
| `test-floor.txt` | a lowered or removed floor | a raised floor (the normal edit) |
| `rust-backend/crates/vezha-adapter-postgres/migrations/released-hashes.txt` (VEZHA-29 S-RAW-1b, handed to the guard as `migration-hashes.txt`) | a line of the base that changed or went: a released migration file was edited or removed (diesel records no checksum, so the edit would change a new database and not a migrated one) | new lines (a new migration's files, in the commit that adds it) |
| any file | a `TODO(owner)` line that the base does not have (an advisory accepted without its reason), a deleted file, a file of an unknown kind | comment and header edits |

An unreadable or malformed file, an unknown `BASE_REF` and a missing merge base (a shallow checkout) exit 2 and fail
the job: the guard never passes blind. The working tree is read, so a local run
(`bash scripts/ci/baseline-guard.sh`, after a `--refresh`) shows what the job will say.

**The override.** `BASELINE_ACCEPTED=true` turns every finding into a printed `ACCEPTED` line and exit 0. In the
workflow it is the PR label `baseline-accepted`, passed through `env:` (a label name is attacker-chosen text and
must never be interpolated into a `run:` script; the self-test checks that no `${{ }}` sits in that job's `run:`).
Only the exact value `true` counts. The job sees the labels of the event that started the run: add the label,
then push or close and reopen the PR (a re-run of the job keeps the old label list). Only users with triage or
write access can label; on a fork PR nobody outside the repository can. **Limitation: the label persists across
pushes.** The workflow does not run on the `labeled` event and the event payload carries label NAMES only (no
time stamps), so "the label is newer than the last push" cannot be checked: once applied, `baseline-accepted` also
accepts every LATER push of the same PR, including a later, worse one. Remove the label as soon as the accepted
push is in (the job prints every accepted change as an `ACCEPTED` line in its log, which is what a reviewer
reads), and treat a label that is still there when the PR merges as part of the review.

**Self-protection (the guard runs from the BASE).** The job runs from the merge ref, so a pull request could edit
`baseline-guard.sh`, `baseline_guard.py` or the job together with the baselines and be judged by its own rules. The
job therefore checks out the BASE commit a second time (`actions/checkout`, `ref:
${{ github.event.pull_request.base.sha }}`, `path: base`, the same pin as the first checkout) and runs
`base/scripts/ci/baseline-guard.sh` with `BASELINE_TREE` set to the pull request's workspace: the code and the rules
are the base branch's, the baselines and the history are the pull request's. While the base has no guard script
(the PR that introduces it) the job says so and uses the PR's own copy. `check-ci-guards.sh` fails when the
`baseline-guard`, `changes` or `agent-builds-ok` job is missing or renamed, when any of them (job or step) has
`continue-on-error`, when `baseline-guard` loses its `pull_request` condition, the base checkout, the
`base/scripts/ci/baseline-guard.sh` call or the `BASELINE_TREE` / `BASELINE_ACCEPTED` env lines, when a `${{ }}`
expression is interpolated into any `run:` text of these jobs, or when the labels are read anywhere but an `env:`
entry. What this does NOT cover: a PR that edits `ci.yml` itself (it can change the job, and `check-ci-guards.sh`
with it): CODEOWNERS review of `/.github/` and `/scripts/ci/` is the control for that, and the guard code of the base
is only as good as the base. `test-baseline-guard.sh` plants both holes (a neutered `baseline_guard.py` and a
replaced `baseline-guard.sh` in the same commit as a weakened baseline: the PR's own copy passes, the base's code
fails it).

**2. No slack (F2).** `clippy-gate.sh` and `fmt-gate.sh agent` fail when a group is BETTER than the baseline
records (they used to print it as tolerated). The fix and its `--refresh` go in one change, which the guard then
accepts (the totals did not rise). Together with 1 this closes the room that a clean-up used to leave for a later
regression. `BASELINE_NO_SLACK=0` disables it locally. The first run after merging this change fails if a
baseline is already stale (better than the tree) on that branch: refresh it once with the pinned toolchain
(`clippy-gate.sh --refresh`, `fmt-gate.sh --refresh agent`) and commit it. The change that introduced the check
refreshed `clippy-backend.txt` (171 -> 147) and `fmt-agent.txt` (2017 -> 1941), which were stale on its base; the agent
clippy baseline could not be run where that was done (no `libprotobuf-dev`), so it is the one that may still be stale.

**3. `.github/CODEOWNERS`** names an owner for `/ci/`, `/scripts/ci/`, `/.github/`, `/ci/arch/` and `/tools/arch-check/` (the
last two are the architecture gate, VEZHA-39 A2). The owner is the
placeholder `@OWNER-PLACEHOLDER`: replace it with the real user or team. The file only REQUESTS the review; making it
required is the repository setting "Require review from Code Owners" in the branch protection or ruleset of `main`,
and on a PRIVATE repository that needs a paid plan (GitHub Team or Enterprise). Without it the `baseline-guard`
check is the only automatic gate; make it (and `lint-rust`) a required status check in the same place.

**What this does not do.** It does not re-key the baselines (`(lint, file)` stays: equal count with a different
warning in the same file is still invisible), it does not read the justification of a `baseline-accepted` label,
and it does not stop one commit that rewrites the guard and the baseline together (CODEOWNERS review is for that).

**Deferred: F4 (format the agent).** One mechanical `cargo fmt` commit of `agent/`, after which `fmt-gate.sh agent`
switches to strict and `fmt-agent.txt` goes away, conflicts with every open agent branch; it is an owner-sequenced
step (after the agent branches merge), recorded in `rust-backend/TESTING.md`.

## cargo-audit cache and when the audit runs (VEZHA-184, F7)

`cargo install cargo-audit` took about 70 s locally and 3-6 minutes on a hosted runner, on every run. The
`audit-rust` job now reads the version that `audit-gate.sh` pins (`CARGO_AUDIT_VERSION=`, the one place to bump it)
and restores `~/.cargo/bin/cargo-audit` from `actions/cache` under the key
`cargo-audit-<os>-<arch>-<version>`. On a miss the gate installs it as before and the job saves it. A restored
binary that does not run (a runner image with an older glibc) fails `cargo audit --version`, which makes the
gate reinstall it: the cache can only save time, never change a verdict. `test-ci-paths.sh` checks that the
version sed and the key agree with `audit-gate.sh`.

**Not done, on purpose: running the audit only when a `Cargo.lock` changes, plus a nightly schedule.** The point
(a freshly published advisory must not turn unrelated PRs red) is real, but it does not keep the gate semantics:
(a) the nightly needs a `schedule:` trigger, which in `ci.yml` starts EVERY job each night unless every job gets
an `if:` (a dozen hunks in a file other branches edit), or a second workflow that repeats the audit job; (b) the
filter has to cover the lockfiles, `ci/baselines/audit-*.txt`, `banned-crates.txt`, `audit-gate.sh` and
`baseline.py`, or a baseline edit would go unchecked; (c) a new advisory would then surface on `main` the next night
and notify nobody who is looking at a PR. Decision: keep `audit-rust` on every push and pull request (cheap now
that the binary is cached). Revisit with the owner when the
repository is on a paid plan with a scheduled-workflow owner; the shape would be a separate `audit-nightly.yml`
that runs `audit-gate.sh all` on `schedule` and a path filter on the PR job built like the `changes` job below.

## Path filter and the `Dockerfile.tests` decision (VEZHA-184, F12 and cost)

**Agent builds.** `build-agent-macos` and `build-agent-windows` (10x and 2x on the quota) ran on every PR. The job
`changes` runs `scripts/ci/changed-paths.sh agent`: `agent=true` when the PR touches `agent/`, `proto/`,
`ci/RUST_VERSION`, `scripts/ci/rust-version.sh`, `.github/workflows/ci.yml` or `docker/Dockerfile.agent-*`; both builds
`need` it and run on `agent=true`. The script FAILS OPEN: if the changed files cannot be listed (no merge base,
shallow checkout) the answer is `true`. A push to `main` is not affected: these builds were already pull-request-only
(`if: github.event_name == 'pull_request'`, the comment above them gives the reason; `release.yml` rebuilds them on
every tag) and `changes` is pull-request-only too, so a push skips both exactly as before. `test-ci-paths.sh`
evaluates the two `if:` lines for a push to `main`, a push to a branch and a pull request, against `agent=true` and
`agent=false`, and fails when a push behaves differently from before or when anything runs that did not before.
The other cost items of the ticket (path filter for `build` / `build-production`, restricting push to `main`,
`CARGO_PROFILE_DEV_DEBUG=line-tables-only`, `arduino/setup-protoc`) are not done here.

**Decision for `docker build -f Dockerfile.tests` (F12).** `release.yml`'s `test-backend` builds it (plain tier on
Alpine/musl: +6-10 ubuntu minutes cold, because `type=gha` `cache-to` does not export `RUN --mount=type=cache`
targets), and PR CI tests glibc, so a musl-only failure would first show on a tag. Decision: a NIGHTLY build of
`Dockerfile.tests` on `main` (about 10 ubuntu minutes a night, the cheapest way to see a musl failure within a day),
not a per-PR build, with the path-filtered PR build (trigger: `Dockerfile.tests`, a `Cargo.lock`, a crate manifest)
as the alternative if a musl-only break ever slips past the nightly. It is NOT implemented in this item: a nightly
needs a `schedule:` workflow (which `ci.yml` must not get, see above), and an owner decision on who watches it.

### Required checks and skipped matrix jobs (VEZHA-184 QA fix)

A job that is skipped at job level (`if:` false, or a `needs:` that was skipped) reports a check called by its
UNEXPANDED `name:`. For the matrix job `build-agent-macos` that is the literal text `Agent macOS ${{ matrix.suffix }}`:
the checks `Agent macOS x86_64` and `Agent macOS aarch64` are never reported on a pull request without agent changes,
so a branch protection that REQUIRES either of them waits for a check that never comes and the PR hangs as Pending.

| Check name (as GitHub shows it) | Require it? |
|---------------------------------|-------------|
| `Agent builds (aggregate)` (job `agent-builds-ok`) | **YES: this is the check to require for the agent builds** |
| `Baseline guard (ci/baselines)` (job `baseline-guard`) | yes (pull requests; a push to a branch skips it, which a required check does not see: only PRs are gated); it reads `ci/arch/baseline.txt` too (see "Architecture gate") |
| `Architecture (dependency direction, no raw SQL outside the adapter)` (job `arch-gate`, VEZHA-39 A2) | **YES** (like `test-backend` and `lint-rust`). The job has no `if:` and no `needs:` and runs on every push and pull request, so a required check does not hang as Pending. **Making it required is the repository OWNER's step** (Settings -> Branches -> branch protection or ruleset for `main`, "Require status checks to pass"); no file of this repository can do it, and nothing here changes that setting |
| `Agent macOS x86_64`, `Agent macOS aarch64`, `Agent macOS ${{ matrix.suffix }}` | **NO: never required.** The first two exist only when the build ran; the third is what a skipped run reports and never completes |
| `Agent Windows x86_64` | **NO** (a skipped job with a plain name counts as passing, but it is covered by the aggregate and must not become the only gate) |
| `Changed paths (agent builds)` (job `changes`) | no: the aggregate fails when `changes` did not succeed |

`agent-builds-ok` has `if: ${{ always() }}` and `needs: [changes, build-agent-macos, build-agent-windows]`. Its verdict,
per event: on a pull request `changes` must have succeeded and `agent` must be `true` or `false`; with `agent=true` both
builds must be `success` (a build that was skipped because `test-backend` failed is red here too); with `agent=false`
each build must be `success` or `skipped`; on a push `changes` is skipped and the builds are `success` or `skipped`
(they never run). Anything else (a failed or cancelled build, an unknown value) is red. `test-ci-paths.sh` extracts the
job's `run:` text from `ci.yml` and runs it for every combination of event, `changes` result, agent flag, `test-backend`
result and build outcome, deriving the builds' results from their real `if:` / `needs:`, plus every raw combination of
the five inputs; `check-ci-guards.sh` fails when the job is renamed, loses `always()` or one of its needs, or gets a
`continue-on-error`. What only GitHub can show: how the check list looks in the branch-protection picker and that a
skipped matrix job really reports the unexpanded name (the reasoning above is GitHub's documented behaviour).

**Dependabot** for `github-actions` (weekly, one grouped PR) already exists (`.github/dependabot.yml`, VEZHA-245);
nothing to add, the pins are untouched.

## Architecture gate (VEZHA-39 A2)

The target structure of the backend (hexagonal layers, VEZHA-30) and the rule "no raw SQL outside the Postgres adapter" are
checked by `tools/arch-check` (a standalone Rust crate with its own `Cargo.lock`, built `--locked`) against the committed
layer map `ci/arch/architecture.toml`. Two checks matter for contributors:

1. **Dependency direction.** A crate or a module may use only the layers the map's `[[edge]]` list allows (`backend` ->
   `application` / `adapters` / `domain`, `adapters` -> `application` / `domain`, `application` -> `domain`), and `[[forbid]]`
   keeps drivers, the ORM, the web framework and the async runtime out of `domain` and `application` (rules `crate-edge`,
   `crate-cycle`, `forbidden-crate`, `forbidden-crate-use`, `layer-edge`, `banned-crate`, `unmapped-file`, `unmapped-crate`).
2. **Raw SQL.** An SQL-shaped string literal (`raw-sql-literal`), a raw-query call such as `query`, `execute`, `batch_execute`
   (`raw-sql-call`), SQL built with `format!` or `+` (`sql-interpolated`), a database handle outside the adapter
   (`db-handle-outside-adapter`) and an ORM escape hatch (`orm-escape-hatch`) are findings everywhere except the Postgres
   adapter crate (`sql_adapter_globs`), and even there raw SQL needs an `[[allow_sql]]` entry (rule `raw-sql-in-adapter`).
   SQL in test code is counted but informational. Since S-RAW-0 (VEZHA-29, owner decision 2026-12-13: no raw SQL at all, the
   existing statements included) three more rules close what those rules could not see, in the crates **outside and inside**
   the adapter: `diesel-raw-escape`, `sql-file-outside-migrations` and `embed-migrations-outside-adapter` (next section).

**The gate** is `scripts/ci/arch-gate.sh`, job `arch-gate`. It reduces the findings to `<count> <rule> <file>` and compares
them with `ci/arch/baseline.txt` (the grammar of `ci/baselines/clippy-*.txt`). Mode `ratchet` is the default and the CI mode
(`ARCH_GATE_MODE=report` prints and exits 0, for local use; `strict` fails on any finding and is the end state):

- a **new** `(rule, file)` group or a **larger** count fails (a violation moved to another file, a renamed or a split file is
  a new group until the baseline is refreshed);
- **no slack**: a group that got **better** than the baseline fails too, so the same change that migrates a file refreshes the
  baseline and the freed room cannot hide a later regression (the rule of `clippy-gate.sh`; `BASELINE_NO_SLACK=0` turns it off
  for a local run);
- `scripts/ci/arch-gate.sh --refresh` rewrites the baseline from the tree; it **refuses to raise** any count or add a group
  (exit 1, the increases are printed); an owner-accepted increase is `--refresh --allow-increase`, explained in the commit.
  Review `git diff ci/arch`; after a rebase regenerate the baseline, never hand-merge it. Raising a count by hand is equal to
  the baseline for the gate itself, so the PR guard `baseline-guard` (VEZHA-39 A2 QA fix) reads `ci/arch/baseline.txt` too (as
  `arch-baseline.txt`, by the BASE branch's code like the other baselines): **per `(rule, file)` group no new group and no
  higher count**; a decrease is fine, and a MOVE of a violation to another file is a new group, so it fails (unlike the clippy
  baselines, whose per-crate totals tolerate a move: for the architecture a move is exactly the violation). The owner's
  override is the label `baseline-accepted`, as for the others. The CODEOWNERS rules `/ci/arch/` and `/tools/arch-check/` ask
  the owner to review a change of the baseline and of the checker (a pull request runs its own copy of the checker).
- **no downgrade from the environment**: with `GITHUB_ACTIONS=true` the script exits 2 for `ARCH_GATE_MODE=report` and for
  `BASELINE_NO_SLACK=0`, so an `env:` of the job or the workflow cannot turn the check into a no-op; `check-ci-guards.sh` also
  refuses a job-level `env:` on `arch-gate`, a workflow-level `env:` that names `ARCH_GATE_*`, `ARCH_CHECK_*` or
  `BASELINE_NO_SLACK`, and a `paths:` / `paths-ignore:` filter on any trigger (it would skip the workflow for a change that
  touches only the filtered files).
- **the test hooks and the workflow are bound** (VEZHA-39 A2 TL fix): with `GITHUB_ACTIONS=true` the script also exits 2 for
  `ARCH_GATE_ROOT`, `ARCH_GATE_CONFIG`, `ARCH_GATE_BASELINE` and `ARCH_GATE_BIN` (an `env:` entry, or a line an earlier step
  wrote to the `GITHUB_ENV` file, would point the gate at another tree, map, baseline or checker such as `/bin/true`).
  `check-ci-guards.sh` refuses, besides the above: a `branches`, `branches-ignore` or `types` filter under `pull_request`
  (a pull request into another branch would run no job at all), a `branches-ignore` under `push` and any `push` `branches`
  other than exactly `["**"]` (the shape `ci.yml` has today, together with `tags-ignore`, which stays allowed), a
  flow-style `on:` block (it cannot be read there) and an `on:` block without `pull_request`. It also **binds the step list of
  the job `arch-gate`**: exactly `actions/checkout`, `setup-rust.sh`, `Swatinem/rust-cache`, `test-arch-gate.sh`,
  `arch-gate.sh`, in that order and nothing else (a step before the gate that writes `GITHUB_ENV` / `GITHUB_PATH` or edits a
  script is refused); a step may carry only `name`, `id`, `timeout-minutes`, `run` / `uses`, `with`. Block-style YAML only.
- **the config is half of the ratchet** (VEZHA-39 A2 TL fix): `ci/arch/architecture.toml` decides what the baseline counts, so
  the PR guard `baseline-guard` reads it too (as `arch-config.toml`, kind `arch-config` of `baseline_guard.py`, by the BASE
  branch's code) and fails when a pull request makes it **looser**: a rule added to `informational_rules`, a higher
  `size_limit_lines`, a new entry in `sql_adapter_globs` or `infra_allowed_layers` (a changed glob counts as new: it cannot
  be proven narrower, so it needs the owner), a `workspace_manifests` entry or the `banned_crates_file` that goes or changes,
  `same_layer` from `deny` to `allow`, a new `[[edge]]`, a `(layer, crate)` pair of `[[forbid]]` that is no longer forbidden
  (removed or narrowed), a new `[[allow_sql]]` / `[[ignore]]` / `[[test_glob]]`, a later `expires` of an existing waiver, a
  `[[module]]` glob or a `[[crate]]` mapped to another layer. Tightening, comment edits and a NEW `[[module]]` / `[[crate]]` /
  `[[layer]]` entry (new files must be mapped) pass. An unparseable file or a wrong type fails closed (exit 2, python >= 3.11
  for `tomllib`); the same label `baseline-accepted` is the one override (no new escape hatch). A pull request that
  introduces the kind is judged by the old base code, which does not read the file: see the checklist below.

**The application crate has a closed dependency list** (VEZHA-36 O0). `rust-backend/crates/vezha-application` (layer `application`: the
outbound ports, i.e. the traits `AgentGateway`, `EventBus`, `CacheStore`, `IdentityAdmin` / `TokenVerifier`, `Mailer`, `Clock`, held by
`AppState::ports`, plus the in-memory doubles and the contract suites behind the feature `test-support`) may depend on `vezha-domain`
(the one edge: application -> domain), `async-trait`, `bytes` and `uuid`; nothing else, and in particular no async runtime (not even
`tokio` with `sync`: the doubles run on a hand-written executor, so an adapter brings its own runtime) and no driver, framework or
integration client. `scripts/ci/check-application-deps.sh` is the closed list: it reads every dependency table of the manifest
(`dependencies`, `dev-dependencies`, `build-dependencies`, the `target.*` and `[x.NAME]` forms, dotted keys; no `package =` rename,
no `features` key on a dependency, no `[patch]`), the `[features]` table (exactly `default = []` and `test-support = []`), the
`vezha-application` entry of `rust-backend/Cargo.lock` (which lists dev-dependencies too), the workspace entries of `async-trait`,
`bytes` and `uuid` (no `features` key: Cargo unifies an inherited entry) and the text of `src/` (no runtime or client crate name, no
`std::net` / `fs` / `process` / `env`, a `use std::{ .. }` spread over lines included; no `std::thread` outside the test executor, no
sleep, no clock read, no random source, no `unsafe`); it also keeps `test-support` out of any normal dependency table of the other
crates and the domain from depending on the application. It needs no cargo, so `check-ci-guards.sh` runs it (item 11) in every Rust
job through `setup-rust.sh`; `check-application-deps.sh --cargo-tree` is the same rule against `cargo tree` (direct dependencies, and
the whole tree free of `tokio*` / `mio` / `socket2` / `getrandom` / `rand*`). `scripts/ci/test-application-deps.sh` is its self-test
(planted violations on a copy; run by the baseline-governance step of `ci.yml`). The arch gate maps the crate to the layer
`application` (`ci/arch/architecture.toml`, one `[[crate]]` and one `[[module]]` glob) and holds the closed edge set
(`application -> domain`).

**The NATS adapter crate has a closed dependency list** (VEZHA-36 O1a). `rust-backend/crates/vezha-adapter-nats` (layer `adapters`:
`NatsEventBus`, the `EventBus` port over `async-nats`) may depend on the two sibling crates `vezha-application` and `vezha-domain` (the closed
edges adapters -> application + domain), on the ONE client crate `async-nats` and on `async-trait`, `bytes`, `futures-util`, `tokio` and
`tracing`; dev additionally `uuid` (`v4`) and `vezha-application` with `test-support`. Every entry inherits from `[workspace.dependencies]`
(the backend's own versions): `async-nats` carries no `features` and no `default-features` key, so the adapter links the client with exactly the
feature set the backend does (the default one: the TLS provider is `ring`; `aws-lc-rs`, the C build the musl images refuse, stays out for the same
reason as the `reqwest` 0.12 hold above) and the lock gains only the package `vezha-adapter-nats` and its edges, no package. There is no MAC code
in the crate (`hmac`, `sha2` and `rand` are refused, and so are the envelope constants `VZN1` / `vezha-nats-v1` in code): the `VZN1` envelope stays
in the backend's `nats_auth` and reaches the adapter through the `Sealer` trait of the application crate. `scripts/ci/check-adapter-nats-deps.sh`
is the closed list: it PARSES the manifests (python3 3.11+, `tomllib`), checks the effective feature sets, the `[features]` table (none), build
scripts, any `[patch]` / `[replace]`, a source replacement in `rust-backend/.cargo/config.toml`, that no other workspace crate but `vezha-backend`
names `async-nats` or the adapter (the `[[forbid]]` entries of the arch gate keep the client out of the domain and application layers and cannot say
"adapters except this one"), the source text and the lock. Since VEZHA-36 O1b the backend's call sites go through the port: `async-nats` is allowed in
`vezha-backend` in the top-level `[dev-dependencies]` ONLY (the tests: the in-process NATS stub is a server the real client talks to; the allowance
in `[dependencies]` is gone: the ratchet of O1a), as a plain `{ workspace = true }` (rule 5 of the script). `check-ci-guards.sh` runs it (item 12) in every Rust
job; `check-adapter-nats-deps.sh --cargo-tree` is the same rule against the resolved graph (a local proof; it also compares the features cargo
resolves for `async-nats` in the adapter's and the backend's graph); `scripts/ci/test-adapter-nats-deps.sh` is its self-test (planted evasions on a
copy; run by the baseline-governance step of `ci.yml`). The adapter's tests against a REAL NATS server (`tests/real_nats.rs`, `qa_real_nats.rs`,
`real_nats_startup.rs`) and the backend's (`o1b_real_tests`, `real_nats` in the names, skipped by the database tier: `backend-tests.sh --skip real_nats`)
are `#[ignore]`d and need `VEZHA_TEST_NATS_URL`; the runner `scripts/ci/adapter-nats-tests.sh` runs both parts and fails unless passed equals listed in each; no
NATS service is wired into the workflows yet (the proposal is in `rust-backend/TESTING.md`, `## VEZHA-36 O1a`).

**The Redis adapter crate has a closed dependency list** (VEZHA-36 O2). `rust-backend/crates/vezha-adapter-redis` (layer `adapters`: `RedisCache`, the
`CacheStore` port over the `redis` client) may depend on the sibling crate `vezha-application` (the closed edge adapters -> application; it names no type
of the domain), on the ONE client crate `redis` and on `async-trait`, `bytes`, `tokio` (feature `time`), `tracing` and `uuid`; dev additionally `uuid` (`v4`),
`tokio` (`macros rt test-util net io-util`) and `vezha-application` with `test-support`. Every entry inherits from `[workspace.dependencies]` (the backend's
own versions): `redis` carries no `features` and no `default-features` key, so the adapter links the client with exactly the feature set the backend does,
and the WORKSPACE entry's own set is pinned by the script to `tokio-comp` + `connection-manager` (a TLS feature such as `tokio-native-tls-comp` would pull
OpenSSL, the cluster and sentinel features are another port): the lock gains only the package `vezha-adapter-redis` and its edges, no registry package.
`scripts/ci/check-adapter-redis-deps.sh` is the closed list: it PARSES the manifests (python3 3.11+, `tomllib`), checks the effective feature sets, the
`[features]` table (none), build scripts, any `[patch]` / `[replace]`, a source replacement in any `.cargo/config(.toml)` cargo reads, that no other
workspace crate but `vezha-backend` names `redis` or the adapter, and the lock. It also reads the SOURCE of the production files as a lexer would (comments
dropped, string literals kept): a key literal (`vezha:`) outside `src/keys.rs`, a command other than `SET` and `GET` (the port set; a pipeline, a script,
pub/sub, the typed command traits, a bare `cmd(`, an `include!` or `#[path]` are refused because the scan cannot read what they bring in), a command outside
`src/cache.rs`, `unsafe`, and a `*_tests` module without `#[cfg(test)]` (the QA of O2 added: the builder named in any form but `redis::cmd("..")`, a glob or
renamed import of the client, a literal that holds `vezha` or `hello-nonce` outside `keys.rs` once its escapes are decoded, raw byte and C strings read as raw
strings, a pub/sub or MONITOR connection). Since VEZHA-36 O2b `redis` is allowed in `vezha-backend` in `[dev-dependencies]` ONLY (the oracle of the VEZHA-21 equivalence tests and the raw client of
the real-Redis tests), with the entry exactly `{ workspace = true }` (no feature of its own): the backend's production code goes through the port (rule 5 of the script). `check-ci-guards.sh` runs it (item 13b) in every Rust job;
`check-adapter-redis-deps.sh --cargo-tree` is the same rule against the resolved graph (a local proof; it also compares the features cargo resolves for
`redis` in the adapter's and the backend's graph); `scripts/ci/test-adapter-redis-deps.sh` is its self-test (planted evasions on a copy; run by the
baseline-governance step of `ci.yml`). The adapter's tests against a REAL Redis (`tests/real_redis.rs`) are `#[ignore]`d and need `VEZHA_TEST_REDIS_URL`
(`scripts/ci/adapter-redis-tests.sh` runs them and fails unless the number passed is the number listed); no Redis service is wired into the workflows yet (the
proposal is in `rust-backend/TESTING.md`, `## VEZHA-36 O2`).

**The Keycloak adapter crate has a closed dependency list** (VEZHA-36 O3). `rust-backend/crates/vezha-adapter-keycloak` (layer `adapters`:
`KeycloakIdentity`, the `IdentityAdmin` and `TokenVerifier` ports over `reqwest` and `jsonwebtoken`) may depend on the two sibling crates
`vezha-application` and `vezha-domain`, on the TWO client crates `reqwest` and `jsonwebtoken` and on `async-trait`, `serde`, `serde_json`, `tokio`
(`sync`) and `tracing`; dev additionally `uuid` (`v4`), `tokio` test features and `vezha-application` with `test-support`. Every entry inherits from
`[workspace.dependencies]` and asks for no feature of its own: the adapter links each client with exactly the feature set the backend does, and the
guard PINS the two workspace entries (`reqwest`: `default-features = false` and exactly `json` + `rustls-tls`, the 0.12 hold above; `jsonwebtoken`:
the defaults and exactly `rust_crypto`), so the TLS provider stays `ring` and the lock gains only the package `vezha-adapter-keycloak` and its edges.
The source rule (`src/`, comment lines dropped) refuses the code that turns a check off or lets a call leave the configured host: the reqwest
`danger_*` switches, jsonwebtoken's `insecure_disable_signature_validation` / `validate_signature`, the any-host redirect policies (`Policy::limited`,
`Policy::default`: the adapter has its own, `Policy::custom`, which it must keep AND use: a `.redirect(` call in `src/http.rs`), a print or `dbg!`; and
`src/lib.rs` has `#![forbid(unsafe_code)]` on a line of its own. The QA of O3 closed what the first version let through (each was planted and passed): an
alias, glob or brace import of the redirect policies, a second HTTP client (`Client::new`, `reqwest::get`, a `Client::builder` outside `http.rs`: the
default policy follows any host), a stdout / stderr handle, a `#[path]` module or `include!` (code the scan does not read), and, in the production
files of `src/`, a proxy or resolver of its own, `std::net` / `fs` / `process` / `env` and every panic path (`unwrap`, `expect`, `panic!`); a
`[lib] proc-macro`, a `[[test]]` / `[[bench]]` / `[[example]]` target outside its own directory, and a BACKEND entry that adds features to `reqwest` or
`jsonwebtoken` (cargo unifies the features of a package across the workspace, so they reach the adapter's client) are refused too.
`scripts/ci/check-adapter-keycloak-deps.sh` parses the manifests (python3 3.11+, `tomllib`) and also checks the `[features]` table (none), build
scripts, any `[patch]` / `[replace]`, a source replacement in any `.cargo/config(.toml)` cargo can read, that no other workspace crate but
`vezha-backend` names `reqwest`, `jsonwebtoken` or the adapter, and the lock (one `reqwest`, one `jsonwebtoken`, no banned crate). The two clients are
allowed in `vezha-backend` until O3b has moved the last call site: that is the ratchet, and removing the backend's dependencies removes the allowance
(rule 5 of the script). `check-ci-guards.sh` runs it (item 13b) in every Rust job and item 14 pins that it cannot be switched off;
`check-adapter-keycloak-deps.sh --cargo-tree` is the same rule against the resolved graph (a local proof; it also compares the features cargo resolves
for both clients in the adapter's and the backend's graph); `scripts/ci/test-adapter-keycloak-deps.sh` is its self-test (planted evasions on a copy;
run by the baseline-governance step of `ci.yml`). The adapter's tests against a REAL Keycloak 26.1 (`tests/real_keycloak.rs`, run by
`scripts/ci/adapter-keycloak-tests.sh`) are `#[ignore]`d and need `VEZHA_TEST_KEYCLOAK_URL`; no Keycloak service is wired into the workflows yet (the
proposal is in `rust-backend/TESTING.md`, `## VEZHA-36 O3`).

**The SMTP adapter crate has a closed dependency list** (VEZHA-36 O4). `rust-backend/crates/vezha-adapter-smtp` (layer `adapters`: `SmtpMailer`
and `DisabledMailer`, the `Mailer` port over `lettre`) may depend on the sibling crates `vezha-application` and `vezha-domain` (the domain is not used
yet), on the ONE client crate `lettre` and on `async-trait`, `tokio` (the timer of the outer bound) and `tracing`; dev additionally `rcgen`, `rustls`
and `tokio-rustls` (the server side of STARTTLS and a throw-away test CA, for the recording server of the tests) and `vezha-application` with
`test-support`. Every entry inherits from `[workspace.dependencies]`. `lettre` is the closed feature set the backend already uses, with the defaults
OFF: `tokio1-rustls-tls`, `smtp-transport`, `builder` (rustls with ring and the bundled webpki roots; the defaults would bring `native-tls`, a C TLS
stack; `pool` would keep connections between sends, `hostname` would change the EHLO identity, `tracing` would make lettre log the dialogue, the AUTH
exchange included); the script refuses any other set in the workspace entry, and the two test-only TLS crates must be `default-features = false` with
`ring` (their defaults pull `aws-lc-rs`, the C build the musl images refuse and the lock bans). The lock gains only the package `vezha-adapter-smtp`
and its edges, no package. Beyond the manifests the script reads the SOURCE of the crate, outside comment lines: no certificate or host-name check
switched off (`dangerous_accept_invalid*`), no `Opportunistic` or implicit-TLS transport, no other authentication mechanism, certificate store, TLS
floor or EHLO identity (`ClientId` only as `ClientId::default()`), no transport at all (`AsyncSmtpTransport`, `starttls_relay` and `builder_dangerous` are refused since
VEZHA-36 O4b: the dialogue is driven with lettre's `AsyncSmtpConnection` in `src/mailer.rs`, so that the adapter knows how far a send got), no `unsafe`, no environment / file access
in `src/`, every `tracing` call of `src/` names no field but `class` (the adapter logs a word, never an address, a subject, a credential or a relay's
text, also not through a `"{var}"` capture in the format string), the settings type (it holds the password) has no derived `Debug`, and no other
crate's non-test source names `plaintext_loopback_for_tests` (the loopback switch that turns TLS off is for test files). `lettre` is named by the
adapter ALONE since VEZHA-36 O4b: the backend sends no mail and its address parser (`channel_config.rs`, `http/notifications.rs`,
`verification_mail_guard.rs`) is the adapter's `parse_mailbox`, so the allowance the backend had (rule 5 of the script) is gone; any other crate naming
`lettre`, in any table, under any name, is red. The QA of O4 added (cargo unifies the features of one package across the
workspace, so an entry of the client with a `features` key anywhere would change the lettre the adapter links): no `#[path]` / `include!` / proc-macro / out-of-tree test target, no conditional compilation but `#[cfg(test)]`, and, since O4b, the shape of the
connection in `src/mailer.rs` (ONE `connect_tokio1` whose TLS-parameters and local-address arguments are the literal `None`, ONE `.starttls(` inside
`if let Mode::StartTls(..) = mode`, `Mode::Plain` built once and only behind `is_loopback_host`, `.auth(` only with `DEFAULT_MECHANISMS`), no aliased or brace-imported `Tls` variant, no tracing span / `#[instrument]` / aliased macro, and
another crate's file may name the loopback switch only when cargo builds it for tests only (a crate-level `tests/` target or a module declared under
`#[cfg(test)]`, whatever its name). `check-ci-guards.sh` runs it (item 13c) in every Rust job and item 14 holds its row; `check-adapter-smtp-deps.sh --cargo-tree` is the
same rule against the resolved graph (it also compares the features cargo resolves for `lettre` in the adapter's and the backend's graph);
`scripts/ci/test-adapter-smtp-deps.sh` is its self-test (234 planted evasions on a copy; one of the thirteen split steps of `ci.yml`, item 15 holds it). The
adapter's tests that open a socket (`tests/*.rs`, against a recording SMTP server the tests start themselves and, in `qa_o4_*.rs`, against an independent
python relay, `tests/fixtures/qa_relay.py`, with `python3` on PATH) are `#[ignore]`d and run by `scripts/ci/adapter-smtp-tests.sh`, which fails unless the
number that passed is the number the binaries list; since O4b the same runner also runs the backend's end-to-end mail tests (`notify::mail_e2e_tests` of
`vezha-backend`: the two send paths through `Ports` into the adapter over real STARTTLS, against the scripted relay and the python one) and counts them the same way; they are not wired into the workflows yet (the proposal is in `rust-backend/TESTING.md`,
`## VEZHA-36 O4`).

**The HTTP notification adapter crate has a closed dependency list and a pinned client** (VEZHA-208 S7a). `rust-backend/crates/vezha-adapter-notify-http`
(layer `adapters`: fourteen `NotificationChannel`s, one file each under `src/channels/`, over ONE SSRF-hardened `reqwest` client in `src/client.rs`) may
depend on the sibling crates `vezha-application` and `vezha-domain`, on the ONE client crate `reqwest` (the workspace entry as it is: `json` and
`rustls-tls`, the defaults off; the guard refuses `cookies`, `http2`, `socks`, `blocking`, `stream`, `native-tls`, `hickory-dns`, which would replace the
guarded resolver or bring a C TLS stack), on `async-trait`, `hex`, `hmac`, `serde_json`, `sha2`, `tokio` (`time` and `net`: the outer bound and the
system lookup), `tracing` and `uuid` (no features); dev additionally `tracing-subscriber` (the test that captures a failed send's log) and `vezha-application`
with `test-support`. `check-adapter-keycloak-deps.sh` allows this crate to name `reqwest` (and only `reqwest`) next to the backend and the Keycloak
adapter; every other crate naming it, and every crate but the backend naming this one, is red. Beyond the manifests the script pins the client: ONE
`Client::builder()` with `redirect::Policy::none()` (reqwest's default follows ten redirects to any host, which walks around every address rule),
`.no_proxy()` (an environment proxy would do the connecting), `.dns_resolver(..)` (the guarded resolver of `src/resolver.rs` is the only way a name becomes
an address, and the connection goes to the addresses it vetted), `.https_only(..)`, `.pool_max_idle_per_host(0)`, the caller's connect and total
timeouts, the cap on the answer, and `check_url(..)` before every request; no `danger_*`, `.proxy(`, `.resolve(` / `.resolve_to_addrs(` (a pinned address
skips the resolver), second client, TLS floor or extra root; `reqwest::Error` is named once, as the argument of `classify_error`, and never formatted (its
text holds the URL); the ONE `tracing` call of the crate names a class word, the channel kind and a fixed detail; `HttpRequest` derives no `Debug`; the
address ranges are spelled in `src/ssrf.rs` only; `unsafe`, `#[path]`, `include!`, environment / file / process access, a raw socket and conditional
compilation but `#[cfg(test)]` are refused. The override that loosens the address rules for the loopback stub servers of the tests,
`HttpPolicy::local_test`, may be named only in test code (a crate-level `tests/` target or a module declared under `#[cfg(test)]`), in this crate and in every
other. `check-ci-guards.sh` runs the guard (item 13d) in every Rust job and item 14 holds its row; `check-adapter-notify-http-deps.sh --cargo-tree` is the
same rule against the resolved graph (it compares the features cargo resolves for `reqwest` in this crate's and the backend's graph);
`scripts/ci/test-adapter-notify-http-deps.sh` is its self-test (167 planted evasions on a copy; one of the fourteen split steps of `ci.yml`, item 15 holds
it). The crate's own tests (108) run in the plain tier of `backend-tests.sh`: the stub servers are on loopback inside the test process, so they need no network
and are not `#[ignore]`d.

**The secret cipher crate has a closed dependency list and a pinned shape** (VEZHA-208 S7b-2). `rust-backend/crates/vezha-adapter-crypto` (layer `adapters`: `AesGcmCipher`, the
`SecretCipher` port of `vezha-application` over AES-256-GCM and HKDF-SHA-256 from `ring`) is the ONE crate that does application-layer cryptography (rulebook 810.1). It may
depend on `vezha-application` (the port), `ring` (the workspace entry is EXACTLY `{ version = "0.17", default-features = false, features = ["alloc"] }`: the defaults add
`dev_urandom_fallback`, a silent fallback of the key and nonce source to /dev/urandom), `base64` and `zeroize` (no features: `derive` would bring a proc-macro crate); dev
additionally `vezha-application` with `test-support`. No other crate may name `ring` or another cryptographic library (the TLS stacks bring ring by themselves), only the
backend may name the crate, and `ring` is the ONE package of its name in the lock. Beyond the manifests the script pins the SHAPE of the cipher: `AES_256_GCM` is the only
AEAD named; `ring::aead` / `ring::hkdf` only in `src/aead.rs` and `ring::rand` only in `src/cipher.rs`; the nonce is the argument of the primitive and comes from the one
`NonceSource` whose production implementation is `SystemRandom`, a failing source is a failed seal, no other source of random bytes or time; the context and the key id are in the
additional data of EVERY seal and open (`vz1|<key id>|<context>`); an envelope over the size cap is refused before it is parsed; the data key is derived from the master with HKDF
(the profile's salt and info text) and the master is never the data key; key material derives no `Debug`, `Clone`, `Copy`, `PartialEq` or `Serialize` and is wiped
(`Zeroizing`); no logging of any kind, no print macro, no environment, file, process or socket, no `unsafe` (`#![forbid(unsafe_code)]`), no conditional compilation but
`#[cfg(test)]`; the seam that replaces the random source stays crate-private. `check-ci-guards.sh` runs the guard (item 13f) in every Rust job and item 14 holds its row;
`check-adapter-crypto-deps.sh --cargo-tree` is the same rule against the resolved graph (the features cargo resolves for `ring` when the crate is built alone are exactly
`alloc`); `scripts/ci/test-adapter-crypto-deps.sh` is its self-test (199 planted evasions on a copy; one of the sixteen split steps of `ci.yml`, item 15 holds it). The `[[forbid]]`
entry of the arch gate keeps `ring`, `aes_gcm` and `chacha20poly1305` out of the domain, the application and the backend layers. The crate's own tests (known-answer vectors of
AES-256-GCM and HKDF-SHA-256, tamper, context swap, rotation, a million seals without a repeated nonce, the contract suite of the port) run in the plain tier of `backend-tests.sh`.

**The domain crate has a closed dependency list** (VEZHA-34 D1). `rust-backend/crates/vezha-domain` (layer `domain`) may depend
on `time`, `uuid`, `serde`, `serde_json` and `sha2` (the last two since VEZHA-34 D3a2: `default-features = false`, `serde_json` with the feature `alloc` only, `sha2` with none, pinned by the script; its `--cargo-tree` mode also reads the whole tree for a random source and a runtime and the features cargo resolves) and, behind the optional feature `postgres` (recorded exception **E1**, below), `postgres-types`
and `bytes`; nothing else. The `[[forbid]]` list of the arch gate names the crates it knows (`tokio*`, `anyhow`, a driver, an
ORM, axum, tonic, the integration clients); `scripts/ci/check-domain-deps.sh` is the closed list: it reads the manifest (every
dependency of a normal or build table is allowed, the two E1 crates are `optional = true`, no `package =` rename, the feature
`default` is empty), the `vezha-domain` entry of `rust-backend/Cargo.lock` and the text of the production source (no clock read,
no `async fn` / `.await`, no tokio / anyhow / std::env / fs / net / process / thread / os / io, no `extern crate`, no aliased or globbed `std`,
no print macro, no `.elapsed(`; since VEZHA-34 D5 (QA-D4-02) the scan reads each file as ONE joined text and the `std::{..}` groups with
balanced braces, so a group or a path that rustfmt wrapped over several lines is read like the one-line form; since the D5 QA the `*_tests.rs`
exemption is sound in EVERY file: a `mod x_tests;` of any file, and a `#[path = "..._tests.rs"]` module under any name, must carry `#[cfg(test)]`,
a `#[path]` with `..` is refused, and `i . elapsed ()`, `async{` and `. await` are read like their usual spelling). It needs no cargo, so `check-ci-guards.sh` runs
it (item 10) in every Rust job through `setup-rust.sh`; `check-domain-deps.sh --cargo-tree` is the same rule against
`cargo tree -p vezha-domain -e normal --prefix none --depth 1` (a local proof). It also pins the backend's clock facade
`src/datetime.rs` (mapped to the `domain` layer, so the arch gate does not look at the clock it reads) to its four clock
functions, the feature `test-support` to `[dev-dependencies]`, and `uuid` to NO `features` key in the workspace entry it inherits and
to the one feature `serde` in the domain manifest (`v4` brings `getrandom`, and `--cargo-tree` also looks at the whole tree, not only
depth 1, for `getrandom` / `rand`; VEZHA-34 D3a QA; the `serde` feature since D5, for the telemetry payload: it brings the serde crates and no random source); the `[features]` table of the domain manifest may configure a feature of the
two E1 crates only (`crate/feature` and `crate?/feature` entries for `serde_json`, `sha2`, `uuid`, `time` would turn a feature on in
the production build that no dependency entry shows), a trailing comment is not read as manifest text and a
`[dev-dependencies.NAME]` table counts like any other (VEZHA-34 D3a2 QA); `--cargo-tree` also asks, with every feature of the crate on
(inverted `cargo tree -i`), that `serde_json` resolves `alloc` only and `uuid` `default` / `std` / `serde` only. With the feature `postgres` the
tree DOES hold `getrandom` / `rand` / `chacha20` (through `postgres-types` -> `postgres-protocol`, exception E1: no domain code calls them,
and no tokio / mio / socket2 comes with them); that tree is not asserted free of them. `scripts/ci/test-domain-deps.sh` is its self-test
(planted violations on a copy; run by the baseline-governance step of `ci.yml`). **E1**: `impl ToSql / FromSql for Timestamp /
Day` has to sit in the crate that owns the two types (orphan rule), so `datetime.rs` carries the `postgres` feature; the
baseline keeps the one `forbidden-crate` group of `vezha-domain/Cargo.toml` and the `forbidden-crate-use` group of
`vezha-domain/src/datetime.rs` as its record. Sunset: when the ORM adapter maps `Timestamp` <-> `time::OffsetDateTime` at the
row boundary (VEZHA-35 PG2+), the feature, the two optional dependencies and both groups go. The domain reads no clock: `now`
and `unix_now` live in the backend facade `src/datetime.rs`.

**The Postgres adapter crate has a closed dependency list** (VEZHA-35 PG0b). `rust-backend/crates/vezha-adapter-postgres` (layer
`adapters`) is the ONE crate that may name the ORM: `diesel` 2.4 and `diesel-async` 0.10 on `deadpool` 0.13, each with
`default-features = false` and exactly the feature set the DSL coverage spike measured (`diesel`: `postgres_backend`, `time`, `uuid`,
`serde_json`, `32-column-tables`; `diesel-async`: `postgres`, `deadpool`; `deadpool`: `managed`, `rt_tokio_1`), plus `tokio`,
`tracing` and the sibling crates `vezha-domain` / `vezha-application` and, since the first repository (VEZHA-35 PG1), `async-trait`, `time`, `uuid` and `serde_json` with no feature beyond the workspace entries (no `v4` on `uuid`: no random source in the production build; the application crate carries its `test-support` doubles in `[dev-dependencies]` only); no build dependency.
The `[[forbid]]` entries of `ci/arch/architecture.toml` keep diesel, deadpool and the migration facility out of the domain, the
application and the backend layers (the backend crate included: a `diesel = ..` line in `vezha-backend/Cargo.toml` is a
`forbidden-crate` finding); `scripts/ci/check-adapter-postgres-deps.sh` is the closed list. It PARSES the manifests (python3 3.11+,
`tomllib`: multi-line tables, dotted keys, `[target.*]` and dev / build tables, a `package =` rename, a `workspace = true`
entry whose features come from `[workspace.dependencies]`, an `optional` dependency, a git or foreign path source all count),
checks the effective feature sets, a `[features]` entry that configures another crate, a build script, any `[patch]` or `[replace]` at all (QA F1), a source replacement or patch in `rust-backend/.cargo/config.toml`,
that no other workspace crate names the ORM or its pool, and the lock (every package from the crates.io registry, QA F1; the entry of the adapter; the lock-wide bans: chrono,
aws-lc-rs, openssl, native-tls, pq-sys, sqlx*, sea-orm*, ...). `check-ci-guards.sh` runs it (item 11) in every Rust job;
`--cargo-tree` is the same rule against the resolved graph and the features cargo resolves (a local proof);
`scripts/ci/test-adapter-postgres-deps.sh` is its self-test (113 cases, the normal-dependency features of PG1 included, planted evasions on a copy; run by the baseline-governance
step of `ci.yml`). Since the PG1 integration (QA F-7) `vezha-domain` and `tracing` carry no feature in the adapter's normal table (not `postgres`, `test-support`, `log`) and `tokio`'s own entry may declare only `time` and `sync` (the effective set is pinned too: it is the workspace entry's plus those two). TLS to the database is not in the crate (the backend has none): a connection string that ASKS for it (`SSL Mode=Require`, `Encrypt=true`, `SSL=true`, `Use SSL Stream=true`, `Channel Binding=Require`, `SSL Negotiation=direct`, `Gss Encryption Mode=Require`, `sslmode=require`) is refused at the start, not run in clear (PG1, QA F2 and F-6; the metrics string of the business API too, F-3); a connector is its own
slice with its own dependency intake. The database tier (`scripts/ci/backend-tests.sh db`) runs the adapter's `#[ignore]`d tests
too: `cargo test -p vezha-backend -p vezha-adapter-postgres -- --ignored`. `tools/arch-check` treats a crate whose every mapped file is
in the crate's own layer as ONE module for `same_layer = "deny"` (the Postgres adapter has several files); a crate that mixes layers
(the backend) keeps the module-to-module rule.

**Owner checklist for the architecture gate** (settings and files this repository cannot change by itself):

1. Branch protection (or ruleset) of `main` requires the status checks named exactly `Architecture (dependency direction, no raw
   SQL outside the adapter)` and `Baseline guard (ci/baselines)` (the `name:` of the jobs `arch-gate` and `baseline-guard`);
   without them a red job does not block a merge.
2. Replace `@OWNER-PLACEHOLDER` in `.github/CODEOWNERS` (the rules for `/ci/`, `/scripts/ci/`, `/.github/`, `/ci/arch/`,
   `/tools/arch-check/`) with the real user or team, and turn on "Require review from Code Owners": the checker, the guard
   scripts and `ci.yml` of a pull request run from the pull request's own copy (only `baseline-guard.sh` runs from the base).
3. On the merge commit that regenerates `ci/arch/baseline.txt` after other branches landed (the integrator runs
   `scripts/ci/arch-gate.sh --refresh`), read `git diff ci/arch/baseline.txt` by hand: the numbers must only fall, and no
   group may be new. That commit is not judged by any guard (the first pull request carrying the `arch-config` kind is judged by
   the base's old guard, which does not read `ci/arch/`).

**What the baseline means.** It is today's debt, not an approval: it lists what the code still violates (mostly the monolithic
`vezha-backend` crate before the slices of VEZHA-30 migrate). It only shrinks, as slices migrate, and **must reach empty**:
then the mode is switched from `ratchet` to `strict` (slice A4: the default in `arch-gate.sh`, and the definition of done of
VEZHA-39 "checks switch from warn to fail once the last slice is migrated"). Until then the checks are a ratchet: they fail on
every new violation from the first day, and they cannot be loosened silently.

**No raw SQL, not even the kind the old rules cannot see (S-RAW-0, VEZHA-29).** `raw-sql-literal` and `raw-sql-call` judge a
string that LOOKS like a statement and a call that hands a string to a driver; the adapter was exempt from the rest. Three rules
close the gaps; the counted ones start at the baseline of the day and only go down, like every other rule:

| rule | flags | test code |
|------|-------|-----------|
| `diesel-raw-escape` | in production code of **every** crate, the Postgres adapter included: `diesel::sql_query` (also as a `use`, and the bare `sql_query(..)` of a glob import), `diesel::dsl::sql` / `dsl::sql::<T>(..)` / a bare `sql::<T>(..)` or one-argument `sql(..)`, the method `.sql(..)` of `SqlLiteral` and `.push_sql(..)` of `AstPass` (one argument), the type and trait names that exist only for raw strings (`SqlLiteral`, `SqlQuery`, `BoxedSqlQuery`, `UncheckedBind`, `SimpleConnection`, `SimpleAsyncConnection`: importing the last two is what makes `conn.batch_execute(sql)` compile) and the sea-orm raw constructors of the older `orm-escape-hatch` (`Statement::from_string`, `Expr::cust*`, `sea_query::*`) which that rule only reports outside the adapter. Also inside macro bodies the token scanner reads. `[[allow_sql]]` does NOT silence it (nothing allows an escape hatch). **S-RAW-0b closes the holes the QA of S-RAW-0 found:** (1) a path is judged with the ALIASES of the whole workspace resolved: `use diesel::dsl as d;` makes `d::sql::<Bool>(..)`, `d::sql(..)`, the function value `Some(x).map(d::sql::<Bool>)` and the same inside a macro body findings where the name is USED (renames, `use ..::{self as d}`, `extern crate diesel as dz`, a `pub use` re-export in ANOTHER file or crate of the workspace, a module brought in by a glob, a call of `use diesel::dsl::sql as raw;`); `r#sql_query` is `sql_query`; and, fail closed, a free-form macro body that the parser cannot read, in a file that mentions diesel, is read lexically: it is a finding when it names `sql_query`, `push_sql`, `push_identifier`, an escape type or `sql` as a path segment or a call and the token walk found nothing (false-positive risk: a helper of the file's own called `sql(..)`, `sql_query` or `push_sql` inside such a macro; `fn sql(..)` definitions are exempt; an `[[ignore]]` is refused by `no_sql_waivers`, so the helper is renamed). (2) `AstPass::push_sql(&mut p, ..)`, `<AstPass<Pg>>::push_sql(..)`, `<B as QueryBuilder<Pg>>::push_identifier(..)` and the same as function values, and the methods `.push_sql(x)` / `.push_identifier(x)`. (3) **Typed bindings carry text** (decision D7 is not "no string": `#[sql_name = "1) OR (true"]` gave `WHERE 1) OR (true($1)` on diesel 2.4.0): `define_sql_function!`, `sql_function!`, `#[declare_sql_function]`, `infix_operator!`, `prefix_operator!` and `postfix_operator!` may be declared ONLY in the modules of `settings.sql_binding_globs`; every `sql_name = ".."` anywhere (`table!` too) must match `^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)?$`; the text of an operator macro must be one of `settings.sql_operator_tokens` (one space each side at most); an unreadable value is a finding. Adding a module or an operator is a change of the config that `baseline-guard` refuses. `into_sql::<T>()` and `.bind(..)` are not flagged | `diesel-raw-escape-test`, informational |
| `unknown-db-sink` | production code of any crate: `Command::new(..)` (`std` or `tokio`, also renamed by a `use`, also in a macro body) whose program is a database client (`psql`, `pg_dump`, `pg_restore`, `createdb`, `sqlite3`, `mysql`, `sqlcmd`, ... by the file name, `.exe` stripped) or any other `Command::new` outside `settings.process_spawn_globs` (the checker cannot tell what a program does with its arguments, so the list is the control and it is empty today); a foreign-function `extern "C" { .. }` block (also `unsafe extern`, `extern { .. }`) outside `settings.ffi_extern_globs` (empty today), a function of a database client library in one (`PQ*`, `sqlite3_*`, `mysql_*`, ..) and a `#[link(name = "pq")]` wherever they stand; a string literal that names the shared library of a database client (`libpq`, `libsqlite3`, `libmysqlclient`, ..: what `libloading` loads). `extern "SQL"` (diesel's own) is not one | `unknown-db-sink-test`, informational |
| `unreachable-rust-file` | every `*.rs` file of the repository (the walk of the tree united with `git ls-files`: a tracked file under a skipped `target/` is listed too) that no module tree of a `[[crate]]` reaches: no `mod`, `#[path]` (also inside `cfg_attr`) or `include!` names it. Dead, or hidden from the scan. Exempt: a `[[test_glob]]` file that holds nothing but tests, and the directories of `[[rust_out_of_scope]]` (today `agent`, a separate Cargo workspace without a database, and `tools/arch-check`). Also an `include!` of production code whose argument is not a literal path (`OUT_DIR`, a constant): the file it pulls in cannot be located. `include!` is FOLLOWED: a file that any production declaration or include reaches is production, also when a `#[cfg(test)] mod` names it too; `#[path]` / `include!` may point into a dot-directory or outside the crate directory (the file is read as the including crate's code) | none |
| `db-dependency-not-allowed` | a dependency, in any table of ANY `Cargo.toml` of the repository (`[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, `[target.*]`, `[workspace.dependencies]`; the `package = ".."` of a renamed one), whose normalised name is on `settings.db_crate_names` or CONTAINS one of `settings.db_crate_name_parts` (`postgres`, `sql`, `pq`, `odbc`, `mysql`, ..) and is not listed in the `[[db_crate_allow]]` entry of THAT manifest. An allow-list per manifest: `rusqlite`, `postgres`, `libpq`, `pq-sys`, `mysql`, `tiberius`, `bb8-postgres`, `odbc-api`, `scylla` in the backend were green under the deny-list `[[forbid]]`. An entry for a crate the manifest does not name (or a manifest that does not exist) stops the run: the list shrinks with the dependency (`tokio-postgres` of the backend leaves with S-RAW-18) | none |
| `sql-file-outside-migrations` | (1) every `*.sql` / `*.psql` (also `.pgsql`, `.plpgsql`, `.ddl`, any case) file of the tree that is neither under `settings.sql_migration_globs` (the migrations directory of the adapter) nor listed BY EXACT PATH in a `[[sql_file_allow]]` entry (the four operator scripts run by hand with `psql`, decision D6; each with `reason`, `approval` = work item key or URL, `owner`; no expiry, it is a decision; the checker stops with exit 2 on a glob, a duplicate, a non-SQL path or an entry that names no file of the tree, so the list cannot hold a dead allowance). (2) `include_str!` / `include_bytes!` of a SQL file in production code whose path RESOLVES outside the migrations globs (relative to the including file, or to the crate with `env!("CARGO_MANIFEST_DIR")`; an absolute or unresolvable path counts as outside; since S-RAW-0b also inside a free-form macro body). (3) S-RAW-0b: a string literal in production code whose LAST component is a SQL file name (`std::fs::read_to_string("migrations/seed.sql")`, `"sql/incident-one-open-up-concurrently.sql"`): a SQL file read at run time (the include macros are judged by (2), prose and host names with spaces or other last components are not paths). The file list is the one of `unreachable-rust-file` (the walk united with `git ls-files`): an untracked file in a checkout is found as early as a tracked one, a dot-directory IS entered, `target` is skipped only beside a `Cargo.toml` and `node_modules` only beside a `package.json` (so `src/target/q.sql` is found), and it does not enter `.git`, a nested git checkout (a directory with its own `.git`) or `settings.sql_file_skip_dirs` (today: the checker's own fixtures, which plant violations by design; a `.sql` below such a directory is invisible, and that is the reason it holds nothing but the fixtures). Every dot-separated component after the stem is tried (`x.sql.txt`, `x.sql.j2`) and the extensions are `sql psql pgsql plpgsql ddl dml sqlx sqlt pls pks pkb plsql`. The eight scripts of `vezha-adapter-postgres/sql/` are findings of this rule until slice S-RAW-1 moves them into migrations, and so is the one production literal that names one of them (`bootstrap/utility.rs`, `ONE_OPEN_OWNER_SCRIPT`) | an include in test code stays the informational `raw-sql-literal-test`; a file is a finding wherever it is |
| `embed-migrations-outside-adapter` | `embed_migrations!`, a path of `diesel_migrations` (also `extern crate`), `diesel::migration::*` and the names `MigrationHarness`, `AsyncMigrationHarness`, `EmbeddedMigrations`, `FileBasedMigrations`, `HarnessWithOutput` outside `sql_adapter_globs`; a normal or build dependency on `diesel_migrations` in the `Cargo.toml` of any crate that is not the adapter | `embed-migrations-outside-adapter-test`, informational; a dev-dependency is not counted |

The two test-code twins are informational **by construction** (`ALWAYS_INFORMATIONAL` in `tools/arch-check/src/main.rs`), not through
`settings.informational_rules`: an entry there is a loosening of the config that `baseline-guard` refuses, and a rule that never had a
counted state needs none. They are printed in the report and never fail a mode. The PR guard also reads the new config entries:
`sql_migration_globs` and `sql_file_skip_dirs` may not gain an entry and a `[[sql_file_allow]]` may not be new without the owner.
S-RAW-0b adds to that list: `sql_binding_globs`, `sql_operator_tokens`, `process_spawn_globs` and `ffi_extern_globs` may not gain an
entry (S-RAW-0d: nor may `sql_library_files`, the typed function library whose binding macros both gates count as zero), `db_crate_names` / `db_crate_name_parts` may not lose one, a `[[db_crate_allow]]` entry (or a crate in one) and a
`[[rust_out_of_scope]]` directory may not be new, and `no_sql_waivers` may not stop being `true`.

**The waiver switch (`settings.no_sql_waivers = true`, S-RAW-0b).** The plan says `[[allow_sql]]` "is empty and stays empty" and that
no waiver may cover the program's rules; until now only the PR guard enforced it (with an entry the adapter could hold a statement
literal under `raw-sql-in-adapter`). With the switch on, the CHECKER refuses (exit 2) a non-empty `[[allow_sql]]` and an `[[ignore]]` of
`raw-sql-in-adapter`, `diesel-raw-escape`, `sql-file-outside-migrations`, `embed-migrations-outside-adapter`, `unknown-db-sink`,
`unreachable-rust-file` or `db-dependency-not-allowed`. The repository's map has it on; the fixtures leave it off because they
test the waiver mechanism itself (the paragraph below). `[[allow_sql]]` never silenced `diesel-raw-escape`.

**The allowlist** (`[[allow_sql]]` in `ci/arch/architecture.toml`) is the one place where hand-written SQL is allowed: the
maintenance statements of the Postgres adapter (VACUUM, ANALYZE, partition DDL, COPY), each file with a `reason` (at least 20
characters), an `approval` (**a work item key `VEZHA-<number>` or an http(s) URL**, never free text: the item or page carries the
owner decision, e.g. the VEZHA-29 decision "Можна заекстендитись від орм і реалізувати"), an `owner` and an `expires` date (at
most 180 days ahead; after it the waiver stops applying and the rule `waiver-expired` fails the gate). The checker refuses (exit 2)
an entry without an approval or with a free-text one, a glob wider than one file or one directory level, a glob that matches
**more than 3 files** (`MAX_ALLOW_SQL_FILES`, counted on the scanned tree), a `**` directly below `crates/` and a file called
`main.rs`, `lib.rs` or `mod.rs`; `[[ignore]]` (a documented false positive) has the same required fields (and none of the
approval and width rules). **The allowlist is empty today and, with `no_sql_waivers`, stays empty (the checker refuses an entry)**; the
mechanism is kept for the fixtures and for any other map. A new entry is a change to a file the owner reviews. Not required: that
the file lies inside `sql_adapter_globs` (review decides).

**How CI keeps it running.** `check-ci-guards.sh` (run by `setup-rust.sh` in every Rust job and as a step of `lint-rust`) requires
the job `arch-gate` to call `bash scripts/ci/arch-gate.sh` and `bash scripts/ci/test-arch-gate.sh` as plain one-line steps (no
`if:`, `continue-on-error`, option or `env:`, exactly one call each) and its `setup-rust.sh` step; `test-ci-guard-calls.sh` plants
each deletion. The default mode of the script is the ratchet precisely so the call needs no option; the environment cannot
downgrade it (see "no downgrade from the environment" above).

**Crates reached only as a path dependency.** `unmapped-crate` covers the workspace members AND every crate that a member (or the
workspace manifest: `[workspace.dependencies]`, `[patch]`) names with `path = ".."`, transitively, also under `[dev-dependencies]`
and `[target.*]` and also when listed in `exclude` (cargo builds a path dependency under the workspace directory into the
workspace whether or not `members` lists it). Each must be a `[[crate]]` of the map, or its sources would not be scanned.

**Detection limits (heuristics, a named residual of the rulebook).** SQL literals: uppercase, lowercase, Title-case and
mixed-case statements with a second SQL signal; MERGE, COMMENT ON, CALL, DO `$$`, REFRESH MATERIALIZED VIEW, SAVEPOINT,
RELEASE SAVEPOINT, SHOW, RESET, DISCARD, SET LOCAL / SET SESSION and a utility verb with one plain object name (`TRUNCATE
sessions`) are recognised, and so is `concat!` / `format!` text judged as one joined statement and an `include_str!` /
`include_bytes!` of a `.sql` file (a literal, `raw-sql-literal`, since the QA-fix batch of A2; the sentence that said the
opposite was stale and is gone; S-RAW-0 adds `sql-file-outside-migrations` on the same include, for every SQL extension and by
where the path resolves). Prose-shaped statements and run-time assembly from fragments that no `concat!` / `format!` / `+`
joins are not recognised by the literal rule.
Calls: `query`, `execute`, `batch_execute`, `prepare` and the `*_cached`, `*_typed`, `*_raw` spellings, the path form
`Client::execute(&c, ..)`, and a one-argument `execute(stmt)` only when an identifier of the argument says statement (`stmt`,
`statement`, `sql`, `query`): `client.execute(request)` of an HTTP client stays quiet.

**The compiler-resolved guard (S-RAW-0c, `scripts/ci/check-sql-lint.sh`, job `lint-rust`).** Two adversarial QA rounds got raw SQL past the
scan above (aliases, globs, `mod` in function bodies, macros, renamed binding macros, a verb of the driver the list did not name): a text
scan can be a backstop, it cannot be the PROOF of zero. The primary guard is therefore resolved by the compiler, the way the thread guard
of the agent is (`check-agent-thread-lint.sh`): clippy's `disallowed-methods`, `disallowed-types` and `disallowed-macros` over the
paths of `ci/sql-lint/clippy.toml`. clippy resolves the PATH of every call through the type system, so a renamed import, a glob, UFCS, a
trait-qualified call, a method on a generic `G: GenericClient`, a function used as a value, a type alias and a local macro all end at the
listed definition (measured on the worker with a dozen spellings, `rust-backend/TESTING.md`, `## VEZHA-29 S-RAW-0c`). The list was derived from
the sources of the versions in `rust-backend/Cargo.lock` (tokio-postgres 0.7.18, diesel 2.4.0, diesel-async 0.10.0, postgres-protocol
0.6.12): every function that takes text which reaches the server as SQL, the two `AstPass` / `QueryBuilder` methods that splice text, the
carriers of a raw fragment (types), the typed-binding macros, and the process and foreign-function sinks (`unsafe_code` is forced to
`warn` too: a foreign function cannot be called without `unsafe`, in a macro or not). What the script runs, in order:

1. preconditions read as data: no `.cargo/config` entry and no environment variable that can lower, redirect or swallow a lint; the config
   is EXACTLY the lists of `scripts/ci/sql_lint.py` (a path removed from the toml is red); the pinned inventory of the public entry points
   of the four SQL crates that take SQL-like text (`ci/sql-lint/inventory.txt`) equals what their pinned sources hold (a version bump that
   adds an entry point, as `execute_typed` was for the scan, fails until someone lists it or records why it is safe);
2. the CANARY: `ci/sql-lint/canary-*.rs.in` are copied to `crates/*/tests/zz_sql_lint_canary.rs` (and removed again) and compiled; every
   path of the config must be REPORTED from them. A path that no longer resolves, a config clippy does not read, a path deleted from the
   file each leaves a path unreported. Twelve paths cannot be named from a workspace crate (`NOT_CANARIED`, with the reason each);
3. the PRODUCTION run, `--workspace --lib --bins`, with `--force-warn` of the three lints and `unsafe_code`. `--force-warn` is the one
   level no attribute can lower, so `#[allow(clippy::disallowed_methods)]`, `#![allow(clippy::all)]` and a `cfg_attr` of one hide
   nothing. The reports are reduced to `<count> <path> <file>` and compared with the PIN `ci/baselines/sql-lint.txt` (same rules as the
   arch baseline: no new group, no higher count, and no slack). The pin IS the list of the places that may still hold a raw call: the
   production sources carry no `#[allow]` for it, each line is debt of the S-RAW slice that owns the file, and the PR guard
   (`baseline_guard.py`, kinds `arch`, `sql-config`, `sql-list`, `sql-inventory`) refuses a rise, a path leaving the config, a new line
   in an allow-list and a `listed` entry point turning `safe`. A report inside the expansion of diesel's OWN macros (`table!`) is not
   a call of the code and is ignored; a macro of the repository's own is not;
4. the ALL-TARGETS run, `--workspace --all-targets`: the dep-info of every target lists every source rustc read. Every tracked `.rs` file of
   `rust-backend` must be compiled by some target (or be named in `ci/sql-lint/uncompiled-allow.txt`: empty today), a `.rs` file compiled
   in from outside the workspace is a finding, a non-`.rs` file that a production target compiles in (`include_str!`, `include!`,
   `#[path]`) must be named in `ci/sql-lint/compiled-data-allow.txt`, and the dep-info of the production run must list
   `ci/sql-lint/clippy.toml` (the compiler's own record that the configuration was read). This replaces the reachability reasoning of the
   scan for compiled code; the scan keeps `unreachable-rust-file` for files no target compiles.

**The readers that leave an answer unread (S-RAW-12c; not SQL text, the same machinery).** diesel-async's `get_result` takes the FIRST row of an
answer and DROPS the stream, and the COMMIT of an autocommit statement arrives after the rows, so a deferred constraint trigger that raises at
COMMIT leaves `get_result` (and `get_result(..).optional()`) answering `Ok` for a write the server rolled back (the write-ahead audit row of an
MCP call, S-RAW-12; five more sites, S-RAW-7b). Twelve more paths are therefore in `ci/sql-lint/clippy.toml`, `sql_lint.py REQUIRED_METHODS` and
the adapter canary (ten of S-RAW-12c and the two `LoadQuery::internal_load` of S-RAW-12d, below): `diesel_async::RunQueryDsl::{get_result, load_stream}`, `diesel_async::SaveChangesDsl::save_changes` and
`diesel_async::UpdateAndFetchResults::update_and_fetch` (the last two call `get_result` inside the library), the connection's own
doc-hidden `diesel_async::AsyncConnectionCore::load`, and the blocking forms `diesel::RunQueryDsl::{get_result, load_iter}`,
`diesel::SaveChangesDsl::save_changes`, `diesel::query_dsl::UpdateAndFetchResults::update_and_fetch`, `diesel::connection::LoadConnection::load`.
They are resolved like every other path (an alias, a path call, a let-bound builder, a helper that returns the builder, a macro argument, a
second connection in a transaction closure all end at the same definition), and the pin holds **ZERO** sites of them: the crate has one reader,
`call::FirstRow::first_row` (the whole answer, its first row, `NotFound` for none, so the contract of `get_result` is kept), and a new
`get_result` anywhere is a new line of `ci/baselines/sql-lint.txt`, which the PR guard refuses without the owner's label. `first`, `get_results`,
`load` and `execute` are not listed: `first` needs `LimitDsl`, which no INSERT / UPDATE / DELETE has (the compiler refuses it on a write), and the
others read to the end of the answer. The plain-tier text scan `rust-backend/crates/vezha-adapter-postgres/tests/get_result_on_writes.rs` stays as
the backstop (every crate's `src/`, no allow-list; the reader WORD is named wherever it stands since S-RAW-12e, below).

**S-RAW-12d (the ban closed, the evasion corpus, the dependency surface).** The S-RAW-12c QA found the ban open (QF-1): `diesel_async::methods::LoadQuery::internal_load`
(public and documented: the method that the library's own `get_result`, `load` and `load_stream` call) and the blocking `diesel::query_dsl::LoadQuery::internal_load`
hand out the row stream too, and a caller that takes the first row and drops the stream answered `Ok` for a rolled-back write (`tests/qa_sraw12c_ban_hole.rs`).
Both are now `disallowed-methods` (the twelve paths above), canaried, required by the script, and `internal_load` is a reader of the text scan. The surface that was
checked for ANOTHER way to hand out a row stream (S-RAW-12d, the pinned sources of Cargo.lock): diesel-async 0.10.0: `RunQueryDsl::{execute, load, get_results, first}`
read to the end (or need `LimitDsl`), `{get_result, load_stream}` are listed; `methods::LoadQuery::internal_load` now listed; `AsyncConnectionCore::{load}` listed,
`execute_returning_count` reads to the end; `AsyncConnection::*` and `AsyncPgConnection::{build_transaction, try_from, cancel_token}` hand out no rows;
`AsyncPgConnection::notifications_stream` is a stream of LISTEN notifications, not of the rows of a statement (and LISTEN needs a raw statement, which is listed);
`async_connection_wrapper` / `sync_connection_wrapper` / `deref_connection` implement the listed traits (the call resolves to the trait path); `pooled_connection::{deadpool, bb8, mobc}`
have no query method (they Deref to the connection). diesel 2.4.0: `RunQueryDsl::{load, get_results, first, execute}` read to the end, `{get_result, load_iter}`, `LoadQuery::internal_load`,
`LoadConnection::load`, `SaveChangesDsl`, `UpdateAndFetchResults` listed; `pg::query_builder::copy::CopyToQuery::load` and `PgConnection::notifications_iter` are `feature = "postgres"`
(libpq: not in this build, read-only anyway: no COMMIT to hide); the sqlite and mysql `internal_load` impls are not compiled. tokio-postgres 0.7.18: every method that returns a
`RowStream`, `SimpleQueryStream` or `CopyOutStream` takes SQL text and is listed already (`Client` / `Transaction` / `GenericClient` `query_raw`, `query_typed_raw`,
`simple_query_raw`, `copy_out`); `Transaction::query_portal` needs a `Portal`, which only the listed `bind` / `bind_raw` make. deadpool 0.13.1: no statement. This crate's own
`call` module: `FirstRow::first_row` only, and no function of `vezha-adapter-postgres` returns a row stream. The corpus of evasion shapes (`ci/sql-lint/corpus-adapter.rs.in` with
its table `ci/sql-lint/corpus.txt`: 50 shapes: the 45 of the S-RAW-12c QA, their controls and the shapes of this slice, each a block of real Rust) is compiled by the adapter canary's clippy run, and
`sql_lint.py corpus` requires each block to be reported with the path of its row (or not at all, for a control); the plain-tier scan reads the same two files for its own
column; a shape that NEITHER layer catches is a failure of both. (S-RAW-12d judged a reader by the words around it, the function that held it and the builder types in its
signature; S-RAW-12e replaced that, see the next paragraph.) The scan's own file is guard code: `baseline-guard.sh` lists `tests/get_result_on_writes.rs` and
`tests/first_row_contract.rs` in `guard_specs`, and `scripts/ci/test-get-result-scan-mutants.sh` kills the mutants of the scan.

**S-RAW-12e (the text scan names the WORD, the corpus is held against itself).** The S-RAW-12d QA (QF-1) measured the guesses of the text scan: twelve shapes that the
compiler layer reports in compiled code (a turbofish `delete::<_>(..)`, an alias of the constructor, a helper behind a type alias, the builder bounds in a user trait or on an
`impl`, the reader's name handed to a macro as an `ident`, a raw identifier `.r#get_result`, the decoys `transaction(..)`) were not named by the scan, and ten of them put under
a cfg that none of the six configurations compiles were in NEITHER layer. The scan no longer guesses: **every whole-word occurrence of `get_result`, `load_stream`, `load_iter`,
`save_changes`, `update_and_fetch`, `internal_load` and of the two trait names whose `load` is the connection's own reader (`AsyncConnectionCore`, `LoadConnection`) in the code of
every `.rs` / `.inc` file under `src/` of every crate and in each crate's `build.rs` is a problem**, wherever it stands: after a `.`, a `::`, bare, behind `r#`, as a macro argument,
in a bound, inside a transaction closure, under any cfg. Comments and strings are blanked first (the lexer takes `br"\"`, `cr"\"` and `r#ident` since QF-2); `include!` and
`#[path]` must name a file that the scan reads. There is no allow-list and no write heuristic: the sources hold zero such words, so the rule costs nothing and the guesses had
only false negatives. A word that a future type must use is reworded. The corpus grew by 42 shapes (the QA's n04 to n34, their copies `w` under cfgs that no configuration
compiles, and shapes of the slice: 92 blocks), and `sql_lint.py corpus` and the scan's test both refuse a block that holds a reader word and is recorded as a `control`, a `manual:`
row without an existing proof script (`scripts/ci/test-get-result-external-macros.sh` is the proof of x01 and x02), a `test:` shape recorded as quiet in the text layer, and a table
that says `named` / `quiet` against what the block holds. What the owner label on `ci/sql-lint/corpus.txt` still has to cover: whether the compiler column of a row that this run
does not compile is true, and whether a new shape is a good test: the machine checks the words and the proofs, not the intent.

It FAILS CLOSED on a run that did not finish, output that is not JSON, a build that compiled nothing, a report that is not a use of a
listed item (a config problem) and a missing source or dep-info. The ordinary clippy gate is untouched: it reads `rust-backend/clippy.toml`
(the `tonic::Status` list of VEZHA-253), the SQL lists live in `ci/sql-lint/` and are reached by `CLIPPY_CONF_DIR`.

**The typed function library is allowed there BY CONFIG, counted as zero, and only there (S-RAW-0d; owner decision 2026-12-13, working
default D7: a typed binding of a database function is not raw SQL, it is a Rust signature and no string reaches the store).** The typed
binding macros are disallowed paths (a binding anywhere is a site of the pin), and the library of S-RAW-2 is made of them (25
`define_sql_function!`, four `infix_operator!`, one `postfix_operator!` in `functions.rs`; the `table!` declarations of `catalog.rs`), so the
two gates exempt exactly one thing: `settings.sql_library_files` of `ci/arch/architecture.toml`, a list of EXACT files, each also named by
`sql_binding_globs`. The scan reads the list natively (rule `diesel-raw-escape`); `check-sql-lint.sh` reads the same list (`sql_lint.py
library`, an independent reader of the source text) and SUBTRACTS the typed-binding macro reports (`diesel::define_sql_function`,
`infix_operator`, `postfix_operator`, `prefix_operator`, `declare_sql_function`) of those files from the production run BEFORE it compares
with the pin: a call, a type, an `unsafe` or a driver call in a library file is a site like any other, and so is the same macro in any other
file, a binding module included (`channels.rs` and `tx.rs` hold real code beside their one binding each; they are NOT library files and their two
bindings stay in the pin until they move into `functions.rs`). The pin therefore does not rise for the library (318 before S-RAW-3, 292 on
the merged tree: only S-RAW-3's removal of `mcp/repo.rs` moved it). The exemption is void unless the file **holds declarations only**, and
both gates check that on every run, so it cannot outlive what it was granted to: the file exists, is tracked and is a binding module; no
free function with a body (`fn main`, a helper that builds text), no `impl QueryFragment`, no `unsafe`, no `mod`, `extern`,
`static` or `macro_rules!`; no macro invocation but the typed declarations (`define_sql_function!`, the operator macros, `table!`,
`allow_tables_to_appear_in_same_query!`, `joinable!`: no `format!`, `concat!`, `include_str!`); no string literal anywhere but the text of a
typed declaration, where every `sql_name` is a plain lower-case identifier off the deny-list (`sql_dangerous_functions`) and every operator
text is on the closed list `sql_operator_tokens` (the one cast token is `::jsonb`, the library's `text -> jsonb` postfix operator; another
cast is refused by the config check). The methods of an `impl` / trait (the glue of the regular-expression operators, the `FromSql` of a
marker type) may have a body: they hold no string, macro or `unsafe`, and every database sink in them is a site of the pin anyway. The
list is a PR-guard kind (`baseline_guard.py`: a new entry needs the owner's `baseline-accepted` label; removing one is free), the checker
stops when a listed file does not exist (a file that is not there yet is not authorised in advance, the same rule as the place lists), and
`migrator.rs` of S-RAW-1 is in the tree since S-RAW-0f and is NOT a binding module: it holds no `define_sql_function!` (every declaration of the
adapter is in `functions.rs`, one per SQL name, since S-RAW-0f), so it is not listed in `sql_binding_globs`; `diesel_migrations` is in the
`[[db_crate_allow]]` of the adapter, the `[[db_graph_allow]]` of its members and the `[[db_dependents_allow]]` (`test-check-sql-lint.sh` fails when
`migrator.rs` exists without the allowance, when the map lists it as a binding module, and when it holds a binding macro; `test-arch-gate.sh`
section 21 plants the refusals of a listed file that is not there). The one `impl SimpleConnection` of the migrator's `Recorder` (it keeps the text
of a migration script to read which index it builds, and executes nothing) is pinned by `[[inert_connection_impl]]` (file, type, the tokens of the
whole impl; `test-arch-gate.sh` section 22).

**What the third QA round closed (S-RAW-0e, `rust-backend/TESTING.md` `## VEZHA-29 S-RAW-0e`).** The round found five shapes past BOTH gates with the
pin and the baseline unchanged; four are closed by a gate, one is a stated limit:

- *The production configurations (QA finding 1).* The guard compiled one configuration (dev profile, glibc, x86_64, default features). The same
  production run is now made in six: {dev, release} x {glibc x86_64, musl x86_64, musl aarch64} (`PROD_RUNS` of `check-sql-lint.sh`; production is
  `cargo build --release --target <x86_64|aarch64>-unknown-linux-musl`). A site is a `(path, file, line, invocation)` reported in ANY of them, counted
  once, and the union is compared with the pin, so `cfg(not(debug_assertions))`, `cfg(target_env = "musl")` and `cfg(target_arch = "aarch64")` code is
  type-checked. clippy only type-checks (no link): the runs need the std of both musl targets (`rustup target add`, a precondition that fails closed)
  and the C compiler of the build scripts of the C dependencies (`ring`): `CC_x86_64_unknown_linux_musl=musl-gcc` and
  `CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc`, defaults the script sets and a caller may override (`zig cc`); the workflow installs
  `musl-tools` and `gcc-aarch64-linux-gnu` in the step before. Precisely covered: those six; the non-.rs files compiled into production are judged over
  all of them too. NOT covered: any other configuration (`windows`, `macos`, a feature, an other `target_arch`); the scan answers it: a raw-SQL finding of
  production code under a `cfg(..)` that no one of the six satisfies (the predicate is evaluated, `test` and `feature` are false) gets a twin finding,
  rule `raw-sql-under-uncompiled-cfg` (not waivable). The scan also learned the verbs `Transaction::bind` / `bind_raw` and the types `CollectedQuery` /
  `BoxedCloneSqlQuery` that `clippy.toml` always listed.
- *diesel's hidden macros (QA finding 2).* The rule "a hit whose expansion is defined in diesel is diesel's own" ignored `__diesel_infix_operator!`, which
  splices any operator text. A hit inside an expansion is now ignored only when the macro that the SOURCE invoked (the outermost level of the expansion
  chain, named by its DEFINITION, so a `use .. as table` gains nothing) is on the closed list `DIESEL_OUTER_ALLOW` of `sql_lint.py` (`table!`, `define_sql_function!`,
  the three operator macros), the code that produced the hit must be defined in diesel, and the ignored INVOCATIONS are pinned per (macro, file) in
  `ci/baselines/sql-macros.txt` (83 today: the count of `table!` invocations, not of the hits, so a new column moves nothing); a new macro, file or
  invocation is a diff the PR guard refuses. Every `__diesel_*` macro of diesel 2.4 and the deprecated `diesel_*_operator!` / `no_arg_sql_function_body!` are
  `disallowed-macros` (the canary uses `__diesel_infix_operator!`; the others cannot be invoked stand-alone and `inventory` checks that diesel still
  defines each), and the scan refuses any of them in any module, a binding module included.
- *The library is pinned by NAME (QA finding 4).* `ci/baselines/sql-library.txt` holds one line per declaration of every binding module (macro, Rust name,
  SQL name, attributes, arguments and result: 32 today, the 30 of the library and the one each of `tx.rs` and `channels.rs`), generated by `--refresh` from the
  files and compared for EQUALITY on every run; the PR guard refuses a new or changed line without the owner's label. The deny-list (`sql_dangerous_functions`)
  gained `ts_stat*`, `crosstab*`, pg_cron's `schedule` family, `setval`, `nextval`, `pg_notify`, `pg_advisory_unlock_all`, `pg_stat_reset*`, `pg_backup_*`,
  `pg_wal_*`, `pg_log_*` and more; it is still a blocklist, the pin is what keeps the library closed.
- *Dependencies (QA finding 3).* `[[db_dependents_allow]]` of `ci/arch/architecture.toml` is the closed list of EVERY package of the resolved graph (a member or an
  external one) that depends directly on a database-capable package (today: deadpool, diesel, diesel-async, diesel_derives, postgres-types, tokio-postgres,
  vezha-adapter-postgres, vezha-backend, vezha-domain): a neutral-name crate that wraps a driver the backend already names is a package on no list. In the registry-less
  `arch-gate` job it reads `Cargo.lock`. `settings.cargo_allowed_sources` (crates.io only) turns a git or other-registry package into `dependency-source-not-allowed`
  (the registry-less twin of cargo-deny `[sources]`; `ci/public-export/deny.toml` already denies unknown git / registry for `agent/`, and no cargo-deny run exists for
  `rust-backend` today). The PR guard refuses, without the label, a new dependency in any Cargo manifest of `rust-backend/`, `agent/` and `tools/arch-check/`, a
  dependency that changed to git / path / another registry / a rename, a `Cargo.lock` package from a git, other-registry or path source, a package added to
  `[[db_dependents_allow]]`, a source added to `cargo_allowed_sources`, a new `[[crate]]` of the map and a new `safe:` line of `inventory.txt`.
- *The content of a pinned statement (QA finding 5, partly).* `ci/baselines/sql-text.txt` pins every counted SQL literal of the scan as `<count> <sha256[:16]> <file>`
  (289 literals today): a statement swapped for another of the same shape (`SELECT` -> `DELETE`) is a new line (the PR guard refuses it) and the gate is red. Its
  limit is in the next list. The compiler pin now also counts per INVOCATION (five calls of a `macro_rules!` with one raw call were one site).
- *The guard code itself (QA finding 7).* The PR guard needs the label for any edit of `scripts/ci/check-*`, `sql_lint.py`, the fake and self-test of the guard, `baseline*.py|sh`,
  `arch-gate.sh`, `test-arch-gate*`, `ci/sql-lint/**` (the canaries included) and `tools/arch-check/src`, `Cargo.toml`, `Cargo.lock` (a deleted or new file too, the working tree
  included). OWNER ITEM: `.github/CODEOWNERS` still has the placeholder `@OWNER-PLACEHOLDER` (lines 7-9 say so; the rules are lines 22 to 27) and does not name
  `/rust-backend/**/Cargo.toml`, `/rust-backend/Cargo.lock`, `/agent/Cargo.*`: nobody is requested for a review until the owner replaces it.

**NOT PROVEN (explicit limits; the decision point of each is the owner's).** A green guard, the pin at zero included, is evidence that no raw SQL is in the
production code that these gates read; it is not a proof that no SQL reaches the store. What neither gate can see:

1. *SQL over a socket that the application opens itself.* The Postgres wire protocol written by hand over `std::net::TcpStream` / `tokio::net::TcpStream` (a `Q` message
   built from bytes) needs no driver, no `unsafe`, no `Command`: both gates are silent (QA finding 8, planted as `qa_r3::raw_wire`). Decision point: disallow
   `TcpStream::connect` per file (the adapters of NATS, Redis, SMTP and HTTP use sockets legitimately, so the allow-list would name them; not done, it would pin their files).
2. *An HTTP or queue gateway to SQL* (PostgREST, Hasura, a SQL-over-HTTP service, a NATS subject that executes statements): no SQL text, no driver; the infrastructure-literal
   rules only keep URLs and subjects in the adapters. Decision point: which hosts the adapters may call (a deployment allow-list, not a source rule).
3. *Run-time text through a path that is already pinned or typed.* The pin counts driver CALLS, the text pin counts SQL LITERALS. A pinned wrapper fed with text assembled
   at run time from bytes (no SQL-shaped literal), or read from a file or the network, is a new statement with no new site: `bootstrap::utility::apply_migration(url, text, ..)`
   (it `batch_execute`s its argument; its callers in `bootstrap/` are pinned as calls, not as texts), `Tx::best_effort` and the other helpers that take SQL text. NOT done:
   listing such a function in `disallowed-methods` (a local path, which clippy resolves) because its callers would then enter the pin as NEW groups, which raises it; the
   pinned wrappers disappear slice by slice (S-RAW-1 replaces `apply_migration` by the embedded migrator), and the text pin shrinks with them. A binding of a typed function
   is a Rust signature, but WHAT the function does (`set_config` can change any session setting) is review of the line in `sql-library.txt`, not a gate.
4. *Test code* (1741+ sites, informational, owner question D2): a test can run any SQL, and test code is compiled by the all-targets run only for the compiled-set check.
5. *Third-party crates.* The graph rules judge the EDGES from the repository's packages to crates that are database-capable by name, `links` or description, and where a
   package comes from. A crates.io crate that speaks the wire protocol itself (no edge to a known driver), vendors a driver, or whose behaviour changes in a version, is not read.
   There is no cargo-deny run for `rust-backend` (decision point: add `[sources]` / `[bans]` for it in the workflow; the lock rule above covers sources without a registry).
6. *Configurations the guard does not compile* (see the first item above: `windows`, a macOS or aarch64-gnu target, a feature that is never on) are read by the text scan only.
   For the readers that leave an answer unread (S-RAW-12c to 12e) that scan names the reader WORD wherever it stands in code, under any cfg (S-RAW-12e: the 22 shapes of the
   S-RAW-12d QA, ten of them in neither layer before, are named; the corpus holds 16 copies `w` of compiled shapes under cfgs that no configuration compiles, all named).
   What stays in NEITHER layer is exactly this, and only under a cfg that no configuration compiles (the compiler layer reports each of them in every configuration that
   compiles them; `r01` of the corpus and the `BLIND` table of the scan record them):
   (a) the connection's own `load` called through a bound that names neither trait (`fn f<C: AsyncConnection>(c: &mut C) { c.load(stmt) }`): `load` is also the name of the
   safe `RunQueryDsl::load`, so only the two trait names can be banned in text, not the method;
   (b) a reader that NO source text names: a function-like proc macro that builds the call from a string (corpus x02), or a macro of a third-party crate that expands to one
   (this repository has neither a proc-macro crate nor a `#[macro_export]`: the arch gate's `exported-macro` rule refuses them);
   (c) the lexer: the scan blanks comments and strings with a hand-written lexer, and a construct it mis-reads hides the REST of its file (QF-2 was exactly this). 37 lexer sources, run
   one by one and as one file, and the mutants hold it; that is evidence, not a proof. A file that `#[path]` / `include!` pulls in is read wherever it is (a computed path or a missing
   file is a failure, nothing is skipped silently). Test code that no source pulls in (`tests/`, `examples/`, `benches/`) is informational (item 4).
   None is exploitable without a deliberate act; the arch scan's rule `raw-sql-under-uncompiled-cfg` does not name a reader (it names raw SQL).
7. *SQL in migrations* (by design, decision D1; the files of `migrations/**` are embedded by `embed_migrations!` and run by `diesel_migrations`' harness, which is a
   third-party dependency: the adapter has no call of `batch_execute` of its own, the arch scan and the compiler guard would report one, and
   `tests/sraw0f_provenance.rs` states in words that the text comes only from the three embedded directories and that `migrate_up_with`, the one generic entry that takes
   any `MigrationSource`, is called in production by `migrate_up` alone), *the agent* (no database crate in its graph; judged by the graph rules), `stack/` (owner-only, not read), and the
   behaviour of the database itself (a trigger or a function created by a migration).
8. *The guards are text and clippy.* A bug in clippy's `disallowed_*` resolution, in `rustc`'s expansion info or in the lexer of `sql_lint.py` is a bug in the proof; the
   canary proves that every listed path is still reported, the mutants prove that each rule can fail, neither proves the absence of a shape nobody tried.

What it does NOT cover: code that a Linux build does not compile (`cfg(windows)`, `cfg(not(unix))`: the scan reads it); a macro that leaves its
crate (S-RAW-12d, QF-4 of the S-RAW-12c QA, corrected: the compiler guard DOES report a banned call that the expansion of a `macro_rules!` of
ANOTHER crate or of a function-like proc macro of another crate makes, at the call site in the linted crate: measured twice, S-RAW-12c QA
shapes x01 / x02, and again by S-RAW-12d; what it cannot resolve is a call that a proc macro builds from TEXT, so the scan still refuses
`#[macro_export]`, a proc-macro crate and a proc-macro function, rule `exported-macro`, none exist, as the twin); a driver whose paths are not in the list (the dependency graph is the control
for that: `db-dependency-not-allowed` judges the RESOLVED graph of every manifest of `settings.db_graph_manifests` with
`cargo metadata --offline --locked` or, when cargo cannot resolve, `Cargo.lock`; a database package in the closure of a workspace member needs
a `[[db_graph_allow]]` entry; a stale entry stops the run; it cannot see a database over HTTP or a queue, or a vendored driver whose name,
`links` and description say nothing); the agent (no database access; its lock is judged by the graph check); test code (informational: the
script prints the count of the sites in test code, the owner's question D2). The `[[allow_sql]]` / `[[ignore]]` mechanism of the scan does
not apply to it: there is nothing to waive, a line of the pin is the only exemption. Typed bindings: the names of SQL functions are
reviewed against the closed deny-list `settings.sql_dangerous_functions` (`query_to_xml*`, `dblink*`, `lo_*`, `pg_read_*`, `pg_ls_*`,
`pg_terminate_*`, `pg_sleep*`, `copy`, ...) in EVERY module, the pinned ones too; `sql_binding_globs` names only files that exist (the checker
stops otherwise: the plan's `functions.rs` / `catalog.rs` were listed before they existed; they exist since S-RAW-2 and are listed since S-RAW-0d). The one reviewed exception is `set_config`,
bound in `functions.rs` (one declaration, S-RAW-0f; it was `tx.rs` and the migrator) for the per-transaction timeouts and the migrator's session limits
(typed, bound arguments): it can change any setting of the session, which is why it is reviewed in `rust-backend/TESTING.md`, pinned by name in
`ci/baselines/sql-library.txt` and not on the deny-list.

`bash scripts/ci/test-check-sql-lint.sh` (217 cases, 177 of them planted failures, against a fake cargo and fabricated clippy output: no compile, about 3 to 4 min),
`bash scripts/ci/test-check-sql-lint-mutants.sh` (130 mutants of the guard: the 51 of S-RAW-0c / 0d, the 30 of the third QA round, 30 of S-RAW-0e, the 5 of S-RAW-12c and the 14 of S-RAW-12d, each must turn
the self-test red; by hand, about 4 minutes each) and
`bash scripts/ci/test-evasion-acceptance.sh` (the 456 evasion shapes of `tools/arch-check/qa`, each judged by the compiler guard, the scan or a
documented limit; by hand, it compiles two generated crates) run it down.

**What the gate still does NOT catch** (S-RAW-0 and S-RAW-0b; named, so that "zero findings" is read for what it is, and each item
is the reason a reviewer still reads the diff of a database slice):

- **Caught now** that the old rules missed: statement-less raw strings of diesel (`sql_query(..)`, `sql::<Bool>("x ~ 'y'")`, `.sql(..)`,
  `.push_sql(..)`, `SqlLiteral`) in any crate and the adapter, also through an alias, a rename, a re-export, a function value, a
  macro body or the UFCS form (S-RAW-0b); typed bindings that carry text, by place and shape; a `.sql` file anywhere in the tree
  outside the migrations and the four listed scripts (any extension component, any directory but cargo's `target` and a
  `package.json`'s `node_modules`), an `include_str!` of one by where it resolves (also in a free-form macro body) and a path literal
  that names one; `embed_migrations!` / `diesel_migrations` outside the adapter; a database client process, a foreign-function
  `extern` block and the name of a database client library; every Rust file no module tree reaches (an `include!` and a `#[path]`
  are followed, into dot-directories and out of the crate directory); a database-capable dependency in any manifest that its
  `[[db_crate_allow]]` entry does not list.
- **SQL kept in a file whose name does not say SQL**, or in a file that is not Rust: a SQL text in a `.txt`, `.json`, `.tpl` or an
  extension-less file pulled in with `include_str!` (the include is not judged: only a path with a SQL extension is), a heredoc in a
  shell script, a `command:` of a compose file, a `RUN psql` of a Dockerfile, a query catalogue in YAML. Nothing outside Rust and the SQL
  extensions is read, and a `.sql` below `settings.sql_file_skip_dirs` or a nested git checkout is invisible. A SQL file under the
  migrations directory is accepted whatever its name or shape (it need not be `up.sql` / `down.sql`): whether it is a migration is the
  migrator's matter, and a stricter shape would reject the `0001.sql` control of the QA fixture.
- **SQL assembled at run time from pieces the literal rule does not join**: `String::push_str` / `format!` over variables, a `const`
  split over several `const` items, `String + &str` over variables, bytes turned into text, SQL read from a file by
  `std::fs::read_to_string(path)` when the path is not a literal (a literal SQL path IS a finding since S-RAW-0b), from an environment
  variable, the network or a database column; `concat!` / `format!` text IS joined and judged. Whatever reaches a sink the other rules
  know still passes through that rule: the point of the sink rules.
- **A proc macro or a build script** that generates SQL or a Rust file holding it: the checker sees the source tokens only. `build.rs`
  is scanned like any production file; its generated output in `target/` is not, and an `include!(concat!(env!("OUT_DIR"), ..))`
  is a finding (`unreachable-rust-file`: the file cannot be located) instead of a silent hole. A `.sql` handed to `diesel_migrations`
  by a path computed in `build.rs` or by `diesel.toml` is only seen as the file. `include_str!` with a path assembled by anything
  other than `concat!` / `env!("CARGO_MANIFEST_DIR")` resolves to an unresolvable path and is reported as outside (the red side).
- **Aliases are a flat workspace-wide table** (names, not scopes): it can only find MORE than the compiler would. The cost is a false
  positive when an unrelated module shares a name with an alias of a diesel path and the rest of the path is an escape hatch
  (`d::sql(..)` of a local module `d` while some file says `use diesel::dsl as d;`); there is none in the tree and `no_sql_waivers`
  means the answer is a rename. A single-segment alias used as a function VALUE (`Some(x).map(raw)` after
  `use diesel::dsl::sql as raw;`) is not found (a variable named `raw` cannot be told from it): the `use` of the alias, and every CALL
  `raw::<T>(..)` / `raw(..)`, are. A name that is not a diesel path (a wrapper function of the code's own that calls
  `diesel::sql_query` is found at its call of `sql_query`, not at the wrapper's callers) is judged where the escape hatch is spelled.
- **The lexical (fail-closed) reading of unreadable macro bodies** applies to files that mention the text `diesel` only, and finds one
  name per body: a body that spells an escape hatch in a way that neither the token walk nor the lexical list knows (a
  `$name:ident` that a `macro_rules!` expansion splices into `sql_query`, `stringify!`/`concat_idents!` tricks) is not found.
- **Another driver than diesel / diesel-async / tokio-postgres / sea-orm** in the source: the call rule knows the verbs of `postgres`,
  `rusqlite` (`execute_batch`, `query_row`, `query_map`), `mysql` (`query_drop`, `exec_*`) and `odbc` (`exec_direct`) by NAME; any
  other verb (`libpq`'s `exec`, a driver's `run`) passes. The control is the dependency: a database crate in a manifest needs an
  allow-list entry. A driver pulled in only TRANSITIVELY, or renamed by `workspace = true` inheritance, is judged since S-RAW-0c by the
  resolved dependency graph (`settings.db_graph_manifests`, `[[db_graph_allow]]`, above). **Not caught**: a database reached through an
  HTTP interface or a message queue, a vendored copy of a driver under a path dependency whose name, `links` value and description say
  nothing.
- **A process that runs SQL through another spawning crate or an indirect way**: `Command::new` is judged by its path (also renamed by
  a `use`); `duct`, `xshell`, `subprocess`, `cmd_lib` and `std::os::..::CommandExt` are not names the rule knows, a program name held in
  a constant is a plain `Command::new(PROGRAM)` (a finding: not a literal, not allowed), and the database clients are matched by file
  name only (a `psql` renamed on disk is not).
- **`agent/`**: the Rust sources of the host agent (a separate Cargo workspace, no database) are in `[[rust_out_of_scope]]`; no source
  rule reads them. Its manifest and every other `Cargo.toml` of the repository are judged by `db-dependency-not-allowed`. Making the
  agent a `[[crate]]` of the map is the way to scan it; the owner has not asked for it.
- **Test code is informational** (the twins): the gate counts it and never fails on it; raw SQL in tests is the owner's decision D2.
- **tokio-postgres** is covered by the call rules in every crate (`raw-sql-call`, and `raw-sql-in-adapter` inside the adapter), not by
  `diesel-raw-escape`: a string handed to `client.query` / `batch_execute` is found by its CALL (also as a function VALUE since
  S-RAW-0b), a statement-shaped literal by its text.
- **Where the gate was run**: Linux. The walk uses `/` paths and does not follow symlinked directories (their target is found where it
  lives); a Windows-native run was not made. On a checkout WITH `stack/` (owner-only, never copied to the workers) the gate lists its
  names (the walk, `git ls-files`) and reads no file of it unless a name there is a Rust, SQL or manifest file (the QA of S-RAW-0
  found no SQL-extension name in `git ls-files stack`).

**Run it locally** (needs the pinned Rust toolchain; `tools/arch-check` is built into its own `target/`):

```sh
bash scripts/ci/arch-gate.sh                       # the CI check
bash scripts/ci/arch-gate.sh --refresh             # after a migration: lock the improvement in, then review git diff ci/arch
bash scripts/ci/test-arch-gate.sh                  # the self-test: planted violations, modes, no slack, waivers
bash scripts/ci/test-arch-gate-mutants.sh          # by hand: 211 mutants of the tool, the gate, baseline-guard and check-ci-guards must all be killed (the unit tests of the tool count)
bash scripts/ci/check-sql-lint.sh                  # S-RAW-0c, the compiler-resolved guard (clippy runs of rust-backend: two canaries, six production configurations, all targets); --refresh after a removal (it rewrites the three pins)
bash scripts/ci/test-check-sql-lint.sh             # its self-test (a fake cargo, no compile)
bash scripts/ci/test-check-sql-lint-mutants.sh     # by hand: 111 mutants of the guard, each must turn that self-test red
bash scripts/ci/test-evasion-acceptance.sh         # by hand: the 456 evasion shapes, each flagged by the compiler guard, the scan or a named limit
```

The self-test plants each failure in a copy of a mini workspace (`tools/arch-check/fixtures/ok`, clean) and runs the gate as CI
runs it: a domain crate that depends on an adapter crate and on a database driver, a domain module that imports a driver and
one that reaches into an adapter module, a SQL literal, a raw-query call outside the adapter, raw SQL in an adapter file that is
not on the allowlist, an allowlist entry without (or with a blank) approval, and an improvement without a refresh. The
compliant fixture is green in the same mode. Section 16 (S-RAW-0) plants every spelling of a diesel escape hatch in a domain file and
in the adapter, SQL files in 11 places outside the migrations (and the controls: the migrations directory, `target`, `node_modules`,
a nested checkout, a skipped directory), the include forms, the migration facility in a domain file and in a manifest, the refused
shapes of `[[sql_file_allow]]` and of the new settings, and a moved violation (a new group of the ratchet).
Section 18 (S-RAW-0b) plants each hole the QA of S-RAW-0 found: 15 alias spellings in a domain file and in the adapter, aliases
re-exported across files and made inside macro bodies, the UFCS forms, typed bindings (place, `sql_name` shape, operator list),
include / `#[path]` classification, dot-directories, `target`, a git-tracked file under a build directory, process spawns, extern
blocks, client libraries, 13 database dependencies in two manifests, the waiver switch, and the controls that must stay green.
`bash scripts/ci/test-arch-gate-qa.sh` holds the detection-quality cases (`e_*` files of `fixtures/qa` for the new rules).
`python3 tools/arch-check/qa/evasion.py <arch-check binary> <new directory>` is the QA's evasion campaign (279 shapes): it prints per
shape which rule flagged it; a shape that is not flagged is a control or a named limit (rust-backend/TESTING.md, "VEZHA-29 S-RAW-0b").

## Public client repository: the proto mirror and the client fetch (VEZHA-59, NOT ARMED)

Two pieces of tooling prepare the split into a public client repository (agent and `proto/`) and this private one. Neither
is a CI job today, neither is called by a workflow or a Dockerfile, and nothing they check can fail a pull request. Their
self-tests are not CI steps either (`check-ci-guards.sh` binds the step lists of the jobs it knows; a new step would need
that binding changed in the same commit as the job). Run them by hand, in the `vezha165-live:1` container or any bash 4+
with GNU userland and git:

```sh
bash scripts/proto-mirror/test-proto-mirror.sh          # hash.sh, check-mirror.sh, sync.sh: 61 cases in the container (58 where symlinks cannot be made)
bash scripts/client/test-fetch-client-artifacts.sh      # fetch-client-artifacts.sh: 63 cases (55 where symlinks cannot be made)
```

### Wire conformance fixtures (VEZHA-59 M5, M5b)

`proto/conformance/` is the ONE copy of the recorded gRPC frames (format and rules in its `README.md`): the agent tests
`agent/tests/conformance.rs` and `qa_conformance.rs` and the backend tests (`wire_compat_tests.rs`,
`wire_conformance_tests.rs`, which read `../../../proto/conformance` from the crate directory, the layout the backend's
`build.rs` already needs for the `.proto` files) read the same files. The agent decodes each frame with its client types and
encodes it again to the same bytes, reads the field names of the `.proto` files against a golden list of values and fails
on a field or enum value that no frame carries; `pins.txt` holds the sha256 of every frame and is written by the recorder.
The files are part of `proto/`, so `proto.lock` pins them: after any change here run `bash scripts/proto-mirror/sync.sh
--relock --require-mode monorepo` (the `.proto` files and `CONTRACT_VERSION` do not change for a new frame: test data is not
contract). RECORDING: `VEZHA_WIRE_FIXTURES_RECORD=1 cargo test wire_ -- --include-ignored` in `rust-backend/` rewrites the
frames and `pins.txt` in `proto/conformance` (the database test needs the database). A changed or removed EXISTING frame is a
wire change: `scripts/ci/check-conformance-changes.sh` (self-test `test-conformance-changes.sh`; run by `check-ci-guards.sh`,
section 9, where there is a base to compare with, and by `baseline-guard.sh` in the pull-request job, which has the history)
fails unless `proto/CONTRACT_VERSION` moved and `proto/conformance/CHANGES.md` has a new row for the frame. VEZHA-59 M5c: the
whole directory deleted (or every frame) always fails, in `check-conformance-changes.sh`, in `baseline-guard.sh` and in section 9
(the rows live in the directory, so no row can account for it); the names git quotes are compared verbatim (`ls-tree -z`), and
frame names are `[a-z0-9_.-]` (the agent and backend tests reject others); where there is NO base (not a git tree, git broken, a
first commit, a shallow clone without a merge base: the previous commit is no base of a pull request) the guard says SKIPPED
on stderr and fails when `CI` is set unless `VEZHA_CONFORMANCE_BASE_SKIP_OK=1` (section 9 sets it for the shallow Rust jobs,
whose comparison the pull-request job does with an explicit base). The recorder refuses `CI` (`VEZHA_WIRE_FIXTURES_RECORD_ALLOW_CI=1`
overrides) and lists, and stops on, existing frames or pins it would change until `VEZHA_WIRE_FIXTURES_RECORD_CHANGED=1`. The
guard and its self-test are exported (allow-list) and run in the public repository: job `wire-frames` and the `lint` job.

### Arming the proto mirror check

`proto.lock` (repository root) pins `proto/`: `mode`, `source_repo`, `public_commit`, `contract_version`, `tree_sha256` and one
`file PATH SHA256` line per file. `contract_version` is the SemVer of the wire contract, copied by `sync.sh` from the one line of
`proto/CONTRACT_VERSION` (a file inside `proto/`, so it is hashed and mirrored like the `.proto` files; the bump rule and the
expand/contract rolling-deploy rule are in `CONTRIBUTING.md` of the public repository); `check-mirror.sh` fails when the two differ,
when either is not `MAJOR.MINOR.PATCH`, or when `proto/CONTRACT_VERSION` is missing. The tree hash is the sha256 of the sorted `path<TAB>sha256` list (`scripts/proto-mirror/hash.sh`: relative paths,
bytewise sort, CRLF read as LF, a file with a NUL byte hashed as it is, symlinks refused). `scripts/proto-mirror/check-mirror.sh`
recomputes it and exits 1, naming every changed, added or removed file, when `proto/` and the lock disagree, when the lock
disagrees with itself (a hand edit), is missing or is malformed.

Today `mode=monorepo` and `public_commit=UNSET`: `proto/` is edited here and the pin is remade in the SAME commit with
`bash scripts/proto-mirror/sync.sh --relock`. At the cutover (after the public repository exists, has a published release and
its `proto/` is what this repository holds):

1. `git clone` the public repository next to this one and check out the reviewed commit (the one the release tag points to);
2. `bash scripts/proto-mirror/sync.sh <public checkout> --expect-commit <that 40-hex commit> --source-repo https://github.com/<org>/<repo> --arm`
   (replaces `proto/` by the committed tree of that commit, writes the lock, `mode=mirror`; a wrong commit, a dirty or foreign
   checkout, a symlink, credentials in the URL are refused and change nothing);
3. add the job below to `ci.yml`, in the same pull request, and bind its step list in `check-ci-guards.sh` like the other jobs;
4. from then on `proto/` changes only through `sync.sh <public checkout> --expect-commit ...` (`--relock` is refused in `mode=mirror`).

`mode=` is covered by no hash (the tree hash covers the file lines only), so a one-line edit `mode=mirror` to `mode=monorepo` would keep a
plain `check-mirror.sh` green and let `sync.sh --relock` re-pin a private proto edit. After the cutover therefore REQUIRE the mode:
the CI job runs `bash scripts/proto-mirror/check-mirror.sh --require-mode mirror` (red, rc 1, when the lock says anything else), and
the operator runs `sync.sh <checkout> --expect-commit ... --require-mode mirror` (refused, nothing changed, when the resulting mode would
not be mirror; `--arm --require-mode mirror` is the cutover itself, `--relock --require-mode mirror` is always refused).

```yaml
  proto-mirror:
    name: proto/ equals proto.lock
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@<pinned sha> # as the other jobs
        with:
          persist-credentials: false
      - name: Self-test of the mirror tooling
        timeout-minutes: 3
        run: bash scripts/proto-mirror/test-proto-mirror.sh
      - name: proto/ is exactly what proto.lock pins
        timeout-minutes: 1
        run: bash scripts/proto-mirror/check-mirror.sh --require-mode mirror
```

Add `proto-mirror` to the `needs` of the aggregator job. `check-mirror.sh` needs only bash 4+, find, sed, sort and sha256sum (on
macOS the stock `/bin/bash` is 3.2: `brew install bash`; the scripts say so and exit 2 on a bash older than 4). Before the cutover
(`mode=monorepo`) the job runs without `--require-mode`, or with `--require-mode monorepo`.

### Arming the client fetch

`client.lock` (repository root) pins the public release the private image ships: `release_tag`, `source_repo`,
`signature_required`, `key_id` and one `asset NAME SHA256 SIDECAR` line per binary. It is UNSET today and
`scripts/client/fetch-client-artifacts.sh` refuses to run against it. At the cutover the owner pins a real release in a reviewed
commit: tag, repository, the sha256 of each asset AS SERVED (after packing), `key_id`, and `signature_required=yes` (set `no`
only for a first, disclosed, unsigned release, in its own commit, together with the line `unsigned_ack=<release_tag>`: the fetch
refuses `signature_required=no` without an `unsigned_ack` that equals the exact `release_tag` of the same lock, so flipping one word
is not enough, and the acknowledgement lapses by itself when `release_tag` moves). The release step of the private workflow then becomes:

```sh
gh release download "$release_tag" --repo "$source_repo" --dir "$dl"          # untrusted until the next line passes
VEZHA_VERIFY_CMD=<path of the signer tool's verify command> \
  bash scripts/client/fetch-client-artifacts.sh --from "$dl" --out .docker-assembly/downloads --expect-tag "$release_tag"
docker build -f Dockerfile.assemble ...                                          # copies /app/downloads as today
```

The script fails closed (exit 1, nothing written to `--out`) on a missing or unarmed lock, a wrong tag, an unknown asset, a
missing, symlinked or altered asset (sha256 mismatch), a path-traversal name in the lock, a missing or oversized sidecar when a
signature is required or a verifier is configured, a rejected signature, `signature_required=yes` without a verifier, a verifier
that is not an executable file, and a symlinked `--out` or destination.

**Signature verifier contract** (`VEZHA_VERIFY_CMD`, the signer tool of the signing work plugs in here without changing the
script): ONE executable file, never run through a shell: a path, or a bare name that is resolved once through `PATH` to an absolute
path (a file of the current directory is never run unless `PATH` names it; the resolved path is the one that is tested and run).
For every asset whose sha256 matched it is called as
`"$VEZHA_VERIFY_CMD" ARTEFACT SIDECAR` (the private, already hashed copies) with `VEZHA_VERIFY_ASSET`, `VEZHA_VERIFY_OS`
(`linux`, `macos` or `windows`), `VEZHA_VERIFY_ARCH` (`x86_64` or `aarch64`), `VEZHA_VERIFY_TAG`
(scope version = tag without the `v`), `VEZHA_VERIFY_SHA256` (the pinned hash) and `VEZHA_VERIFY_KEY_ID` (the pinned kid) in the
environment. `VEZHA_VERIFY_OS` and `VEZHA_VERIFY_ARCH` use the names of Rust's `std::env::consts` (what the agent signs and checks),
are derived by the fetch script from the asset name (`vezha-agent-<os>[-<libc>]-<arch>[.exe]`), so no verifier parses names, and
are never taken from the caller's environment; an asset name that yields no os or arch is a failure (the verifier is not called
with an empty scope). Exit 0 = the signature is valid for exactly that scope and not expired; anything else, a start failure or a 120 s
timeout = rejected. It must not modify its arguments: the script hashes the staged artefact and sidecar again after the
verifier returns and fails if either changed. A configured verifier is mandatory for every asset.

## Standalone export (VEZHA-59 M3)

Job `export-standalone` proves that the public client tree (`scripts/public-export/export.sh`, allow-list
`ci/public-export/allowlist.txt` plus the overlay `ci/public-export/overlay.txt`) builds and tests by itself, so the
export cannot rot before the owner publishes it. The one-line step `bash scripts/ci/export-standalone.sh` exports
the COMMITTED tree (HEAD of the checkout) into a temp directory outside the checkout, checks its structure (no `.git`,
every `.proto` that `agent/build.rs` names is there, the exported `ci/baselines/test-floor.txt` carries only the
`agent` and `agent-windows-rdp` lines and they equal the private ones: raise both in one commit), runs the exported
self-tests, then `cargo build --locked` and `scripts/ci/agent-tests.sh` inside the export only. `PROTOC` is unset and
a `protoc` that fails is put first on `PATH`: the agent build has to bring its own (`protoc-bin-vendored`).
`check-ci-guards.sh` binds the job like `arch-gate`: the plain call, no `if:` / `continue-on-error` / `env:`, a
`setup-rust.sh` step and exactly the step list checkout, `setup-rust.sh`, rust-cache, `export-standalone.sh`
(`test-ci-guard-calls.sh` plants the failures). The job is unconditional (no path filter, no `changes` gate).
The exported file list must equal the golden list `ci/public-export/expected-files.txt` (a file that starts or stops
being published is a diff of that file: the review point; regenerate with
`bash scripts/ci/export-standalone.sh --update-manifest`), the build goes into a fresh per-run target directory (a
`CARGO_TARGET_DIR` of the caller is ignored; cold compile each run), the exported `fmt-gate.sh agent` and
`clippy-gate.sh agent` run as well, and `check-ci-guards.sh` pins the commands of the script itself and the `runs-on`
and the job-level `permissions: contents: read` of this job and of `arch-gate`.
Locally, in a Linux container with this repository as a git checkout:
`bash scripts/ci/export-standalone.sh [--keep DIR] [--check-only]`; `scripts/ci/test-export-standalone.sh` is the
self-test of the structural checks (planted broken allow-list, overlay and floor).

## Agent ports and adapters (VEZHA-208 S0, S1)

The host agent is one crate, so its layers are directories of `agent/src`: `ports/` (the traits the rest is written against: the command
and metric ports of S0, the `Collector` port with its registry and scheduler, the `PlatformProbe` and the `ConfigStore` of S1),
`adapters/` (their implementations: the command handlers behind `CommandExecutor`, the `ChannelSink` behind `MetricSink`, the native
collectors, the platform probe per OS, the clock and the configuration store of S1), `wire.rs` (the generated contract messages, the only
thing the ports speak) and `grpc/` (the transport, which calls the ports). `scripts/ci/check-agent-ports.sh`
is the rule, in the text of the sources (bash and awk, no Python): `ports/` names only `crate::ports` and `crate::wire` and no `tonic`,
`tokio::net`, `std::net`, `hyper`, `reqwest`, no `#[path]` / `include!`, no process-wide state; `adapters/` never names `crate::grpc`, and
`adapters/collectors` and `adapters/platform` hold no process-wide state either (a collector owns its caches; `tests.rs` / `*_tests.rs` files
are test code, exempt on the condition that they are declared under `#[cfg(test)]`); `grpc/stream.rs` (production text, no inline
`#[cfg(test)]` item) calls none of the command families or the collectors (no `crate::metrics`), of `crate::mcp` only `capabilities`, of
`crate::adapters` only the composition points (`commands::build`, `commands::fs::arm`, `collectors::native_registry`, `platform::HostProbe`,
`sink::ChannelSink`, `scheduling::MonotonicClock`, `config::FileConfigStore`), no `CommandType` (alias or not), and names `CommandExecutor`;
`sampling.rs` names only `crate::ports` and `crate::wire`; `wire.rs` is the generated include and nothing else. `check-ci-guards.sh`
item 13d runs it in every Rust job when the tree has the agent's sources, item 14 keeps its block, call, scripts and `ci.yml` line in place
and item 15 (15b) holds the steps `Agent ports guard self-test, rules ...`, ONE PER CASE GROUP (`test-agent-ports.sh GROUP`, the groups `rules_1_2`, `rules_3_4`, `rules_3b_3e`, `rules_4_6`, `rules_3f_3g`; no group runs all of them, which is the local run; a missing group is a guard failure, and the list must be the self-test's own `agent_ports_groups` line): planted violations of each rule, and the harmless
shapes that must stay green; `AGENT_PORTS_FILTER=<regex on the case name>` runs only the matching cases, which is how the guard is run
against mutants of itself). A new subsystem the stream must not call is a word in the list of rule 4; a new port file is a row in rule 1.

## Running the scripts locally

They need bash, `cargo` (pinned toolchain), `python3` (standard library only) and, for the
agent clippy, `protoc` (`apt-get install protobuf-compiler`). The scripts are written for
Linux; on Windows run them in a Linux container:

```sh
# 1. a disposable Postgres on a Docker network
docker network create vezha-ci
PG_CONTAINER=vezha-ci-pg PG_NETWORK=vezha-ci bash scripts/ci/start-postgres.sh
# prints postgres://postgres@vezha-ci-pg:5432/postgres

# 2. the COMMITTED tree (autocrlf off: a Windows checkout would bring CRLF) streamed into a
#    clean container, which makes it a git work tree (the drift check needs one) and runs the job
git -c core.autocrlf=false archive HEAD | docker run -i --rm --network vezha-ci \
  -e VEZHA_TEST_DATABASE_URL=postgres://postgres@vezha-ci-pg:5432/postgres \
  rust:1.100.0 bash -c '
    mkdir /work && tar -x -C /work && cd /work &&
    git init -q && git add -A && git -c user.name=ci -c user.email=ci@example.invalid commit -qm checkout &&
    bash scripts/ci/setup-rust.sh &&
    bash scripts/ci/wait-for-tcp.sh vezha-ci-pg 5432 60 --postgres &&
    bash scripts/ci/backend-tests.sh all'

# 3. clean up: stop the Postgres container (the owner of the machine removes it)
docker stop vezha-ci-pg
```

Without Docker networks (Linux/macOS host): `scripts/test-db.sh start` (a long-lived container
on 127.0.0.1:54330, see `rust-backend/TESTING.md`), then
`VEZHA_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:54330/postgres scripts/ci/backend-tests.sh all`.
`agent-tests.sh` needs no database either (`apt-get install -y protobuf-compiler` first); run it the same
way with `bash scripts/ci/agent-tests.sh` as the last command.
The gates (`fmt-gate.sh`, `clippy-gate.sh`, `audit-gate.sh`) need no database; run them the same
way (replace the last two lines of the container command, `clippy-gate.sh agent` needs
`apt-get install -y protobuf-compiler` first).

## What is NOT proven without a real GitHub run

Everything below was not (and cannot be) exercised without pushing; it was verified only as far
as noted. The scripts themselves were run in a Linux container (`rust:1.100.0`, Debian) against a
Postgres container on a Docker network, and `actionlint` / `shellcheck` pass.

- **Triggers and concurrency**: the unchanged `push` (every branch) and `pull_request` triggers,
  the `ci-${{ github.ref }}` concurrency group (the double run push + PR is VEZHA-62).
- **Hosted-runner behaviour of `docker run`**: that `docker` is present and can pull the image
  anonymously from Docker Hub, that `127.0.0.1:54330` is free, that the manifest-list digest
  resolves to the runner's architecture (it lists linux/amd64 and linux/arm64, checked with
  `docker buildx imagetools inspect`; `ubuntu-latest` is amd64, the arm64 image was never run),
  and the startup time on that machine.
- **The DB-tier time bound and the zero-test floor**: both were proven in containers (a TCP
  tarpit stands in for the silent Postgres; `#![cfg(not(test))]` for compiled-out tests), but
  GNU `timeout` semantics on `ubuntu-latest`, the step-level `timeout-minutes`, and the
  interplay of the script bound (20 min) with the step and job limits were not run on a runner.
- **Permissions**: that `permissions: contents: read` is enough for every job (the macOS and
  Windows jobs pass `secrets.GITHUB_TOKEN` to `arduino/setup-protoc`; read access to releases of
  a public repo needs no extra scope).
- **Caches**: `Swatinem/rust-cache@v2` keys and hit rates (`workspaces`, `key`), the effect of
  the cache on timing. `cargo install cargo-audit` used to run uncached on every `audit-rust` run (about
  70 s on the 24-core development machine, unmeasured on a 4-core runner); since VEZHA-184 the binary is
  cached with `actions/cache` (see "cargo-audit cache and when the audit runs"): the hit, the saved minutes and
  the restore on a runner image change are GitHub's to show.
- **VEZHA-184 jobs and files**: the `baseline-guard` and `changes` jobs, the `needs:` / `if:` of the macOS and Windows
  builds, the `actions/cache` step, the label read (`github.event.pull_request.labels`) and the CODEOWNERS file (and
  that a code-owner review can be required at all) were parsed (PyYAML in an `alpine` container) and their scripts
  and `if:` logic were run in containers and against a real Docker daemon (`test-baseline-guard.sh`,
  `test-ci-paths.sh`, `test-start-postgres.sh`), but never ran on GitHub. Only GitHub shows: that
  `actions/checkout` `fetch-depth: 0` gives `origin/<base>` and a merge base on the merge ref, that the label
  list is what the event carries, that the skipped `changes` job skips both agent builds and that a skipped build does
  not block a required check, that the cache key hits, that `docker port` works on the runner's Docker, and
  that `@OWNER-PLACEHOLDER` is accepted by GitHub as an owner until it is replaced (it is reported as unknown).
- **Runner timing**: the DB tier took about 90 s of test time (86-96 s over five runs, plain
  tier 5-10 s warm) in the container on a 24-core machine; a hosted runner has fewer cores.
  Job limits: `test-backend` 50 minutes, `lint-rust` 40, `audit-rust` 30, each long step has its
  own `timeout-minutes`.
- **Ubuntu specifics**: the container used for verification is Debian 13 (`rust:1.100.0`), the runner
  is Ubuntu: `sudo apt-get install protobuf-compiler` (the protoc version may differ; the
  agent's build script (`tonic-prost-build`) only needs a protoc that reads the 4 proto files, verified
  here with libprotoc 3.21.12; `events.proto` imports `google/protobuf/timestamp.proto`, which Debian
  ships in `libprotobuf-dev`, only a *recommended* package of `protobuf-compiler`, so do not install
  with `--no-install-recommends`), the preinstalled `rustup`, and the `python3` (standard library only; Debian 13's 3.13 was used here)
  and coreutils `timeout` that the scripts call.
- **The real `docker build -f Dockerfile.tests`** in CI: its `apk add` and crates.io steps and the
  BuildKit cache mount were run locally (Alpine, no corporate proxy), not on a GitHub runner,
  and `release.yml` is the only workflow that builds it.
- **Advisory database**: `cargo audit` fetches the RustSec database from GitHub at run time; a
  new advisory published after the baseline date fails the job by design.
- **Branch protection**: which of these checks are *required* is repository configuration.
- **`release.yml`** was not changed and not run. Its `test-backend` job builds `Dockerfile.tests`,
  which now runs real tests for the first time (plain tier only, no DB tier), so the next tag can
  fail on a test that has never run in CI before. Also, `release.yml` decides what to rebuild from
  `git ls-tree -r HEAD -- rust-backend/ proto/ Dockerfile.production`; the formatting commit
  changed the tree of `rust-backend/`, so the **next release rebuilds the server image** even
  though nothing behavioural changed (expected). The `actionlint` style note SC2129 in `release.yml`
  (the four `>> "$GITHUB_OUTPUT"` redirects of the hash step) is fixed (VEZHA-190: one `{ ...; } >>`
  group, like the other steps of that file); `actionlint` 1.7.7 reports nothing for the workflows.
  `shellcheck` still reports SC1007 (`CDPATH= cd`, `scripts/build-prod-image.sh`) and SC2034
  (`scripts/test-db.sh:92`, unused loop variable), both outside this scope.
- **The four agent toolchain steps** (VEZHA-190: macOS and Windows jobs of `ci.yml` and `release.yml`):
  `actionlint` accepts them and `scripts/ci/rust-version.sh` and the guard were run in a container, but
  the steps never ran on a GitHub runner: that `dtolnay/rust-toolchain` at the pinned revision accepts
  `toolchain: 1.100.0` plus `targets:` on `macos-14` and `windows-latest` (its `action.yml` was read at that
  revision: the only difference to the `@1.100.0` branch is the input), that `shell: bash` with
  `bash scripts/ci/rust-version.sh` works in Git Bash on the Windows runner and with the macOS system bash 3.2,
  and the Windows / macOS builds themselves (also not run here: only `x86_64-pc-windows-gnu` was checked).
- **The `test-agent` job** (VEZHA-223): `agent-tests.sh` and its self-test were run in clean Linux containers
  (`rust:1.100.0`, Debian, as root and as an ordinary user) and the workflow was only parsed, so the job itself never
  ran on a GitHub runner: the Ubuntu `protoc`, the `rust-cache` key `agent-tests`, the 15 minute bound against the real
  runner's cold build time, and that the agent tests (58 at the introduction, 147 now) also pass on `ubuntu-latest` (a hosted runner has a docker
  daemon, which these tests never touch). The floor counts a Linux build without the `enigo` feature; macOS and
  Windows are not covered by it. Two limits of the script itself (found by the QA round, shown on a toy crate and
  a fake `cargo`, not fixed): the count is of `test result:` lines, so a test whose child process writes such a line
  to the inherited stdout (libtest does not capture that) inflates the sum, and a child that leaves the process group
  (`setsid`) and keeps the pipe open holds the script past the bound, until the step limit; the agent's tests do
  neither. `floor_of` in `backend-tests.sh` still has the weakness the agent script no longer has (two lines of one
  tier skip the floor comparison).
- **Docker Hub**: anonymous pull of `neemle/pg.lite` (rate limits, availability) on the runner.
- **`${{ !cancelled() }}` step conditions and `if: failure()` / `if: always()`** behave as intended
  (actionlint accepts them; their runtime effect is GitHub's).
- **The guard wiring** (VEZHA-243): `check-ci-guards.sh`, its cases in `test-toolchain-pin.sh` and
  `setup-rust.sh` were run in a container (`rust:1.100.0` image, fake toolchain for the cases that
  run `setup-rust.sh`; `actionlint` and `shellcheck` were not available there, so neither was run on
  these changes; no YAML parser was available offline either, a Perl `CPAN::Meta::YAML` read of
  `ci.yml` was the only structural check, and `bash 3.2` / BSD `awk` were not run). Not shown
  without GitHub: that the `steps.setup-rust.outcome == 'success'`
  condition skips the later `lint-rust` gates after a failed guard, and that a required status check
  is configured for the jobs (repository settings).
- **The action pins** (VEZHA-245): the 13 SHAs were resolved and cross-checked with `gh api` (tag to commit,
  commit exists, release tag of the same commit), the workflows were parsed with PyYAML (inside an
  `alpine` container; `actionlint` was not available), and `check-ci-guards.sh` and its `pins:` cases ran
  in the `vezha165-live:1` image (mawk). Only a GitHub run shows that each action still starts at its
  pinned commit; a push run cannot exercise the pins of jobs that do not run on `push`: `release.yml`
  (tags and `workflow_dispatch`: `actions/cache`, `upload-artifact`, `download-artifact`,
  `docker/login-action`, `docker/metadata-action`, `softprops/action-gh-release`),
  `cleanup-ghcr.yml` (weekly or manual: `actions/delete-package-versions`) and the pull-request-only jobs
  of `ci.yml` (`arduino/setup-protoc`, and `dtolnay/rust-toolchain`, which `release.yml` runs too).
  Dependabot's own run is a repository setting. QA (VEZHA-245) re-resolved all 14 pins (the 13 plus the
  older `dtolnay/rust-toolchain`) against upstream with `gh` (tag to commit, annotated tags
  dereferenced, the floating major, `compare` identical, committer dates), ran the guard under mawk
  1.3.4 (2020, 2024 and 2025 builds), gawk 5.2 and 5.3, onetrue-awk 20231127 and busybox awk, and under
  bash 5 and 3.2, validated `dependabot.yml` against the SchemaStore `dependabot-2.0` schema, and
  checked that `verify-action-pins.sh` fails on a real fork-network commit.
- **The agent clippy.toml and the Dockerfile line endings** (VEZHA-246): no image was built (only
  `docker build --check`, which pulls nothing); the Windows and macOS agent code (cfg-gated, `enigo`
  feature) was not linted; a Windows checkout with `core.autocrlf=true` was simulated in a clone, not on
  a real runner.
