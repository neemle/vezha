# Contributing

Thank you for helping. This repository holds the host agent and the protocol contracts.

## Licence of contributions and the DCO

The project is released under the Apache License 2.0 (see `LICENSE` and `NOTICE`; TODO(owner): legal
confirmation of the licence choice, the project name as a trademark and the employer-rights checklist is an
owner step and is not settled by this file).

Contributions are accepted under the same licence, and every commit needs a **Developer Certificate of Origin**
sign-off. By signing off you state that you wrote the change or have the right to submit it under the project's
licence; the full text is in the file `DCO` of this repository (and at <https://developercertificate.org/>, version 1.1).

Sign off with `git commit -s`, which appends a line using your configured name and e-mail:

    Signed-off-by: Your Name <you@example.com>

Forgot it on the last commit: `git commit --amend -s --no-edit`. On several commits:
`git rebase --signoff main`, then push again. The `dco` job of the CI workflow fails a pull request that has a
commit without that line (merge commits are exempt; so are commits that GitHub itself shows as verified and as
committed by `dependabot[bot]`, nothing else: a name or e-mail address in a commit proves nothing). There is no CLA.

## Before you open a pull request

- Open an issue first for anything larger than a fix, so the direction is agreed.
- Keep a change focused; separate refactoring from behaviour changes.
- Run what CI runs (the pinned toolchain is in `ci/RUST_VERSION`):

      bash scripts/ci/check-toolchain-pin.sh
      bash scripts/ci/fmt-gate.sh agent
      bash scripts/ci/clippy-gate.sh agent
      bash scripts/ci/agent-tests.sh        # Linux or macOS; needs protoc

  `fmt-gate.sh` and `clippy-gate.sh` compare with the committed baselines in `ci/baselines/`: a change may not add
  findings. Tests must not need a network, a Docker daemon or a secret.
- Do not add a dependency without saying why; the licence policy check (job `licences` of CI) must stay green, and
  `scripts/ci/audit-gate.sh agent` fails on a new advisory.
- Never commit a secret, a key, a token, a real host name or a customer value, not even in a test.

## Changing the wire contract (`proto/`)

The `.proto` files under `proto/` are the contract between the agent and every server that talks to it. Servers and
installed agents are updated at different times, so a change is judged by what it does to a peer that has **not**
been updated:

- **Additive changes only, in place**: a new optional field, message, enum value or RPC. Never renumber, retype,
  rename or remove an existing field, and never change what an existing field means. An old peer must ignore the
  addition, and the new side must not require it from an old peer.
- **A breaking change is never made in place.** It needs a new package version (`vezha.v2`) that lives next to the
  current one; open an issue first.
- Fill in the "consumer impact" section of the pull request template: **NONE**, **ADDITIVE** or **BREAKING**.
- Downstream consumers pin this directory by a hash of its content, so any edit, a comment included, is visible to
  them: keep contract changes in their own pull requests and say so in the title.
- The `proto` job of CI compiles every file with `protoc`, and the code owners must approve every change under
  `proto/`.

## Workflows and the supply chain

Third-party GitHub Actions are pinned by commit SHA with a version comment (`# v4.4.0 (v4), 2026-07-16`);
Dependabot proposes the updates. It rewrites the SHA and, as far as we know, the version in the comment, but it
does not refresh the date after it: the reviewer of a Dependabot pull request corrects the date by hand (and runs
`scripts/ci/verify-action-pins.sh`, which checks a pin against upstream). A
change to `.github/` is reviewed by the code owners, must pass the workflow check of the `lint` job
(read-only token, no secret on pull requests, no `${{ }}` expression inside a `run:` script, a timeout on every
job), and must not introduce `pull_request_target`. The maintainers also run an export check on the tree before it
is published; a contributor does not need to run it.

## Issues and pull requests

Use the issue forms (bug report, feature request) and fill in the pull request template: it asks for the DCO
sign-off, the checks you ran and the consumer impact of any change under `proto/`. Pull requests from first-time
contributors need a maintainer's approval before CI runs on them; that is a repository setting, not a judgement.

## Security issues

See `SECURITY.md`. Do not report a vulnerability in a public issue.

## Conduct

TODO(owner): add a code of conduct (for example the Contributor Covenant) and link it here, or state the
expectations in a few lines.
