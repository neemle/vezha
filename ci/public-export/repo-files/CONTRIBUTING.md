# Contributing

Thank you for helping. This repository holds the host agent and the protocol contracts.

## Licence of contributions and the DCO

The project is released under the Apache License 2.0 (see `LICENSE` and `NOTICE`; TODO(owner): legal
confirmation of the licence choice, the project name as a trademark and the employer-rights checklist is an
owner step and is not settled by this file).

Contributions are accepted under the same licence, and every commit needs a **Developer Certificate of Origin**
sign-off. By signing off you state that you wrote the change or have the right to submit it under the project's
licence; the full text is at <https://developercertificate.org/> (version 1.1).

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

## Workflows and the supply chain

Third-party GitHub Actions are pinned by commit SHA with a version comment (`# v4.4.0 (v4), 2026-07-16`);
Dependabot proposes the updates. It rewrites the SHA and, as far as we know, the version in the comment, but it
does not refresh the date after it: the reviewer of a Dependabot pull request corrects the date by hand (and runs
`scripts/ci/verify-action-pins.sh`, which checks a pin against upstream). A
change to `.github/` is reviewed by the code owners, must pass the workflow check of the `lint` job
(read-only token, no secret on pull requests, no `${{ }}` expression inside a `run:` script, a timeout on every
job), and must not introduce `pull_request_target`. The maintainers also run an export check on the tree before it
is published; a contributor does not need to run it.

## Security issues

See `SECURITY.md`. Do not report a vulnerability in a public issue.

## Conduct

TODO(owner): add a code of conduct (for example the Contributor Covenant) and link it here, or state the
expectations in a few lines.
