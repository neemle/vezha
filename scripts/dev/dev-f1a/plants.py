#!/usr/bin/env python3
"""VEZHA-37 F1a: the plants. Each plant is one or two edits of a COPY of the tip (never of the worktree); after it the copy is
checked (`cargo check --workspace --all-targets --locked`: an error, or a warning, is a kill by the compiler) and, when it
compiles, the plain source-corpus tests are run (`cargo test -p vezha-backend --bin vezha-backend -- source_corpus`): the red
tests are the killers. A plant that no compiler error, no warning and no test names SURVIVED. The control plants (C*) must
go red in every batch (a runner that cannot see red is broken).

usage: plants.py TREE PRISTINE OUT [id ...]
  TREE      the copy of the tip: its `rust-backend` directory is built (a `git archive` of the tip, every .rs touched)
  PRISTINE  an untouched copy of the same archive, to restore from
  OUT       directory for the per-plant logs and `summary.txt`
Run it in the container (python3, cargo on PATH, CARGO_TARGET_DIR its own sub-directory)."""
import os
import re
import subprocess
import sys

SRC = 'rust-backend/crates/vezha-backend/src'
ROOT = SRC + '/grpc_modes.rs'
HUB_TYPES = SRC + '/grpc_modes/hub_types.rs'
EVICTION = SRC + '/grpc_modes/eviction.rs'
HUB_COMMANDS = SRC + '/grpc_modes/hub_commands.rs'

# (id, what, [(file, old, new), ...], expected killer class)
PLANTS = [
    ('C1', 'CONTROL: a production re-export widened to `pub`',
     [(ROOT, 'pub(crate) use agent_hub::AgentHub;', 'pub use agent_hub::AgentHub;')], 'test'),
    ('P01', 'a name added to the production surface that nobody outside reads (`republish_input_modes`)',
     [(ROOT, 'use agent_stream::*;', 'pub(crate) use agent_stream::republish_input_modes;\nuse agent_stream::*;')], 'warn+test'),
    ('P02', 'a production name removed from its list (`HubErrorKind`)',
     [(ROOT, 'COMMAND_WAITER_DROPPED, HubErrorKind,', 'COMMAND_WAITER_DROPPED,')], 'compile+test'),
    ('P03', 'a re-export widened to `pub` (`GrpcRuntimeState`)',
     [(ROOT, 'pub(crate) use runtime_state::GrpcRuntimeState;', 'pub use runtime_state::GrpcRuntimeState;')], 'test'),
    ('P04', 'a `pub(super)` name re-exported at `pub(crate)` (`run_agent_loop`: a widening)',
     [(ROOT, 'use agent_stream::*;', 'pub(crate) use agent_stream::run_agent_loop;\nuse agent_stream::*;')], 'compile'),
    ('P05', 'a `pub(crate)` glob reintroduced (`pub(crate) use cleanup::*;`)',
     [(ROOT, 'use agent_stream::*;', 'pub(crate) use cleanup::*;\nuse agent_stream::*;')], 'test'),
    ('P06', 'a local item with the name of an explicit-list child (`StreamCleanup`, cleanup has no glob) in a file with the prelude',
     [(EVICTION, 'use super::*;', 'use super::*;\n\n#[allow(dead_code)]\npub(super) struct StreamCleanup;')], 'test'),
    ('P07', 'a name moved to the wrong child (`GrpcRuntimeState` from `agent_hub`)',
     [(ROOT, 'pub(crate) use runtime_state::GrpcRuntimeState;', 'pub(crate) use agent_hub::GrpcRuntimeState;')], 'compile'),
    ('P08', 'a `pub(super)` item widened to `pub(crate)` in its child AND listed (`AgentTx`)',
     [(HUB_TYPES, 'pub(super) type AgentTx', 'pub(crate) type AgentTx'),
      (ROOT, 'use agent_stream::*;', 'pub(crate) use hub_types::AgentTx;\nuse agent_stream::*;')], 'warn+test'),
    ('P09', 'the `#[cfg(test)]` dropped from a test-only list (`nats_dispatch`)',
     [(ROOT, '#[cfg(test)]\npub(crate) use nats_dispatch::{', 'pub(crate) use nats_dispatch::{')], 'warn+test'),
    ('P10', 'a `#[cfg(test)]` added to a production name (`GrpcRuntimeState`)',
     [(ROOT, 'pub(crate) use runtime_state::GrpcRuntimeState;', '#[cfg(test)]\npub(crate) use runtime_state::GrpcRuntimeState;')], 'compile+test'),
    ('P11', 'a plain glob removed (`use hub_types::*;`)',
     [(ROOT, 'use hub_types::*;\n', '')], 'compile+test'),
    ('P12', 'an alias in a list (`TunnelGuard as TunnelGuardX`)',
     [(ROOT, 'pub(crate) use tunnel_guard::TunnelGuard;', 'pub(crate) use tunnel_guard::TunnelGuard as TunnelGuardX;\npub(crate) use tunnel_guard::TunnelGuard;')], 'warn+test'),
    ('P13', 'a root item with a listed name (`command_reply_json`)',
     [(ROOT, 'use agent_stream::*;', 'fn command_reply_json() {}\nuse agent_stream::*;')], 'compile'),
    ('P14', 'a name listed that the child does not define',
     [(ROOT, 'use agent_stream::*;', 'pub(crate) use agent_hub::NoSuchName;\nuse agent_stream::*;')], 'compile'),
    ('P15', 'the plain glob of a child with an explicit list made `pub(crate)` (`hub_types`)',
     [(ROOT, 'use hub_types::*;', 'pub(crate) use hub_types::*;')], 'test'),
    ('P16', 'a pre-F1a explicit line widened (`policy::{load_licence_of_server, ..}`)',
     [(ROOT, 'pub(crate) use policy::{load_licence_of_server,', 'pub use policy::{load_licence_of_server,')], 'test'),
    ('P17', 'a `cfg(test)` item made an unconditional re-export (`TunnelGate`)',
     [(ROOT, 'use agent_stream::*;', 'pub(crate) use agent_hub::TunnelGate;\nuse agent_stream::*;')], 'compile'),
    ('P18', 'a test-only name moved to the production list (`StreamGeneration`)',
     [(ROOT, 'StreamGeneration, StreamRegistration,', 'StreamRegistration,'),
      (ROOT, 'COMMAND_WAITER_DROPPED, HubErrorKind,', 'COMMAND_WAITER_DROPPED, HubErrorKind, StreamGeneration,')], 'test'),
    ('P19', 'a name listed twice (`EnrolmentOtp`)',
     [(ROOT, 'pub(crate) use enrolment::{EnrolmentAttempt,', 'pub(crate) use enrolment::{EnrolmentAttempt, EnrolmentOtp,')], 'compile'),
    ('P20', 'a plain glob made `pub(super)` (`util`)',
     [(ROOT, 'use util::*;', 'pub(super) use util::*;')], 'test'),
    ('P21', 'a name of a glob child defined in a method file (`COMMAND_WAITER_DROPPED` as a local const, hub_commands)',
     [(HUB_COMMANDS, 'use super::*;', 'use super::*;\n\n#[allow(dead_code)]\nconst COMMAND_WAITER_DROPPED: &str = "x";')], 'test'),
    ('P22', 'the production import of the cleanup guard removed (`#[cfg(not(test))] use cleanup::StreamCleanup;`)',
     [(ROOT, '#[cfg(not(test))]\nuse cleanup::StreamCleanup;', '')], 'compile'),
]


def flexible(text):
    """a regex for `text` that ignores the layout: tokens (a word, or one punctuation mark) joined by `\\s+` between two
    words and `\\s*` otherwise, so a list that rustfmt wrapped over several lines still matches its one-line spec"""
    tokens = re.findall(r'\w+|[^\w\s]', text)
    out = [re.escape(tokens[0])]
    for prev, tok in zip(tokens, tokens[1:]):
        glue = r'\s+' if (re.fullmatch(r'\w+', prev) and re.fullmatch(r'\w+', tok)) else r'\s*'
        out.append(glue + re.escape(tok))
    return ''.join(out)


def run(cmd, log, cwd):
    with open(log, 'wb') as f:
        p = subprocess.run(cmd, shell=True, stdout=f, stderr=subprocess.STDOUT, cwd=cwd)
    return p.returncode


def apply(text, old, new):
    m = re.search(flexible(old), text)
    if not m:
        return None
    return text[:m.start()] + new + text[m.end():]


def main(argv):
    if len(argv) < 4:
        print(__doc__)
        return 2
    tree, pristine, out = argv[1:4]
    wanted = argv[4:]
    os.makedirs(out, exist_ok=True)
    summary = open(os.path.join(out, 'summary.txt'), 'a')
    cwd = os.path.join(tree, 'rust-backend')
    for pid, what, edits, expect in PLANTS:
        if wanted and pid not in wanted:
            continue
        touched = {}
        applied = True
        for rel, old, new in edits:
            base = touched.get(rel)
            if base is None:
                base = open(os.path.join(pristine, rel), encoding='utf-8', newline='').read().replace('\r\n', '\n')
            changed = apply(base, old, new)
            if changed is None:
                applied = False
                break
            touched[rel] = changed
        if not applied:
            line = '%s NOT-APPLIED (the old text is not in the file: spec out of date) %s' % (pid, what)
            print(line)
            summary.write(line + '\n')
            continue
        for rel, text in touched.items():
            path = os.path.join(tree, rel)
            open(path, 'w', encoding='utf-8', newline='').write(text)
            os.utime(path, None)
        log = os.path.join(out, pid + '-check.log')
        rc = run('cargo check --workspace --all-targets --locked', log, cwd)
        text_log = open(log, encoding='utf-8', errors='replace').read()
        errors = sorted(set(re.findall(r'^error(?:\[E\d+\])?: .*$', text_log, flags=re.M)))
        warnings = sorted(set(re.findall(r'^warning: (?!`vezha).*$', text_log, flags=re.M)))
        verdict = []
        if rc != 0:
            verdict.append('COMPILER: ' + ' | '.join(e[:100] for e in errors[:3]))
        elif warnings:
            verdict.append('WARNING: ' + ' | '.join(w[:100] for w in warnings[:3]))
        if rc == 0:
            tlog = os.path.join(out, pid + '-test.log')
            run('cargo test -p vezha-backend --locked --bin vezha-backend -- source_corpus', tlog, cwd)
            tt = open(tlog, encoding='utf-8', errors='replace').read()
            killers = sorted(set(re.findall(r'^test (\S+) \.\.\. FAILED', tt, flags=re.M)))
            if killers:
                verdict.append('TESTS: ' + ', '.join(k.split('::')[-1] for k in killers))
        status = 'KILLED' if verdict else 'SURVIVED'
        line = '%s %s [%s] %s -> %s' % (pid, status, expect, what, '; '.join(verdict) if verdict else '-')
        print(line)
        summary.write(line + '\n')
        summary.flush()
        for rel in touched:
            path = os.path.join(tree, rel)
            shutil_copy(os.path.join(pristine, rel), path)
    summary.write('PLANTS-DONE\n')
    summary.close()
    return 0


def shutil_copy(src, dst):
    with open(src, 'rb') as f:
        data = f.read()
    with open(dst, 'wb') as f:
        f.write(data)
    os.utime(dst, None)


if __name__ == '__main__':
    sys.exit(main(sys.argv))
