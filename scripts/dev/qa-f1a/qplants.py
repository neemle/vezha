#!/usr/bin/env python3
"""VEZHA-37 F1a QA plants. usage: qplants.py TREE PRISTINE OUT [id ...]
Each plant is one or more edits of a COPY (TREE; PRISTINE is an untouched copy to restore from). After the edit:
  1. `cargo check -p vezha-backend --bin vezha-backend` (the production cfg: an error or a warning is a compiler kill)
  2. `cargo test -p vezha-backend --bin vezha-backend -- source_corpus` (the test cfg: a compile error or warning is a compiler
     kill, a failing test is a test kill; the killers are named)
A plant that no compiler error, warning or test names SURVIVED (and `expect` says whether that is by design).
Edit forms: (file, old, new) with a layout-insensitive match of `old`; (file, None, content) creates a new file."""
import os
import re
import subprocess
import sys

SRC = 'rust-backend/crates/vezha-backend/src'
ROOT = SRC + '/grpc_modes.rs'
G = SRC + '/grpc_modes/'
MAIN = SRC + '/main.rs'
CORPUS = SRC + '/source_corpus/grpc_modes_tests.rs'

TAIL_ANCHOR = 'WORK.with(|w| std::mem::take(&mut *w.borrow_mut()))\n    }\n}'

# (id, what, edits, expect) ; expect: 'kill' (must be killed) or 'survive' (by design: a benign layout, must NOT be red)
PLANTS = [
    ('C1', 'CONTROL: a production re-export widened to `pub`',
     [(ROOT, 'pub(crate) use agent_hub::AgentHub;', 'pub use agent_hub::AgentHub;')], 'kill'),
    # (a) a name added to a list
    ('A1', 'a production name nobody outside reads added to a production list (`ViewerCounts` in the hub_types list)',
     [(ROOT, 'COMMAND_WAITER_DROPPED, HubErrorKind,', 'COMMAND_WAITER_DROPPED, HubErrorKind, ViewerCounts,')], 'kill'),
    ('A2', 'a name nobody outside reads added to a TEST list (`ViewerCounts` in the cfg(test) hub_types list)',
     [(ROOT, 'AGENT_SEND_TIMEOUT, AGENT_STUCK_ERROR,', 'AGENT_SEND_TIMEOUT, AGENT_STUCK_ERROR, ViewerCounts,')], 'kill'),
    # (b) a name removed
    ('B1', 'a test-list name removed (`TUNNEL_SEND_TIMEOUT`)',
     [(ROOT, 'StreamRegistration, TUNNEL_SEND_TIMEOUT,', 'StreamRegistration,')], 'kill'),
    ('B2', 'a production-list name removed (`TunnelOutVerdict`)',
     [(ROOT, 'TunnelKind, TunnelOutVerdict,', 'TunnelKind,')], 'kill'),
    # (c) widened
    ('C2', 'a cfg(test) re-export widened to `pub` (`StreamCleanup`)',
     [(ROOT, '#[cfg(test)]\npub(crate) use cleanup::StreamCleanup;', '#[cfg(test)]\npub use cleanup::StreamCleanup;')], 'kill'),
    ('C3', 'a re-export widened to `pub(in crate)` (`TunnelGuard`)',
     [(ROOT, 'pub(crate) use tunnel_guard::TunnelGuard;', 'pub(in crate) use tunnel_guard::TunnelGuard;')], 'kill'),
    # (d) a glob reintroduced
    ('D1', 'a plain glob made `pub(crate)` again (`eviction`)',
     [(ROOT, 'use eviction::*;', 'pub(crate) use eviction::*;')], 'kill'),
    ('D2', 'a NEW `pub(crate)` glob of a child without one (`cleanup`)',
     [(ROOT, 'use eviction::*;', 'pub(crate) use cleanup::*;\nuse eviction::*;')], 'kill'),
    # (e) pub(super) item re-exported at pub(crate)
    ('E1', 'a `pub(super)` item re-exported at `pub(crate)` (`tunnel_guard::TunnelHandle`)',
     [(ROOT, 'pub(crate) use tunnel_guard::TunnelGuard;', 'pub(crate) use tunnel_guard::{TunnelGuard, TunnelHandle};')], 'kill'),
    # (f) a cfg(test) list moved to non-test
    ('F1', 'the `#[cfg(test)]` of the `services` test list dropped',
     [(ROOT, '#[cfg(test)]\npub(crate) use services::{', 'pub(crate) use services::{')], 'kill'),
    # (g) a name moved to the wrong child
    ('G1', 'a name moved to the wrong child (`TunnelKind` from `agent_hub`)',
     [(ROOT, 'TunnelKind, TunnelOutVerdict,', 'TunnelOutVerdict,'),
      (ROOT, 'pub(crate) use agent_hub::AgentHub;', 'pub(crate) use agent_hub::{AgentHub, TunnelKind};')], 'kill'),
    # (h) reorder: not significant
    ('H1', 'a list reordered (names swapped in the production hub_types list): order is NOT significant',
     [(ROOT, 'COMMAND_WAITER_DROPPED, HubErrorKind,', 'HubErrorKind, COMMAND_WAITER_DROPPED,')], 'survive'),
    # (i) pub use of a list name at the crate root
    ('I1', 'a `pub use` of a list name at the crate root (main.rs)',
     [(MAIN, 'mod grpc_modes;', 'mod grpc_modes;\npub use grpc_modes::AgentHub;')], 'kill'),
    # (j) rename by `as`
    ('J1', 'a listed name renamed by `as` (`TunnelKind as TunnelKind2`)',
     [(ROOT, 'TunnelKind, TunnelOutVerdict,', 'TunnelKind as TunnelKind2, TunnelOutVerdict,')], 'kill'),
    ('J2', 'an extra alias of a listed name added (`TunnelGuard as TunnelGuard2`)',
     [(ROOT, 'pub(crate) use tunnel_guard::TunnelGuard;', 'pub(crate) use tunnel_guard::TunnelGuard;\npub(crate) use tunnel_guard::TunnelGuard as TunnelGuard2;')], 'kill'),
    # (k) a new child with a glob
    ('K1', 'a NEW child module with a `pub(crate)` glob',
     [(G + 'newchild.rs', None, 'pub(crate) struct NewThing;\n'),
      (ROOT, 'mod nats_dispatch;', 'mod newchild;\npub(crate) use newchild::*;\nmod nats_dispatch;')], 'kill'),
    ('K2', 'a NEW child module with a PLAIN glob and an explicit name',
     [(G + 'newchild.rs', None, 'pub(crate) struct NewThing;\n'),
      (ROOT, 'mod nats_dispatch;', 'mod newchild;\npub(crate) use newchild::NewThing;\nmod nats_dispatch;')], 'kill'),
    # (l) comments / attributes between the lines (benign: must stay green)
    ('L1', 'a comment and an `#[allow(unused_imports)]` between the `#[cfg(test)]` and the use line (benign)',
     [(ROOT, '#[cfg(test)]\npub(crate) use nats_dispatch::{', '#[cfg(test)]\n// the NATS dispatch entry points\n#[allow(unused_imports)]\npub(crate) use nats_dispatch::{')], 'survive'),
    ('L2', 'the same comment and attribute, and the `#[cfg(test)]` removed',
     [(ROOT, '#[cfg(test)]\npub(crate) use nats_dispatch::{', '// the NATS dispatch entry points\n#[allow(unused_imports)]\npub(crate) use nats_dispatch::{')], 'kill'),
    # (m) formatting variants
    ('M1', 'a single name in braces `{TunnelGuard}` (benign layout)',
     [(ROOT, 'pub(crate) use tunnel_guard::TunnelGuard;', 'pub(crate) use tunnel_guard::{TunnelGuard};')], 'survive'),
    ('M2', 'two re-export statements on ONE line (benign layout, rustfmt would split them)',
     [(ROOT, 'pub(crate) use runtime_state::GrpcRuntimeState;\n', 'pub(crate) use runtime_state::GrpcRuntimeState; pub(crate) use tunnel_guard::TunnelGuard;\n'),
      (ROOT, 'pub(crate) use tunnel_guard::TunnelGuard;\nuse tunnel_guard::*;', 'use tunnel_guard::*;')], 'survive'),
    ('M3', '`use` and its path on different lines (benign layout)',
     [(ROOT, 'pub(crate) use tunnel_guard::TunnelGuard;', 'pub(crate) use\n    tunnel_guard::TunnelGuard;')], 'survive'),
    ('M4', 'a NESTED list (benign layout: `hub_types::{{A, B}, {C}}`)',
     [(ROOT, 'COMMAND_WAITER_DROPPED, HubErrorKind, SESSION_ENDED_CLOSE_REASON, TunnelKind, TunnelOutVerdict,',
       'COMMAND_WAITER_DROPPED, HubErrorKind, {SESSION_ENDED_CLOSE_REASON, {TunnelKind}}, TunnelOutVerdict,')], 'survive'),
    ('M5', 'the same path spelled `self::` (benign, a canonical-form difference)',
     [(ROOT, 'pub(crate) use tunnel_guard::TunnelGuard;', 'pub(crate) use self::tunnel_guard::TunnelGuard;')], 'survive'),
    # blindness plants (the dev's guard read line-wise and only the production cut)
    ('T1', 'a test-only re-export written BELOW the first test module of the root (`ViewerCounts`)',
     [(ROOT, TAIL_ANCHOR, TAIL_ANCHOR + '\n\n#[cfg(test)]\npub(crate) use hub_types::ViewerCounts;')], 'kill'),
    ('T2', 'a cfg(test) re-export of an unread name hidden after `use` on its own line (`ViewerCounts`)',
     [(ROOT, '#[cfg(test)]\npub(crate) use nats_dispatch::{', '#[cfg(test)]\npub(crate) use\n    hub_types::ViewerCounts;\n#[cfg(test)]\npub(crate) use nats_dispatch::{')], 'kill'),
    ('T3', 'a production name under `#[cfg(not(test))]` (`run_ingress_server`, a name the tests do not read)',
     [(ROOT, 'pub(crate) use services::{run_enrollment_server, run_ingress_server};', '#[cfg(not(test))]\npub(crate) use services::{run_enrollment_server, run_ingress_server};')], 'kill'),
    # shadow guard
    ('S1', 'a local const with a TEST-list name (`HUB_NOT_CONNECTED`) in a method file that reads the prelude',
     [(G + 'hub_ingest.rs', 'use super::*;', 'use super::*;\n\n#[allow(dead_code)]\nconst HUB_NOT_CONNECTED: &str = "x";')], 'kill'),
    ('S2', 'the same name `COMMAND_WAITER_DROPPED` defined in two glob children (hub_types and util)',
     [(G + 'util.rs', 'use super::*;', 'use super::*;\n\n#[allow(dead_code)]\npub(super) const COMMAND_WAITER_DROPPED: &str = "x";')], 'kill'),
    ('S3', 'a local fn with the name of an explicit-list entry (`used_up_warning`) in the `util` glob child',
     [(G + 'util.rs', 'use super::*;', 'use super::*;\n\n#[allow(dead_code)]\npub(super) fn used_up_warning() {}')], 'kill'),
    ('S5', 'a local fn with the name of a PLAIN named import of the root (`run_policy_loop`) in a child that reads the prelude',
     [(G + 'hub_commands.rs', 'use super::*;', 'use super::*;\n\n#[allow(dead_code)]\nfn run_policy_loop() {}')], 'kill'),
    ('S6', 'a local fn with the name of a root import of a child in an explicit list that is PRIVATE (`wire_ingest_mode`)',
     [(G + 'hub_commands.rs', 'use super::*;', 'use super::*;\n\n#[allow(dead_code)]\nfn wire_ingest_mode() {}')], 'kill'),
    ('S4', 'a root item with a listed name (`command_reply_json`)',
     [(ROOT, 'use eviction::*;', 'fn command_reply_json() {}\nuse eviction::*;')], 'kill'),
]


def flexible(text):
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


def copy(src, dst):
    with open(src, 'rb') as f:
        data = f.read()
    with open(dst, 'wb') as f:
        f.write(data)
    os.utime(dst, None)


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
        touched, created = {}, []
        applied = True
        for rel, old, new in edits:
            if old is None:
                created.append((rel, new))
                continue
            base = touched.get(rel)
            if base is None:
                base = open(os.path.join(pristine, rel), encoding='utf-8', newline='').read().replace('\r\n', '\n')
            changed = apply(base, old, new)
            if changed is None:
                applied = False
                break
            touched[rel] = changed
        if not applied:
            line = '%s NOT-APPLIED %s' % (pid, what)
            print(line)
            summary.write(line + '\n')
            continue
        for rel, text in touched.items():
            path = os.path.join(tree, rel)
            open(path, 'w', encoding='utf-8', newline='').write(text)
            os.utime(path, None)
        for rel, text in created:
            path = os.path.join(tree, rel)
            open(path, 'w', encoding='utf-8', newline='').write(text)
        verdict = []
        log = os.path.join(out, pid + '-prod.log')
        rc = run('cargo check -p vezha-backend --bin vezha-backend --locked --offline', log, cwd)
        t = open(log, encoding='utf-8', errors='replace').read()
        errors = sorted(set(re.findall(r'^error(?:\[E\d+\])?: .*$', t, flags=re.M)))
        warnings = sorted(set(re.findall(r'^warning: (?!`vezha).*$', t, flags=re.M)))
        if rc != 0:
            verdict.append('COMPILER(prod): ' + ' | '.join(e[:90] for e in errors[:2]))
        elif warnings:
            verdict.append('WARNING(prod): ' + ' | '.join(w[:90] for w in warnings[:2]))
        tlog = os.path.join(out, pid + '-test.log')
        rc = run('cargo test -p vezha-backend --locked --offline --bin vezha-backend -- source_corpus', tlog, cwd)
        tt = open(tlog, encoding='utf-8', errors='replace').read()
        errors = sorted(set(re.findall(r'^error(?:\[E\d+\])?: .*$', tt, flags=re.M)))
        warnings = sorted(set(re.findall(r'^warning: (?!`vezha).*$', tt, flags=re.M)))
        killers = sorted(set(re.findall(r'^test (\S+) \.\.\. FAILED', tt, flags=re.M)))
        if 'could not compile' in tt:
            verdict.append('COMPILER(test): ' + ' | '.join(e[:90] for e in errors[:2]))
        else:
            if warnings:
                verdict.append('WARNING(test): ' + ' | '.join(w[:90] for w in warnings[:2]))
            if killers:
                verdict.append('TESTS: ' + ', '.join(k.split('::')[-1] for k in killers))
        status = 'KILLED' if verdict else 'SURVIVED'
        flag = ''
        if (status == 'SURVIVED') != (expect == 'survive'):
            flag = ' **UNEXPECTED**'
        line = '%s %s [%s]%s %s -> %s' % (pid, status, expect, flag, what, '; '.join(verdict) if verdict else '-')
        print(line)
        summary.write(line + '\n')
        summary.flush()
        for rel in touched:
            copy(os.path.join(pristine, rel), os.path.join(tree, rel))
        for rel, _ in created:
            os.remove(os.path.join(tree, rel))
    summary.write('PLANTS-DONE\n')
    summary.close()
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
