#!/usr/bin/env python3
"""probe_cmp.py OUTDIR : compare the per-name outcomes of the probe on main and on the tip (prod and test cfg)."""
import sys
d = sys.argv[1]


def load(t, c):
    r = {}
    for line in open('%s/probe-%s-%s.tsv' % (d, t, c)):
        n, o = line.rstrip('\n').split('\t')
        r[n] = o
    return r


M = {c: load('main', c) for c in ('prod', 'test')}
T = {c: load('tip', c) for c in ('prod', 'test')}
names = sorted(M['prod'])
assert names == sorted(T['prod']) == sorted(M['test']) == sorted(T['test'])
THIRTEEN = set('TunnelGate republish_input_modes ProofKind NATS_PUBLISH_BOUND REDIS_PUBLISH_BOUND RemoteSessionGuard TUNNEL_OUT_CLOSED_KIND TUNNEL_OUT_ENDED_KIND TunnelFrameRoute TunnelRelayStats ViewerCounts unissued_bootstrap_token ENROLLMENT_MAX_ENCODING_MESSAGE_SIZE'.split())
print('names probed:', len(names))
for c in ('prod', 'test'):
    ok_m = {n for n in names if M[c][n] == 'ok'}
    ok_t = {n for n in names if T[c][n] == 'ok'}
    print('\n== cfg %s: ok on main %d, ok on tip %d' % (c, len(ok_m), len(ok_t)))
    print('  gained on tip (ok on tip, not on main):', sorted(ok_t - ok_m))
    lost = sorted(ok_m - ok_t)
    print('  lost on tip (%d):' % len(lost), lost)
    changed = [(n, M[c][n], T[c][n]) for n in names if M[c][n] != T[c][n] and not (M[c][n] == 'ok' or T[c][n] == 'ok')]
    print('  outcome changed between two non-ok codes:', changed)
    if c == 'test':
        print('  lost == the 13 documented:', set(lost) == THIRTEEN, ' (missing %s, extra %s)' % (sorted(THIRTEEN - set(lost)), sorted(set(lost) - THIRTEEN)))
    else:
        rest = sorted(set(lost) - THIRTEEN)
        print('  lost besides the 13 (should be the test-only names that were unconditional): %d' % len(rest), rest)
        print('  13 all lost in prod:', THIRTEEN <= set(lost))
# test-only on tip: ok on tip-test, not ok on tip-prod
only_test_tip = {n for n in names if T['test'][n] == 'ok' and T['prod'][n] != 'ok'}
only_test_main = {n for n in names if M['test'][n] == 'ok' and M['prod'][n] != 'ok'}
print('\ntest-only names (ok in test cfg, not in prod): main %d, tip %d' % (len(only_test_main), len(only_test_tip)))
print('prod surface (ok in prod) on tip: %d' % len([n for n in names if T['prod'][n] == 'ok']))
print('ok in both cfgs on tip: %d' % len([n for n in names if T['prod'][n] == 'ok' and T['test'][n] == 'ok']))
print('ok on tip in prod:', sorted(n for n in names if T['prod'][n] == 'ok'))
print('test-only on tip (%d):' % len(only_test_tip), sorted(only_test_tip))
with open(d + '/surface-table.tsv', 'w') as f:
    f.write('name\tmain-prod\ttip-prod\tmain-test\ttip-test\n')
    for n in names:
        row = (M['prod'][n], T['prod'][n], M['test'][n], T['test'][n])
        if any(x == 'ok' for x in row):
            f.write('%s\t%s\n' % (n, '\t'.join(row)))
