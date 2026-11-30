#!/usr/bin/env python3
"""VEZHA-37 G1h QA: an independent token-level purity check of a move (own lexer, own item / member splitter).

  qa_purity.py BEFORE_SRC AFTER_SRC [--verbose]

Every `.rs` file of both source trees is lexed (comments, strings, raw strings, chars, lifetimes, numbers,
idents, single-char punctuation: whitespace is not a token, every literal and every comment is compared
byte for byte), split into top-level items (inline `mod x { }` is entered) and the members of every `impl`
block, and the two multisets are compared. What is left over is classified:

  EQUAL            same tokens (any whitespace, any file)
  VIS-ONLY         the same tokens once every visibility word (`pub`, `pub(crate)`, `pub(super)`, `pub(in ..)`) is
                   removed: the inserted words are listed one by one (item / field / method, with the next tokens)
  REWRAP           VIS-ONLY or EQUAL whose raw text differs from the original once the words are removed
  OTHER            anything else: printed with a token diff
  ADDED / REMOVED  items without a counterpart (use / mod lines, impl heads, tests)
"""
import sys, re, hashlib, difflib, os
from collections import defaultdict, Counter

RAW = re.compile(r'(?:b|c)?r(#*)"')
BLOCK_KINDS = {'fn', 'struct', 'enum', 'union', 'trait', 'impl', 'mod', 'extern_block', 'macro', 'macro_rules'}
SEMI_KINDS = {'const', 'static', 'type', 'use', 'extern_crate'}
MODS = {'pub', 'unsafe', 'async', 'default', 'extern', 'const', 'crate'}


def lex(src):
    toks = []  # (kind, text, start, end)
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
            continue
        s = i
        if src.startswith('//', i):
            j = src.find('\n', i)
            j = n if j < 0 else j
            toks.append(('com', src[i:j], i, j))
            i = j
            continue
        if src.startswith('/*', i):
            d, j = 1, i + 2
            while j < n and d > 0:
                if src.startswith('/*', j):
                    d += 1
                    j += 2
                elif src.startswith('*/', j):
                    d -= 1
                    j += 2
                else:
                    j += 1
            if d:
                raise ValueError('unterminated block comment at %d' % i)
            toks.append(('com', src[i:j], i, j))
            i = j
            continue
        m = RAW.match(src, i)
        if m:
            hashes = m.group(1)
            close = '"' + hashes
            j = src.find(close, m.end())
            if j < 0:
                raise ValueError('unterminated raw string at %d' % i)
            j += len(close)
            toks.append(('str', src[i:j], i, j))
            i = j
            continue
        if c in 'bc' and i + 1 < n and src[i + 1] == '"':
            i += 1
            c = '"'
        if c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == '\\' else 1
            if j >= n:
                raise ValueError('unterminated string at %d' % s)
            toks.append(('str', src[s:j + 1], s, j + 1))
            i = j + 1
            continue
        if c == 'b' and i + 1 < n and src[i + 1] == "'":
            i += 1
            c = "'"
        if c == "'":
            if src[i + 1] == '\\':
                j = i + 3
                while j < n and src[j] != "'":
                    j += 1
                toks.append(('chr', src[s:j + 1], s, j + 1))
                i = j + 1
            elif i + 2 < n and src[i + 2] == "'":
                toks.append(('chr', src[s:i + 3], s, i + 3))
                i += 3
            else:
                j = i + 1
                while j < n and (src[j].isalnum() or src[j] == '_'):
                    j += 1
                toks.append(('life', src[s:j], s, j))
                i = j
            continue
        if c.isalpha() or c == '_':
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == '_'):
                j += 1
            if src[i:j] == 'r' and j + 1 < n and src[j] == '#' and (src[j + 1].isalpha() or src[j + 1] == '_'):
                j += 1
                while j < n and (src[j].isalnum() or src[j] == '_'):
                    j += 1
            toks.append(('id', src[i:j], i, j))
            i = j
            continue
        if c.isdigit():
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == '_'):
                j += 1
            if j + 1 < n and src[j] == '.' and src[j + 1].isdigit():
                j += 1
                while j < n and (src[j].isalnum() or src[j] == '_'):
                    j += 1
            toks.append(('num', src[i:j], i, j))
            i = j
            continue
        toks.append(('p', c, i, i + 1))
        i += 1
    return toks


class Item:
    __slots__ = ('kind', 'name', 'scope', 'toks', 'lead', 'trail', 'start', 'end', 'file', 'offs', 'inner')


def parse(toks, lo, hi, scope, out, file, src):
    """top-level items of toks[lo:hi]; appends Item to out; enters inline mods and impl blocks."""
    idx = lo
    pending = []
    last = None
    while idx < hi:
        t = toks[idx]
        if t[0] == 'com':
            if last is not None and '\n' not in src[last.end:t[2]]:
                last.trail.append(t[1])
            else:
                pending.append(t[1])
            idx += 1
            continue
        s = idx
        j = idx
        # attributes
        while j < hi and toks[j][1] == '#' and toks[j][0] == 'p':
            j += 1
            if toks[j][1] == '!':
                j += 1
            d = 0
            while True:
                if toks[j][0] == 'p' and toks[j][1] in '([{':
                    d += 1
                elif toks[j][0] == 'p' and toks[j][1] in ')]}':
                    d -= 1
                    if d == 0:
                        j += 1
                        break
                j += 1
            while j < hi and toks[j][0] == 'com':
                j += 1
        if j >= hi:
            raise ValueError('attribute without item in %s' % file)
        # inner attribute (#![..]) is an item of its own: ends here
        if toks[s][1] == '#' and toks[s + 1][1] == '!':
            it = Item()
            it.kind, it.name, it.scope = 'inner_attr', ' '.join(x[1] for x in toks[s:j] if x[0] != 'com'), scope
            it.toks = [x[1] for x in toks[s:j] if x[0] != 'com']
            it.offs = None
            it.lead, it.trail = pending, []
            it.start, it.end, it.file = toks[s][2], toks[j - 1][3], file
            out.append(it)
            pending = []
            last = it
            idx = j
            continue
        # modifiers
        k = j
        while k < hi and toks[k][0] == 'id' and toks[k][1] in MODS:
            if toks[k][1] == 'const' and not (k + 1 < hi and toks[k + 1][1] in ('fn', 'unsafe', 'async', 'extern')):
                break
            k += 1
            if toks[k - 1][1] == 'pub' and toks[k][1] == '(':
                d = 0
                while True:
                    if toks[k][1] == '(':
                        d += 1
                    elif toks[k][1] == ')':
                        d -= 1
                        if d == 0:
                            k += 1
                            break
                    k += 1
            if toks[k - 1][1] == 'extern' and toks[k][0] == 'str':
                k += 1
        kw = toks[k][1] if toks[k][0] == 'id' else ''
        if kw in ('fn', 'struct', 'enum', 'union', 'trait', 'impl', 'mod', 'const', 'static', 'type', 'use'):
            kind = kw
            if kw == 'extern':
                kind = 'extern_block'
        elif kw == 'extern':
            kind = 'extern_crate' if toks[k + 1][1] == 'crate' else 'extern_block'
        elif kw == 'macro_rules':
            kind = 'macro_rules'
        else:
            kind = 'macro'
        # name
        if kind in ('fn', 'struct', 'enum', 'union', 'trait', 'mod', 'const', 'static', 'type', 'macro_rules'):
            nk = k + 1
            if kind == 'macro_rules':
                nk = k + 2
            name = toks[nk][1]
        elif kind == 'macro':
            name = toks[k][1]
        else:
            name = ''
        # terminator
        d = 0
        first_delim = None
        e = k
        end = None
        while e < hi:
            x = toks[e]
            if x[0] == 'com':
                e += 1
                continue
            if x[0] == 'p' and x[1] in '([{':
                if d == 0 and first_delim is None:
                    first_delim = (x[1], e)
                d += 1
            elif x[0] == 'p' and x[1] in ')]}':
                d -= 1
                if d == 0 and x[1] == '}' and kind in BLOCK_KINDS:
                    if kind in ('macro', 'macro_rules') and first_delim and first_delim[0] != '{':
                        pass
                    else:
                        end = e
                        break
            elif x[0] == 'p' and x[1] == ';' and d == 0:
                end = e
                break
            e += 1
        if end is None:
            raise ValueError('%s: no end of item at token %d (%s %s)' % (file, s, kind, name))
        it = Item()
        it.kind, it.name, it.scope = kind, name, scope
        it.lead, it.trail = pending, []
        it.inner = ()
        pending = []
        it.start, it.end, it.file = toks[s][2], toks[end][3], file
        if kind == 'impl' or (kind == 'mod' and first_delim and first_delim[0] == '{'):
            b = first_delim[1]
            head = [x[1] for x in toks[s:b + 1] if x[0] != 'com']
            if kind == 'impl':
                hn = ' '.join(head[head.index('impl'):-1])
                it.name = hn
                it.toks = head + ['}']
                it.offs = None
                inner_scope = scope + '|impl ' + hn
            else:
                it.toks = head + ['}']
                it.offs = None
                inner_scope = scope + '|mod ' + name
            out.append(it)
            last = it
            sub = []
            parse(toks, b + 1, end, inner_scope, sub, file, src)
            out.extend(sub)
            # trailing comments of the block: parse() put them as pending; recover them
            tail = [x[1] for x in toks[b + 1:end] if x[0] == 'com']
            it.trail.append('')  # marker, members hold their comments themselves
            it.trail.pop()
            idx = end + 1
            continue
        it.toks = [x[1] for x in toks[s:end + 1] if x[0] != 'com']
        it.offs = [(x[2], x[3]) for x in toks[s:end + 1] if x[0] != 'com']
        # G1i QA (G1I-Q1): the comments INSIDE the item (a body's `//` lines) are compared too; the G1h form dropped them
        # (a letter of a line comment inside a moved method was invisible to this chain, seen only by chains B and C)
        it.inner = tuple(x[1] for x in toks[s:end + 1] if x[0] == 'com')
        out.append(it)
        last = it
        idx = end + 1
    if pending:
        it = Item()
        it.kind, it.name, it.scope = 'dangling_comments', '', scope
        it.toks = []
        it.offs = None
        it.lead, it.trail = pending, []
        it.start = it.end = 0
        it.file = file
        out.append(it)


def strip_vis(toks, commas=False):
    out = []
    i = 0
    while i < len(toks):
        if toks[i] == 'pub':
            if i + 1 < len(toks) and toks[i + 1] == '(':
                d = 0
                i += 1
                while True:
                    if toks[i] == '(':
                        d += 1
                    elif toks[i] == ')':
                        d -= 1
                        if d == 0:
                            i += 1
                            break
                    i += 1
                continue
            i += 1
            continue
        out.append(toks[i])
        i += 1
    if commas:
        o2 = []
        for k, x in enumerate(out):
            if x == ',' and k + 1 < len(out) and out[k + 1] in (')', ']', '}', '>'):
                continue
            o2.append(x)
        out = o2
    return out


def load(root):
    items = []
    texts = {}
    for dp, dn, fn in os.walk(root):
        for f in sorted(fn):
            if f.endswith('.rs'):
                p = os.path.join(dp, f)
                rel = os.path.relpath(p, root).replace(os.sep, '/')
                src = open(p, encoding='utf-8', newline='').read()
                texts[rel] = src
                toks = lex(src)
                parse(toks, 0, len(toks), '', items, rel, src)
    return items, texts


def item_text(it, texts):
    return texts[it.file][it.start:it.end] if it.end else ''


def canon(it, strip=False):
    t = list(it.toks)
    if strip:
        t = strip_vis(t)
    return (it.scope, it.kind, it.name if it.kind != 'impl' else it.name, tuple(t), tuple(it.lead), tuple(it.trail), getattr(it, 'inner', ()))


def vis_inserts(a, b):
    """token diff a -> b (visibility words and trailing commas normalised away by the caller's equality test);
    returns (inserted visibility words [(first_token_index_in_b, words_text, next_tokens)], other ops)"""
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    ins, other = [], []
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == 'equal':
            continue
        seg_b = b[j1:j2]
        if op == 'insert' and strip_vis(seg_b) == []:
            ins.append((j1, j2, ' '.join(seg_b), ' '.join(b[j2:j2 + 4])))
        elif op == 'insert' and seg_b == [',']:
            other.append(('comma', j1, j2))
        else:
            other.append((op, a[i1:i2][:12], seg_b[:12]))
    return ins, other


def first_real_token(toks):
    """index of the first token after the attributes"""
    j = 0
    while j < len(toks) and toks[j] == '#':
        j += 1
        if toks[j] == '!':
            j += 1
        d = 0
        while True:
            if toks[j] in '([{':
                d += 1
            elif toks[j] in ')]}':
                d -= 1
                if d == 0:
                    j += 1
                    break
            j += 1
    return j


def norm_text(s):
    s = re.sub(r'\s+', '', s)
    return re.sub(r',(?=[)\]}>])', '', s)


def main():
    verbose = '--verbose' in sys.argv
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    before, btexts = load(args[0])
    after, atexts = load(args[1])
    print('before: %d items/members in %d files; after: %d in %d files' % (len(before), len(btexts), len(after), len(atexts)))
    bc = defaultdict(list)
    for it in before:
        bc[canon(it)].append(it)
    ac = defaultdict(list)
    for it in after:
        ac[canon(it)].append(it)
    rest_b, rest_a = [], []
    equal = 0
    for key in set(bc) | set(ac):
        x, y = bc.get(key, []), ac.get(key, [])
        m = min(len(x), len(y))
        equal += m
        rest_b += x[m:]
        rest_a += y[m:]
    print('EQUAL (same tokens, same comments, same scope): %d' % equal)
    by_label_a = defaultdict(list)
    for it in rest_a:
        by_label_a[(it.scope, it.kind, it.name)].append(it)
    vis_only, others, removed = [], [], []
    used = set()

    def same_but_vis(x, y):
        return strip_vis(x.toks, True) == strip_vis(y.toks, True) and x.lead == y.lead and x.trail == y.trail and getattr(x, 'inner', ()) == getattr(y, 'inner', ())

    for it in rest_b:
        lab = (it.scope, it.kind, it.name)
        cands = [c for c in by_label_a.get(lab, []) if id(c) not in used]
        best = None
        for c in cands:
            if same_but_vis(it, c):
                best = c
                break
        if best is None and cands:
            best = cands[0]
        if best is None:
            removed.append(it)
            continue
        used.add(id(best))
        if same_but_vis(it, best):
            vis_only.append((it, best))
        else:
            others.append((it, best))
    added = [it for it in rest_a if id(it) not in used]
    print('VIS-ONLY pairs (tokens equal once visibility words and trailing commas are removed): %d' % len(vis_only))
    words = []
    rewrap = []
    nonword = []
    for b, a in vis_only:
        # compare with trailing commas removed from both sides, then list the inserted words of the after side
        bt = strip_vis(b.toks, False)
        ins, other = vis_inserts(b.toks, a.toks)
        for o in other:
            if o[0] != 'comma':
                nonword.append((a.file, a.name, o))
        frt = first_real_token(a.toks)
        for j1, j2, w, ctx in ins:
            if j1 == frt:
                cat = 'method' if '|impl' in a.scope else ('item' if a.kind != 'dangling_comments' else '?')
            else:
                cat = 'field'
            words.append((a.file, a.scope, a.kind, a.name, w, ctx, cat))
        braw = item_text(b, btexts)
        araw = item_text(a, atexts)
        # remove exactly the inserted tokens (by offset) from the after text
        if a.offs:
            cut = []
            for j1, j2, w, ctx in ins:
                cut.append((a.offs[j1][0] - a.start, a.offs[j2 - 1][1] - a.start))
            a2 = araw
            for s0, e0 in sorted(cut, reverse=True):
                # also the whitespace that follows the removed word
                e1 = e0
                while e1 < len(a2) and a2[e1] in ' \t':
                    e1 += 1
                a2 = a2[:s0] + a2[e1:]
        else:
            a2 = araw
        if a2 != braw:
            rewrap.append((a.file, a.scope, a.kind, a.name, norm_text(a2) == norm_text(braw)))
    cats = Counter()
    for w in words:
        cats[(w[0], w[6])] += 1
    print('visibility words inserted: %d  (by file and kind: %s)' % (len(words), dict(sorted(cats.items()))))
    tot = Counter()
    for w in words:
        tot[w[6]] += 1
    print('  totals by kind:', dict(tot))
    for w in sorted(words, key=lambda x: (x[0], x[3], x[6])):
        print('  WORD %-26s %-6s %-12s %-34s %-12s next: %s' % (w[0].replace('grpc_modes/', 'gm/'), w[6], w[2], (w[1].split('|impl ')[-1] + '::' if '|impl' in w[1] else '') + w[3][:34], w[4], w[5]))
    print('REWRAP (the text differs from the original beyond the inserted words; whitespace-only if True): %d' % len(rewrap))
    for r in rewrap:
        print('  REWRAP', r)
    print('NON-WORD token differences inside VIS-ONLY pairs: %d' % len(nonword))
    for n in nonword:
        print('  NONWORD', n)
    print('OTHER pairs (same label, different tokens): %d' % len(others))
    for b, a in others:
        sm = difflib.SequenceMatcher(None, b.toks, a.toks, autojunk=False)
        d = [(op, b.toks[i1:i2][:15], a.toks[j1:j2][:15]) for op, i1, i2, j1, j2 in sm.get_opcodes() if op != 'equal']
        print('  OTHER %s %s %s %s: lead %s trail %s diff %s' % (b.file, b.scope, b.kind, b.name, b.lead == a.lead, b.trail == a.trail, d[:4]))
    print('REMOVED (no counterpart in after): %d' % len(removed))
    for it in removed:
        print('  REMOVED %s [%s] %s %s' % (it.file, it.scope[-40:], it.kind, it.name[:60]))
    print('ADDED (no counterpart in before): %d' % len(added))
    summary = Counter()
    for it in added:
        test = ('qa_' in it.file or 'tests' in it.file or '_tests' in it.file)
        summary[(it.kind, 'test-file' if test else 'production')] += 1
        if verbose or not test:
            print('  ADDED %-48s [%s] %s %s lead=%d' % (it.file, it.scope[-30:], it.kind, it.name[:70], len(it.lead)))
    print('ADDED summary:', dict(summary))
    print('SUMMARY qa_purity equal=%d visonly=%d words=%d rewrap=%d nonword=%d other=%d removed=%d added=%d' % (equal, len(vis_only), len(words), len(rewrap), len(nonword), len(others), len(removed), len(added)))
    return 0 if (not others and not removed and not nonword) else 1


if __name__ == '__main__':
    sys.exit(main())
