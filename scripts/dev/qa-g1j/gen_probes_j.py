#!/usr/bin/env python3
"""G1h QA: differential reach probes.

  gen_probes.py SRC_AFTER SRC_TREE_TO_PATCH MANIFEST_OUT

Names come from the AFTER tree (the six new files: every top-level item, every named field, every inherent
method / associated fn / const).  Three probe texts (items, fields, methods) are installed as modules
OUTSIDE grpc_modes (crate root, http, bootstrap), as a sibling child of grpc_modes and as a grandchild
(agent_stream::qa_pr_gc_*): the same text is compiled against the BEFORE tree and the AFTER tree and the
per-probe outcome (ok or the error code) must be identical (outside) or may only narrow (inside).
Every probe sits on its own line; the manifest maps line numbers to probe ids.
"""
import sys, os, json
sys.path.insert(0, '/w')
import qa_purity as q

NEWFILES = ['grpc_modes/hub_types.rs', 'grpc_modes/hub_config.rs', 'grpc_modes/hub_registration.rs', 'grpc_modes/hub_tunnels.rs', 'grpc_modes/cleanup.rs']
# G1i: besides the 11 methods of the new file, the 31 fields of `struct AgentHub` (root) are probed from the same five places
# (the struct and its fields must keep their reach: they are private to grpc_modes and the child impls are descendants)
EXTRA_STRUCT_FILE = 'grpc_modes.rs'
EXTRA_STRUCTS = ['AgentHub']


def field_list(toks, name_after_struct_idx):
    """named fields of `struct S { .. }` from a token list (after attributes); tuple structs -> positional"""
    t = toks
    i = t.index('{') if '{' in t else None
    if i is None:
        # tuple struct
        if '(' in t:
            j = t.index('(')
            d, k, fields, cur = 0, j, [], 0
            # count top-level commas
            parts, cur_toks = [], []
            while True:
                x = t[k]
                if x in '([{<' and x != '<':
                    d += 1
                    if d == 1:
                        k += 1
                        continue
                if x in ')]}':
                    d -= 1
                    if d == 0:
                        if cur_toks:
                            parts.append(cur_toks)
                        break
                if x == ',' and d == 1:
                    parts.append(cur_toks)
                    cur_toks = []
                else:
                    cur_toks.append(x)
                k += 1
            return [str(n) for n in range(len(parts))]
        return []
    # braced: split on top-level commas inside, then take the ident before the first ':' of each part (after attrs / vis)
    d = 0
    parts, cur = [], []
    k = i + 1
    ang = 0
    while True:
        x = t[k]
        if x in '([{':
            d += 1
        elif x in ')]}':
            if d == 0:
                if cur:
                    parts.append(cur)
                break
            d -= 1
        if x == '<':
            ang += 1
        if x == '>' and (not cur or cur[-1] != '-') and ang > 0:
            ang -= 1
        if x == ',' and d == 0 and ang == 0:
            parts.append(cur)
            cur = []
        else:
            cur.append(x)
        k += 1
    names = []
    for p in parts:
        # skip attributes
        j = 0
        while j < len(p) and p[j] == '#':
            dd = 0
            j += 1
            while True:
                if p[j] == '[':
                    dd += 1
                elif p[j] == ']':
                    dd -= 1
                    if dd == 0:
                        j += 1
                        break
                j += 1
        if p[j] == 'pub':
            j += 1
            if j < len(p) and p[j] == '(':
                while p[j] != ')':
                    j += 1
                j += 1
        names.append(p[j])
    return names


def main():
    after_src, patch_src, manifest_out = sys.argv[1:4]
    items = []   # (id, kind, name, cfg_test)
    fields = []
    methods = []
    seen_item = set()
    for f in NEWFILES:
        src = open(os.path.join(after_src, f), encoding='utf-8', newline='').read()
        toks = q.lex(src)
        out = []
        q.parse(toks, 0, len(toks), '', out, f, src)
        for it in out:
            if it.kind in ('use', 'mod', 'dangling_comments', 'inner_attr', 'macro', 'macro_rules'):
                continue
            k = q.first_real_token(it.toks)
            attrs = ' '.join(it.toks[:k])
            cfg_test = 'cfg ( test )' in attrs
            if it.scope == '' and it.kind in ('fn', 'struct', 'enum', 'const', 'type', 'static', 'trait'):
                if it.name not in seen_item:
                    seen_item.add(it.name)
                    items.append((f, it.kind, it.name, cfg_test))
                if it.kind == 'struct':
                    body = it.toks[k:]
                    for fld in field_list(body, 0):
                        fields.append((f, it.name, fld, cfg_test))
                if it.kind == 'enum':
                    pass
            elif it.scope.startswith('|impl ') and it.kind in ('fn', 'const'):
                head = it.scope[len('|impl '):]
                if ' for ' in head:
                    continue
                ty = head.split()[1]
                # the member's own cfg(test)
                methods.append((f, ty, it.name, cfg_test))
    # G1i: the fields of the structs that stay in the root (struct AgentHub)
    src = open(os.path.join(after_src, EXTRA_STRUCT_FILE), encoding='utf-8', newline='').read()
    toks = q.lex(src)
    out = []
    q.parse(toks, 0, len(toks), '', out, EXTRA_STRUCT_FILE, src)
    for it in out:
        if it.scope == '' and it.kind == 'struct' and it.name in EXTRA_STRUCTS:
            k = q.first_real_token(it.toks)
            for fld in field_list(it.toks[k:], 0):
                fields.append((EXTRA_STRUCT_FILE, it.name, fld, False))
    # AgentHub members of the moved files are in `methods` already (ty AgentHub)
    manifest = {'items': [], 'fields': [], 'methods': []}
    lines_i, lines_f, lines_m = [], [], []
    hdr = '#![allow(unused, dead_code, clippy::all)]\n'
    # items
    body = [hdr.rstrip('\n')]
    for (f, kind, name, ct) in items:
        pid = 'item:%s' % name
        attr = '#[cfg(test)] ' if ct else ''
        body.append('%suse crate::grpc_modes::%s as qa_p_%s; // P' % (attr, name, name))
        manifest['items'].append((len(body), pid, f, kind))
    items_text = '\n'.join(body) + '\n'
    # fields
    body = [hdr.rstrip('\n')]
    k = 0
    for (f, ty, fld, ct) in fields:
        k += 1
        pid = 'field:%s.%s' % (ty, fld)
        attr = '#[cfg(test)] ' if ct else ''
        acc = 'v.%s' % fld
        body.append('%sfn qa_f_%d(v: &crate::grpc_modes::%s) { let _ = &%s; } // P' % (attr, k, ty, acc))
        manifest['fields'].append((len(body), pid, f, ty))
    fields_text = '\n'.join(body) + '\n'
    # methods: a fn body per probe
    body = [hdr.rstrip('\n')]
    k = 0
    for (f, ty, m, ct) in methods:
        k += 1
        pid = 'method:%s::%s' % (ty, m)
        attr = '#[cfg(test)] ' if ct else ''
        body.append('%sfn qa_m_%d() { let _ = crate::grpc_modes::%s::%s; } // P' % (attr, k, ty, m))
        manifest['methods'].append((len(body), pid, f, ty))
    methods_text = '\n'.join(body) + '\n'
    texts = {'i': items_text, 'f': fields_text, 'm': methods_text}
    # install
    places = {
        'top': ('', 'main.rs', 'qa_pr_top'),
        'http': ('http', 'http/mod.rs', 'qa_pr_http'),
        'boot': ('bootstrap', 'bootstrap/mod.rs', 'qa_pr_boot'),
        'in': ('grpc_modes', 'grpc_modes.rs', 'qa_pr_in'),
        'gc': ('grpc_modes/agent_stream', 'grpc_modes/agent_stream.rs', 'qa_pr_gc'),
    }
    for pl, (dirn, parent, stem) in places.items():
        for cat in 'ifm':
            rel = os.path.join(dirn, '%s_%s.rs' % (stem, cat)) if dirn else '%s_%s.rs' % (stem, cat)
            if pl == 'gc':
                rel = 'grpc_modes/agent_stream/%s_%s.rs' % (stem, cat)
            if pl == 'in':
                rel = 'grpc_modes/%s_%s.rs' % (stem, cat)
            if pl == 'http':
                rel = 'http/%s_%s.rs' % (stem, cat)
            if pl == 'boot':
                rel = 'bootstrap/%s_%s.rs' % (stem, cat)
            os.makedirs(os.path.dirname(os.path.join(patch_src, rel)) or patch_src, exist_ok=True)
            open(os.path.join(patch_src, rel), 'w', newline='').write(texts[cat])
        pp = os.path.join(patch_src, parent)
        s = open(pp, newline='').read()
        add = ''.join('\n#[cfg(test)]\nmod %s_%s;\n' % (stem, cat) for cat in 'ifm')
        open(pp, 'w', newline='').write(s + add)
    json.dump(manifest, open(manifest_out, 'w'))
    print('probes: items %d fields %d methods %d' % (len(items), len(fields), len(methods)))


main()
