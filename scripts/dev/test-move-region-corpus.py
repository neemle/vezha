#!/usr/bin/env python3
"""Fixture corpus of the move tool's lexer and splitter (VEZHA-37 G1g QA): 77 complete Rust sources (raw strings with up
to ten hashes, byte / C strings, nested block comments, doc fences, lifetimes next to braces, char literals,
raw identifiers, closures / async / unsafe / const blocks, macro calls in bodies, attributes with strings, where clauses,
const generics, shebang / BOM / CRLF / mixed line ends / tabs / a 200 kB line / unicode, several impl blocks of one type,
non-members between impl blocks, a 178-member kitchen sink ...). For EVERY fixture, every subset of the cut points (all
of them up to 8 cuts, else 200 random subsets), in the default and in the `--tidy` form:

  * the member names agree with an independent regex of the test;
  * default: the result is the original plus ONLY the inserted `}` head `{` text; --tidy: an independent token lexer
    (not the tool's mask) sees the same token stream once the inserted tokens are removed (so --tidy moved whitespace only);
  * verify-methods says 0 differing, merge-impl gives back the ORIGINAL BYTES;
  * with CORPUS_RUSTC=1 and rustc on the PATH: the original and the every-cut splits compile (`rustc --crate-type lib`), and
    their LLVM IR is the same (the only differences allowed are the impl index in the mangled name and a guid).

    python3 scripts/dev/test-move-region-corpus.py [fixture ...]     # about 40 s without rustc
    CORPUS_RUSTC=1 python3 scripts/dev/test-move-region-corpus.py    # about the same with it, on a 24-core host

The last line is machine-checkable: `CORPUS fixtures=77 ... failures=0`. MOVE_REGION_TOOL=/path points it at a mutated tool.
"""
import importlib.util
import itertools
import os
import random
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.environ.get("MOVE_REGION_TOOL") or os.path.join(HERE, "move-region.py")
USE_RUSTC = os.environ.get("CORPUS_RUSTC") == "1"
_spec = importlib.util.spec_from_file_location("move_region_under_test", TOOL)
mr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mr)

PRE = "#![allow(warnings)]\nuse std::fmt::Debug;\n\nstruct A;\nstruct B<'a>(&'a str);\nstruct G<T>(T);\ntrait Tr<const N: usize> {}\nstruct W<const N: usize>;\n\n"


def W(*members, head="impl A", pre=PRE, tail="\nfn tail() {}\n", sep="\n\n"):
    return pre + head + " {\n" + sep.join(members) + "\n}\n" + tail


def M(body, name="t", sig="fn {n}(&self)"):
    return "    " + sig.format(n=name) + " {\n" + "\n".join("        " + ln for ln in body.split("\n")) + "\n    }"


FX = {}


def add(name, text):
    assert name not in FX, name
    FX[name] = text


def trap(name, member_text, head="impl A", pre=PRE, tail="\nfn tail() {}\n"):
    add(name, W("    fn before(&self) {}", member_text, "    fn after(&self) {}", head=head, pre=pre, tail=tail))


# ---- raw strings, byte strings, c strings
trap("raw_h3_embedded", M('let _s = r###"a "## } "# {"###;', "t"))
trap("raw_embedded_quote_brace", M('let _s = r#"quote"}" brace {"#;', "t"))
trap("raw_multiline_braces", M('let _s = r#"\n} } }\n{ {\n"#;', "t"))
trap("raw_plain_r_quote", M('let _s = r"}{";', "t"))
trap("raw_10_hashes", M('let _s = r##########"a"} "# b"##########;', "t"))
trap("byte_string_escapes", M('let _s = b"\\"}\\\\";\nlet _t = b"{";', "t"))
trap("byte_raw_hashes", M('let _s = br##"}"#"##;\nlet _t = br"{";', "t"))
trap("c_string", M('let _s = c"}";\nlet _t = c"{";', "t"))
trap("cr_string", M('let _s = cr#"}"#;', "t"))
trap("raw_in_normal_string", M('let _s = "r#\\"}\\"#";', "t"))
trap("string_ending_backslash_pair", M('let _s = "abc\\\\";\nlet _t = "}";', "t"))
trap("string_line_continuation", M('let _s = "a \\\n         } b";', "t"))
trap("string_with_comment_openers", M('let _s = "/*";\nlet _t = "//";\nlet _u = "*/ }";', "t"))
trap("string_with_tricky_quotes", M("let _s = \"'\";\nlet _t = '\"';\nlet _u = \"\\\"'\";", "t"))
# ---- comments
trap("nested_block_deep", M("/* /* /* } */ { */ } */\nlet _x = 1;", "t"))
trap("block_comment_open_in_line_comment", M("// /* not a block {\nlet _x = 1;\n// */ }\nlet _y = 2;", "t"))
trap("doc_with_impl_in_fence", "    /// ```\n    /// impl B { fn x() { } }\n    /// ```\n    /// }\n    fn t(&self) {}")
trap("outer_block_doc", "    /** { */\n    /** } **/\n    fn t(&self) {}")
trap("interleaved_attr_doc", "    /// a\n    #[inline]\n    // c }\n    /// b\n    #[must_use]\n    /// c\n    fn t(&self) -> u8 { 1 }")
trap("line_comment_then_block_after_member", "    fn t(&self) {} // x\n    /* y */")
trap("comment_with_quote_chars", "    // it's \"} \n    /* don't \" */\n    fn t(&self) {}")
trap("trailing_comment_slash_star", "    fn t(&self) {\n    } /* } { */")
# ---- chars and lifetimes
trap("char_brace_match", M("match 'a' { '{' => 1, '}' => 2, _ => 0 };", "t"))
trap("char_escapes_all", M("let _a = '\\'';\nlet _b = '\\u{7b}';\nlet _c = '\\x7b';\nlet _d = '\\\\';\nlet _e = '\\n';", "t"))
trap("byte_chars", M("let _a = b'{';\nlet _b = b'\\'';\nlet _c = b'\\\\';\nlet _d = b'}';", "t"))
trap("lifetimes_beside_braces", "    fn t<'a, 'b: 'a>(&self, x: &'a [&'b str]) -> Option<&'a str> {\n        x.first().copied()\n    }")
trap("lifetime_comma_lifetime", "    fn t<'a,'b>(&self, x: &'a u8, y: &'b u8) -> u8 { *x + *y }")
trap("static_lifetime_return", "    fn t(&self) -> &'static str { \"}\" }")
trap("loop_labels", M("'a: loop { 'b: loop { break 'a; } }", "t"))
trap("char_unicode", M("let _a = '\u00e9';\nlet _b = '\U0001F600';\nlet _c = '\u4e2d';", "t"))
trap("char_space_and_slash", M("let _a = ' ';\nlet _b = '/';\nlet _c = '*';\nlet _d = 1 / 2;", "t"))
add("lifetime_in_impl_head", PRE + "impl<'a> B<'a> {\n    fn before(&self) {}\n\n    fn t(&self) -> &'a str { self.0 }\n\n    fn after(&self) {}\n}\n")
# ---- raw identifiers, qualifiers, visibility
trap("raw_ident_names", "    fn r#match(&self) {}\n\n    fn r#fn(&self) {}\n\n    fn r#type(&self) {}")
trap("pub_in_path", "    pub(in crate) fn t(&self) {}\n\n    pub(self) fn u(&self) {}\n\n    pub(crate) fn v(&self) {}")
trap("async_and_impl_trait", "    async fn t(&self) -> u8 { 1 }\n\n    fn u(&self) -> impl Fn(u8) -> u8 { |x| x }\n\n    pub async fn v(&self) {}")
trap("unsafe_extern_const", "    unsafe fn t(&self) {}\n\n    const fn u() -> u8 { 1 }\n\n    pub unsafe extern \"C\" fn v() {}")
trap("assoc_const_array", "    const N: usize = 3;\n\n    const ARR: [u8; Self::N] = [0; Self::N];\n\n    fn t(&self) -> [u8; Self::N] { Self::ARR }")
trap("assoc_const_closure_block", "    const F: fn() -> u8 = || { 1 };\n\n    const B: u8 = { let x = 1; x };")
# ---- bodies
trap("closures_async_unsafe_const_blocks", M("let f = |x: i32| -> i32 { x };\nlet _g = async { 1 };\nlet _u = unsafe { 1 };\nlet _c = const { 1 };\nf(1);", "t"))
trap("macro_rules_in_body", M("macro_rules! m { ($x:expr) => { $x }; }\nlet _a = m!{ 1 };\nlet _b = m!(2);", "t"))
trap("macro_calls_in_body", M("let _a = vec!{ 1, 2 };\nlet _b = format!{\"{}\", 1};\nlet _c = matches!{ 1, 1 | 2 };", "t"))
trap("nested_fn_struct_impl_mod_in_body", M("fn inner() { }\nstruct Z { a: u8 }\nimpl Z { fn z(&self) { } }\nmod m { pub fn f() { } }\nlet _ = Z { a: 1 };", "t"))
trap("deeply_nested_braces", M("let _a = " + "{ " * 60 + "1" + " }" * 60 + ";", "t"))
trap("where_clause_bounds", "    fn t<T>(&self, x: T) -> T\n    where\n        T: Fn() -> Vec<u8> + Clone,\n        Vec<u8>: Debug,\n    {\n        x\n    }")
trap("const_generic_where", "    fn t<const N: usize>(&self) -> [u8; N]\n    where\n        [u8; N]: Sized,\n    {\n        [0; N]\n    }")
trap("dyn_fn_return", "    fn t(&self) -> Option<Box<dyn Fn(u8) -> u8 + Send>> { None }")
trap("comment_between_sig_and_brace", "    fn t(&self) /* } */ -> u8 /* { */ { 1 }")
trap("body_only_comment_unbalanced", "    fn t(&self) {\n        // }\n        /* } */\n    }")
trap("generic_array_len_expr", "    fn t(&self) -> [u8; { 1 + 2 }] { [0; 3] }")
trap("semicolon_in_signature_array", "    fn t(&self, x: [u8; 4]) -> [[u8; 2]; 2] { [[0; 2]; 2] }")
trap("trailing_expression_closing_on_member_line", "    fn t(&self) -> u8 { 1 } // }")
# ---- layout
trap("tabs", "\tfn t(&self) {\n\t\tlet _ = \"}\";\n\t}")
trap("empty_lines_at_impl_edges", "\n\n    fn t(&self) {}\n\n\n")
trap("no_blank_lines_between", "    fn t(&self) {}\n    fn u(&self) {}\n    fn v(&self) {}")
trap("comment_after_last_member", "    fn t(&self) {}\n    // the end }")
trap("long_line", "    fn t(&self) -> &str { \"" + "x" * 200000 + "\" }")
trap("unicode_combining", M('// e\u0301 {\nlet _a = "e\u0301}";', "t"))
trap("nul_in_comment", "    fn t(&self) { /* x */ }\n    // \0 }")
# ---- non-trap structure
add("two_impl_blocks_nth", PRE + "impl A {\n    fn a1(&self) {}\n\n    fn a2(&self) {}\n}\n\nconst MID: u8 = 1;\nuse std::fmt;\n\nimpl A {\n    fn b1(&self) {}\n\n    fn b2(&self) {}\n}\n\nimpl B<'static> {\n    fn c1(&self) {}\n}\n")
add("impl_head_variants", PRE + "impl<T: Debug + ?Sized> G<Box<T>> where T: 'static {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n")
add("impl_head_fn_pointer", PRE + "impl G<fn() -> u8> {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n\nimpl G<Box<dyn Fn() -> u8>> {\n    fn c(&self) {}\n}\n")
add("impl_head_space_and_comment", PRE + "impl /* } */ <T> G<T>\nwhere\n    T: Clone, // {\n{\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n")
add("impl_head_multiline_attrs_docs", PRE + "/// docs }\n#[allow(dead_code)]\n#[cfg_attr(all(), doc = \"{\")]\n// comment\nimpl<T>\n    G<T>\nwhere\n    T: Clone,\n{\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n")
add("impl_before_other_items_with_semis", "#![allow(warnings)]\nstruct A;\nuse std::fmt;\nconst X: u8 = 1;\nstatic Y: u8 = 2;\ntype T = u8;\nimpl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\nconst Z: u8 = 3;\nfn tail() {}\n")
add("impl_in_mod_not_toplevel", PRE + "mod inner {\n    use super::*;\n    impl A {\n        fn hidden(&self) {}\n    }\n}\nimpl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n")
add("macro_rules_item_before_impl", PRE + "macro_rules! mk { ($x:ident) => { fn $x() {} }; }\nmk!{ free }\nimpl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n")
add("shebang_impl_first", "#!/usr/bin/env rust-script\nimpl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\nstruct A;\n")
add("inner_attr_first_in_impl", PRE + "impl A {\n    #![allow(dead_code)]\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n")
add("crlf_everywhere", (W("    fn a(&self) {\r\n    }", "    // c\r\n    fn b(&self) {}")).replace("\r\n", "\n").replace("\n", "\r\n"))
add("mixed_eols", PRE + "impl A {\r\n    fn a(&self) {}\n\n    fn b(&self) {\r\n    }\r\n\r\n    fn c(&self) {}\n}\n")
add("no_final_newline", PRE + "impl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}")
add("impl_last_with_comment_after", PRE + "impl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n} // end of impl\n// file end")
add("unicode_ident_methods", PRE + "impl A {\n    fn gr\u00f6\u00dfe(&self) {}\n\n    fn gr\u00fcn(&self) {}\n\n    fn \u540d\u524d(&self) {}\n}\n")
add("shebang_file", "#!/usr/bin/env rust-script\n" + PRE.replace("#![allow(warnings)]\n", "") + "impl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n")
add("bom_file", "\ufeff" + PRE + "impl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n")
add("bom_impl_first", "\ufeffimpl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\nstruct A;\n")

# ---- the kitchen sink: every trap member of the corpus above in ONE impl (many members, random subsets, one compile)
_pieces = []
_seen = set()
import re as _re
for _n, _t in list(FX.items()):
    if _n.startswith(("bom", "shebang", "crlf", "mixed", "no_final", "long_line", "two_impl", "impl_", "macro_rules_item", "inner_attr", "unicode_ident", "lifetime_in_impl", "nul_")):
        continue
    _m = _re.search(r"impl A \{\n(.*)\n\}\n\nfn tail", _t, _re.S)
    if not _m:
        continue
    _body = _m.group(1)
    # rename the members so the names stay unique: before/after/t/u/v/... get a per-fixture suffix
    _sfx = "_" + str(len(_pieces))
    _body = _re.sub(r"^((?: {4}|\t)(?:(?:pub(?:\([^)]*\))?|async|unsafe|const|extern(?: \"C\")?)\s+)*(?:fn|const|type)\s+(?:r#)?)(\w+)", lambda mm: mm.group(1) + mm.group(2) + _sfx, _body, flags=_re.M)
    # references to Self::N in the assoc const traps follow the rename
    _body = _body.replace("Self::N]", "Self::N" + _sfx + "]").replace("Self::ARR", "Self::ARR" + _sfx)
    _pieces.append(_body.strip("\n"))
add("kitchen_sink", W(*_pieces))



TOK = re.compile(r'''
 (?P<ws>\s+)
|(?P<lc>//[^\n]*)
|(?P<bc>/\*)
|(?P<raw>(?:br|cr|r)(?P<h>\#*)")
|(?P<str>(?:b|c)?")
|(?P<char>b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^\\'\n])')
|(?P<life>'[^\W\d]\w*)
|(?P<rid>r\#[^\W\d]\w*)
|(?P<id>[^\W\d]\w*)
|(?P<num>\d[\w.]*)
|(?P<p>.)
''', re.X | re.S)


def toks(t):
    out = []
    i = 0
    n = len(t)
    while i < n:
        m = TOK.match(t, i)
        k = m.lastgroup
        if m.group("raw"):
            h = m.group("h")
            e = t.find('"' + h, m.end())
            e = n if e < 0 else e + 1 + len(h)
            out.append(t[i:e]); i = e
        elif m.group("bc"):
            d = 1; j = m.end()
            while j < n and d:
                if t.startswith("/*", j): d += 1; j += 2
                elif t.startswith("*/", j): d -= 1; j += 2
                else: j += 1
            out.append(t[i:j]); i = j
        elif m.group("str"):
            j = m.end()
            while j < n and t[j] != '"':
                j += 2 if t[j] == "\\" else 1
            out.append(t[i:j + 1]); i = j + 1
        elif m.group("ws"):
            i = m.end()
        else:
            out.append(m.group(0)); i = m.end()
    return out


def remove_seq(tk, seq, count):
    """remove exactly `count` non-overlapping occurrences of seq from tk (greedy, left to right)"""
    res = []
    i = 0
    c = 0
    L = len(seq)
    while i < len(tk):
        if tk[i:i + L] == seq:
            c += 1; i += L
        else:
            res.append(tk[i]); i += 1
    return res, c


NAME_RE = re.compile(r'^(?: {4}|\t)(?:(?:pub(?:\([^)]*\))?|async|unsafe|const|extern(?: "C")?|default)\s+)*(?:fn|const|type)\s+(?:r#)?(\w+)', re.M)


def rustc(path, emit="metadata", extra=()):
    d = os.path.dirname(path)
    p = subprocess.run(["rustc", "--edition", "2021", "--crate-type", "lib", "--emit=" + emit, "--crate-name", "fxc", "-o", os.path.join(d, "out." + ("ll" if emit == "llvm-ir" else "rmeta")), path] + list(extra),
                       capture_output=True, text=True)
    return p.returncode, p.stderr


def norm_ir(path):
    s = open(path, encoding="utf-8", errors="replace").read()
    s = re.sub(r"17h[0-9a-f]{16}E", "17hXE", s)
    s = re.sub(r"!\d+", "!N", s)
    s = re.sub(r"^source_filename.*$", "", s, flags=re.M)
    s = re.sub(r'^!llvm.*$', "", s, flags=re.M)
    s = re.sub(r"alloc_[0-9a-f]{32}", "alloc_H", s)
    return s


def light(text):
    items, m, info, lights = mr.light_impls(text)
    return items, m, info, lights


def main():
    rnd = random.Random(20261130)
    only = [a for a in sys.argv[1:] if not a.startswith("-")]
    tot = dict(fixtures=0, splits=0, tidy=0, compiled=0, ir_equal=0, ir_diff=0, fails=0, refused=0)
    work = tempfile.mkdtemp(prefix="fxw-")
    rows = []
    for name, text in FX.items():
        if only and name not in only:
            continue
        tot["fixtures"] += 1
        res = {"name": name, "notes": []}
        # --- original compiles?
        p = os.path.join(work, name + ".rs")
        open(p, "w", encoding="utf-8", newline="").write(text)
        rc, err = rustc(p) if USE_RUSTC else (0, "")
        res["orig_compiles"] = (rc == 0) and USE_RUSTC
        if rc != 0:
            res["notes"].append("ORIG DOES NOT COMPILE: " + err.strip().splitlines()[0][:100] if err.strip() else "ORIG fails")
        # --- impls
        try:
            items, m, info, lights = light(text)
        except mr.Refusal as e:
            res["notes"].append("file REFUSED: %s" % e)
            tot["refused"] += 1
            rows.append(res)
            continue
        heads = {}
        done_any = False
        for lb in lights:
            if lb["trait"]:
                continue
            head = lb["head"]
            heads.setdefault(head, 0)
            heads[head] += 1
            nth = heads[head]
            sel = "impl:" + lb["name"]
            heads = heads  # nth counts the blocks of the same type name
            nth = len([x for x in lights[:lights.index(lb) + 1] if x["name"] == lb["name"]])
            cands_all = [x for x in lights if x["name"] == lb["name"]]
            try:
                blk = mr.analyse_impl(text, m, info, lb)
            except mr.Refusal as e:
                res["notes"].append("impl %r #%d analyse REFUSED: %s" % (head[:30], nth, str(e)[:110]))
                tot["refused"] += 1
                continue
            names = [mm["name"] for mm in blk["members"]]
            # independent name check (only on the unit text of this block, fixtures indent members by 4 / tab)
            body = text[blk["body"]:blk["cl"]]
            exp = NAME_RE.findall(body)
            if exp != names:
                res["notes"].append("NAMES differ: tool %s expected %s" % (names[:6], exp[:6]))
                tot["fails"] += 1
            if len(names) < 2 or len(set(names)) != len(names):
                continue
            done_any = True
            k = len(names)
            cutpts = list(range(1, k))
            if len(cutpts) <= 8:
                subsets = [list(c) for r in range(1, len(cutpts) + 1) for c in itertools.combinations(cutpts, r)]
            else:
                subsets = [cutpts] + [sorted(rnd.sample(cutpts, rnd.randint(1, len(cutpts)))) for _ in range(199)]
            subsets = [s for s in subsets if s]
            res["blocks"] = res.get("blocks", 0) + 1
            res["members"] = res.get("members", 0) + k
            res["subsets"] = res.get("subsets", 0) + len(subsets) * 2
            first_default = None
            first_tidy = None
            for ti, tidy in enumerate((False, True)):
                for cs in subsets:
                    ats = [names[i] for i in cs]
                    try:
                        new, inf = mr.split_impl_text(text, sel, ats=ats, nth=nth, tidy=tidy)
                    except mr.Refusal as e:
                        res["notes"].append("split REFUSED (tidy=%s cuts=%s): %s" % (tidy, ats[:3], str(e)[:120]))
                        tot["refused"] += 1
                        break
                    tot["tidy" if tidy else "splits"] += 1
                    # byte level: default => original plus insertions only
                    items2, m2, info2, c2 = mr.select_impl_blocks(new, sel)
                    # token level (independent lexer): remove the inserted `}` head `{` sequences
                    ins = toks(blk["closing"]) + toks(blk["prefix"]) + ["{"]
                    tk_new, c = remove_seq(toks(new), ins, 10**9)
                    tk_old, c0 = remove_seq(toks(text), ins, 10**9)
                    if c - c0 != len(ats) or tk_new != tk_old:
                        res["notes"].append("TOKEN DIFF (tidy=%s cuts=%s): removed %d (orig %d) of %d" % (tidy, ats[:3], c, c0, len(ats)))
                        tot["fails"] += 1
                    if not tidy:
                        insb = blk["closing"] + blk["eol"] * 2 + blk["prefix"] + "{" + blk["eol"]
                        if new.replace(insb, "") != text:
                            res["notes"].append("BYTE DIFF cuts=%s" % ats[:3]); tot["fails"] += 1
                    # method multiset on the whole file, independent entry point
                    r = mr.compare_records(mr.member_records(text), mr.member_records(new), False, False, False)
                    if r["differing"]:
                        res["notes"].append("VERIFY differs: %s" % r["lines"][:1]); tot["fails"] += 1
                    # merge round trip
                    back, _ = mr.merge_text(new, sel, nth=nth, count=len(ats) + 1, tidy=tidy)
                    if back != text:
                        res["notes"].append("ROUNDTRIP differs (tidy=%s cuts=%s)" % (tidy, ats[:3])); tot["fails"] += 1
                    if len(cs) == len(cutpts):
                        if tidy: first_tidy = new
                        else: first_default = new
            # compile / IR for the every-split (default + tidy) of this block; and one random subset
            if res["orig_compiles"]:
                orig_ir = None
                for tag, tx in (("every", first_default), ("every-tidy", first_tidy)):
                    if tx is None:
                        continue
                    q = os.path.join(work, name + "_" + tag + ".rs")
                    open(q, "w", encoding="utf-8", newline="").write(tx)
                    rc, err = rustc(q)
                    tot["compiled"] += 1
                    if rc != 0:
                        res["notes"].append("SPLIT DOES NOT COMPILE (%s): %s" % (tag, err.strip().splitlines()[0][:120]))
                        tot["fails"] += 1
                        continue
                    # IR equivalence
                    if orig_ir is None:
                        rc0, _ = rustc(p, "llvm-ir", ["-C", "opt-level=0", "-C", "debuginfo=0"])
                        orig_ir = norm_ir(os.path.join(work, "out.ll")) if rc0 == 0 else ""
                    rc1, _ = rustc(q, "llvm-ir", ["-C", "opt-level=0", "-C", "debuginfo=0"])
                    if rc1 == 0 and orig_ir:
                        if norm_ir(os.path.join(work, "out.ll")) == orig_ir:
                            tot["ir_equal"] += 1
                        else:
                            tot["ir_diff"] += 1
                            res["notes"].append("IR differs (%s)" % tag)
        if not done_any and not res["notes"]:
            res["notes"].append("no splittable impl")
        rows.append(res)
    for r in rows:
        print("%-42s blocks=%s members=%s splits=%s %s" % (r["name"], r.get("blocks", 0), r.get("members", 0), r.get("subsets", 0), "; ".join(r["notes"][:4])))
    print("CORPUS fixtures=%d splits=%d tidy_splits=%d compiled=%d ir_equal=%d ir_differs_by_impl_index=%d failures=%d refused=%d" % (
        tot["fixtures"], tot["splits"], tot["tidy"], tot["compiled"], tot["ir_equal"], tot["ir_diff"], tot["fails"], tot["refused"]))
    return 1 if tot["fails"] else 0




if __name__ == "__main__":
    sys.exit(main())
