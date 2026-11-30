#!/usr/bin/env python3
"""Self-test of scripts/dev/move-region.py: split-impl, merge-impl, verify-methods, methods (VEZHA-37 G1g).

Not part of CI (the mover is not: no CI step runs it; item 15 of check-ci-guards is about the CI scripts'
self-tests and is untouched). Python 3 stdlib only. Run from anywhere:

    python3 scripts/dev/test-move-region.py            # all cases, exit 1 on any failure
    MOVE_REGION_TOOL=/path/to/plant.py python3 scripts/dev/test-move-region.py   # a mutated copy (see test-move-region-plants.py)

The last line is machine-checkable: `SELFTEST cases=N failures=F errors=E`.
"""
import importlib.util
import itertools
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.environ.get("MOVE_REGION_TOOL") or os.path.join(HERE, "move-region.py")
SPEC_FILE = os.path.join(HERE, "agenthub-split.spec")

_spec = importlib.util.spec_from_file_location("move_region_under_test", TOOL)
mr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mr)


# ------------------------------------------------------------------------------------------------- helpers
def make(head, methods, pre="", tail="\nfn tail() {}\n"):
    return pre + head + " {\n" + "\n\n".join(methods) + "\n}\n" + tail


def wrap(trap, head="impl A", pre="use x;\n\n"):
    """A fixture: a plain method, the trap text (4-space indented, one or more members), a plain method."""
    return make(head, ["    fn before(&self) {}", trap, "    fn after(&self) {}"], pre=pre)


def member_names(text, sel="impl A", nth=1):
    items, m, info, cands = mr.select_impl_blocks(text, sel)
    blk = mr.analyse_impl(text, m, info, cands[nth - 1])
    return [mm["name"] for mm in blk["members"]]


def only_insertions(text, new, sel="impl A"):
    """new == text plus, at each cut, exactly `}` EOL EOL <the impl head verbatim> `{` EOL."""
    items, m, info, cands = mr.select_impl_blocks(text, sel)
    blk = mr.analyse_impl(text, m, info, cands[0])
    ins = blk["closing"] + blk["eol"] * 2 + blk["prefix"] + "{" + blk["eol"]
    return text.count(ins) == 0 and new.replace(ins, "") == text, new.count(ins)


def run_cli(args, cwd=None):
    p = subprocess.run([sys.executable, TOOL] + list(args), capture_output=True, text=True, cwd=cwd)
    return p.returncode, p.stdout, p.stderr


class Tmp(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="mrtest-")
        self.dir = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def put(self, name, text):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(text.encode("utf-8"))
        return path

    def raw(self, path):
        with open(path, "rb") as fh:
            return fh.read()

    def listing(self):
        out = []
        for dp, dn, fn in os.walk(self.dir):
            for f in fn:
                out.append(os.path.relpath(os.path.join(dp, f), self.dir))
        return sorted(out)


# ------------------------------------------------------------------------------------------------- lexer traps
LEX = {
    "braces_in_string": ('    fn t(&self) -> &str {\n        "}{ } {"\n    }', ["t"]),
    "braces_in_comments": ('    fn t(&self) {\n        // } } }\n        let _a = 1; /* } { */\n    }', ["t"]),
    "nested_block_comment": ('    fn t(&self) {\n        /* a /* } */ } */\n    }', ["t"]),
    "raw_string": ('    fn t(&self) -> &str {\n        r#"}"#\n    }', ["t"]),
    "raw_string_hashes": ('    fn t(&self) -> &str {\n        r##"}"# } "##\n    }', ["t"]),
    "char_braces": ("    fn t(&self) -> (char, char) {\n        ('{', '}')\n    }", ["t"]),
    "char_double_quote": ("    fn t(&self) {\n        let _c = '\"';\n        let _d = \"}\";\n    }", ["t"]),
    "lifetimes": ("    fn t<'a>(&'a self, x: &'a str) -> &'static str {\n        let _y: &'a str = x;\n        \"s\"\n    }", ["t"]),
    "where_clause": ("    fn t<T>(&self, x: T) -> T\n    where\n        T: Clone + Fn() -> u8,\n    {\n        x\n    }", ["t"]),
    "nested_impl_in_fn": ("    fn t(&self) {\n        struct Z;\n        impl Z {\n            fn inner(&self) {}\n        }\n    }", ["t"]),
    "closure": ("    fn t(&self) -> u8 {\n        let f = |x: u8| { if x > 1 { x } else { 0 } };\n        f(2)\n    }", ["t"]),
    "async_block": ("    async fn t(&self) {\n        let _f = async move { 1 };\n    }", ["t"]),
    "macro_calls": ('    fn t(&self) {\n        let _a = format!("{{}}{}", 1);\n        let _b = vec!{1, 2};\n        let _c = matches!(1, 1 | 2);\n    }', ["t"]),
    "attr_braces": ('    #[cfg(any(feature = "}", test))]\n    #[allow(clippy::all)]\n    fn t(&self) {}', ["t"]),
    "doc_code_fence": ("    /// ```\n    /// fn x() { } }\n    /// let c = '{';\n    /// ```\n    fn t(&self) {}", ["t"]),
    "unicode": ('    fn t(&self) -> (&str, char, char) {\n        ("\N{CJK UNIFIED IDEOGRAPH-65E5}\N{CJK UNIFIED IDEOGRAPH-672C} } \N{LATIN SMALL LETTER E WITH ACUTE} \U0001F600", \'\N{LATIN SMALL LETTER E WITH ACUTE}\', \'\U0001F600\')\n    }', ["t"]),
    "byte_strings": ('    fn t(&self) {\n        let _a = b"}";\n        let _b = b\'}\';\n        let _c = br#"}"#;\n    }', ["t"]),
    "escaped_quote": ('    fn t(&self) -> &str {\n        "\\"}"\n    }', ["t"]),
    "char_escapes": ("    fn t(&self) {\n        let _a = '\\'';\n        let _b = '\\\\';\n        let _c = '\\u{7d}';\n    }", ["t"]),
    "attr_string_brace": ('    #[doc = "}"]\n    fn t(&self) {}', ["t"]),
    "const_generic_method": ("    fn t<const N: usize>(&self) -> [u8; N] {\n        [0; N]\n    }", ["t"]),
    "impl_trait_return": ("    fn t(&self) -> impl Fn() -> u8 {\n        || 1\n    }", ["t"]),
    "block_doc_comment": ("    /** } } */\n    fn t(&self) {}", ["t"]),
    "multiline_string": ('    fn t(&self) -> &str {\n        "line one }\n    line two {"\n    }', ["t"]),
    "attr_doc_attr": ("    /// doc\n    #[inline]\n    /// more doc\n    fn t(&self) {}", ["t"]),
    "qualifiers": ('    pub(crate) async unsafe fn t(&self) {}\n\n    const fn u() {}\n\n    extern "C" fn v() {}', ["t", "u", "v"]),
    "assoc_const": ("    const X: u8 = { 1 };\n\n    const F: fn() = || {};", ["X", "F"]),
    "assoc_type": ("    type Out = Vec<u8>;", ["Out"]),
    "array_semicolon": ("    fn t(&self) -> [u8; 4] {\n        [0; 4]\n    }", ["t"]),
    "trailing_line_comment": ("    fn t(&self) {\n    } // done }", ["t"]),
    "comments_between": ("    // } stray\n\n    // another {\n    fn t(&self) {}", ["t"]),
    "block_comment_after_member": ("    fn t(&self) {} /* open {\n       still } */", ["t"]),
    "slashes_in_strings": ('    fn t(&self) {\n        let _u = "http://x }";\n        let _v = "/* }";\n    }', ["t"]),
    "apostrophes_in_comments": ("    // don't } do this, it's { fine\n    /// the user's '{' key\n    fn t(&self) {}", ["t"]),
    "labels_and_blocks": ("    fn t(&self) {\n        'outer: loop {\n            unsafe { break 'outer; }\n        }\n    }", ["t"]),
    "char_vs_lifetime": ("    fn t<'a>(&self, x: &'a u8) -> char {\n        let _l: &'a u8 = x;\n        let _c = 'a';\n        let _n = '\\n';\n        'z'\n    }", ["t"]),
    "match_arms": ("    fn t(&self, x: u8) -> u8 {\n        match x {\n            0 => { 1 }\n            _ => { match x { 1 => 2, _ => { 3 } } }\n        }\n    }", ["t"]),
    "raw_ident": ("    fn r#type(&self) {}", ["type"]),
    "two_members": ("    fn t1(&self) {}\n    fn t2(&self) {\n        let _ = \"}\";\n    }", ["t1", "t2"]),
    "pub_visibilities": ("    pub fn t1(&self) {}\n\n    pub(super) fn t2(&self) {}\n\n    pub(in crate::x) fn t3(&self) {}", ["t1", "t2", "t3"]),
}


class Lexer(Tmp):
    pass


def _make_lex(trap, names):
    def test(self):
        text = wrap(trap)
        expect = ["before"] + names + ["after"]
        self.assertEqual(member_names(text), expect)
        n = len(expect)
        new, inf = mr.split_impl_text(text, "impl A", every=True)
        self.assertEqual(len(inf["blocks"]), n)
        ok, cuts = only_insertions(text, new)
        self.assertTrue(ok, "the split must only INSERT the closing and the head")
        self.assertEqual(cuts, n - 1)
        back, _ = mr.merge_text(new, "impl A")
        self.assertEqual(back, text)
        # every subset of the cut points
        for bits in range(1, 2 ** (n - 1)):
            ats = [expect[i + 1] for i in range(n - 1) if bits >> i & 1]
            new2, inf2 = mr.split_impl_text(text, "impl A", ats=ats)
            ok, cuts = only_insertions(text, new2)
            self.assertTrue(ok)
            self.assertEqual(cuts, len(ats))
            back2, _ = mr.merge_text(new2, "impl A")
            self.assertEqual(back2, text)
            diff = mr.compare_records(mr.member_records(text), mr.member_records(new2), False, False, False)
            self.assertEqual(diff["differing"], 0, diff["lines"])

    return test


for _name, (_trap, _names) in LEX.items():
    setattr(Lexer, "test_lex_" + _name, _make_lex(_trap, _names))


def _make_lex_tidy(trap, names):
    def test(self):
        text = wrap(trap)
        expect = ["before"] + names + ["after"]
        n = len(expect)
        for bits in range(1, 2 ** (n - 1)):
            ats = [expect[i + 1] for i in range(n - 1) if bits >> i & 1]
            new, _ = mr.split_impl_text(text, "impl A", ats=ats, tidy=True)
            for seg in new.split("impl A {\n")[1:]:
                self.assertFalse(seg.startswith("\n"), "a blank line opens a block")
            back, _ = mr.merge_text(new, "impl A", tidy=True)
            self.assertEqual(back, text)

    return test


class Tidy(Tmp):
    def test_tidy_output_has_the_rustfmt_shape(self):
        new, inf = mr.split_impl_text(BASE2, "impl A", ats=["b"], tidy=True)
        self.assertEqual(new, "impl A {\n    fn a(&self) {}\n}\n\nimpl A {\n    fn b(&self) {}\n\n    fn c(&self) {}\n}\n\nfn tail() {}\n")
        self.assertEqual(mr.merge_text(new, "impl A", tidy=True)[0], BASE2)

    def test_the_default_keeps_the_blank_line_and_the_tidy_inverse_is_not_the_exact_one(self):
        exact, _ = mr.split_impl_text(BASE2, "impl A", ats=["b"])
        self.assertIn("impl A {\n\n    fn b", exact)
        tidy, _ = mr.split_impl_text(BASE2, "impl A", ats=["b"], tidy=True)
        self.assertNotEqual(mr.merge_text(tidy, "impl A")[0], BASE2)  # the exact inverse of a tidy split adds no blank line

    def test_no_blank_line_between_the_methods(self):
        text = make("impl A", ["    fn a(&self) {}\n    fn b(&self) {}\n    fn c(&self) {}"])
        new, _ = mr.split_impl_text(text, "impl A", every=True, tidy=True)
        self.assertIn("    fn a(&self) {}\n}\nimpl A {\n    fn b(&self) {}\n}\nimpl A {\n    fn c", new)
        self.assertEqual(mr.merge_text(new, "impl A", tidy=True)[0], text)

    def test_two_blank_lines_between_the_methods(self):
        text = "impl A {\n    fn a(&self) {}\n\n\n    fn b(&self) {}\n}\n"
        new, _ = mr.split_impl_text(text, "impl A", ats=["b"], tidy=True)
        self.assertIn("}\n\n\nimpl A {\n    fn b", new)
        self.assertEqual(mr.merge_text(new, "impl A", tidy=True)[0], text)

    def test_whitespace_only_blank_line_is_refused(self):
        text = "impl A {\n    fn a(&self) {}\n    \n    fn b(&self) {}\n}\n"
        with self.assertRaises(mr.Refusal) as cm:
            mr.split_impl_text(text, "impl A", ats=["b"], tidy=True)
        self.assertIn("whitespace-only", str(cm.exception))
        mr.split_impl_text(text, "impl A", ats=["b"])  # the exact split takes it

    def test_crlf(self):
        text = BASE2.replace("\n", "\r\n")
        new, _ = mr.split_impl_text(text, "impl A", every=True, tidy=True)
        self.assertEqual(new.replace("\r\n", "").count("\n"), 0)
        self.assertEqual(mr.merge_text(new, "impl A", tidy=True)[0], text)

    def test_regroup_with_order(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    // c\n    fn c(&self) {}", "    fn d(&self) {}"])
        new, inf = mr.split_impl_text(text, "impl A", groups=[("x", ["a", "c"]), ("y", ["b", "d"])], regroup=True, tidy=True)
        self.assertEqual(mr.merge_text(new, "impl A", order=inf["order"], tidy=True)[0], text)

    def test_what_rustfmt_does_to_a_tidy_split_is_nothing(self):
        # a tidy block opens with the member itself: nothing for rustfmt to remove
        new, _ = mr.split_impl_text(BASE2, "impl A", every=True, tidy=True)
        self.assertNotIn("{\n\n", new)

    def test_cli_flags_and_summary(self):
        path = self.put("src.rs", BASE2)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--every", "--tidy"])
        self.assertEqual(rc, 0, err)
        self.assertIn("tidy=true", out)
        rc, out, err = run_cli(["merge-impl", "--src", path, "--impl", "impl A", "--tidy"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.raw(path), BASE2.encode())


for _name, (_trap, _names) in LEX.items():
    setattr(Tidy, "test_tidy_lex_" + _name, _make_lex_tidy(_trap, _names))


class LexerExtra(Tmp):
    def test_head_with_generics_and_where(self):
        head = "impl<'a, T: Clone> Foo<'a, T>\nwhere\n    T: Send + 'a,"
        text = make(head, ["    fn a(&self) {}", "    fn b(&self) {}"], pre="struct Foo<'a, T>(&'a T);\n\n")
        new, _ = mr.split_impl_text(text, "impl<'a, T: Clone> Foo<'a, T> where T: Send + 'a,", ats=["b"])
        self.assertEqual(new.count("impl<'a, T: Clone> Foo<'a, T>\nwhere\n    T: Send + 'a, {\n"), 2)
        back, _ = mr.merge_text(new, "impl<'a, T: Clone> Foo<'a, T> where T: Send + 'a,")
        self.assertEqual(back, text)

    def test_attributes_and_docs_above_the_impl_are_copied(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"], pre="/// The A.\n#[allow(dead_code)]\n")
        new, _ = mr.split_impl_text(text, "impl A", ats=["b"])
        self.assertEqual(new.count("/// The A.\n#[allow(dead_code)]\nimpl A {\n"), 2)
        self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_unsafe_impl_head_and_selector_forms(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"])
        for sel in ("impl A", "impl A {", "impl:A", "  impl   A  "):
            new, inf = mr.split_impl_text(text, sel, ats=["b"])
            self.assertEqual(len(inf["blocks"]), 2, sel)

    def test_adjacent_methods_without_blank_line(self):
        text = make("impl A", ["    fn a(&self) {}\n    fn b(&self) {}\n    fn c(&self) {}"])
        new, inf = mr.split_impl_text(text, "impl A", every=True)
        self.assertEqual(len(inf["blocks"]), 3)
        self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_trailing_comment_before_closing_brace_stays_with_last_method(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}\n\n    // the end }"])
        new, inf = mr.split_impl_text(text, "impl A", ats=["b"])
        self.assertIn("    // the end }\n}", new)
        self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_unit_boundaries_comments_and_blank_lines_attach_to_the_following_method(self):
        text = make("impl A", ["    fn a(&self) {}", "    // about b\n\n    #[inline]\n    fn b(&self) {}"])
        new, _ = mr.split_impl_text(text, "impl A", ats=["b"])
        # the cut is before the blank line and the comment: they open the second block (rustfmt drops the blank line)
        self.assertIn("    fn a(&self) {}\n}\n\nimpl A {\n\n    // about b\n\n    #[inline]\n    fn b(&self) {}\n}", new)

    def test_one_line_body_methods_each_on_its_line(self):
        text = make("impl A", ["    fn a(&self) -> u8 { 1 }\n    fn b(&self) -> u8 { 2 }"])
        new, inf = mr.split_impl_text(text, "impl A", ats=["b"])
        self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_mask_info_reports_unterminated_literals(self):
        for src in ('fn a() { "abc', "fn a() { r#\"abc", "fn a() { /* abc", "fn a() { '\\"):
            info = {}
            mr.mask(src, info)
            self.assertTrue(info["unterminated"], src)
        info = {}
        mr.mask('fn a() { "ok" /* c */ }', info)
        self.assertFalse(info["unterminated"])

    def test_mask_info_records_newlines_inside_block_comments_only(self):
        src = "a /* x\ny */ b\nc"
        info = {}
        mr.mask(src, info)
        self.assertEqual(info["comment_nl"], {src.index("\n")})

    def test_selector_nth_suffix(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"]) + "\n" + make("impl A", ["    fn c(&self) {}", "    fn d(&self) {}"], tail="")
        new, inf = mr.split_impl_text(text, "impl:A#2", ats=["d"])
        self.assertEqual(inf["first_block"], 2)
        self.assertEqual(member_names(new, "impl A", 1), ["a", "b"])
        self.assertEqual(member_names(new, "impl A", 2), ["c"])
        self.assertEqual(member_names(new, "impl A", 3), ["d"])


# ------------------------------------------------------------------------------------------------- refusals
BASE2 = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    fn c(&self) {}"])


class Refusals(Tmp):
    def refused(self, text, args, fragment=None, sel="impl A"):
        path = self.put("src.rs", text)
        before = self.raw(path)
        listing = self.listing()
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", sel] + args)
        self.assertEqual(rc, 2, "exit code (stderr: %s)" % err)
        self.assertIn("REFUSED", err)
        if fragment:
            self.assertIn(fragment, err)
        self.assertEqual(self.raw(path), before, "a refusal must not touch the file")
        self.assertEqual(self.listing(), listing, "a refusal must leave no stray file")
        self.assertNotIn("SUMMARY split-impl status=ok", out)

    def test_unknown_method(self):
        self.refused(BASE2, ["--group", "g1=a,nope", "--rest-group", "r"], "nope")

    def test_unknown_range_end(self):
        self.refused(BASE2, ["--group", "g1=a..zzz", "--rest-group", "r"], "zzz")

    def test_method_listed_twice_in_one_group(self):
        self.refused(BASE2, ["--group", "g1=a,a", "--rest-group", "r"], "listed twice")

    def test_method_in_two_groups(self):
        self.refused(BASE2, ["--group", "g1=a,b", "--group", "g2=b,c"], "listed twice")

    def test_overlapping_ranges(self):
        self.refused(BASE2, ["--group", "g1=a..b", "--group", "g2=b..c"], "listed twice")

    def test_backwards_range(self):
        self.refused(BASE2, ["--group", "g1=c..a", "--rest-group", "r"], "backwards")

    def test_method_in_no_group(self):
        self.refused(BASE2, ["--group", "g1=a", "--group", "g2=b"], "in no group")

    def test_rest_group_named_like_a_group(self):
        self.refused(BASE2, ["--group", "g1=a", "--rest-group", "g1"], "also a named group")

    def test_empty_group(self):
        self.refused(BASE2, ["--group", "g1=", "--rest-group", "r"], "no methods")

    def test_no_spec_at_all(self):
        self.refused(BASE2, [], "no group spec")

    def test_single_group_is_a_noop(self):
        self.refused(BASE2, ["--group", "g1=a,b,c"], "nothing to split")

    def test_at_unknown(self):
        self.refused(BASE2, ["--at", "zzz"], "zzz")

    def test_at_first_member(self):
        self.refused(BASE2, ["--at", "a"], "empty block")

    def test_at_twice(self):
        self.refused(BASE2, ["--at", "b", "--at", "b"], "twice")

    def test_name_inside_a_nested_impl_is_not_a_member(self):
        text = make("impl A", ["    fn a(&self) {\n        impl Z {\n            fn inner(&self) {}\n        }\n    }", "    fn b(&self) {}"])
        self.refused(text, ["--at", "inner"], "inner")

    def test_trait_impl(self):
        text = make("impl Tr for A", ["    fn a(&self) {}", "    fn b(&self) {}"])
        self.refused(text, ["--at", "b"], "it cannot be split", sel="impl Tr for A")

    def test_macro_invocation_member(self):
        text = make("impl A", ["    fn a(&self) {}", "    gen_methods!(x, y);", "    fn b(&self) {}"])
        self.refused(text, ["--at", "b"], "macro invocation")

    def test_macro_rules_in_impl(self):
        text = make("impl A", ["    fn a(&self) {}", "    macro_rules! m { () => {}; }", "    fn b(&self) {}"])
        self.refused(text, ["--at", "b"], "macro invocation")

    def test_cfg_gated_duplicate_names(self):
        text = make("impl A", ["    #[cfg(test)]\n    fn a(&self) {}", "    #[cfg(not(test))]\n    fn a(&self) {}", "    fn b(&self) {}"])
        self.refused(text, ["--at", "b"], "duplicate member names")

    def test_unterminated_string(self):
        text = make("impl A", ['    fn a(&self) {\n        let _ = "oops;\n    }', "    fn b(&self) {}"])
        self.refused(text, ["--at", "b"], "unterminated")

    def test_unterminated_block_comment(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"], tail="\n/* never closed\n")
        self.refused(text, ["--at", "b"], "unterminated")

    def test_unbalanced_brace_in_a_method(self):
        text = make("impl A", ["    fn a(&self) {\n        if true {\n    }", "    fn b(&self) {}"])
        self.refused(text, ["--at", "b"])

    def test_mismatched_bracket(self):
        text = make("impl A", ["    fn a(&self) {\n        let x = (1];\n    }", "    fn b(&self) {}"])
        self.refused(text, ["--at", "b"], "mismatched")

    def test_head_not_found(self):
        self.refused(BASE2, ["--at", "b"], "no top-level impl", sel="impl Nope")

    def test_ambiguous_head_and_second_split_with_the_same_spec(self):
        path = self.put("src.rs", BASE2)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "b"])
        self.assertEqual(rc, 0, err)
        once = self.raw(path)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "b"])
        self.assertEqual(rc, 2)
        self.assertIn("--nth", err)
        self.assertEqual(self.raw(path), once, "idempotence: the second run is a refusal and writes nothing")
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "b", "--nth", "1"])
        self.assertEqual(rc, 2)  # block 1 holds only `a` now: `b` is unknown there
        self.assertEqual(self.raw(path), once)

    def test_single_line_impl(self):
        self.refused("impl A { fn a(&self) {} fn b(&self) {} }\n", ["--at", "b"], "shares its line")

    def test_code_after_the_opening_brace(self):
        text = "impl A { fn a(&self) {}\n    fn b(&self) {}\n}\n"
        self.refused(text, ["--at", "b"], "follows the opening")

    def test_comment_after_the_opening_brace(self):
        text = "impl A { // hub\n    fn a(&self) {}\n    fn b(&self) {}\n}\n"
        self.refused(text, ["--at", "b"], "follows the opening")

    def test_two_members_on_one_line(self):
        text = make("impl A", ["    fn a(&self) {} fn b(&self) {}", "    fn c(&self) {}"])
        self.refused(text, ["--at", "c"], "shares its line")

    def test_closing_brace_sharing_a_line(self):
        text = "impl A {\n    fn a(&self) {}\n    fn b(&self) {} }\n"
        self.refused(text, ["--at", "b"], "shares its line")

    def test_const_generic_braces_in_the_head_are_an_ambiguity(self):
        text = make("impl<const N: usize> A<{ N }>", ["    fn a(&self) {}", "    fn b(&self) {}"])
        self.refused(text, ["--at", "b"], "disagree", sel="impl<const N: usize> A<{ N }>")

    def test_unrecognised_member(self):
        text = make("impl A", ["    fn a(&self) {}", "    use std::fmt;", "    fn b(&self) {}"])
        self.refused(text, ["--at", "b"], "cannot place")

    def test_empty_impl(self):
        self.refused("impl A {\n}\n", ["--at", "b"], "no members")

    def test_regroup_needs_order_out(self):
        self.refused(BASE2, ["--group", "g1=a,c", "--group", "g2=b", "--regroup"], "--order-out")

    def test_regroup_with_at(self):
        path = self.put("src.rs", BASE2)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "b", "--regroup", "--order-out", os.path.join(self.dir, "o.txt")])
        self.assertEqual(rc, 2)
        self.assertNotIn("o.txt", self.listing())

    def test_spec_syntax_error(self):
        spec = self.put("bad.spec", "this is not a spec line\n")
        self.refused(BASE2, ["--spec", spec], "spec line 1")

    def test_nth_out_of_range(self):
        self.refused(BASE2, ["--at", "b", "--nth", "3"], "only 1 blocks")

    def test_impl_flag_missing(self):
        path = self.put("src.rs", BASE2)
        rc, out, err = run_cli(["split-impl", "--src", path, "--at", "b"])
        self.assertEqual(rc, 2)
        self.assertIn("--impl", err)

    def test_dry_run_writes_nothing(self):
        path = self.put("src.rs", BASE2)
        before = self.raw(path)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "b", "--dry-run"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.raw(path), before)
        self.assertIn("dry-run", out)


# ------------------------------------------------------------------------------------------------- round trips
class RoundTrips(Tmp):
    def test_cli_split_then_merge_is_byte_identical(self):
        path = self.put("src.rs", BASE2)
        before = self.raw(path)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--every"])
        self.assertEqual(rc, 0, err)
        self.assertNotEqual(self.raw(path), before)
        rc, out, err = run_cli(["merge-impl", "--src", path, "--impl", "impl A"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.raw(path), before)

    def test_summary_line_is_machine_checkable(self):
        path = self.put("src.rs", BASE2)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "c"])
        line = [ln for ln in out.splitlines() if ln.startswith("SUMMARY ")][-1]
        kv = dict(tok.split("=", 1) for tok in line.split()[2:] if "=" in tok)
        self.assertEqual((kv["status"], kv["blocks"], kv["members"], kv["verify"], kv["roundtrip"]), ("ok", "2", "3", "ok", "ok"))
        self.assertIn("block 1", out)

    def test_crlf_file_keeps_every_line_ending(self):
        text = BASE2.replace("\n", "\r\n")
        for kw in ({"every": True}, {"ats": ["c"]}):
            new, _ = mr.split_impl_text(text, "impl A", **kw)
            self.assertEqual(new.replace("\r\n", "").count("\n"), 0, "no bare LF may appear")
            self.assertEqual(new.replace("\r\n", "").count("\r"), 0)
            self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_crlf_through_the_cli(self):
        text = LEX["raw_string"][0]
        text = wrap(text).replace("\n", "\r\n")
        path = self.put("src.rs", text)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--every"])
        self.assertEqual(rc, 0, err)
        data = self.raw(path)
        self.assertNotIn(b"\n", data.replace(b"\r\n", b""))
        rc, out, err = run_cli(["merge-impl", "--src", path, "--impl", "impl A"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.raw(path), text.encode())

    def test_mixed_line_endings_round_trip(self):
        text = BASE2.replace("    fn b(&self) {}\n", "    fn b(&self) {}\r\n")
        new, _ = mr.split_impl_text(text, "impl A", every=True)
        self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_no_trailing_newline_at_end_of_file(self):
        text = BASE2.rstrip("\n").replace("\nfn tail() {}", "\nfn tail() {}")
        self.assertFalse(text.endswith("\n"))
        new, _ = mr.split_impl_text(text, "impl A", every=True)
        self.assertFalse(new.endswith("\n"))
        self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_impl_is_the_last_thing_of_the_file_without_newline(self):
        text = "impl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}"
        new, _ = mr.split_impl_text(text, "impl A", ats=["b"])
        self.assertTrue(new.endswith("}"))
        self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_blocks_inserted_in_place_with_neighbours_untouched(self):
        text = "use x;\n\nstruct S;\n\n" + BASE2 + "\nstruct T;\n"
        new, _ = mr.split_impl_text(text, "impl A", ats=["b"])
        self.assertTrue(new.startswith("use x;\n\nstruct S;\n\nimpl A {"))
        self.assertTrue(new.endswith("\nstruct T;\n"))
        self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_trailing_comment_on_the_closing_brace_is_copied(self):
        text = "impl A {\n    fn a(&self) {}\n    fn b(&self) {}\n} // end of A\n"
        new, _ = mr.split_impl_text(text, "impl A", ats=["b"])
        self.assertEqual(new.count("} // end of A\n"), 2)
        self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_regroup_and_merge_with_order_restores_the_bytes(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    // c\n    fn c(&self) {}", "    fn d(&self) {}\n\n    // tail"])
        spec = [("g1", ["a", "c"]), ("g2", ["b", "d"])]
        new, inf = mr.split_impl_text(text, "impl A", groups=spec, regroup=True)
        self.assertEqual([b["methods"] for b in inf["blocks"]], [["a", "c"], ["b", "d"]])
        self.assertEqual(inf["order"], ["a", "b", "c", "d"])
        back, _ = mr.merge_text(new, "impl A", order=inf["order"])
        self.assertEqual(back, text)
        # without the order list the blocks are joined as found: a lossless join in the new order
        joined, _ = mr.merge_text(new, "impl A")
        self.assertEqual(member_names(joined), ["a", "c", "b", "d"])

    def test_regroup_through_the_cli_writes_the_order_file(self):
        path = self.put("src.rs", BASE2)
        order = os.path.join(self.dir, "order.txt")
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--group", "x=a,c", "--group", "y=b", "--regroup", "--order-out", order])
        self.assertEqual(rc, 0, err)
        rc, out, err = run_cli(["merge-impl", "--src", path, "--impl", "impl A", "--order", order])
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.raw(path), BASE2.encode())

    def test_spec_file_with_ranges_comments_and_continuation(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    fn c(&self) {}", "    fn d(&self) {}", "    fn e(&self) {}"])
        spec = "# header\nimpl: impl A\nrest-group: other\nfirst: a..b  # two\nsecond: d\n    e\n"
        impl, rest, groups = mr.parse_spec(spec)
        self.assertEqual((impl, rest, groups), ("impl A", "other", [("first", ["a..b"]), ("second", ["d", "e"])]))
        path = self.put("src.rs", text)
        sp = self.put("s.spec", spec)
        rc, out, err = run_cli(["split-impl", "--src", path, "--spec", sp])
        self.assertEqual(rc, 0, err)
        self.assertIn("blocks=3", out)
        self.assertEqual(member_names(self.raw(path).decode(), "impl A", 2), ["c"])

    def test_leftover_group_collects_the_unlisted_methods(self):
        new, inf = mr.split_impl_text(BASE2, "impl A", groups=[("g1", ["b"])], rest="rest")
        self.assertEqual([(b["label"], b["methods"]) for b in inf["blocks"]], [("rest", ["a"]), ("g1", ["b"]), ("rest", ["c"])])

    def test_every_exhaustive_on_a_mixed_fixture(self):
        methods = ["    /// d\n    #[inline]\n    pub fn a(&self) {}", "    fn b(&self) {\n        let _ = \"}\";\n    }", "    // c\n    const C: u8 = 1;",
                   "    fn d<'a>(&self, x: &'a str) -> &'a str { x }", "    fn e(&self) {}", "    #[cfg(test)]\n    fn f(&self) {}"]
        text = make("impl A", methods)
        names = ["a", "b", "C", "d", "e", "f"]
        for bits in range(1, 2 ** 5):
            ats = [names[i + 1] for i in range(5) if bits >> i & 1]
            new, _ = mr.split_impl_text(text, "impl A", ats=ats)
            self.assertEqual(mr.merge_text(new, "impl A")[0], text)

    def test_nested_split_and_merge_with_nth_and_count(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    fn c(&self) {}", "    fn d(&self) {}"])
        once, _ = mr.split_impl_text(text, "impl A", ats=["c"])
        twice, _ = mr.split_impl_text(once, "impl A", ats=["b"], nth=1)
        self.assertEqual(len(mr.select_impl_blocks(twice, "impl A")[3]), 3)
        part, inf = mr.merge_text(twice, "impl A", nth=1, count=2)
        self.assertEqual(part, once)
        self.assertEqual(mr.merge_text(part, "impl A")[0], text)

    def test_merge_refuses_blocks_that_are_not_adjacent_identical(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"])
        new, _ = mr.split_impl_text(text, "impl A", ats=["b"])
        for broken, frag in ((new.replace("}\n\nimpl A {", "}\n\nstruct Z;\n\nimpl A {"), "adjacent"),
                             (new.replace("}\n\nimpl A {", "}\n\n\nimpl A {"), "adjacent")):
            with self.assertRaises(mr.Refusal) as cm:
                mr.merge_text(broken, "impl A", nth=1, count=2)
            self.assertIn(frag, str(cm.exception))
        with self.assertRaises(mr.Refusal):
            mr.merge_text(text, "impl A")  # one block: nothing to merge

    def test_merge_refuses_an_order_list_that_does_not_match(self):
        new, inf = mr.split_impl_text(BASE2, "impl A", groups=[("x", ["a", "c"]), ("y", ["b"])], regroup=True)
        for order in (["a", "b"], ["a", "b", "c", "d"], ["a", "a", "b", "c"]):
            with self.assertRaises(mr.Refusal):
                mr.merge_text(new, "impl A", order=order)

    def test_merge_refuses_a_second_run_without_nth(self):
        a, _ = mr.split_impl_text(BASE2, "impl A", ats=["b"])
        text = a + "\nstruct Z;\n\n" + make("impl A", ["    fn x(&self) {}", "    fn y(&self) {}"], tail="")
        text2, _ = mr.split_impl_text(text, "impl A", ats=["y"], nth=3)
        with self.assertRaises(mr.Refusal) as cm:
            mr.merge_text(text2, "impl A")
        self.assertIn("--nth", str(cm.exception))


# ------------------------------------------------------------------------------------------------- atomic write
class Atomic(Tmp):
    def _args(self, path, *more):
        return ["move-region.py", "split-impl", "--src", path, "--impl", "impl A"] + list(more)

    def test_a_failing_replace_leaves_the_original_and_no_temp_file(self):
        path = self.put("src.rs", BASE2)
        before = self.raw(path)
        with mock.patch.object(mr.os, "replace", side_effect=OSError("boom")), \
                mock.patch.object(sys, "argv", self._args(path, "--at", "b")), \
                self.assertRaises(SystemExit) as cm:
            mr.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(self.raw(path), before)
        self.assertEqual(self.listing(), ["src.rs"])

    def test_a_failing_write_leaves_the_original_and_no_temp_file(self):
        path = self.put("src.rs", BASE2)
        before = self.raw(path)
        with mock.patch.object(mr.os, "fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                mr.atomic_write(path, "garbage\n")
        self.assertEqual(self.raw(path), before)
        self.assertEqual(self.listing(), ["src.rs"])

    def test_the_file_is_written_only_after_verification_passes(self):
        path = self.put("src.rs", BASE2)
        before = self.raw(path)
        with mock.patch.object(mr, "verify_split_result", side_effect=mr.Refusal("injected")), \
                mock.patch.object(sys, "argv", self._args(path, "--at", "b")), \
                self.assertRaises(SystemExit) as cm:
            mr.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(self.raw(path), before)
        self.assertEqual(self.listing(), ["src.rs"])

    def test_file_mode_is_kept(self):
        if os.name != "posix":
            self.skipTest("posix modes")
        path = self.put("src.rs", BASE2)
        os.chmod(path, 0o640)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "b"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)
        self.assertEqual(self.listing(), ["src.rs"])

    def test_the_order_file_is_written_only_on_success(self):
        path = self.put("src.rs", BASE2)
        order = os.path.join(self.dir, "order.txt")
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--group", "x=a", "--group", "y=zzz", "--regroup", "--order-out", order])
        self.assertEqual(rc, 2)
        self.assertEqual(self.listing(), ["src.rs"])

    def test_merge_failure_writes_nothing(self):
        path = self.put("src.rs", BASE2)
        before = self.raw(path)
        rc, out, err = run_cli(["merge-impl", "--src", path, "--impl", "impl A"])
        self.assertEqual(rc, 2)
        self.assertEqual(self.raw(path), before)
        self.assertEqual(self.listing(), ["src.rs"])


# ------------------------------------------------------------------------------------------------- verify-methods
VBASE = make("impl A", [
    "    /// doc line\n    #[inline]\n    pub fn a(&self) -> u8 {\n        1\n    }",
    "    fn b(&self) -> &str {\n        \"x  y\" // trailing\n    }",
    "    fn c() {}",
])


class VerifyMethods(Tmp):
    def vm(self, before, after, *flags):
        pb = self.put("before.rs", before)
        pa = self.put("after.rs", after)
        return run_cli(["verify-methods", "--before", pb, "--after", pa] + list(flags))

    def assertDiffer(self, rc_out_err, *fragments):
        rc, out, err = rc_out_err
        self.assertEqual(rc, 1, out + err)
        for f in fragments:
            self.assertIn(f, out)

    def test_identical(self):
        rc, out, err = self.vm(VBASE, VBASE)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("0 differing", out)
        self.assertIn("SUMMARY verify-methods status=ok", out)

    def test_one_character_edit_in_a_body(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace("        1\n", "        2\n")), "CHANGED impl A::a")

    def test_one_character_edit_in_a_string_literal(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace('"x  y"', '"x  z"')), "CHANGED impl A::b")

    def test_whitespace_inside_a_string_literal_is_a_difference(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace('"x  y"', '"x y"')), "CHANGED impl A::b")

    def test_attribute_dropped(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace("    #[inline]\n", "")), "CHANGED impl A::a")

    def test_attribute_changed(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace("#[inline]", "#[inline(never)]")), "CHANGED impl A::a")

    def test_attribute_added(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace("    fn c() {}", "    #[cfg(test)]\n    fn c() {}")), "CHANGED impl A::c")

    def test_doc_edited(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace("doc line", "doc lines")), "CHANGED impl A::a")

    def test_doc_line_dropped(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace("    /// doc line\n", "")), "CHANGED impl A::a")

    def test_plain_comment_word_edit(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace("// trailing", "// trailer")), "CHANGED impl A::b")

    def test_whitespace_only_changes_are_not_differences(self):
        after = VBASE.replace("        1\n", "\n            1\n\n").replace("fn c() {}", "fn   c()   {}").replace("    #[inline]", "      #[inline]")
        rc, out, err = self.vm(VBASE, after)
        self.assertEqual(rc, 0, out + err)

    def test_reordering(self):
        after = make("impl A", [
            "    fn c() {}",
            "    /// doc line\n    #[inline]\n    pub fn a(&self) -> u8 {\n        1\n    }",
            "    fn b(&self) -> &str {\n        \"x  y\" // trailing\n    }",
        ])
        self.assertDiffer(self.vm(VBASE, after), "ORDER differs from position 1")
        rc, out, err = self.vm(VBASE, after, "--ignore-order")
        self.assertEqual(rc, 0, out + err)

    def test_visibility_only_change_needs_the_flag(self):
        after = VBASE.replace("pub fn a", "pub(crate) fn a")
        self.assertDiffer(self.vm(VBASE, after), "VISIBILITY impl A::a", "not allowed")
        rc, out, err = self.vm(VBASE, after, "--allow-visibility")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("VISIBILITY impl A::a: 'pub' -> 'pub(crate)'", out)
        self.assertIn("visibility-only 1 allowed", out)

    def test_visibility_added_and_removed(self):
        rc, out, err = self.vm(VBASE, VBASE.replace("    fn c() {}", "    pub(super) fn c() {}"), "--allow-visibility")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("'(none)' -> 'pub(super)'", out)

    def test_visibility_flag_does_not_hide_a_body_change(self):
        after = VBASE.replace("pub fn a", "pub(crate) fn a").replace("        1\n", "        2\n")
        self.assertDiffer(self.vm(VBASE, after, "--allow-visibility"), "CHANGED impl A::a")

    def test_method_added(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace("    fn c() {}", "    fn c() {}\n\n    fn d() {}")), "ADDED impl A::d")

    def test_method_removed(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace("\n\n    fn c() {}", "")), "REMOVED impl A::c")

    def test_duplicate_method_is_counted(self):
        self.assertDiffer(self.vm(VBASE, VBASE.replace("    fn c() {}", "    fn c() {}\n\n    fn c() {}")), "ADDED impl A::c")

    def test_a_split_is_zero_differing(self):
        new, _ = mr.split_impl_text(VBASE, "impl A", every=True)
        rc, out, err = self.vm(VBASE, new)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("before 1 blocks 3 methods, after 3 blocks 3 methods", out)

    def test_moved_to_a_different_head_is_a_difference(self):
        after = VBASE.replace("    fn c() {}\n}", "}\n\nimpl B {\n    fn c() {}\n}")
        self.assertDiffer(self.vm(VBASE, after), "impl A::c", "impl B::c")

    def test_trait_impl_methods_are_compared_too(self):
        before = make("impl Tr for A", ["    fn a(&self) -> u8 { 1 }"])
        self.assertDiffer(self.vm(before, before.replace("1", "2")), "CHANGED impl Tr for A::a")

    def test_impl_filter(self):
        two = VBASE + "\n" + make("impl B", ["    fn z() { 1 }"], tail="")
        changed = two.replace("fn z() { 1 }", "fn z() { 2 }")
        self.assertDiffer(self.vm(two, changed))
        rc, out, err = self.vm(two, changed, "--impl", "impl A")
        self.assertEqual(rc, 0, out + err)

    def test_loose_ignores_formatting_but_strict_does_not(self):
        before = make("impl A", ["    fn a() {\n        f(1, 2);\n    }"])
        after = make("impl A", ["    fn a() {\n        f(\n            1,\n            2,\n        );\n    }"])
        self.assertDiffer(self.vm(before, after))
        rc, out, err = self.vm(before, after, "--loose")
        self.assertEqual(rc, 0, out + err)

    def test_trees_and_moves_between_files(self):
        b = self.put("b/x.rs", make("impl A", ["    fn a() {}", "    fn b() {}", "    fn c() {}"]))
        self.put("a/x.rs", make("impl A", ["    fn b() {}", "    fn c() {}"]))
        self.put("a/y.rs", make("impl A", ["    fn a() {}"]))
        rc, out, err = run_cli(["verify-methods", "--before", os.path.join(self.dir, "b"), "--after", os.path.join(self.dir, "a")])
        self.assertEqual(rc, 1, out)
        self.assertIn("ORDER", out)
        rc, out, err = run_cli(["verify-methods", "--before", os.path.join(self.dir, "b"), "--after", os.path.join(self.dir, "a"), "--ignore-order"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("before 1 blocks 3 methods, after 2 blocks 3 methods", out)

    def test_missing_path_is_a_refusal(self):
        rc, out, err = run_cli(["verify-methods", "--before", os.path.join(self.dir, "nope"), "--after", os.path.join(self.dir, "nope2")])
        self.assertEqual(rc, 2)

    def test_unreadable_impl_is_a_refusal_unless_skipped(self):
        bad = make("impl A", ["    fn a() {}", "    gen!();"], tail="impl B {\n    fn z() {}\n}\n")
        rc, out, err = self.vm(bad, bad)
        self.assertEqual(rc, 2, out + err)
        rc, out, err = self.vm(bad, bad, "--skip-unreadable")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("SKIPPED", out)
        self.assertIn("skipped=2", out)
        # (QA F9) when EVERY impl is skipped nothing was compared: that is a refusal, not `0 differing`
        only = make("impl A", ["    fn a() {}", "    gen!();"])
        rc, out, err = self.vm(only, only, "--skip-unreadable")
        self.assertEqual(rc, 2, out + err)

    def test_impl_in_a_fn_body_is_not_a_block_of_the_file(self):
        nested = make("impl A", ["    fn a() {\n        impl Z {\n            fn inner() {}\n        }\n    }"])
        rc, out, err = self.vm(nested, nested.replace("fn inner() {}", "fn inner() { 1 }"))
        self.assertEqual(rc, 1, out)  # inside the text of `a`
        self.assertIn("CHANGED impl A::a", out)

    def test_unit_includes_comments_between_methods(self):
        before = make("impl A", ["    fn a() {}", "    // keep me\n    fn b() {}"])
        self.assertDiffer(self.vm(before, before.replace("    // keep me\n", "")), "CHANGED impl A::b")


# ------------------------------------------------------------------------------------------------- set-vis
SV = make("impl A", [
    "    /// doc\n    #[inline]\n    fn a(&self) {}",
    "    pub fn b(&self) {}",
    "    async fn c(&self) {}",
    "    pub(crate) fn d(&self) {}",
])


class SetVis(Tmp):
    def test_adds_the_word_after_docs_and_attributes(self):
        new, inf = mr.set_vis_text(SV, "impl A", ["a", "c"], "pub(super)")
        self.assertIn("    /// doc\n    #[inline]\n    pub(super) fn a(&self) {}", new)
        self.assertIn("    pub(super) async fn c(&self) {}", new)
        self.assertEqual(inf["changed"], 2)

    def test_same_word_is_a_noop_other_word_is_refused_unless_replace(self):
        new, inf = mr.set_vis_text(SV, "impl A", ["d"], "pub(crate)")
        self.assertEqual((new, inf["changed"]), (SV, 0))
        with self.assertRaises(mr.Refusal):
            mr.set_vis_text(SV, "impl A", ["b"], "pub(super)")
        new, inf = mr.set_vis_text(SV, "impl A", ["b"], "pub(super)", replace=True)
        self.assertIn("    pub(super) fn b(&self) {}", new)

    def test_unknown_name_is_refused_unless_skip_missing(self):
        with self.assertRaises(mr.Refusal):
            mr.set_vis_text(SV, "impl A", ["a", "zzz"], "pub(super)")
        new, inf = mr.set_vis_text(SV, "impl A", ["a", "zzz"], "pub(super)", skip_missing=True)
        self.assertEqual(inf["missing"], ["zzz"])

    def test_bad_visibility_word_is_refused(self):
        with self.assertRaises(mr.Refusal):
            mr.set_vis_text(SV, "impl A", ["a"], "public")

    def test_applies_to_every_block_of_the_head_and_verify_methods_sees_visibility_only(self):
        split, _ = mr.split_impl_text(SV, "impl A", every=True)
        new, inf = mr.set_vis_text(split, "impl A", ["a", "c"], "pub(super)")
        self.assertEqual(inf["changed"], 2)
        p1 = self.put("b.rs", split)
        p2 = self.put("a.rs", new)
        rc, out, err = run_cli(["verify-methods", "--before", p1, "--after", p2])
        self.assertEqual(rc, 1, out)
        rc, out, err = run_cli(["verify-methods", "--before", p1, "--after", p2, "--allow-visibility"])
        self.assertEqual(rc, 0, out)
        self.assertIn("visibility-only 2 allowed", out)

    def test_cli_writes_atomically_and_prints_a_summary(self):
        path = self.put("s.rs", SV.replace("\n", "\r\n"))
        rc, out, err = run_cli(["set-vis", "--src", path, "--impl", "impl A", "--names", "a,c"])
        self.assertEqual(rc, 0, err)
        self.assertIn("SUMMARY set-vis status=ok", out)
        data = self.raw(path).decode()
        self.assertIn("pub(super) fn a(&self) {}\r\n", data)
        self.assertEqual(data.replace("\r\n", "").count("\n"), 0)
        self.assertEqual(self.listing(), ["s.rs"])

    def test_cli_refusal_writes_nothing(self):
        path = self.put("s.rs", SV)
        rc, out, err = run_cli(["set-vis", "--src", path, "--impl", "impl A", "--names", "a,nope"])
        self.assertEqual(rc, 2)
        self.assertEqual(self.raw(path), SV.encode())

    def test_trait_impl_blocks_are_skipped(self):
        text = make("impl Tr for A", ["    fn a(&self) {}"])
        with self.assertRaises(mr.Refusal):
            mr.set_vis_text(text, "impl Tr for A", ["a"], "pub(super)")


# ------------------------------------------------------------------------------------------------- misc
class Misc(Tmp):
    def test_methods_listing(self):
        path = self.put("src.rs", BASE2)
        rc, out, err = run_cli(["methods", "--src", path, "--impl", "impl A"])
        self.assertEqual(rc, 0, err)
        self.assertIn("3 members", out)
        self.assertIn("fn b", out)

    def test_the_agenthub_spec_parses(self):
        impl, rest, groups = mr.parse_spec(open(SPEC_FILE, encoding="utf-8").read())
        self.assertEqual(impl, "impl AgentHub")
        self.assertEqual([g for g, _ in groups], ["config", "registration", "tunnels", "ingest", "commands", "publish"])

    def test_the_agenthub_spec_names_93_methods_without_ranges(self):
        impl, rest, groups = mr.parse_spec(open(SPEC_FILE, encoding="utf-8").read())
        gmap = mr.flat_group_map(groups)
        self.assertIsNotNone(gmap)
        self.assertEqual(len(gmap), 93)
        sizes = {g: len(toks) for g, toks in groups}
        self.assertEqual(sizes, {"config": 13, "registration": 16, "tunnels": 32, "ingest": 14, "commands": 14, "publish": 4})

    def test_blocks_of_prints_the_mover_selectors_of_a_group(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    fn c(&self) {}", "    fn d(&self) {}"])
        new, _ = mr.split_impl_text(text, "impl A", groups=[("x", ["a", "c"]), ("y", ["b", "d"])])
        path = self.put("src.rs", new)
        spec = self.put("flat.spec", "impl: impl A\nx: a c\ny: b d\n")
        rc, out, err = run_cli(["methods", "--src", path, "--spec", spec, "--blocks-of", "x"])
        self.assertEqual((rc, out.strip()), (0, "impl:A#1,impl:A#3"), err)
        rc, out, err = run_cli(["methods", "--src", path, "--spec", spec, "--blocks-of", "y"])
        self.assertEqual(out.strip(), "impl:A#2,impl:A#4")
        rc, out, err = run_cli(["methods", "--src", path, "--spec", spec, "--brief"])
        self.assertIn("[x]", out)
        self.assertNotIn("fn a", out)

    def test_blocks_of_refuses_ranges_mixed_blocks_and_absent_groups(self):
        path = self.put("src.rs", BASE2)
        ranged = self.put("r.spec", "impl: impl A\nx: a..b\ny: c\n")
        rc, out, err = run_cli(["methods", "--src", path, "--spec", ranged, "--blocks-of", "x"])
        self.assertEqual(rc, 2)
        mixed = self.put("m.spec", "impl: impl A\nx: a b\ny: c\n")
        rc, out, err = run_cli(["methods", "--src", path, "--spec", mixed, "--blocks-of", "x"])
        self.assertEqual(rc, 2)
        self.assertIn("mixes", err)
        none = self.put("n.spec", "impl: impl A\nx: a b c\nz: q\n")
        rc, out, err = run_cli(["methods", "--src", path, "--spec", none, "--blocks-of", "z"])
        self.assertEqual(rc, 2)

    def test_blocks_of_after_a_block_moved_away(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    fn c(&self) {}"])
        new, _ = mr.split_impl_text(text, "impl A", ats=["b", "c"])
        # the first block goes away (as a mover run would take it): the selectors are numbered again
        gone = new.replace("impl A {\n    fn a(&self) {}\n}\n\n", "", 1)
        path = self.put("src.rs", gone)
        spec = self.put("f.spec", "impl: impl A\nx: a c\ny: b\n")
        rc, out, err = run_cli(["methods", "--src", path, "--spec", spec, "--blocks-of", "x"])
        self.assertEqual(out.strip(), "impl:A#2", err)

    def test_old_commands_are_untouched_index_and_verify(self):
        src = self.put("s/main.rs", "fn a() {}\n\nstruct S;\n")
        rc, out, err = run_cli(["--src-dir", os.path.join(self.dir, "s"), "index", "main.rs"])
        self.assertEqual(rc, 0, err)
        self.assertIn("fn a", out)
        rc, out, err = run_cli(["verify", "--before", os.path.join(self.dir, "s"), "--after", os.path.join(self.dir, "s")])
        self.assertEqual(rc, 0, out + err)

    def test_mover_moves_a_split_block_whole(self):
        src_dir = os.path.join(self.dir, "s")
        text = "use std::fmt;\n\nstruct A;\n\n" + make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"], tail="")
        self.put("s/main.rs", text)
        self.put("orig/main.rs", text)
        rc, out, err = run_cli(["--src-dir", src_dir, "split-impl", "--src", "main.rs", "--impl", "impl A", "--at", "b"])
        self.assertEqual(rc, 0, err)
        rc, out, err = run_cli(["--src-dir", src_dir, "move", "--src", "main.rs", "--to", "child.rs", "--items", "impl:A#2",
                                "--force-kind", "--compat", "", "--header", "use super::*;", "--no-vis"])
        self.assertEqual(rc, 0, err)
        self.assertIn("fn b(&self)", open(os.path.join(src_dir, "child.rs")).read())
        self.assertNotIn("fn b(&self)", open(os.path.join(src_dir, "main.rs")).read())
        # the methods of the original and of the two files agree (the order is across files: ignored)
        rc, out, err = run_cli(["verify-methods", "--before", os.path.join(self.dir, "orig"), "--after", src_dir, "--ignore-order"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("before 1 blocks 2 methods, after 2 blocks 2 methods", out)


# ------------------------------------------------------------------------------------------------- QA review (G1g QA)
# Findings F1..F9 of "VEZHA-37 G1g QA and TL review" (TESTING.md) and the survivors of its tool mutants.
def _members(text, sel="impl A"):
    return member_names(text, sel)


class QaReview(Tmp):
    # ---- F1: whitespace INSIDE a string literal is part of its value
    ML = "struct A;\nimpl A {\n    fn t(&self) -> &str {\n        \"line1\n    line2  \n\n  line4\"\n    }\n}\n"

    def vm(self, before, after, *flags):
        return VerifyMethods.vm(self, before, after, *flags)

    def test_multiline_literal_indent_is_compared(self):
        rc, out, err = self.vm(self.ML, self.ML.replace("\n    line2  ", "\nline2  "))
        self.assertEqual(rc, 1, out + err)

    def test_multiline_literal_trailing_blank_is_compared(self):
        rc, out, err = self.vm(self.ML, self.ML.replace("line2  \n", "line2\n"))
        self.assertEqual(rc, 1, out + err)

    def test_multiline_literal_blank_line_is_compared(self):
        self.assertEqual(self.vm(self.ML, self.ML.replace("\n\n  line4", "\n  line4"))[0], 1)
        self.assertEqual(self.vm(self.ML, self.ML.replace("line1\n", "line1\n\n"))[0], 1)

    def test_raw_string_whitespace_is_compared(self):
        raw = "struct A;\nimpl A {\n    fn t(&self) -> &str {\n        r#\"a  \n  b\"#\n    }\n}\n"
        self.assertEqual(self.vm(raw, raw.replace("a  \n", "a\n"))[0], 1)
        self.assertEqual(self.vm(raw, raw.replace("\n  b", "\nb"))[0], 1)

    def test_crlf_inside_a_literal_is_lf_for_rustc(self):
        crlf = self.ML.replace("\n", "\r\n")
        rc, out, err = self.vm(self.ML, crlf)
        self.assertEqual(rc, 0, out + err)

    def test_whitespace_outside_literals_stays_free(self):
        spaced = self.ML.replace("    fn t(&self) ->", "\t  fn   t(&self)    ->").replace("    }\n}", "\n\n    }\n\n}")
        rc, out, err = self.vm(self.ML, spaced)
        self.assertEqual(rc, 0, out + err)

    def test_char_literal_space_is_compared(self):
        c = "struct A;\nimpl A {\n    fn t(&self) -> char { ' ' }\n}\n"
        self.assertEqual(self.vm(c, c.replace("' '", "'x'"))[0], 1)

    # ---- F2: unicode identifiers
    def test_unicode_member_names(self):
        text = make("impl A", ["    fn gr\u00f6\u00dfe(&self) {}", "    fn gr\u00fcn(&self) {}", "    fn \u540d\u524d(&self) {}"], pre="struct A;\n")
        self.assertEqual(_members(text), ["gr\u00f6\u00dfe", "gr\u00fcn", "\u540d\u524d"])
        path = self.put("u.rs", text)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--group", "x=gr\u00f6\u00dfe", "--rest-group", "y"])
        self.assertEqual(rc, 0, err)
        rc, out, err = run_cli(["merge-impl", "--src", path, "--impl", "impl A"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.raw(path), text.encode("utf-8"))

    def test_unicode_item_names_in_the_item_parser(self):
        items, _ = mr.parse_items("fn gr\u00f6\u00dfe() {}\n\nstruct \u540d\u524d;\n")
        self.assertEqual([(i["kind"], i["name"]) for i in items], [("fn", "gr\u00f6\u00dfe"), ("struct", "\u540d\u524d")])

    # ---- F3: raw strings with many hashes
    def test_raw_string_with_twelve_hashes(self):
        h = "#" * 12
        text = wrap("    fn t(&self) -> &str {\n        r%s\"a\"} \"# b\"%s\n    }" % (h, h))
        self.assertEqual(_members(text), ["before", "t", "after"])
        self.assertEqual(mr.mask("r%s\"}\"%s" % (h, h)), "r%s\"_\"%s" % (h, h))

    # ---- F4: a BOM and a shebang line before the first item
    def test_bom_and_shebang_do_not_hide_the_first_impl(self):
        for lead in ("\ufeff", "#!/usr/bin/env rust-script\n", "\ufeff#!/usr/bin/env rust-script\n"):
            text = lead + "impl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\nstruct A;\n"
            self.assertEqual(_members(text), ["a", "b"], repr(lead))
            path = self.put("b.rs", text)
            rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--every"])
            self.assertEqual(rc, 0, err)
            rc, out, err = run_cli(["merge-impl", "--src", path, "--impl", "impl A"])
            self.assertEqual(self.raw(path), text.encode("utf-8"), err)

    def test_inner_attribute_is_not_a_shebang(self):
        text = "#![allow(dead_code)]\nimpl A {\n    fn a(&self) {}\n}\n"
        self.assertEqual(mr.file_prefix_end(text), 0)
        self.assertEqual(_members(text), ["a"])

    # ---- F5: the attributes above an impl are part of what verify-methods compares
    def test_impl_attribute_added_dropped_changed(self):
        plain = make("impl A", ["    fn a(&self) {}"], pre="struct A;\n")
        cfg = make("#[cfg(test)]\nimpl A", ["    fn a(&self) {}"], pre="struct A;\n")
        self.assertEqual(self.vm(plain, cfg)[0], 1)
        self.assertEqual(self.vm(cfg, plain)[0], 1)
        self.assertEqual(self.vm(cfg, cfg.replace("test", "feature = \"x\""))[0], 1)
        # runs of whitespace in the attribute are free, a doc comment above the impl is not an attribute
        spaced = cfg.replace("#[cfg(test)]", "#[cfg( test )]")
        self.assertEqual(self.vm(spaced, spaced.replace("( test )", "(    test   )"))[0], 0)
        self.assertEqual(self.vm(plain, plain.replace("impl A", "/// a doc\nimpl A"))[0], 0)

    def test_impl_attribute_is_the_same_in_every_split_block(self):
        text = make("#[cfg(test)]\n#[allow(dead_code)]\nimpl A", ["    fn a(&self) {}", "    fn b(&self) {}"], pre="struct A;\n")
        path = self.put("a.rs", text)
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--every"])
        self.assertEqual(rc, 0, err)
        rc, out, err = run_cli(["verify-methods", "--before", self.put("o.rs", text), "--after", path])
        self.assertEqual(rc, 0, out + err)

    # ---- F6: atomic writes
    def test_symlink_target_is_replaced_and_the_link_stays(self):
        if os.name != "posix":
            self.skipTest("symlinks")
        real = self.put("real.rs", BASE2)
        link = os.path.join(self.dir, "link.rs")
        os.symlink("real.rs", link)
        rc, out, err = run_cli(["split-impl", "--src", link, "--impl", "impl A", "--at", "b"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.islink(link))
        self.assertNotEqual(self.raw(real), BASE2.encode("utf-8"))
        self.assertEqual(self.listing(), ["link.rs", "real.rs"])

    def test_the_temp_file_is_made_beside_the_target(self):
        path = self.put("sub/src.rs", BASE2)
        seen = []
        real_mkstemp = mr.tempfile.mkstemp

        def spy(*a, **kw):
            seen.append(kw.get("dir"))
            return real_mkstemp(*a, **kw)

        with mock.patch.object(mr.tempfile, "mkstemp", side_effect=spy):
            mr.atomic_write(path, "x\n")
        self.assertEqual([os.path.realpath(d) for d in seen], [os.path.realpath(os.path.dirname(path))])

    def test_a_file_that_changed_since_it_was_read_is_not_overwritten(self):
        path = self.put("src.rs", BASE2)
        with open(path, "wb") as fh:
            fh.write(b"someone else wrote this\n")
        with self.assertRaises(OSError) as cm:
            mr.atomic_write(path, "my result\n", expect=BASE2)
        self.assertIn("changed while the tool ran", str(cm.exception))
        self.assertEqual(self.raw(path), b"someone else wrote this\n")
        self.assertEqual(self.listing(), ["src.rs"])

    def test_an_unchanged_file_is_written(self):
        path = self.put("src.rs", BASE2)
        mr.atomic_write(path, "my result\n", expect=BASE2)
        self.assertEqual(self.raw(path), b"my result\n")

    def test_the_directory_is_fsynced_after_the_replace(self):
        if os.name != "posix":
            self.skipTest("posix")
        path = self.put("src.rs", BASE2)
        with mock.patch.object(mr.os, "fsync", wraps=mr.os.fsync) as fs:
            mr.atomic_write(path, "x\n")
        self.assertGreaterEqual(fs.call_count, 2)  # the file and its directory

    def test_a_new_file_gets_the_umask_mode_not_0600(self):
        if os.name != "posix":
            self.skipTest("posix modes")
        path = os.path.join(self.dir, "new.rs")
        old = os.umask(0o022)
        try:
            mr.atomic_write(path, "x\n")
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)

    def test_the_order_file_is_written_before_the_source_and_removed_when_the_source_fails(self):
        path = self.put("src.rs", BASE2)
        before = self.raw(path)
        order = os.path.join(self.dir, "order.txt")
        real = mr.atomic_write
        calls = []

        def fake(p, text, expect=None):
            calls.append(os.path.basename(p))
            if os.path.basename(p) == "src.rs":
                raise OSError("disk full")
            return real(p, text, expect)

        with mock.patch.object(mr, "atomic_write", side_effect=fake), \
                mock.patch.object(sys, "argv", ["move-region.py", "split-impl", "--src", path, "--impl", "impl A", "--group", "x=a", "--group", "y=b,c",
                                                "--regroup", "--order-out", order]), \
                self.assertRaises(SystemExit) as cm:
            mr.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(calls, ["order.txt", "src.rs"])
        self.assertEqual(self.raw(path), before)
        self.assertEqual(self.listing(), ["src.rs"])  # the new order file went again

    def test_a_failing_order_file_write_says_nothing_was_written(self):
        path = self.put("src.rs", BASE2)
        before = self.raw(path)
        order = os.path.join(self.dir, "order.txt")
        with mock.patch.object(mr, "atomic_write", side_effect=OSError("disk full")), \
                mock.patch.object(sys, "argv", ["move-region.py", "split-impl", "--src", path, "--impl", "impl A", "--group", "x=a", "--group", "y=b,c",
                                                "--regroup", "--order-out", order]), \
                mock.patch.object(sys, "stderr") as err, \
                self.assertRaises(SystemExit) as cm:
            mr.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("nothing was written", "".join(str(c.args[0]) for c in err.write.call_args_list))
        self.assertEqual(self.raw(path), before)
        self.assertEqual(self.listing(), ["src.rs"])

    # ---- F7: unreadable input is a refusal, a bug is exit 3, never exit 1
    def test_not_utf8_is_a_refusal_for_every_command(self):
        path = os.path.join(self.dir, "bad.rs")
        with open(path, "wb") as fh:
            fh.write(b"impl A { fn \xe9() {} }\n")
        for cmd in (["split-impl", "--src", path, "--impl", "impl A", "--every"], ["merge-impl", "--src", path, "--impl", "impl A"],
                    ["set-vis", "--src", path, "--impl", "impl A", "--names", "x"], ["methods", "--src", path, "--impl", "impl A"],
                    ["verify-methods", "--before", path, "--after", path], ["index", path]):
            rc, out, err = run_cli(cmd)
            self.assertEqual(rc, 2, "%s: %s%s" % (cmd[0], out, err))
            self.assertNotIn("Traceback", err)
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), b"impl A { fn \xe9() {} }\n")
        self.assertEqual(self.listing(), ["bad.rs"])

    def test_a_missing_file_and_a_directory_are_refusals(self):
        for src in (os.path.join(self.dir, "none.rs"), self.dir):
            rc, out, err = run_cli(["split-impl", "--src", src, "--impl", "impl A", "--every"])
            self.assertEqual(rc, 2, err)
            self.assertNotIn("Traceback", err)

    def test_an_internal_error_is_exit_3_not_a_difference(self):
        with mock.patch.object(mr, "cmd_verify_methods", side_effect=RuntimeError("bug")), \
                mock.patch.object(sys, "argv", ["move-region.py", "verify-methods", "--before", "a", "--after", "b"]), \
                mock.patch.object(sys, "stderr"), \
                self.assertRaises(SystemExit) as cm:
            mr.main()
        self.assertEqual(cm.exception.code, 3)

    def test_the_cli_writes_the_bytes_it_computed_no_final_newline_added(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"], pre="struct A;\n", tail="").rstrip("\n")
        path = self.put("e.rs", text)
        self.assertEqual(run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "b"])[0], 0)
        self.assertFalse(self.raw(path).endswith(b"\n"))
        self.assertEqual(run_cli(["merge-impl", "--src", path, "--impl", "impl A"])[0], 0)
        self.assertEqual(self.raw(path), text.encode())

    # ---- F11: an `extern "C"` item ran on to the next `;` and swallowed the impls after it
    def test_extern_items_before_an_impl_do_not_hide_it(self):
        for lead in ('extern "C" { fn x(); }', 'unsafe extern "C" { pub fn y(); }', 'pub extern "C" fn f() {}',
                     '#[no_mangle]\npub unsafe extern "C" fn g() {}', 'extern "C" fn cb() {}', 'pub(crate) extern "C" fn cb2() {}',
                     'unsafe extern "C" fn uec() {}', 'extern "" fn e() {}', 'extern crate core;'):
            text = lead + "\n\nimpl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n\nstruct A;\n"
            self.assertEqual(_members(text), ["a", "b"], lead)
            items, _ = mr.parse_items(text)
            self.assertNotIn("other", [i["kind"] for i in items], lead)

    def test_a_path_macro_item_does_not_swallow_the_impls_after_it(self):
        # `tokio::task_local! { .. }` is in 5 files of the crate (pg_pool.rs, abuse_limits.rs, ..): an unnamed `other` item
        # that ran on to the next `;` and hid the impls after it from verify-methods
        for mac in ("tokio::task_local! {\n    /// doc\n    static X: u8;\n}", "std::thread_local!(static Y: u8 = 1);",
                    "a :: b :: c ! { x }"):
            text = mac + "\n\nimpl A {\n    fn a(&self) {}\n\n    fn b(&self) {}\n}\n\nstruct A;\n"
            self.assertEqual(_members(text), ["a", "b"], mac)
            kinds = [(i["kind"], i["name"]) for i in mr.parse_items(text)[0]]
            self.assertEqual(kinds[0][0], "macro", mac)
            self.assertNotIn("other", [k for k, _ in kinds], mac)

    def test_an_unclassifiable_item_that_swallows_an_impl_is_a_refusal(self):
        text = "weird tokens here\n\nimpl A {\n    fn a(&self) {}\n}\n\nstruct A;\n"
        with self.assertRaises(mr.Refusal) as cm:
            mr.member_records(text)
        self.assertIn("cannot classify", str(cm.exception))
        path = self.put("w.rs", text)
        rc, out, err = run_cli(["verify-methods", "--before", path, "--after", path])
        self.assertEqual(rc, 2, out + err)
        self.assertEqual(self.raw(path), text.encode())

    # ---- F10: the item verifier compared nothing for a path that is not a source tree (and said `0 differing`)
    def test_item_verify_refuses_a_path_that_is_not_a_tree_and_an_empty_tree(self):
        good = os.path.join(self.dir, "good")
        self.put("good/main.rs", "fn a() {}\n")
        empty = os.path.join(self.dir, "empty")
        os.makedirs(empty)
        for before, after in ((os.path.join(self.dir, "typo"), good), (good, os.path.join(self.dir, "typo")), (os.path.join(good, "main.rs"), good),
                              (empty, empty), (good, empty)):
            rc, out, err = run_cli(["verify", "--before", before, "--after", after])
            if before == good and after == empty:
                self.assertEqual(rc, 1, out + err)  # a real difference: everything removed
            else:
                self.assertEqual(rc, 2, "%s %s: %s%s" % (before, after, out, err))
        self.assertEqual(run_cli(["verify", "--before", good, "--after", good])[0], 0)

    def test_methods_hash_n_prints_only_that_block(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"], pre="struct A;\n")
        path = self.put("h.rs", text)
        run_cli(["split-impl", "--src", path, "--impl", "impl A", "--every"])
        rc, out, err = run_cli(["methods", "--src", path, "--impl", "impl A#2"])
        self.assertEqual(rc, 0, err)
        self.assertIn("block 2:", out)
        self.assertNotIn("block 1:", out)
        self.assertEqual(run_cli(["methods", "--src", path, "--impl", "impl A#3"])[0], 2)

    # ---- F8: the item mover writes the destination first, atomically
    def test_mover_writes_the_destination_before_the_source(self):
        src_dir = os.path.join(self.dir, "s")
        text = "struct A;\n\n" + make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"], tail="")
        self.put("s/main.rs", text)
        rc, out, err = run_cli(["--src-dir", src_dir, "split-impl", "--src", "main.rs", "--impl", "impl A", "--at", "b"])
        self.assertEqual(rc, 0, err)
        split = self.raw(os.path.join(src_dir, "main.rs"))
        order = []
        real = mr.atomic_write

        def spy(p, t, expect=None):
            order.append(os.path.basename(p))
            return real(p, t, expect)

        with mock.patch.object(mr, "atomic_write", side_effect=spy), \
                mock.patch.object(sys, "argv", ["move-region.py", "--src-dir", src_dir, "move", "--src", "main.rs", "--to", "child.rs",
                                                "--items", "impl:A#2", "--force-kind", "--compat", "", "--header", "use super::*;", "--no-vis"]):
            mr.main()
        self.assertEqual(order, ["child.rs", "main.rs"])
        self.assertNotEqual(self.raw(os.path.join(src_dir, "main.rs")), split)

    def test_mover_failing_destination_leaves_the_source_whole(self):
        src_dir = os.path.join(self.dir, "s")
        text = "struct A;\n\n" + make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"], tail="")
        self.put("s/main.rs", text)
        run_cli(["--src-dir", src_dir, "split-impl", "--src", "main.rs", "--impl", "impl A", "--at", "b"])
        split = self.raw(os.path.join(src_dir, "main.rs"))
        with mock.patch.object(mr, "atomic_write", side_effect=OSError("no space")), \
                mock.patch.object(sys, "argv", ["move-region.py", "--src-dir", src_dir, "move", "--src", "main.rs", "--to", "child.rs",
                                                "--items", "impl:A#2", "--force-kind", "--compat", "", "--header", "use super::*;", "--no-vis"]), \
                self.assertRaises(SystemExit) as cm:
            mr.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(self.raw(os.path.join(src_dir, "main.rs")), split)
        self.assertEqual(self.listing(), ["s/main.rs"])

    # ---- F9: comparing nothing is not "0 differing"
    def test_an_impl_head_that_matches_nothing_is_a_refusal(self):
        rc, out, err = self.vm(VBASE, VBASE, "--impl", "impl AgentHb")
        self.assertEqual(rc, 2, out + err)
        self.assertIn("BEFORE state has no impl member", err)

    def test_expect_methods(self):
        self.assertEqual(self.vm(VBASE, VBASE, "--expect-methods", "3")[0], 0)
        rc, out, err = self.vm(VBASE, VBASE, "--expect-methods", "4")
        self.assertEqual(rc, 2, out + err)
        rc, out, err = self.vm(VBASE, VBASE.replace("    fn c() {}", ""), "--expect-methods", "3")
        self.assertEqual(rc, 2, out + err)

    # ---- survivors of the QA mutants (TESTING.md section 8)
    def test_where_clause_of_the_impl_head_is_compared(self):
        a = make("impl<T> G<T>\nwhere\n    T: Clone", ["    fn a(&self) {}"], pre="struct G<T>(T);\n")
        b = a.replace("T: Clone", "T: Copy")
        self.assertEqual(self.vm(a, b)[0], 1)

    def test_async_and_generics_are_compared(self):
        a = make("impl A", ["    async fn a<T>(&self, x: T) {}"], pre="struct A;\n")
        self.assertEqual(self.vm(a, a.replace("async ", ""))[0], 1)
        self.assertEqual(self.vm(a, a.replace("<T>", "<U>").replace("x: T", "x: U"))[0], 1)
        self.assertEqual(self.vm(a, a.replace("a<T>", "a"))[0], 1)

    def test_pub_crate_and_pub_super_differ_in_the_strict_mode(self):
        a = make("impl A", ["    pub(crate) fn a(&self) {}"], pre="struct A;\n")
        rc, out, err = self.vm(a, a.replace("pub(crate)", "pub(super)"))
        self.assertEqual(rc, 1, out + err)
        self.assertIn("VISIBILITY", out)

    def test_long_members_are_compared_to_the_end(self):
        body = "".join("        let _v%d = %d;\n" % (i, i) for i in range(30))
        a = make("impl A", ["    fn a(&self) {\n" + body + "    }", "    fn b(&self) {}"], pre="struct A;\n")
        b = a.replace("_v29 = 29", "_v29 = 28")
        self.assertEqual(self.vm(a, b)[0], 1)

    def test_the_last_method_of_a_block_is_compared(self):
        a = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    fn c(&self) {}", "    fn d(&self) { 1; }"], pre="struct A;\n")
        self.assertEqual(self.vm(a, a.replace("1;", "2;"))[0], 1)

    def test_every_block_of_an_impl_is_read(self):
        a = make("impl A", ["    fn a(&self) {}"], pre="struct A;\n", tail="impl A {\n    fn z(&self) { 1; }\n}\n")
        self.assertEqual(self.vm(a, a.replace("1;", "2;"))[0], 1)

    def test_visibility_and_body_change_is_changed_even_with_the_flag(self):
        a = make("impl A", ["    pub(crate) fn a(&self) { 1; }"], pre="struct A;\n")
        rc, out, err = self.vm(a, a.replace("pub(crate)", "pub").replace("1;", "2;"), "--allow-visibility")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("CHANGED", out)
        self.assertNotIn("VISIBILITY", out)

    def test_set_vis_edits_every_block_of_the_head(self):
        text = make("impl A", ["    fn a(&self) {}"], pre="struct A;\n", tail="impl A {\n    fn z(&self) {}\n}\n")
        path = self.put("v.rs", text)
        rc, out, err = run_cli(["set-vis", "--src", path, "--impl", "impl A", "--names", "a,z"])
        self.assertEqual(rc, 0, err)
        got = self.raw(path).decode()
        self.assertIn("pub(super) fn a", got)
        self.assertIn("pub(super) fn z", got)

    def test_set_vis_skip_missing_is_needed_for_a_name_that_is_not_there(self):
        path = self.put("v.rs", make("impl A", ["    fn a(&self) {}"], pre="struct A;\n"))
        self.assertEqual(run_cli(["set-vis", "--src", path, "--impl", "impl A", "--names", "a,nope"])[0], 2)
        self.assertEqual(run_cli(["set-vis", "--src", path, "--impl", "impl A", "--names", "a,nope", "--skip-missing"])[0], 0)

    def test_merge_count_stops_at_n_blocks(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    fn c(&self) {}"], pre="struct A;\n")
        path = self.put("m.rs", text)
        self.assertEqual(run_cli(["split-impl", "--src", path, "--impl", "impl A", "--every"])[0], 0)
        rc, out, err = run_cli(["merge-impl", "--src", path, "--impl", "impl A", "--count", "2"])
        self.assertEqual(rc, 0, err)
        self.assertIn("2 blocks joined", out)
        self.assertEqual(len(mr.member_records(self.raw(path).decode())), 3)
        _, _, _, cands = mr.select_impl_blocks(self.raw(path).decode(), "impl A")
        self.assertEqual(len(cands), 2)

    def test_merge_does_not_join_blocks_with_anything_between(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"], pre="struct A;\n")
        path = self.put("m.rs", text)
        run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "b"])
        got = self.raw(path).decode()
        for gap in ("\n\n\n", "\n\nconst X: u8 = 1;\n\n"):
            spread = got.replace("}\n\nimpl A {", "}" + gap + "impl A {", 1)
            self.assertNotEqual(spread, got)
            p2 = self.put("m2.rs", spread)
            rc, out, err = run_cli(["merge-impl", "--src", p2, "--impl", "impl A"])
            self.assertEqual(rc, 2, out + err)
            self.assertEqual(self.raw(p2), spread.encode())

    def test_hash_n_selector_picks_the_nth_block(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    fn c(&self) {}"], pre="struct A;\n")
        path = self.put("n.rs", text)
        run_cli(["split-impl", "--src", path, "--impl", "impl A", "--every"])
        rc, out, err = run_cli(["methods", "--src", path, "--impl", "impl A#2"])
        self.assertEqual(rc, 0, err)
        self.assertIn("fn b", out)
        self.assertNotIn("fn a", out)
        self.assertNotIn("fn c", out)

    def test_at_the_first_member_and_at_twice_are_refused(self):
        path = self.put("f.rs", make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}"], pre="struct A;\n"))
        self.assertEqual(run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "a"])[0], 2)
        self.assertEqual(run_cli(["split-impl", "--src", path, "--impl", "impl A", "--at", "b", "--at", "b"])[0], 2)

    def test_regroup_places_the_groups_in_order_of_first_appearance(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    fn c(&self) {}"], pre="struct A;\n")
        path = self.put("g.rs", text)
        order = os.path.join(self.dir, "order.txt")
        rc, out, err = run_cli(["split-impl", "--src", path, "--impl", "impl A", "--group", "zed=a,c", "--group", "alpha=b", "--regroup", "--order-out", order])
        self.assertEqual(rc, 0, err)
        names = [r["name"] for r in mr.member_records(self.raw(path).decode())]
        self.assertEqual(names, ["a", "c", "b"])  # zed (first in the file) before alpha

    def test_a_range_includes_both_ends(self):
        text = make("impl A", ["    fn a(&self) {}", "    fn b(&self) {}", "    fn c(&self) {}", "    fn d(&self) {}"], pre="struct A;\n")
        _, m, info, cands = mr.select_impl_blocks(text, "impl A")
        blk = mr.analyse_impl(text, m, info, cands[0])
        labels = mr.resolve_labels(blk["members"], [("x", ["a..c"])], "rest", None, False)
        self.assertEqual(labels, ["x", "x", "x", "rest"])

    def test_spec_hash_comments_are_stripped(self):
        impl, rest, groups = mr.parse_spec("impl: impl A   # the head\nx: a b  # why\n    c\nrest-group: r # tail\n")
        self.assertEqual((impl, rest, groups), ("impl A", "r", [("x", ["a", "b", "c"])]))

    def test_the_main_function_exit_codes_are_distinct(self):
        # 0 ok / 1 verify-methods found a difference / 2 refusal / 3 internal error (see the module docstring)
        self.assertEqual(self.vm(VBASE, VBASE)[0], 0)
        self.assertEqual(self.vm(VBASE, VBASE.replace("1\n", "2\n"))[0], 1)
        self.assertEqual(run_cli(["methods", "--src", os.path.join(self.dir, "none.rs"), "--impl", "impl A"])[0], 2)


def main():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    res = unittest.TextTestRunner(verbosity=0, stream=sys.stderr).run(suite)
    skipped = len(res.skipped)
    print("SELFTEST cases=%d failures=%d errors=%d skipped=%d tool=%s" % (
        res.testsRun, len(res.failures), len(res.errors), skipped, os.path.basename(TOOL)))
    sys.exit(0 if res.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
