"""Focused CommonMark container, inline, ref-def, and linear-scaling tests for check_public_hygiene."""

from __future__ import annotations

import io
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import check_public_hygiene as hygiene
from tools import ci_gate


def _hermetic_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def _run_main(argv: list[str]) -> tuple[int, dict[str, object]]:
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, _hermetic_git_env(), clear=True):
        import contextlib
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = hygiene.main(argv)
    return rc, json.loads(out.getvalue())


def _git_hermetic(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "core.attributesFile=", *args],
        cwd=cwd, env=_hermetic_git_env(), capture_output=True, check=True, timeout=60,
    )


class PublicHygieneMarkdownTests(unittest.TestCase):
    def test_partial_list_match_preserves_indent_and_reports_live_links(self) -> None:
        # Both working-tree and --rev modes report exact lines when partial container match fails.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _git_hermetic(root, "init", "-q")
            _git_hermetic(root, "config", "user.name", "Tester")
            _git_hermetic(root, "config", "user.email", "tester@example.invalid")
            _git_hermetic(root, "config", "commit.gpgsign", "false")
            _git_hermetic(root, "config", "core.autocrlf", "false")
            (root / "docs").mkdir()
            (root / "docs" / "case1.md").write_bytes(b"123. ~~~\n    ~~~\n[After](missing.md)\n")
            (root / "docs" / "case2.md").write_bytes(b"- one\n - ~~~\n  [After](missing.md)\n")
            (root / "docs" / "delim.md").write_bytes(
                b"1. foo\n2. bar\n3) ~~~\n   [Ex](missing.md)\n   ~~~\n[After](after.md)\n"
            )
            (root / "docs" / "setext.md").write_bytes(b"- ===\n      [After](missing.md)\n")
            (root / "docs" / "ref_live.md").write_bytes(b"- [r]: target.md\n      [Live](missing.md)\n")
            (root / "docs" / "target.md").write_bytes(b"# Target\n")
            _git_hermetic(root, "add", "-A")
            _git_hermetic(root, "commit", "-q", "--no-verify", "-m", "seed")

            expected = (
                ("docs/case1.md", [(3, "broken_link", "missing.md")]),
                ("docs/case2.md", [(3, "broken_link", "missing.md")]),
                ("docs/delim.md", [(6, "broken_link", "after.md")]),
                ("docs/setext.md", [(2, "broken_link", "missing.md")]),
                ("docs/ref_live.md", [(2, "broken_link", "missing.md")]),
            )
            for rev_args in ([], ["--rev", "HEAD"]):
                for rel, want in expected:
                    with self.subTest(rev=bool(rev_args), path=rel):
                        rc, rep = _run_main(["--root", str(root), *rev_args, "--paths", rel, "--json"])
                        self.assertEqual(rc, 1, rep)
                        vios = rep["violations"]
                        self.assertEqual([(v["line"], v["code"]) for v in vios], [(w[0], w[1]) for w in want])
                        for vio, (_ln, _code, needle) in zip(vios, want):
                            self.assertIn(needle, vio["detail"])

    def test_quoted_title_parens_backticks_and_code_label_non_vacuity_in_both_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _git_hermetic(root, "init", "-q")
            _git_hermetic(root, "config", "user.name", "Tester")
            _git_hermetic(root, "config", "user.email", "tester@example.invalid")
            _git_hermetic(root, "config", "commit.gpgsign", "false")
            _git_hermetic(root, "config", "core.autocrlf", "false")
            (root / "docs").mkdir()
            (root / "docs" / "target.md").write_bytes(b"# Target\n")
            (root / "docs" / "a`b`.md").write_bytes(b"# Ticks\n")
            (root / "docs" / "titles_and_ticks.md").write_bytes(
                b'[T1](missing_dq.md "title `a` )")\n'
                b"[T2](missing_sq.md 'see foo)')\n"
                b'[T3](missing_open.md "unmatched (")\n'
                b"[OkTick](a`b`.md) [BadTick](missing`tick`.md) [BadAng](<missing`ang`.md>)\n"
                b"[`code_ok`](target.md) [`code_bad`](missing_lbl.md)\n"
                b"(`<` [Real](missing_angle_code.md) `>`)\n"
            )
            _git_hermetic(root, "add", "-A")
            _git_hermetic(root, "commit", "-q", "--no-verify", "-m", "seed")

            want = [
                (1, "missing_dq.md"),
                (2, "missing_sq.md"),
                (3, "missing_open.md"),
                (4, "missing`ang`.md"),
                (4, "missing`tick`.md"),
                (5, "missing_lbl.md"),
                (6, "missing_angle_code.md"),
            ]
            for rev_args in ([], ["--rev", "HEAD"]):
                with self.subTest(rev=bool(rev_args)):
                    rc, rep = _run_main(
                        ["--root", str(root), *rev_args, "--paths", "docs/titles_and_ticks.md", "--json"]
                    )
                    self.assertEqual(rc, 1, rep)
                    vios = rep["violations"]
                    self.assertEqual(len(vios), len(want), vios)
                    for vio, (ln, needle) in zip(vios, want):
                        self.assertEqual((vio["line"], vio["code"]), (ln, "broken_link"))
                        self.assertIn(needle, vio["detail"])

    def test_unicode_digits_ref_defs_autolinks_html_nested_links_and_escapes(self) -> None:
        # Unicode superscript digit must produce structured non_ascii instead of crashing ValueError.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            u_doc = root / "unicode_digit.md"
            u_doc.write_bytes("\u00b2. hello\n".encode("utf-8"))
            rc_u, rep_u = _run_main(["--root", str(root), "--paths", "unicode_digit.md", "--json"])
            self.assertEqual(rc_u, 1, rep_u)
            self.assertEqual([v["code"] for v in rep_u["violations"]], ["non_ascii"])

        # Reference-definition multiline labels, next-line titles, balance, spacing, and shadowing.
        self.assertEqual(hygiene._iter_markdown_links('[r]: target.md\n  "title [Ex](m.md)"\n'), [(1, "target.md")])
        self.assertEqual(hygiene._iter_markdown_links("[x][foo bar]\n\n[foo\n bar]: missing.md\n"), [(4, "missing.md")])
        self.assertEqual(hygiene._iter_markdown_links("[r]: bad(.md\n"), [])
        self.assertEqual(hygiene._iter_markdown_links('[r]: <a.md>"title"\n'), [])
        self.assertEqual(hygiene._iter_markdown_links("[r]: first.md\n[r]: shadow.md\n"), [(1, "first.md")])
        self.assertEqual(
            hygiene._iter_markdown_links("[r]: target.md\n===\n    [After](live.md)\n"),
            [(1, "target.md"), (3, "live.md")],
        )

        # URI autolinks emit their destination while protecting inner backticks; raw HTML/comments stay masked.
        self.assertEqual(
            hygiene._iter_markdown_links("<https://example.org/a`b> [Real](missing.md) `code`\n"),
            [(1, "https://example.org/a`b"), (1, "missing.md")],
        )
        self.assertEqual(hygiene._iter_markdown_links("<!-- [Example](missing.md) -->\n"), [])
        self.assertEqual(
            hygiene._iter_markdown_links("<!--\n[Multi](missing.md)\n-->\n[Real](live.md)\n"),
            [(4, "live.md")],
        )
        self.assertEqual(hygiene._iter_markdown_links('<a title="[Example](missing.md)">text</a>\n'), [])

        # Nested link openers deactivate enclosing links, while images inside links keep outer link active.
        self.assertEqual(hygiene._iter_markdown_links("[a [b](c) d](missing.md)\n"), [(1, "c")])
        self.assertEqual(hygiene._iter_markdown_links("[[img](a.png)](missing.md)\n"), [(1, "a.png")])
        self.assertEqual(
            hygiene._iter_markdown_links("[![img](a.png)](missing.md)\n"),
            [(1, "a.png"), (1, "missing.md")],
        )

        # Escaped first backtick of a run leaves remaining opener; backslash inside code span is literal.
        self.assertEqual(hygiene._iter_markdown_links("\\``[Code](missing.md)`\n"), [])
        self.assertEqual(hygiene._iter_markdown_links("`foo\\` [Real](missing.md)\n"), [(1, "missing.md")])

        # Escaped newline inside angle destination is rejected; closing fence allows only spaces/tabs.
        self.assertEqual(hygiene._iter_markdown_links("[x](<a\\\nb.md>)\n"), [])
        self.assertEqual(
            hygiene._iter_markdown_links("~~~\n[In](in.md)\n~~~\u00a0\n[Still](still.md)\n~~~\n[Out](out.md)\n"),
            [(6, "out.md")],
        )

    def _assert_linear_scaling(self, label: str, small_payload: str, large_payload: str) -> None:
        # Interleaved timing with one retry tolerates transient host CPU spikes while catching O(N^2).
        last_msg = ""
        for _attempt in range(2):
            small_samples: list[float] = []
            large_samples: list[float] = []
            for _ in range(5):
                t0 = time.perf_counter()
                hygiene._iter_markdown_links(small_payload)
                small_samples.append((time.perf_counter() - t0) * 1000.0)
                t1 = time.perf_counter()
                hygiene._iter_markdown_links(large_payload)
                large_samples.append((time.perf_counter() - t1) * 1000.0)
            t_small = statistics.median(small_samples)
            t_large = statistics.median(large_samples)
            ratio = t_large / max(t_small, 0.25)
            last_msg = f"{label}: small={t_small:.2f}ms large={t_large:.2f}ms ratio={ratio:.2f}x"
            if t_large < 750.0 and ratio < 25.0:
                return
        self.fail(f"superlinear or slow scaling ({last_msg})")

    def test_nested_list_continuation_and_blank_lines_scale_linearly(self) -> None:
        self._assert_linear_scaling(
            "list_continuation",
            "- " * 250 + "a\n" + "  " * 250 + "b\n",
            "- " * 2000 + "a\n" + "  " * 2000 + "b\n",
        )
        self._assert_linear_scaling(
            "blank_separated_continuation",
            "- " * 250 + "a\n" + "\n" * 250 + "  " * 250 + "[x](m.md)\n",
            "- " * 2000 + "a\n" + "\n" * 2000 + "  " * 2000 + "[x](m.md)\n",
        )
        self.assertEqual(
            hygiene._iter_markdown_links("- " * 2000 + "a\n" + "\n" * 2000 + "  " * 2000 + "[x](m.md)\n"),
            [(2002, "m.md")],
        )

        # Verify ci_gate accounts for this test file and supported re-exports remain available.
        for attr in ("_decode_md_dest", "_iter_markdown_links", "_match_parens", "_strip_blockquotes"):
            self.assertTrue(callable(getattr(hygiene, attr)), attr)
        accounted = ci_gate.assert_tests_accounted()
        self.assertIn("tools/test_public_hygiene_md.py", accounted)

    def test_setext_html_blocks_ref_label_limit_and_reference_images(self) -> None:
        # Setext headings preserve live links across =/- underlines and keep following indented code suppressed.
        for underline in ("===", "-", "--", "---"):
            with self.subTest(underline=underline):
                self.assertEqual(hygiene._iter_markdown_links(f"[x](missing.md)\n{underline}"), [(1, "missing.md")])
                self.assertEqual(
                    hygiene._iter_markdown_links(f"[x](missing.md)\n{underline}\n    [ex](code.md)"),
                    [(1, "missing.md")],
                )

        # Unicode case-folding HTML tag names produce structured non_ascii instead of KeyError.
        for payload in ("<\u017fcript>\n", "<scr\u0130pt>\n", "<!\u017f>\n", "<\u017fpan>\n"):
            with self.subTest(tag=payload):
                vios = hygiene.check_document_bytes("sample.md", payload.encode("utf-8"), ROOT)
                self.assertEqual([v.code for v in vios], ["non_ascii"])

        # CommonMark 4.6 Type-1 HTML blocks terminate on any Type-1 closing tag.
        self.assertEqual(hygiene._iter_markdown_links("<pre>\n</style>\n[x](missing.md)"), [(3, "missing.md")])
        self.assertEqual(hygiene._iter_markdown_links("<script>\n</textarea>\n[x](missing.md)"), [(3, "missing.md")])
        self.assertEqual(hygiene._iter_markdown_links("<pre></style>\n[x](missing.md)"), [(2, "missing.md")])

        # CommonMark 4.6 HTML block types 6 and 7 terminate on blank lines and follow paragraph-interruption rules.
        self.assertEqual(
            hygiene._iter_markdown_links("<div>\n<pre>\n\n[x](missing.md)\n\n</pre>\n</div>"),
            [(4, "missing.md")],
        )
        self.assertEqual(
            hygiene._iter_markdown_links("<span>\n<pre>\n\n[x](missing.md)\n\n</pre>\n</span>"),
            [(4, "missing.md")],
        )
        self.assertEqual(hygiene._iter_markdown_links("<div>\n[ex](ignored.md)\n</div>\n\n[ok](live.md)"), [(5, "live.md")])
        self.assertEqual(hygiene._iter_markdown_links("para\n<div>\n[ex](ignored.md)\n"), [])
        self.assertEqual(hygiene._iter_markdown_links("para\n<span>\n[live](missing.md)\n"), [(3, "missing.md")])
        self.assertEqual(hygiene._iter_markdown_links("<span> [live](missing.md)\n"), [(1, "missing.md")])

        # CommonMark 6.3 reference label length boundary (999 accepted, 1000 rejected, including multiline/escapes).
        self.assertEqual(hygiene._iter_markdown_links("[" + "a" * 999 + "]: missing.md\n"), [(1, "missing.md")])
        self.assertEqual(hygiene._iter_markdown_links("[" + "a" * 997 + "\nb]: missing.md\n"), [(2, "missing.md")])
        self.assertEqual(hygiene._iter_markdown_links("[" + "a" * 998 + "\nb]: missing.md\n"), [])
        self.assertEqual(hygiene._iter_markdown_links("[" + "a" * 997 + "\\]]: missing.md\n"), [(1, "missing.md")])
        self.assertEqual(hygiene._iter_markdown_links("[" + "a" * 998 + "\\]]: missing.md\n"), [])

        # Reference images consume their label without deactivating enclosing links; reference links still deactivate.
        self.assertEqual(
            hygiene._iter_markdown_links("[![img][r]()](missing.md)\n\n[r]: README.md"),
            [(1, "missing.md"), (3, "README.md")],
        )
        self.assertEqual(
            hygiene._iter_markdown_links("[![r][]()](missing.md)\n\n[r]: README.md"),
            [(1, "missing.md"), (3, "README.md")],
        )
        self.assertEqual(
            hygiene._iter_markdown_links("[![r]](missing.md)\n\n[r]: README.md"),
            [(1, "missing.md"), (3, "README.md")],
        )
        self.assertEqual(
            hygiene._iter_markdown_links("[[inner][r]](missing.md)\n\n[r]: README.md"),
            [(3, "README.md")],
        )
        vios_ref = hygiene.check_document_bytes("sample.md", b"[![img][r]()](missing.md)\n\n[r]: README.md\n", ROOT)
        self.assertEqual([(v.line, v.code) for v in vios_ref], [(1, "broken_link")])
        self.assertIn("missing.md", vios_ref[0].detail)

    def test_nested_images_with_inline_links_scale_linearly(self) -> None:
        small = "![" * 250 + "[x](a)" * 250 + "](b)" * 250
        large = "![" * 2000 + "[x](a)" * 2000 + "](b)" * 2000
        self.assertEqual((len(hygiene._iter_markdown_links(small)), len(hygiene._iter_markdown_links(large))), (500, 4000))
        self._assert_linear_scaling("nested_images", small, large)

    def test_lazy_list_continuations_and_repeated_ref_defs_avoid_nlogn_bisect(self) -> None:
        md_mod = hygiene._MD
        real_bisect = md_mod.bisect_right
        spans: list[int] = []

        def _counting_bisect(a, x, lo=0, hi=None):
            eff_hi = len(a) if hi is None else hi
            spans.append(eff_hi - lo)
            return real_bisect(a, x, lo, eff_hi)

        with mock.patch.object(md_mod, "bisect_right", side_effect=_counting_bisect):
            # Lazy continuations with insufficient indent take O(1) fast path without bisecting.
            spans.clear()
            self.assertEqual(hygiene._iter_markdown_links("- " * 2000 + "a\n" + "b\n" * 2000), [])
            self.assertEqual(spans, [])

            # Lazy continuations with 2-col indent bound bisect range by available columns (never D).
            spans.clear()
            self.assertEqual(hygiene._iter_markdown_links("- " * 2000 + "a\n" + "  b\n" * 2000), [])
            self.assertEqual(len(spans), 2000)
            self.assertLessEqual(max(spans), 2)

            # Repeated and unique reference definitions track line offsets monotonically with zero bisects.
            spans.clear()
            self.assertEqual(hygiene._iter_markdown_links("[r]: a\n" * 2000), [(1, "a")])
            self.assertEqual(spans, [])

            spans.clear()
            uniq_refs = "".join(f"[r{k}]: a{k}.md\n" for k in range(2000))
            got_uniq = hygiene._iter_markdown_links(uniq_refs)
            self.assertEqual(len(got_uniq), 2000)
            self.assertEqual((got_uniq[0], got_uniq[-1]), ((1, "a0.md"), (2000, "a1999.md")))
            self.assertEqual(spans, [])

        # Monotonic ref-def cursor must never overshoot when a candidate ref-def fails mid-parse.
        self.assertEqual(
            hygiene._iter_markdown_links('[r1]: a.md\n[r2]:\n  b.md "unclosed\n[live](missing.md)\n'),
            [(1, "a.md"), (4, "missing.md")],
        )
        self.assertEqual(
            hygiene._iter_markdown_links("[r]: a.md\n[r]: b.md\n[live](missing.md)\n"),
            [(1, "a.md"), (3, "missing.md")],
        )

        # Scaling verification for both newly hardened linear families.
        self._assert_linear_scaling(
            "lazy_list_continuations",
            "- " * 250 + "a\n" + "b\n" * 250,
            "- " * 2000 + "a\n" + "b\n" * 2000,
        )
        self._assert_linear_scaling(
            "repeated_ref_defs",
            "[r]: a\n" * 250,
            "[r]: a\n" * 2000,
        )

    def test_commonmark_line_splitting_ignores_non_commonmark_separators(self) -> None:
        # Form feed, vertical tab, file/group/record separators, NEL, LS, and PS are not CommonMark line breaks.
        for sep, tag in (
            ("\f", "<div>"),
            ("\v", "<pre>"),
            ("\x1c", "<div>"),
            ("\x1d", "<pre>"),
            ("\x1e", "<div>"),
            ("\x85", "<pre>"),
            ("\u2028", "<div>"),
            ("\u2029", "<pre>"),
        ):
            with self.subTest(sep=repr(sep), tag=tag):
                self.assertEqual(
                    hygiene._iter_markdown_links(f"a{sep}{tag}\n[x](missing.md)"),
                    [(2, "missing.md")],
                )

        # CommonMark CRLF, LF, bare CR, and mixed line endings preserve exact 1-based line numbers.
        self.assertEqual(
            hygiene._iter_markdown_links("a\r\n[x](one.md)\r[y](two.md)\n[z](three.md)\r\r\n[w](four.md)"),
            [(2, "one.md"), (3, "two.md"), (4, "three.md"), (6, "four.md")],
        )

        # End-to-end check_document_bytes reports consistent line numbers for control_char and broken_link.
        for payload in (b"a\f<div>\n[x](missing.md)\n", b"a\v<pre>\n[x](missing.md)\n"):
            with self.subTest(payload=payload):
                vios = hygiene.check_document_bytes("sample.md", payload, ROOT)
                self.assertEqual([(v.line, v.code) for v in vios], [(1, "control_char"), (2, "broken_link")])
                self.assertIn("missing.md", vios[1].detail)
        vios_multi = hygiene.check_document_bytes("sample.md", b"a\f<div>\n/home/bob\n[x](missing.md)\n", ROOT)
        self.assertEqual(
            [(v.line, v.code) for v in vios_multi],
            [(1, "control_char"), (2, "local_host_path"), (3, "broken_link")],
        )

    def test_uri_autolinks_validate_file_uris_mask_html_and_scale_linearly(self) -> None:
        # Autolink-only paragraphs (no '[' or '(') emit URI autolinks and skip email/raw HTML/escaped/code forms.
        self.assertEqual(hygiene._iter_markdown_links("<file:///etc/passwd>\n"), [(1, "file:///etc/passwd")])
        self.assertEqual(hygiene._iter_markdown_links("<file:///C:/Users/x>\n"), [(1, "file:///C:/Users/x")])
        self.assertEqual(hygiene._iter_markdown_links("<https://example.com>\n"), [(1, "https://example.com")])
        self.assertEqual(hygiene._iter_markdown_links("See\n\n<file:///etc/passwd>\n"), [(3, "file:///etc/passwd")])
        self.assertEqual(hygiene._iter_markdown_links("<user@example.com>\n"), [])
        self.assertEqual(hygiene._iter_markdown_links("<span>text</span>\n"), [])
        self.assertEqual(hygiene._iter_markdown_links('<a title="<file:///etc/passwd>">x</a>\n'), [])
        self.assertEqual(hygiene._iter_markdown_links("<!-- <file:///etc/passwd> -->\n"), [])
        self.assertEqual(hygiene._iter_markdown_links("\\<file:///etc/passwd>\n"), [])
        self.assertEqual(hygiene._iter_markdown_links("`<file:///etc/passwd>`\n"), [])
        self.assertEqual(hygiene._iter_markdown_links("    <file:///etc/passwd>\n"), [])
        self.assertEqual(hygiene._iter_markdown_links("```\n<file:///etc/passwd>\n```\n"), [])
        self.assertEqual(hygiene._iter_markdown_links("[<b>ok</b>](target.md)\n"), [(1, "target.md")])
        self.assertEqual(hygiene._iter_markdown_links("[<https://example.com>](missing.md)\n"), [(1, "https://example.com")])
        self.assertEqual(
            hygiene._iter_markdown_links("![<file:///etc/passwd>](missing.md)\n"),
            [(1, "file:///etc/passwd"), (1, "missing.md")],
        )
        self.assertEqual(hygiene._iter_markdown_links("<file:///a\x7fb>\n"), [])

        # End-to-end validation rejects file URI autolinks in both working-tree and --rev modes.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _git_hermetic(root, "init", "-q")
            _git_hermetic(root, "config", "user.name", "Tester")
            _git_hermetic(root, "config", "user.email", "tester@example.invalid")
            _git_hermetic(root, "config", "commit.gpgsign", "false")
            _git_hermetic(root, "config", "core.autocrlf", "false")
            (root / "docs").mkdir()
            (root / "docs" / "autolinks.md").write_bytes(
                b"# Heading <https://example.com>\n\n"
                b"<file:///etc/passwd>\n\n"
                b"<file:///C:/Users/x>\n\n"
                b"\\<file:///etc/ignored>\n\n"
                b"`<file:///etc/in-code>`\n\n"
                b"<user@example.com>\n\n"
                b"<span><a title=\"<file:///etc/in-attr>\">ok</a></span>\n"
            )
            _git_hermetic(root, "add", "-A")
            _git_hermetic(root, "commit", "-q", "--no-verify", "-m", "seed")

            for rev_args in ([], ["--rev", "HEAD"]):
                with self.subTest(rev=bool(rev_args)):
                    rc, rep = _run_main(
                        ["--root", str(root), *rev_args, "--paths", "docs/autolinks.md", "--json"]
                    )
                    self.assertEqual(rc, 1, rep)
                    broken = [(v["line"], v["detail"]) for v in rep["violations"] if v["code"] == "broken_link"]
                    self.assertEqual(len(broken), 2, rep["violations"])
                    self.assertEqual(broken[0][0], 3)
                    self.assertIn("file:///etc/passwd", broken[0][1])
                    self.assertEqual(broken[1][0], 5)
                    self.assertIn("file:///C:/Users/x", broken[1][1])

        # Verify strict linear O(N) scaling on pathological angle-bracket and dense autolink inputs.
        self._assert_linear_scaling("open_angle_brackets", "<" * 2000 + ":>", "<" * 16000 + ":>")
        self._assert_linear_scaling("dense_uri_autolinks", "<http://a>" * 500, "<http://a>" * 4000)
        self.assertEqual(len(hygiene._iter_markdown_links("<http://a>" * 4000)), 4000)


if __name__ == "__main__":
    unittest.main()
