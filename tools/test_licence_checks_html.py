#!/usr/bin/env python3
"""Raw HTML, script/style, tag/attribute, link-scan, and linear-time tests for licence_checks."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parent
RELEASE_DIR = TOOLS_DIR / "release"


def _load_licence_checks():
    spec = importlib.util.spec_from_file_location("licence_checks_html_sut", RELEASE_DIR / "licence_checks.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["licence_checks_html_sut"] = mod
    spec.loader.exec_module(mod)
    return mod


lc = _load_licence_checks()


class SecurityHtmlAndLinearTests(unittest.TestCase):
    """Raw HTML, attribute, script/style, link, and linear-scaling rules for SECURITY.md."""

    EMAIL_PROBLEM = "SECURITY.md holds an e-mail address that is not its contact (CONTACT)"

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="licence-html-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "tree"
        self.root.mkdir()
        for rel in lc.FILES:
            (self.root / rel).write_bytes((lc.ROOT / rel).read_bytes().replace(b"\r\n", b"\n"))

    def found(self) -> list[str]:
        return lc.problems(self.root)

    def assertNamed(self, pattern: str) -> None:
        found = self.found()
        self.assertTrue(any(re.search(pattern, p) for p in found), f"no problem matches {pattern!r}: {found}")

    def test_raw_html_passes_its_comments_to_the_browser(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        sentence = f"Report it privately to {lc.CONTACT}."
        for changed, hidden in (
            ("<div><!--\n</div>\n\n" + text, "all"),
            ("<div>\n</div>\n\n```\n" + text + "```\n", "all"),
            ("<div>\nnote <!-- a -->\n</div>\n\n" + text, ""),
            ("<details>\n\n" + text, ""),
            (text.replace(sentence, f"Write to us <!--\n<p>{sentence}</p>\n-->"), ""),
            (text.replace(sentence, f"Write to us <!--\n<b>x</b> {sentence} -->"), "sentence"),
        ):
            with self.subTest(changed=changed[:30]):
                (self.root / "SECURITY.md").write_text(changed, encoding="utf-8", newline="\n")
                if hidden == "all":
                    self.assertIn("SECURITY.md has no '## Scope'", self.found())
                elif hidden:
                    self.assertNamed(r"^SECURITY\.md does not say " + re.escape(repr(sentence)))
                else:
                    self.assertEqual(self.found(), [])

    def test_a_bracketed_domain_contact_may_be_formatted(self) -> None:
        named = "security@[192.0.2.1]"
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            for line, other in (
                (f"Write to **{named}** or `{named}`.", False),
                (f"Or write to *{named}**.", True),
            ):
                with self.subTest(line=line):
                    (self.root / "SECURITY.md").write_text(text + "\n" + line + "\n", encoding="utf-8", newline="\n")
                    if other:
                        self.assertIn(self.EMAIL_PROBLEM, self.found())
                    else:
                        self.assertEqual(self.found(), [])

    def test_what_an_escape_leaves_of_a_backtick_run_is_a_run(self) -> None:
        sentence = f"Report it privately to {lc.CONTACT}."
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for case, (changed, hidden) in enumerate((
            (text + "\nA literal backtick is written \\``.\n", False),
            (text + "\nTwo are written \\```.\n", False),
            (text.replace(sentence, "A marker is \\``<!--`. " + sentence + " Its end is -->."), False),
            (text.replace(sentence, "A marker is \\``<!--. " + sentence + " Its end is -->."), True),
        )):
            with self.subTest(case=case):
                (self.root / "SECURITY.md").write_text(changed, encoding="utf-8", newline="\n")
                if hidden:
                    self.assertNamed(r"^SECURITY\.md does not say " + re.escape(repr(sentence)))
                else:
                    self.assertEqual(self.found(), [])

    def test_a_character_read_beside_the_contact_joins_it(self) -> None:
        original = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        named = "security@example.invalid"
        text = original.replace(lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            for line, other in (
                (f"Or write to {named}\\.evil.example.", True),
                (f"evil&#46;{named}", True),
                (f"xx&#97;{named}", True),
                (f"Or write to {named}\\~extra.example.", True),
                (f"Or write to &#42;{named}\\*.", True),
                (f"Or write to \\_{named}_.", True),
                (f"Or write to \\`{named}`.", True),
                (f"Or write to \\({named}\\) or *{named}*\\.", False),
            ):
                with self.subTest(line=line):
                    (self.root / "SECURITY.md").write_text(text + "\n" + line + "\n", encoding="utf-8", newline="\n")
                    if other:
                        self.assertIn(self.EMAIL_PROBLEM, self.found())
                    else:
                        self.assertEqual(self.found(), [])
        star = "*@example.invalid"
        text = original.replace(lc.CONTACT, star) + f"\nOr write to \\{star} or &#42;{star[1:]}.\n"
        (self.root / "SECURITY.md").write_text(text, encoding="utf-8", newline="\n")
        with mock.patch.object(lc, "CONTACT", star):
            self.assertEqual(self.found(), [])
        literal: list[int] = []
        self.assertEqual(lc._decoded("a\\*b&#42;", 5, literal), "a*b*")
        self.assertEqual(literal, [6, 8])

    def test_a_script_or_a_style_that_opens_in_text_hides_what_follows(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        flat = re.sub(r"\n\n+", "\n", text)
        sentence = f"Report it privately to {lc.CONTACT}."
        for changed, hidden in (
            ("<div>\n<script>\n" + flat + "</script>\n</div>\n", "all"),
            ("<div>\n<Style>\n" + flat + "</STYLE>\n</div>\n", "all"),
            ("> <script>\n" + text + "\n</script>\n", "all"),
            ("- <script>\n" + flat + "</script>\n", "all"),
            ("<div><script>\n</div>\n\n" + text, "all"),
            ("<div>\n\\<script>\n" + flat, "all"),
            ("Text <script/>\n\n" + text, "all"),
            ("Text <script>\n`</script>`\n\n" + text + "</script>\n", "all"),
            ("Text <script>\n\\</script>\n\n" + text + "</script>\n", "all"),
            ("Text <script>\n</script\u00a0>\n\n" + text + "</script>\n", "all"),
            (text.replace(sentence, f"See <script>{sentence}</script>"), "sentence"),
            ("<script>\n</Style>\n\\</script>\n" + text + "</script>\n", "all"),
            ("<script>\n</script >\nx <!--\n" + text, "all"),
            ("Text <script>\n\n    </script>\n\n" + text + "</script>\n", "all"),
            ("- item\n\n    <script>\n\n" + text, "all"),
            ("    </script>\n</script >\n`<!--`\n" + text, "all"),
            ("- item\n\n    a\n\n    <!-- " + sentence + " -->\n\n" + text.replace(sentence, "x"), "sentence"),
            ("    <script>alert(1)</script>\n    <style>\n\n" + text, ""),
            ("- item\nlazy\n\n    <!-- " + sentence + " -->\n\n" + text.replace(sentence, "x"), "sentence"),
            ("- item\n\nText\n\n    <style>\n\n" + text, ""),
            ("- item\n## Heading\n    <style>\n\n" + text, ""),
            ("> <script>\n</script>\nx `<script>` y\n\n" + text, "all"),
            ("x \\<script>\nx <style>\n</script>\n\n" + text, "all"),
            ("<pre>\n\n\\<script>\n</pre>\n\n" + text, "all"),
            ("x \\<script>\n\n" + text, ""),
            ("Text <script>\n    </script>\n\n" + text, ""),
            ("<!-- a --> " + sentence + "\n\n" + text.replace(sentence, "x"), ""),
            ("<div>\n" + sentence + "\n</div>\n\n" + text.replace(sentence, "x"), ""),
            ("<div><script>\n\\</script>\n</div>\n\n" + text, ""),
            ("<script>\n<!--\n</script>\n\n" + text, ""),
            ("<div><SCRIPT>x</script></div>\n\n" + text, ""),
            ("Text <style>\nmore\n\nNote </style> done.\n\n" + text, ""),
            (text.replace(sentence, f"See `<script>`. {sentence}"), ""),
            # Indented code blocks are not prose and do not satisfy the mandatory reporting sentence.
            ("    " + sentence + "\n\n" + text.replace(sentence, "x"), "sentence"),
        ):
            with self.subTest(changed=changed[:40]):
                (self.root / "SECURITY.md").write_text(changed, encoding="utf-8", newline="\n")
                if hidden == "all":
                    self.assertIn("SECURITY.md has no '## Scope'", self.found())
                elif hidden:
                    self.assertNamed(r"^SECURITY\.md does not say " + re.escape(repr(sentence)))
                else:
                    self.assertEqual(self.found(), [])

    def test_a_script_split_by_a_code_span_is_one_address(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        quoted = '"audit `desk`"@example.invalid'
        for line in (
            f"Text <script>{quoted}</script>",
            "Text <script>foreign@`example`.invalid</script>",
            f"Text <style>{quoted}</style>",
            "Text <script>foreign@example.invalid</script>",
            quoted,
        ):
            with self.subTest(line=line):
                (self.root / "SECURITY.md").write_text(text + "\n" + line + "\n", encoding="utf-8", newline="\n")
                self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_indented_code_is_read_as_written(self) -> None:
        named = "security@example.invalid"
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            for line, other in (
                ("    *" + named + "*", True),
                ("    " + named + "\\.evil.example", False),
                ("    " + named, False),
                ("```\n*" + named + "*\n```", True),
                ("```\n" + named + "\\.evil.example\n```", False),
                ("    *other@example.invalid*", True),
                ("    other@example.invalid", True),
                ("*" + named + "*", False),
            ):
                with self.subTest(line=line):
                    (self.root / "SECURITY.md").write_text(text + "\n" + line + "\n", encoding="utf-8", newline="\n")
                    if other:
                        self.assertIn(self.EMAIL_PROBLEM, self.found())
                    else:
                        self.assertEqual(self.found(), [])

    def test_a_tag_in_an_attribute_or_a_link_hides_nothing(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for lead in (
            '<div title="<script>">text</div>\n\n',
            "<div title='<script>'>text</div>\n\n",
            '<div title="<SCRIPT>">text</div>\n\n',
            'See <span title="<script>">\n\n',
            "See [docs](http://example.invalid/<script>).\n\n",
            'See [docs](http://example.invalid/ "<script>").\n\n',
            "See ![x](http://example.invalid/<script>).\n\n",
            "See [docs](http://example.invalid/ (<script>)).\n\n",
        ):
            with self.subTest(lead=lead):
                (self.root / "SECURITY.md").write_text(lead + text, encoding="utf-8", newline="\n")
                self.assertEqual(self.found(), [])
        for whole in (
            "Text <script>\n\n" + text,
            '<div title="<script>">text</div>\n\nText <script>\n\n' + text,
        ):
            with self.subTest(whole=whole[:40]):
                (self.root / "SECURITY.md").write_text(whole, encoding="utf-8", newline="\n")
                self.assertIn("SECURITY.md has no '## Scope'", self.found())

    def test_an_unterminated_tag_keeps_a_script_in_sight(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for lead, hidden in (
            ('Text <a title=" <script>', True),
            ('Text <a title=" <script>" !>', True),
            ('Text <a title=" <script>"x=1>', True),
            ('Text <a title=" <script>">', False),
        ):
            with self.subTest(lead=lead):
                (self.root / "SECURITY.md").write_text(lead + "\n\n" + text, encoding="utf-8", newline="\n")
                if hidden:
                    self.assertIn("SECURITY.md has no '## Scope'", self.found())
                else:
                    self.assertEqual(self.found(), [])

    def test_a_tag_whose_unquoted_value_commonmark_refuses_keeps_a_script_in_sight(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for lead, hidden in (
            ('Text <div  title = \t=\tx="<script>"/>', True),
            ("Text <div\t_d='<script>'  a=b=e.f/>", True),
            ('Text <A1  e.f=""\ta=b=\te.f=" <script>" >', True),
            ('Text <x-y\tx = "<script>" g-h=" <script>"  a=b= />', True),
            ('Text <A1  a=b=1 _d = \'<script>\'  title = "" />', True),
            ('Text <A1 _d = "<script>"  g-h =  = >', True),
            ('Text <x-y g-h = "<script>" _d a=b="" >', True),
            ("Text <div  x = '<script>'\t_d =   -x=>", True),
            ('Text <a t="<script>" b= >', True),
            ('Text <a x=1 title=" <script>">', False),
            ('Text <a x=b/ title=" <script>">', False),
        ):
            with self.subTest(lead=lead):
                (self.root / "SECURITY.md").write_text(lead + "\n\n" + text, encoding="utf-8", newline="\n")
                if hidden:
                    self.assertIn("SECURITY.md has no '## Scope'", self.found())
                else:
                    self.assertEqual(self.found(), [])

    def test_an_unbalanced_destination_keeps_a_script_in_sight(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for lead, hidden in (
            ('See [docs](foo( "<script>")', True),
            ('See [docs](foo() "<script>")', False),
        ):
            with self.subTest(lead=lead):
                (self.root / "SECURITY.md").write_text(lead + "\n\n" + text, encoding="utf-8", newline="\n")
                if hidden:
                    self.assertIn("SECURITY.md has no '## Scope'", self.found())
                else:
                    self.assertEqual(self.found(), [])

    def test_the_link_scan_grows_in_step_with_the_text(self) -> None:
        class Over(Exception):
            pass

        class Counted(str):
            reads = 0
            limit: int | None = None

            def __getitem__(self, key: object) -> str:
                self.reads += 1
                if self.limit is not None and self.reads > self.limit:
                    raise Over
                return super().__getitem__(key)

        def steps(sample: str, limit: int | None = None) -> int:
            counted = Counted(sample)
            counted.limit = limit
            try:
                lc._link_spans(counted)
            except Over:
                pass
            return counted.reads

        for unit in ("[x](", "[x](a ("):
            with self.subTest(unit=unit):
                small = steps(unit * 1000)
                bound = 4 * small + 64
                large = steps(unit * 4000, limit=bound)
                self.assertLessEqual(large, bound, f"{small} steps for 1000, more than {bound} for 4000")

    def test_a_file_near_the_size_limit_is_checked_in_time_linear_in_its_size(self) -> None:
        if os.environ.get("LICENCE_CHECKS_CHILD"):
            self.skipTest("parent runs size-limit stress test")
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        shapes = (
            "a." * 150000, '\\"@x' * 20000, "*" * 40000 + "x@example.invalid" + "*" * 40000,
            "@[" * 20000, "x " + "<!--" * 20000, "a@" * 20000, '"' * 40000 + "@x", "`x``y" * 15000,
            "\\`" * 20000, "- a <!--\n" * 3000, "> <!--\n" * 2000, "&#42;a@b\\* " * 5000,
            "x <style>\\</style> </style> " * 2500, "<!--" * 20000,
            '<div title="<script>">' * 200, "[a](http://e.invalid/<script>)" * 150,
            "[" * 5000 + "](u/<script>)", "Text <script>`a`</script> " * 150,
        )
        body = text + "\n" + "\n\n".join(shapes) + "\n"
        self.assertLess(len(body.encode("utf-8")), lc.SIZE_LIMIT)
        (self.root / "SECURITY.md").write_text(body, encoding="utf-8", newline="\n")
        code = (
            "import importlib.util, json, sys; "
            "spec = importlib.util.spec_from_file_location('checks', sys.argv[1]); "
            "checks = importlib.util.module_from_spec(spec); spec.loader.exec_module(checks); "
            "print(json.dumps(checks.problems(sys.argv[2])))"
        )
        flags = [f"-X{k}" if v is True else f"-X{k}={v}" for k, v in sys._xoptions.items()]
        try:
            run = subprocess.run(
                [sys.executable, *flags, "-B", "-c", code, str(RELEASE_DIR / "licence_checks.py"), str(self.root)],
                capture_output=True, text=True, timeout=60,
            )
        except subprocess.TimeoutExpired:
            self.fail("the checks did not answer within 60 s")
        self.assertEqual(json.loads(run.stdout or "null"), [self.EMAIL_PROBLEM], run.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()
