#!/usr/bin/env python3
"""Hardening, bypass, discovery, linear-time, and modularization tests for licence_checks."""
from __future__ import annotations

import ast
import errno
import importlib.util
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO / "tools"
RELEASE_DIR = TOOLS_DIR / "release"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


lc = _load("licence_checks_hardening_sut", RELEASE_DIR / "licence_checks.py")
ci_gate = _load("licence_hardening_ci_gate", TOOLS_DIR / "ci_gate.py") if (TOOLS_DIR / "ci_gate.py").exists() else None


class LicenceChecksHardeningTests(unittest.TestCase):
    EMAIL_PROBLEM = "SECURITY.md holds an e-mail address that is not its contact (CONTACT)"

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="lc-hard-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "tree"
        self.root.mkdir()
        for rel in lc.FILES:
            (self.root / rel).write_bytes((lc.ROOT / rel).read_bytes().replace(b"\r\n", b"\n"))

    def test_security_mailto_template_entity_and_indented_guards(self) -> None:
        sec_path = self.root / "SECURITY.md"
        base_text = sec_path.read_text(encoding="utf-8")
        sentence = f"Report it privately to {lc.CONTACT}."

        # 1. Percent-encoded, RFC 5322 atext apostrophe, RFC 5322 comment, WHATWG tab/LF/CR,
        #    and HTML5 semicolon-optional numeric character reference mailto: / raw HTML bypasses.
        for bad_payload in (
            "[report](mailto:evil%40attacker.example)",
            "[report](<mailto:evil%40attacker.example>)",
            "[report](mailto:?to=evil%40attacker.example)",
            "[report](mailto:?cc=evil%40attacker.example)",
            "[report](mailto:team,evil%40attacker.example)",
            "[report](mailto:%65vil%40attacker.example)",
            "[r](mailto:o'brien%40attacker.example)",
            """<a href="mailto:o'brien%40attacker.example">report</a>""",
            '<a href="mailto:(x)evil%40attacker.example">report</a>',
            '<a href="mailto:evil(x)%40attacker.example">report</a>',
            '<a href="mailto:evil%40(x)attacker.example">report</a>',
            '<a href="mailto:evil%40\tattacker.example">report</a>',
            '<a href="mailto:evil\n%40attacker.example">report</a>',
            '<a href="mailto:evil\r%40attacker.example">report</a>',
            '<a href="mailto:evil%20%40attacker.example">report</a>',
            '<a href="mailto:evil%40%20attacker.example">report</a>',
            '<a href="mailto:evil%20(x)%20%40%20(y)%20attacker.example">report</a>',
            '<a href="mailto:evil&#10;%40attacker.example">report</a>',
            '<a href="mailto:evil&#64attacker.example">report</a>',
            '<a href="mailto:evil&#x40test.example">report</a>',
            '<a href="mailto:evil&#x40\tattacker.example">report</a>',
            '<a href="mail&#116;o:evil%40attacker.example">report</a>',
            "<p>evil&#64attacker.example</p>",
            "<p>evil&#x40test.example</p>",
            "> <p>evil&#64attacker.example</p>",
            "- <p>evil&#64attacker.example</p>",
            "1. <div>evil&#64attacker.example</div>",
            "> <div>\n> evil&#64attacker.example\n> </div>",
            "10. item\n\n    <p>evil&#64attacker.example</p>",
            "1.  item\n\n    <p>evil&#64attacker.example</p>",
            "-   item\n\n    <p>evil&#64attacker.example</p>",
            "- item\n  - sub\n\n    <div>evil&#64attacker.example</div>",
            "- a\n  - b\n    - c\n\n      <p>evil&#64attacker.example</p>",
            "10. <p>first</p>\n\n    <p>evil&#64attacker.example</p>",
            "- item\n      <div>evil\\@attacker.example</div>",
            "10. item\n        <div>x</div> evil\\@attacker.example",
            "10. item\n\n    <div>x</div>\n  evil\\@attacker.example",
            "- a\n  - b\n\n    <div>x</div>\n  evil\\@attacker.example",
            "- item\n      <div>x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "10. item\n\n    <div>x</div>\n  y <!-- z\n\nPlease write to evil&#64;attacker.example.",
            "- item\n # h\n\n    <div>x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "10. item\n  # h\n\n    <div>x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "10. item\n  # h\n    <div>x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "10. item\n  ***\n\n    <div>x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "* item\n ***\n\n    <p>x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "10. item\n  <div>a</div>\n\n    <div>x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "10. item\n  ~~~\n  ~~~\n\n    <div>x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "- a\n  - b\n  # h\n\n      <div>x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "10. item\n  # h\n\n    <script>\n</script> x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "> - a\n>\n> \t  <p>evil&#64attacker.example</p>",
            "> - a\n>\n>\t    <div>x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "10. item\n\n    <pre>\n\n    evil&#64attacker.example\n    </pre>",
            "10. item\n\n    <pre>evil&#64attacker.example</pre>",
            "1.  item\n\n    <textarea>\n\n    evil&#64attacker.example\n    </textarea>",
            "10. <!-- x -->\n\n    <p>evil&#64attacker.example</p>",
            "10. <script>x</script>\n\n    <p>evil&#64attacker.example</p>",
            "<span>\f\nevil&#64attacker.example",
            "</span>\f\nevil&#64attacker.example",
            "</span\f>\nevil&#64attacker.example",
            "<span /\nx <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "<span/\nx <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "<x-y a='b' /\nx <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "Para\n- <span>\n  evil&#64attacker.example",
            "Para\n1. <span>\n   evil&#64attacker.example",
            "Para\n2. <span>\n   x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "- first\n  7. <span>\n     x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "1. first\n   7. <span>\n      x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "- first\n  2. <span>\n     x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "> - first\n>   7. <span>\n>      x <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "- first\n7. <span>\nx <!-- y\n\nPlease write to evil&#64;attacker.example.",
            "Para\n-\n<span>\nevil&#64attacker.example",
            "Para\n--\n<span>\nevil&#64attacker.example",
            "Para\n- \n<span>\nevil&#64attacker.example",
            "> Para\n> -\n> <span>\n> evil&#64attacker.example",
            "  Para\n  -\n  <span>\n  evil&#64attacker.example",
            "x <!a1 evil\\@attacker.example >",
            "x <?y > evil&#64;attacker.example ?>",
            "x <?y > evil&#64attacker.example ?>",
            "x <?> evil&#64;attacker.example ?>",
            "x <![CDATA[ > evil&#64;attacker.example ]]>",
            "x <![CDATA[ > evil&#64attacker.example ]]>",
            "> <?x\n\nevil&#64;attacker.example",
            "> <!X\n\nevil&#64;attacker.example",
            "> <![CDATA[\n\nevil&#64;attacker.example",
            "10. <?x\n\nevil&#64;attacker.example",
            "- <!X\n\nevil&#64;attacker.example",
            "-\t<?x\n  evil&#64;attacker.example",
            "-\t<!X\n  evil&#64;attacker.example",
            "1.\t<?x\n   evil&#64;attacker.example",
            "> -\t<?x\n>  evil&#64;attacker.example",
            ">\t- <?x\n>   evil&#64;attacker.example",
            "-\t<span>\n\t<?x\n  evil&#64;attacker.example",
            "-\t<span>\n  x <!-- y\n\nevil&#64;attacker.example",
            "- -\n<span>\nevil&#64attacker.example",
            "Para\n- -\n<span>\nevil&#64attacker.example",
            "- 1.\n<span>\nevil&#64attacker.example",
            "1. -\n<span>\nevil&#64attacker.example",
            "> - -\n> <span>\n> evil&#64attacker.example",
            "<div>x <!-- y\n\nmailto:evil%40attacker.example",
            'x <span title="evil&#64attacker.example">y</span>',
            'x <img alt="evil&#64attacker.example">',
            "x <img alt=evil&#64attacker.example>",
            'x <span title="`&#64` evil&#64attacker.example">y</span>',
            'x <span title="evil`x`&#64attacker.example">y</span>',
        ):
            with self.subTest(payload=bad_payload):
                sec_path.write_text(base_text + "\n" + bad_payload + "\n", encoding="utf-8", newline="\n")
                self.assertIn(self.EMAIL_PROBLEM, lc.security_problems(self.root))

        # Valid CONTACT mailto: links and double-encoded %2540 (single decode -> literal %40) stay clean.
        for ok_payload in (
            f"Or [report](mailto:{lc.CONTACT}).",
            f'<a href="mailto:{lc.CONTACT}">report</a>',
            f'<a href="mailto:(team){lc.CONTACT}">report</a>',
            "[report](mailto:evil%2540attacker.example)",
            '`<span title="evil&#64attacker.example">`',
            'x <?xml version="1.0"?>',
            "x <![CDATA[ok]]>",
        ):
            with self.subTest(ok_payload=ok_payload):
                sec_path.write_text(base_text + "\n" + ok_payload + "\n", encoding="utf-8", newline="\n")
                self.assertEqual(lc.security_problems(self.root), [])

        # Offset-0 bare mailto: URI at the start of SECURITY.md must also be caught.
        sec_path.write_text("mailto:evil%40attacker.example\n\n" + base_text, encoding="utf-8", newline="\n")
        self.assertIn(self.EMAIL_PROBLEM, lc.security_problems(self.root))

        # 2. <template> and indented list-item unclosed HTML comments hide wrapped policy sections and sentences.
        sec_path.write_text("<template>\n\n" + base_text + "\n</template>\n", encoding="utf-8", newline="\n")
        found = lc.security_problems(self.root)
        self.assertIn("SECURITY.md has no '## Scope'", found)
        self.assertIn(f"SECURITY.md does not say {sentence!r}", found)
        for prefix in (
            "10. item\n\n    <!-- x\n\n",
            "1.  item\n\n    <!-- x\n\n",
            "-   item\n\n    <!-- x\n\n",
            "- a\n  - b\n\n      <!-- x\n\n",
            "10. item\n    <!-- x\n\n",
            "> 10. item\n>\n>     <!-- x\n\n",
            "- <!-- x -->\n\n    <div>x <!-- y\n\n",
            "Para\n-\n<span>\nx <!-- y\n\n",
            "Para\n--\n<span>\nx <!-- y\n\n",
            "Para\n- \n<span>\nx <!-- y\n\n",
            "> Para\n> -\n> <span>\n> x <!-- y\n\n",
            "- item\n\n  Para\n  -\n  <span>\n  x <!-- y\n\n",
            "- -\n<span>\nx <!-- y\n\n",
            "Para\n- -\n<span>\nx <!-- y\n\n",
            "- 1.\n<span>\nx <!-- y\n\n",
            "1. -\n<span>\nx <!-- y\n\n",
            "> - -\n> <span>\n> x <!-- y\n\n",
            "- > -\n<span>\nx <!-- y\n\n",
            "- >\n<span>\nx <!-- y\n\n",
            "- -\n      <span>\n      x <!-- y\n\n",
            "10.\n    <span>\n    x <!-- y\n\n",
            "Para\n- --\n<span>\nx <!-- y\n\n",
        ):
            with self.subTest(comment_lead=prefix):
                sec_path.write_text(prefix + base_text, encoding="utf-8", newline="\n")
                self.assertIn("SECURITY.md has no '## Scope'", lc.security_problems(self.root))

        # Benign non-interrupting/non-empty list controls stay visible (clean).
        for benign_lead in (
            "Para\n2. -\n<span>\nx <!-- y\n\n",
            "Para\n*\n<span>\nx <!-- y\n\n",
            "Para\n- item\n<span>\nx <!-- y\n\n",
            "Para\n+ --\n<span>\nx <!-- y\n\n",
            "Para\n- ++\n<span>\nx <!-- y\n\n",
            "- a\n  - b\n  <span>\n  x <!-- y\n\n",
            "10.\n\n    <span>\n    x <!-- y\n\n",
        ):
            with self.subTest(benign_lead=benign_lead):
                sec_path.write_text(benign_lead + base_text, encoding="utf-8", newline="\n")
                self.assertEqual(lc.security_problems(self.root), [])

        # Container-closed Types 3/4/5 do not mask a following draft banner.
        for draft_lead in (
            "> <!X\n\n",
            "> <?x\n\n",
            "> <![CDATA[\n\n",
            "10. <![CDATA[\n\n",
            "- <!X\n\n",
            "-\t<?x\n  ",
            "-\t<![CDATA[\n  ",
        ):
            with self.subTest(draft_lead=draft_lead):
                sec_path.write_text(
                    base_text + "\n" + draft_lead + "> **Draft.** Not finalized.\n",
                    encoding="utf-8", newline="\n",
                )
                self.assertIn("SECURITY.md still carries a draft banner", lc.security_problems(self.root))

        # Quoted and tab-indented continuation lines inside Types 3/4/5/6/7 hide the sentence.
        for cont_hide in (
            f"> <?x\n> {sentence}",
            f"> <!X\n> {sentence}",
            f"> <![CDATA[\n> {sentence}",
            f"\n\n- <?x\n\t{sentence}",
            f"\n\n- <!X\n\t{sentence}",
            f"\n\n- <![CDATA[\n\t{sentence}",
            f"\n\n10. <?x\n\t{sentence}",
            f"\n\n10. <?x\n\n\t{sentence}",
            f"\n\n- <?x\n \t{sentence}",
            f"\n\n> - <?x\n>\t {sentence}",
            f"\n\n- <span>\n  <?x\n\t{sentence}",
            f"\n\n- <div>\n  <!X\n\t{sentence}",
        ):
            with self.subTest(cont_hide=cont_hide):
                sec_path.write_text(base_text.replace(sentence, cont_hide, 1), encoding="utf-8", newline="\n")
                self.assertIn(f"SECURITY.md does not say {sentence!r}", lc.security_problems(self.root))

        # HTML block Types 3/4/5 (<? / <!X / <![CDATA[) hide content up to first '>' in HTML5 bogus comments,
        # while closed single-line forms stay benign.
        lines = base_text.splitlines(keepends=True)
        no_gt = "".join(ln for ln in lines if ">" not in ln)
        with_gt = "".join(ln for ln in lines if ">" in ln)
        reordered = no_gt + "\n" + with_gt
        sec_path.write_text(reordered, encoding="utf-8", newline="\n")
        self.assertEqual(lc.security_problems(self.root), [])
        for special_lead in ("<?x\n\n", "<!X\n\n", "<![CDATA[\n\n", "-\t<span>\n  <?x\n\n"):
            with self.subTest(special_lead=special_lead):
                sec_path.write_text(special_lead + reordered, encoding="utf-8", newline="\n")
                self.assertIn("SECURITY.md has no '## Scope'", lc.security_problems(self.root))
        for ok_special in ('<?xml version="1.0"?>\n\n', "<!DOCTYPE html>\n\n", "<![CDATA[ok]]>\n\n"):
            with self.subTest(ok_special=ok_special):
                sec_path.write_text(ok_special + base_text, encoding="utf-8", newline="\n")
                self.assertEqual(lc.security_problems(self.root), [])
        for inline_hide in (f"<? {sentence} ?>", f"<!X {sentence} >", f"<![CDATA[ {sentence} ]]>"):
            with self.subTest(inline_hide=inline_hide):
                sec_path.write_text(base_text.replace(sentence, inline_hide, 1), encoding="utf-8", newline="\n")
                self.assertIn(f"SECURITY.md does not say {sentence!r}", lc.security_problems(self.root))

        # 3. HTML5 multi-leading-zero hex and decimal numeric character references are decoded.
        for entity in ("&#x0000040;", "&#X00000040;", "&#00000064;"):
            with self.subTest(entity=entity):
                sec_path.write_text(
                    base_text + f"\nContact evil{entity}attacker.example.\n",
                    encoding="utf-8", newline="\n",
                )
                self.assertIn(self.EMAIL_PROBLEM, lc.security_problems(self.root))

        # 4. Indented code block (after blank line) does not satisfy mandatory reporting sentences or headings,
        #    while a partially dedented heading after an indented list-item HTML block remains visible.
        indented_sec = base_text.replace(sentence, "\n    " + sentence, 1)
        sec_path.write_text(indented_sec, encoding="utf-8", newline="\n")
        self.assertIn(f"SECURITY.md does not say {sentence!r}", lc.security_problems(self.root))
        indented_heading = base_text.replace("## Scope", "    ## Scope", 1)
        sec_path.write_text(indented_heading, encoding="utf-8", newline="\n")
        self.assertIn("SECURITY.md has no '## Scope'", lc.security_problems(self.root))
        # Partially dedented heading/comment after an indented list-item HTML block must exit `raw` cleanly.
        pieces_dedent = lc._md._pieces("10. item\n\n    <div>x</div>\n  ## Scope\n")
        self.assertIn(("raw", "    <div>x</div>\n"), pieces_dedent)
        self.assertEqual(pieces_dedent[-1], ("shown", "  ## Scope\n"))
        sec_path.write_text(
            "10. item\n\n    <div>x</div>\n  y <!-- z\n\n" + base_text, encoding="utf-8", newline="\n",
        )
        self.assertEqual(lc.security_problems(self.root), [])

    def test_year_free_copyright_detection_and_period_holder_support(self) -> None:
        sec_path = self.root / "SECURITY.md"
        base_text = sec_path.read_text(encoding="utf-8")
        for line in ("Copyright (c) Evil Corp", "\u00a9 Evil Corp", "COPYRIGHT (C) ACME", "copyright \u00a9 Evil"):
            with self.subTest(line=line):
                sec_path.write_text(base_text + "\n" + line + "\n", encoding="utf-8", newline="\n")
                found = lc.holder_problems(self.root)
                self.assertTrue(any("has a copyright line that is not COPYRIGHT" in p for p in found), found)

        # Space before full stop on non-period HOLDER remains accepted.
        sec_path.write_text(base_text + f"\nIts copyright holder is {lc.HOLDER} .\n", encoding="utf-8", newline="\n")
        self.assertEqual(lc.holder_problems(self.root), [])

        # Period-ending HOLDER passes with a single full stop (no double-dot required) and refuses extra holders.
        period_holder = "CSL Laboratories, Inc."
        period_copy = f"Copyright 2026 {period_holder}"
        (self.root / "NOTICE").write_text(
            lc.NOTICE_TEXT.replace(lc.COPYRIGHT, period_copy), encoding="utf-8", newline="\n",
        )
        (self.root / "CONTRIBUTING.md").write_text(
            (self.root / "CONTRIBUTING.md").read_text(encoding="utf-8").replace(
                f"holder is {lc.HOLDER}.", f"holder is {period_holder}",
            ),
            encoding="utf-8", newline="\n",
        )
        sec_path.write_text(
            base_text + f"\nIts copyright holder is {period_holder}\nOr see NOTICE.\n\nWith that in mind, report it.\n",
            encoding="utf-8", newline="\n",
        )
        with mock.patch.object(lc, "COPYRIGHT", period_copy), mock.patch.object(lc, "HOLDER", period_holder):
            self.assertEqual(lc.holder_problems(self.root), [])
            for bad_tail in (
                f"Its copyright holder is {period_holder} and Evil.",
                f"Its copyright holder is {period_holder}\nand Evil Corp.",
                f"Its copyright holder is {period_holder} Evil Corp.",
                f"Its copyright holder is {period_holder}, Evil Corp.",
                f"Its copyright holder is {period_holder}Extra.",
            ):
                with self.subTest(bad_tail=bad_tail):
                    sec_path.write_text(base_text + "\n" + bad_tail + "\n", encoding="utf-8", newline="\n")
                    found = lc.holder_problems(self.root)
                    self.assertTrue(any("names a copyright holder that is not HOLDER" in p for p in found), found)

    def test_symlink_reparse_fifo_and_toctou_refusal_in_read(self) -> None:
        # 1. Mocked symlink & Windows reparse point refused before open().
        for fake_st in (
            SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0),
            SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_file_attributes=0x400),
        ):
            found: list[str] = []
            with mock.patch.object(lc.os, "lstat", return_value=fake_st), \
                    mock.patch.object(lc, "_nofollow_read_opener", side_effect=AssertionError("must not open link")):
                self.assertIsNone(lc._read(self.root, "LICENSE", found))
            self.assertEqual(found, ["LICENSE is a symbolic link, which no licence file may be"])

        # 2. TOCTOU ELOOP from the real _nofollow_read_opener path (no Path.open fallback seam).
        self.assertFalse(hasattr(lc, "_DEFAULT_PATH_OPEN"))
        self.assertFalse(hasattr(lc, "_DEFAULT_PATH_STAT"))
        found_eloop: list[str] = []
        with mock.patch.object(lc, "_nofollow_read_opener", side_effect=OSError(errno.ELOOP, "loop")):
            self.assertIsNone(lc._read(self.root, "LICENSE", found_eloop))
        self.assertEqual(found_eloop, ["LICENSE is a symbolic link, which no licence file may be"])

        # 3. TOCTOU swap to a directory reports missing, and non-regular fstat reports non-regular (not symlink).
        found_dir: list[str] = []
        with mock.patch.object(lc, "_nofollow_read_opener", side_effect=IsADirectoryError(errno.EISDIR, "dir")):
            self.assertIsNone(lc._read(self.root, "LICENSE", found_dir))
        self.assertEqual(found_dir, ["LICENSE is missing"])

        found_fifo_fstat: list[str] = []
        fake_fifo = SimpleNamespace(st_mode=stat.S_IFIFO | 0o600)
        with mock.patch.object(lc.os, "fstat", return_value=fake_fifo):
            self.assertIsNone(lc._read(self.root, "LICENSE", found_fifo_fstat))
        self.assertEqual(found_fifo_fstat, ["LICENSE is not a regular file, which no licence file may be"])

        # 4. Real POSIX symlink and non-blocking FIFO refusal on POSIX hosts.
        if os.name != "nt":
            ext = self.root.parent / "external_license"
            ext.write_bytes((self.root / "LICENSE").read_bytes())
            (self.root / "LICENSE").unlink()
            os.symlink(ext, self.root / "LICENSE")
            found_real: list[str] = []
            self.assertIsNone(lc._read(self.root, "LICENSE", found_real))
            self.assertEqual(found_real, ["LICENSE is a symbolic link, which no licence file may be"])
            (self.root / "LICENSE").unlink()
            if hasattr(os, "mkfifo"):
                os.mkfifo(self.root / "LICENSE")
                found_fifo: list[str] = []
                self.assertIsNone(lc._read(self.root, "LICENSE", found_fifo))
                self.assertEqual(found_fifo, ["LICENSE is missing"])
                # Simulated TOCTOU where lstat saw regular file but open hits FIFO must not block (O_NONBLOCK).
                real_reg = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=10, st_file_attributes=0)
                found_toctou_fifo: list[str] = []
                with mock.patch.object(lc.os, "lstat", return_value=real_reg):
                    self.assertIsNone(lc._read(self.root, "LICENSE", found_toctou_fifo))
                self.assertEqual(
                    found_toctou_fifo, ["LICENSE is not a regular file, which no licence file may be"],
                )

    def test_committed_batch_spawn_rc_framing_and_env_scrubbing(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        clean_env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        for args in (
            ("init", "-q"),
            ("add", "LICENSE"),
            ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
             "commit", "-q", "--no-verify", "-m", "t"),
        ):
            subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True, env=clean_env)

        popen_calls: list[tuple[list[str], dict[str, str]]] = []
        orig_popen = subprocess.Popen

        def spy_popen(cmd, *args, **kwargs):
            popen_calls.append((list(cmd), dict(kwargs.get("env") or {})))
            return orig_popen(cmd, *args, **kwargs)

        with mock.patch.dict(os.environ, {"git_dir": "/bogus", "GIT_WORK_TREE": "/bogus"}), \
                mock.patch.object(lc.subprocess, "Popen", side_effect=spy_popen):
            found: list[str] = []
            blobs = lc._committed(self.root, "LICENSE", found)

        self.assertEqual(found, [])
        self.assertEqual(len(blobs), 2)
        self.assertEqual(len(popen_calls), 1, f"expected 1 batched git call, saw {len(popen_calls)}")
        self.assertIn("--batch-command", popen_calls[0][0])
        self.assertFalse(any(k.upper().startswith("GIT_") for k in popen_calls[0][1]))

        class FakeProc:
            def __init__(self, lines: list[bytes], reads: list[bytes], rc: int = 0) -> None:
                self.stdin = mock.MagicMock()
                self.stdin.closed = False
                self._out = iter(lines)
                self._reads = iter(reads)
                self._rc = rc
                self.stdout = self

            def readline(self) -> bytes:
                return next(self._out, b"")

            def read(self, _n: int) -> bytes:
                return next(self._reads, b"")

            def wait(self, timeout=None) -> int:
                return self._rc

            def poll(self):
                return self._rc

            def kill(self) -> None:
                pass

        # Non-zero git exit code refuses blobs.
        proc_rc = FakeProc([b"a" * 40 + b" blob 4\n", b"HEAD:LICENSE missing\n", b"a" * 40 + b" blob 4\n"],
                           [b"data", b"\n"], rc=128)
        with mock.patch.object(lc.subprocess, "Popen", return_value=proc_rc):
            err_found: list[str] = []
            self.assertEqual(lc._committed(self.root, "LICENSE", err_found), [])
            self.assertTrue(any("exited 128" in msg for msg in err_found), err_found)

        # Missing trailing LF terminator after payload is refused.
        proc_bad_nl = FakeProc([b"a" * 40 + b" blob 4\n", b"HEAD:LICENSE missing\n", b"a" * 40 + b" blob 4\n"],
                               [b"data", b"X"], rc=0)
        with mock.patch.object(lc.subprocess, "Popen", return_value=proc_bad_nl):
            nl_found: list[str] = []
            self.assertEqual(lc._committed(self.root, "LICENSE", nl_found), [])
            self.assertEqual(nl_found, ["git failed to read LICENSE in the index, so it was not trusted"])

        # Size mismatch between info and contents reports untrusted read (not > SIZE_LIMIT).
        proc_mismatch = FakeProc([b"a" * 40 + b" blob 4\n", b"HEAD:LICENSE missing\n", b"a" * 40 + b" blob 8\n"],
                                 [], rc=0)
        with mock.patch.object(lc.subprocess, "Popen", return_value=proc_mismatch):
            mm_found: list[str] = []
            self.assertEqual(lc._committed(self.root, "LICENSE", mm_found), [])
            self.assertEqual(mm_found, ["git failed to read LICENSE in the index, so it was not trusted"])

    def test_holder_problems_linear_time_with_and_without_newlines(self) -> None:
        sec_path = self.root / "SECURITY.md"
        base_lines = sec_path.read_text(encoding="utf-8").splitlines()
        start_line = len(base_lines) + 2
        n_lines = 4000
        sec_path.write_text(
            "\n".join(base_lines) + "\n\n" + "Copyright 1999 Evil\n" * n_lines,
            encoding="utf-8", newline="\n",
        )
        found = lc.holder_problems(self.root)
        self.assertEqual(len(found), n_lines)
        self.assertEqual(found[0], f"SECURITY.md has a copyright line that is not COPYRIGHT (line {start_line})")
        self.assertEqual(
            found[-1], f"SECURITY.md has a copyright line that is not COPYRIGHT (line {start_line + n_lines - 1})",
        )

        # Adversarial no-newline copyright repeats must scale linearly (not O(N^2)).
        small_n, large_n = 5000, 20000
        small_blob = b"copyright (c) " * small_n
        large_blob = b"copyright (c) " * large_n
        lc._holders.holder_problems_from_data(
            ("SECURITY.md",), lambda _r: small_blob, copyright_line=lc.COPYRIGHT, holder=lc.HOLDER,
        )
        t0 = time.perf_counter()
        res_small = lc._holders.holder_problems_from_data(
            ("SECURITY.md",), lambda _r: small_blob, copyright_line=lc.COPYRIGHT, holder=lc.HOLDER,
        )
        dt_small = max(time.perf_counter() - t0, 1e-4)
        t1 = time.perf_counter()
        res_large = lc._holders.holder_problems_from_data(
            ("SECURITY.md",), lambda _r: large_blob, copyright_line=lc.COPYRIGHT, holder=lc.HOLDER,
        )
        dt_large = time.perf_counter() - t1
        self.assertEqual(len(res_small), small_n)
        self.assertEqual(len(res_large), large_n)
        # 4x input scales ~4x linearly (vs ~16x quadratically); allow wide CI jitter headroom (< 10x and < 5s).
        self.assertLess(dt_large, max(dt_small * 10.0, 0.5), f"small={dt_small:.4f}s large={dt_large:.4f}s")
        self.assertLess(dt_large, 5.0, f"no-newline 20k scan took {dt_large:.3f}s")

    def test_whatwg_url_edge_strip_linear_time_and_control_parity(self) -> None:
        # Exact WHATWG U+0000..U+0020 edge stripping without stripping interior spaces or non-ASCII whitespace.
        for code in range(0x21):
            ch = chr(code)
            self.assertEqual(lc._md._normalize_whatwg_url(f"{ch}mailto:a@b{ch}"), "mailto:a@b")
        for non_ascii_ws in ("\u00a0", "\u2000", "\u3000"):
            self.assertEqual(
                lc._md._normalize_whatwg_url(f"{non_ascii_ws}mailto:a@b{non_ascii_ws}"),
                f"{non_ascii_ws}mailto:a@b{non_ascii_ws}",
            )
        self.assertEqual(
            lc._md._normalize_whatwg_url(" \x00\x0b\x0c\x1f&#32;mailto:\t\n\ra@b\x1f\x00 "),
            "mailto:a@b",
        )

        spaced_url = f'mailto:{" " * 20000}{lc.CONTACT}'
        t_norm = time.perf_counter()
        self.assertEqual(lc._md._normalize_whatwg_url(spaced_url), spaced_url)
        dt_norm = time.perf_counter() - t_norm
        self.assertLess(dt_norm, 0.1, f"20k URL normalize took {dt_norm:.4f}s")

        # Long internal space runs inside quoted HTML mailto: attributes scale linearly in security_problems().
        sec_path = self.root / "SECURITY.md"
        base_text = sec_path.read_text(encoding="utf-8")

        def run_spaced(spaces: int, addr: str) -> tuple[float, list[str]]:
            sec_path.write_text(
                base_text + f'\n<a href="mailto:{" " * spaces}{addr}">Report</a>\n',
                encoding="utf-8", newline="\n",
            )
            t0 = time.perf_counter()
            found = lc.security_problems(self.root)
            return time.perf_counter() - t0, found

        run_spaced(250, lc.CONTACT)
        dt_2k, ok_2k = run_spaced(2000, lc.CONTACT)
        dt_20k, ok_20k = run_spaced(20000, lc.CONTACT)
        _, bad_20k = run_spaced(20000, "evil@attacker.example")
        self.assertEqual(ok_2k, [])
        self.assertEqual(ok_20k, [])
        self.assertIn(self.EMAIL_PROBLEM, bad_20k)
        self.assertLess(dt_20k, max(dt_2k * 20.0, 0.3), f"2k={dt_2k:.4f}s 20k={dt_20k:.4f}s")
        self.assertLess(dt_20k, 1.0, f"20k spaced mailto took {dt_20k:.4f}s")

    def test_single_markdown_parse_and_shared_reads_in_problems(self) -> None:
        orig_pieces = lc._md._pieces
        parse_calls = 0

        def spy_pieces(text: str):
            nonlocal parse_calls
            parse_calls += 1
            return orig_pieces(text)

        with mock.patch.object(lc._md, "_pieces", side_effect=spy_pieces):
            self.assertEqual(lc.security_problems(self.root), [])
        self.assertEqual(parse_calls, 1)

        orig_read = lc._read
        read_calls: list[str] = []

        def spy_read(root: Path, rel: str, found: list[str]):
            read_calls.append(rel)
            return orig_read(root, rel, found)

        with mock.patch.object(lc, "_read", side_effect=spy_read):
            self.assertEqual(lc.problems(self.root), [])
        self.assertEqual(sorted(read_calls), sorted(lc.FILES))

    def test_unittest_discover_and_direct_runner_empty_pythonpath(self) -> None:
        if os.environ.get("LICENCE_CHECKS_CHILD"):
            self.skipTest("parent runs discovery entrypoints")
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["LICENCE_CHECKS_CHILD"] = "1"
        flags = [f"-X{k}" if v is True else f"-X{k}={v}" for k, v in sys._xoptions.items()]

        # 1. CLI `unittest discover -s tools/release -p '*_checks.py'` succeeds with empty PYTHONPATH.
        disc_cmd = [
            sys.executable, *flags, "-B", "-m", "unittest", "discover",
            "-s", "tools/release", "-p", "*_checks.py", "-k", "test_the_scratch_copy_holds",
        ]
        disc_run = subprocess.run(disc_cmd, cwd=REPO, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(disc_run.returncode, 0, disc_run.stderr[-3000:])
        self.assertIn("Ran 1 test", disc_run.stderr)

        # 2. `unittest.defaultTestLoader.discover` loads all split test modules (>= 114 tests total).
        count_code = (
            "import unittest; "
            "s = unittest.defaultTestLoader.discover('tools/release', pattern='*_checks.py'); "
            "print(s.countTestCases())"
        )
        cnt_run = subprocess.run(
            [sys.executable, *flags, "-B", "-c", count_code],
            cwd=REPO, env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(cnt_run.returncode, 0, cnt_run.stderr[-2000:])
        self.assertGreaterEqual(int(cnt_run.stdout.strip()), 114)

        # 3. Direct runner `python -X utf8 -B tools/release/licence_checks.py` runs the full split suite.
        with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as err_file:
            direct = subprocess.run(
                [sys.executable, *flags, "-B", "tools/release/licence_checks.py"],
                cwd=REPO, env=env, stdout=subprocess.DEVNULL, stderr=err_file, timeout=120,
            )
            err_file.seek(0)
            stderr = err_file.read()
        self.assertEqual(direct.returncode, 0, stderr[-3000:])
        match = re.search(r"Ran (\d+) tests", stderr)
        self.assertIsNotNone(match, stderr[-1000:])
        self.assertGreaterEqual(int(match.group(1)), 114)

    def test_private_parser_exports_preserved_on_licence_checks(self) -> None:
        for name in (
            "_closes", "_containers", "_inside", "_end_tag", "_skip_link_ws", "_link_title_end",
            "_Links", "_one_tag", "_attribute_spans", "_merge_spans", "_ignore_spans", "_in_spans",
            "_quoted_start", "_decoded_html5",
        ):
            self.assertTrue(hasattr(lc, name), f"missing export {name}")

    def test_modular_loc_caps_release_helper_g5_hygiene_and_ci_accounting(self) -> None:
        banned_mods = {
            "subprocess", "pty", "asyncio.subprocess", "importlib", "posix", "nt",
            "socket", "urllib", "http", "requests", "httpx", "aiohttp", "ftplib",
            "twine", "keyring", "ctypes", "_winapi", "_socket", "runpy", "pkgutil", "xmlrpc",
        }
        split_tests = (
            "tools/test_licence_checks_core.py",
            "tools/test_licence_checks_markdown.py",
            "tools/test_licence_checks_html.py",
            "tools/test_licence_checks_reruns.py",
            "tools/test_licence_checks_reruns_quoted.py",
            "tools/test_licence_checks_hardening.py",
        )
        for rel in (
            "tools/release/licence_checks.py",
            "tools/release/_licence_html.py",
            "tools/release/_licence_markdown.py",
            "tools/release/_licence_holders.py",
            *split_tests,
        ):
            raw = (REPO / rel).read_bytes()
            self.assertTrue(raw.isascii() and b"\r" not in raw and raw.endswith(b"\n"), rel)
            self.assertLessEqual(raw.count(b"\n"), 800, rel)
            if rel.startswith("tools/release/_"):
                tree = ast.parse(raw, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".")[0], banned_mods, (rel, alias.name))
                    elif isinstance(node, ast.ImportFrom):
                        mod = node.module or ""
                        self.assertNotIn(mod.split(".")[0], banned_mods, (rel, mod))

        if ci_gate is not None and (REPO / "pyproject.toml").exists():
            accounted = ci_gate.assert_tests_accounted(REPO)
            for name in split_tests:
                self.assertIn(name, accounted)


if __name__ == "__main__":
    unittest.main()
