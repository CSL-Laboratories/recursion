"""Contract and fault-injection tests for tools/check_public_hygiene.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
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


def _hermetic_git_env(extra: dict[str, str] | None = None, *, keep_system: bool = False) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    if not keep_system:
        env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    if extra:
        env.update(extra)
    return env


def _run_main(argv: list[str], *, hermetic_git: bool = False, keep_system: bool = False) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    ctx = (
        mock.patch.dict(os.environ, _hermetic_git_env(keep_system=keep_system), clear=True)
        if hermetic_git else contextlib.nullcontext()
    )
    with ctx, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = hygiene.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _git_hermetic(cwd: Path, *args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-c", "core.attributesFile=", *args],
        cwd=cwd, env=_hermetic_git_env(), input=stdin, capture_output=True, check=True, timeout=60,
    )


class PublicHygieneCheckerTests(unittest.TestCase):
    def test_live_default_public_docs_pass_working_tree_and_rev_head_json_schema(self) -> None:
        expected_paths = sorted(hygiene.DEFAULT_PUBLIC_DOCS)
        for extra, keep_sys in (([], True), (["--rev", "HEAD"], False)):
            with self.subTest(args=extra):
                rc, out, err = _run_main(["--json", *extra], hermetic_git=True, keep_system=keep_sys)
                self.assertEqual(rc, 0, f"stderr={err}\nstdout={out}")
                self.assertEqual(err, "")
                data = json.loads(out)
                self.assertEqual(
                    set(data.keys()),
                    {"checked_count", "checked_paths", "ok", "rev", "root", "violation_count", "violations"},
                )
                self.assertTrue(data["ok"])
                self.assertEqual(data["checked_paths"], expected_paths)
                self.assertEqual(data["checked_count"], len(expected_paths))
                self.assertEqual(data["violation_count"], 0)
                self.assertEqual(data["violations"], [])
                if extra:
                    self.assertIsInstance(data["rev"], str)
                    self.assertEqual(len(data["rev"]), 40)
                else:
                    self.assertIsNone(data["rev"])

    def test_encoding_bom_crlf_trailing_ws_control_and_eof_lf_faults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases: list[tuple[str, bytes, str]] = [
                ("bom.md", b"\xef\xbb\xbf# Title\n", "bom"),
                ("non_ascii.md", "# Title \xe2\x80\x94 dash\n".encode("utf-8"), "non_ascii"),
                ("crlf.md", b"# Title\r\nBody\r\n", "crlf_or_cr"),
                ("bare_cr.md", b"# Title\rBody\n", "crlf_or_cr"),
                ("no_eof_lf.md", b"# Title", "missing_trailing_lf"),
                ("tws.md", b"# Title   \n", "trailing_whitespace"),
                ("ctrl.md", b"# Title\nline\x07bell\n", "control_char"),
                ("empty.md", b"", "empty_file"),
            ]
            for name, content, expected_code in cases:
                with self.subTest(case=name):
                    (root / name).write_bytes(content)
                    rc, out, _err = _run_main(["--root", str(root), "--paths", name, "--json"], hermetic_git=True)
                    self.assertEqual(rc, 1, out)
                    report = json.loads(out)
                    self.assertFalse(report["ok"])
                    self.assertIn(expected_code, {v["code"] for v in report["violations"]}, report["violations"])

    def test_local_host_path_and_private_network_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_lines = [
                ("win_bs.md", "Path: C:\\Users\\alice\\project\n"),
                ("win_fs.md", "Path: D:/Users/bob/project\n"),
                ("mac.md", "Path: /Users/alice/src/app\n"),
                ("linux_trail.md", "Path: /home/bob/work/app\n"),
                ("linux_bare.md", "Path: /home/example\n"),
                ("file_mac.md", "URI: file:///Users/example/src\n"),
                ("file_linux.md", "URI: file:///home/example\n"),
                ("file_win.md", "URI: file:///C:/Users/alice/src\n"),
                ("wsl.md", "Run: wsl.exe -d Ubuntu -- ls\n"),
                ("ts_low.md", "Host: 100.64.12.34\n"),
                ("ts_punct.md", "Reachable at 100.127.255.255.\n"),
            ]
            for name, text in bad_lines:
                with self.subTest(bad=name):
                    (root / name).write_bytes(text.encode("ascii"))
                    rc, out, _ = _run_main(["--root", str(root), "--paths", name, "--json"], hermetic_git=True)
                    self.assertEqual(rc, 1, out)
                    report = json.loads(out)
                    self.assertEqual([v["code"] for v in report["violations"]], ["local_host_path"])

            # Non-CGNAT IPs, version strings, 5-octet strings, and neutral home-tilde paths stay clean.
            clean_doc = root / "clean_net.md"
            clean_doc.write_bytes(
                b"# Net\nRelease v100.64.1.2. Use ~/.local/bin/tool, /tmp/example, 100.63.0.1, 100.128.0.1, 100.127.255.255.1, 192.0.2.1.\n",
            )
            rc_ok, out_ok, _ = _run_main(["--root", str(root), "--paths", "clean_net.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_ok, 0, out_ok)

    def test_internal_jargon_detection_and_clean_prose_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tokens = [
                ("entry.md", "See En" + "try 539 for notes.\n"),
                ("mission.md", "Shipped in M" + "184 today.\n"),
                ("thread.md", "Thread PR" + "RT_kwDOTuH3ps123.\n"),
                ("branch.md", "Branch sw-" + "push9 merged.\n"),
                ("align.md", "Doc lia" + "ison-alignment.\n"),
                ("priv_repo.md", "Mirror in csl-" + "research repo.\n"),
                ("tracker.md", "Tracked as CS" + "L-238.\n"),
                ("wave.md", "Phase W" + "3.1b complete.\n"),
            ]
            for name, text in tokens:
                with self.subTest(token=name):
                    (root / name).write_bytes(text.encode("ascii"))
                    rc, out, _ = _run_main(["--root", str(root), "--paths", name, "--json"], hermetic_git=True)
                    self.assertEqual(rc, 1, out)
                    report = json.loads(out)
                    self.assertEqual([v["code"] for v in report["violations"]], ["internal_jargon"])

            clean = root / "clean_prose.md"
            clean.write_bytes(b"# Release\nRecursion v3 uses SHA-256, HTTP/2, and RFC 6598.\n")
            rc_ok, out_ok, _ = _run_main(["--root", str(root), "--paths", "clean_prose.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_ok, 0, out_ok)

    def test_markdown_link_security_bypasses_and_commonmark_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "target.md").write_bytes(b"# Target\n")
            (root / "docs" / "foo(1).md").write_bytes(b"# Parens\n")
            (root / "docs" / "my guide.md").write_bytes(b"# Spaces\n")
            (root / "top.md").write_bytes(b"# Top\n")

            good = root / "docs" / "good.md"
            good.write_bytes(
                b"# Good\n"
                b"See [Target](target.md#sec), [Top](../top.md \"title\"), [Parens](foo(1).md), "
                b"[EscParens](foo\\(1\\).md), [Pct](my%20guide.md), [Angle](<my guide.md>), "
                b"[Nested [lbl]](target.md), [Web](https://example.invalid), "
                b"[Mail](MAILTO:sec@example.invalid), and [Here](#good).\n"
                b"\n"
                b"[ref-space]: <my guide.md>\n"
                b"[ref-esc]: foo\\(1\\).md\n"
                b"[ref-multi-dq]: target.md \"first\n"
                b"[inline_in_title](../../ignored_title.md)\n"
                b"#not_a_heading_no_space\n"
                b"second\"\n"
                b"[ref-multi-sq]: target.md 'alpha\n"
                b"beta'\n"
                b"[ref-multi-paren]: target.md (one\n"
                b"two)\n"
                b"\n"
                b"[use][ref-multi-dq]\n"
                b"Inline `code [ignored](missing_inline.md)` and multiline `span\n"
                b"[ignored_multi](missing_multi.md)` are skipped.\n"
                b"\n"
                b"    [indented_code](missing_indent.md)\n"
                b"\n"
                b"```markdown\n"
                b"[fenced_code](missing_fence.md)\n"
                b"```\n",
            )
            rc_good, out_good, _ = _run_main(["--root", str(root), "--paths", "docs/good.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_good, 0, out_good)

            # Query containing :// must NOT bypass escape check; invalid backtick fence must NOT hide links;
            # ref-def-like lines with trailing inline links and escaped backticks must NOT hide links.
            bad = root / "docs" / "bad.md"
            bad.write_bytes(
                b"# Bad\n"
                b"[bypass](../../outside.md?next=https://example.invalid)\n"
                b"[nested [x]](missing_nested.md)\n"
                b"[paren](missing(1).md)\n"
                b"[nul_pct](bad%00.md)\n"
                b"[abs](/etc/hosts)\n"
                b"\n"
                b"[ref]: missing_ref.md\n"
                b"[r]: https://example.invalid [trailing](../../outside_ref.md)\n"
                b"[rt]: target.md \"t\" [trailing2](../../outside_ref2.md)\n"
                b"\n"
                b"[rm-dq]: ../../outside_dq.md \"first\n"
                b"second\"\n"
                b"[rm-sq]: ../../outside_sq.md 'first\n"
                b"second'\n"
                b"[rm-par]: ../../outside_par.md (first\n"
                b"second)\n"
                b"\n"
                b"[use][rm-dq]\n"
                b"literal \\` here\n"
                b"[between_escaped](../../outside_esc.md)\n"
                b"another \\` here\n"
                b"```py `invalid_fence_info\n"
                b"[after_invalid_fence](missing_after_bad_fence.md)\n"
                b"\n"
                b"[blk-atx]: target.md \"first\n"
                b"# [atx_link](../../outside_atx.md)\n"
                b"last\"\n"
                b"\n"
                b"[blk-quote]: target.md '`first\n"
                b"> [quote_link](../../outside_quote.md)\n"
                b"last`'\n"
                b"\n"
                b"[blk-fence]: target.md (first\n"
                b"```\n"
                b"code\n"
                b"```\n"
                b"[fence_link](../../outside_fence.md)\n"
                b"last)\n"
                b"\n"
                b"[blk-hr]: target.md \"first\n"
                b"- - -\n"
                b"[hr_link](../../outside_hr.md)\n"
                b"last\"\n"
                b"\n"
                b"[blk-list]: target.md \"first\n"
                b"- [list_link](../../outside_list.md)\n"
                b"last\"\n"
                b"[esc_escape](\\.\\./\\.\\./outside_esc_dots.md)\n",
            )
            rc_bad, out_bad, _ = _run_main(["--root", str(root), "--paths", "docs/bad.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_bad, 1, out_bad)
            report = json.loads(out_bad)
            self.assertEqual(len(report["violations"]), 19, report["violations"])
            self.assertTrue(all(v["code"] == "broken_link" for v in report["violations"]))
            self.assertIn("escapes", report["violations"][0]["detail"])
            self.assertIn("escapes", report["violations"][-1]["detail"])

            # CommonMark 5.2 ordered-list interruption: 0-8 leading zeros before "1." / "1)" (<= 9 digits)
            # interrupts multiline reference-definition titles; 10 digits does NOT interrupt.
            for label, marker, expected_rc in (
                ("ol_01", "01.", 1),
                ("ol_9d_dot", "000000001.", 1),
                ("ol_9d_par", "000000001)", 1),
                ("ol_10d_ok", "0000000001.", 0),
            ):
                with self.subTest(ordered_list=label):
                    ol_doc = root / "docs" / f"{label}.md"
                    ol_doc.write_bytes(
                        f'[r]: target.md "first\n{marker} [x](../outside.md)\nlast"\n'.encode("ascii"),
                    )
                    rc_ol, out_ol, _ = _run_main(
                        ["--root", str(root), "--paths", f"docs/{label}.md", "--json"],
                        hermetic_git=True,
                    )
                    self.assertEqual(rc_ol, expected_rc, out_ol)
                    ol_violations = json.loads(out_ol)["violations"]
                    if expected_rc == 1:
                        self.assertEqual([v["code"] for v in ol_violations], ["broken_link"])
                        self.assertIn("../outside.md", ol_violations[0]["detail"])
                    else:
                        self.assertEqual(ol_violations, [])

            # Blockquote container code blocks (quoted fences, nested fences, indented & tab-indented)
            # stay suppressed, while live links inside blockquotes or after closing/exiting fences fail.
            bq_good = root / "docs" / "bq_good.md"
            bq_good.write_bytes(
                b"# Blockquote Code\n"
                b"> ~~~markdown\n"
                b"> [Example](missing_bq_tilde.md)\n"
                b"> ~~~\n\n"
                b"> > ```\n"
                b"> > [Nested](missing_bq_nested.md)\n"
                b"> > ```\n\n"
                b">     [Indented](missing_bq_indent.md)\n\n"
                b"> >     [NestedIndent](missing_bq_nested_indent.md)\n\n"
                b">\t\t[TabIndented](missing_bq_tab.md)\n\n"
                b"> # Heading\n"
                b">     [AfterHead](missing_bq_head.md)\n\n"
                b"> para\n"
                b">\n"
                b">     [AfterQuoteBlank](missing_bq_blank.md)\n",
            )
            rc_bqg, out_bqg, _ = _run_main(["--root", str(root), "--paths", "docs/bq_good.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_bqg, 0, out_bqg)

            bq_bad = root / "docs" / "bq_bad.md"
            bq_bad.write_bytes(
                b"# Blockquote Links\n"
                b"> [BadInQuote](missing_bq_bad.md)\n\n"
                b"> > [BadNested](missing_bq_nested_bad.md)\n\n"
                b"> ~~~\n"
                b"> [IgnoredInUnclosed](missing_ignored.md)\n"
                b"[CaughtAfterExit](missing_after_exit.md)\n\n"
                b"> \t[TabOnlyTwoSpaces](missing_tab2.md)\n\n"
                b"> [qref]: missing_qref.md\n",
            )
            rc_bqb, out_bqb, _ = _run_main(["--root", str(root), "--paths", "docs/bq_bad.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_bqb, 1, out_bqb)
            bq_vios = json.loads(out_bqb)["violations"]
            self.assertEqual(len(bq_vios), 5, bq_vios)
            self.assertTrue(all(v["code"] == "broken_link" for v in bq_vios))
            self.assertNotIn("missing_ignored.md", out_bqb)

            # List-item fenced/indented code blocks (bullet, ordered, nested > - ~~~, and blank lines)
            # suppress placeholder links without swallowing subsequent live links after fence close/exit.
            list_doc = root / "docs" / "list_code.md"
            list_doc.write_bytes(
                b"- ~~~markdown\n  [Ex1](m1.md)\n\n  [Ex2](m2.md)\n  ~~~\n"
                b"1. ```python\n   [Ex3](m3.md)\n   ```\n"
                b"2. ~~~\n   [Ex4](m4.md)\n   ~~~\n"
                b"-     [Ind1](m5.md)\n\n- item\n\n      [Ind2](m6.md)\n\n"
                b"> - ~~~\n>   [Ex5](m7.md)\n>   ~~~\n"
                b"- > ~~~\n  > [Ex6](m8.md)\n\n  [AfterInnerBq](after_bq.md)\n"
                b"- ~~~\n  [Unclosed](m9.md)\n[AfterExit](after_exit.md)\n"
                b"- [LiveBullet](live_bullet.md)\n",
            )
            rc_lc, out_lc, _ = _run_main(["--root", str(root), "--paths", "docs/list_code.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_lc, 1, out_lc)
            lc_details = [v["detail"] for v in json.loads(out_lc)["violations"]]
            self.assertEqual(len(lc_details), 3, lc_details)
            for want in ("after_bq.md", "after_exit.md", "live_bullet.md"):
                self.assertTrue(any(want in d for d in lc_details), (want, lc_details))

            # Literal backticks in inline/angle link destinations stay intact while inline code spans still mask links.
            (root / "docs" / "a`b`.md").write_bytes(b"# Ticks\n")
            (root / "docs" / "a`b.md").write_bytes(b"# OneTick\n")
            tick_doc = root / "docs" / "ticks.md"
            tick_doc.write_bytes(
                b"[Ticks](a`b`.md) [AngTicks](<a`b`.md>) [One](a`b.md) "
                b"`[Code](missing_in_code.md)` [`lbl`](target.md) [`a]b`](a`b`.md)\n"
                b"[BadTick](missing`tick`.md) [`code_lbl`](missing_code_lbl.md)\n",
            )
            rc_tk, out_tk, _ = _run_main(["--root", str(root), "--paths", "docs/ticks.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_tk, 1, out_tk)
            tk_vios = json.loads(out_tk)["violations"]
            self.assertEqual([(v["line"], v["code"]) for v in tk_vios], [(2, "broken_link"), (2, "broken_link")])
            self.assertIn("missing_code_lbl.md", tk_vios[0]["detail"])
            self.assertIn("missing`tick`.md", tk_vios[1]["detail"])

            # HTML5 named/numeric character references decode in one pass with backslash escapes before
            # splitting # fragments, ? queries, or percent-decoding.
            (root / "docs" / "foo&bar.md").write_bytes(b"# Amp\n")
            (root / "docs" / "foo-bar.md").write_bytes(b"# Dash\n")
            (root / "docs" / "foo&amp;bar.md").write_bytes(b"# EscAmp\n")
            (root / "docs" / "bar&baz.md").write_bytes(b"# BarBaz\n")
            (root / "docs" / "foo&").write_bytes(b"# DecoyTrunc\n")
            ent_good = root / "docs" / "ent_good.md"
            ent_good.write_bytes(
                b"# Entities\n"
                b"[Amp](foo&amp;bar.md) [AmpFrag](foo&amp;bar.md#sec) "
                b"[NumDash](foo&#45;bar.md) [HexFrag](target.md&#x23;sec) "
                b"[DecFrag](target.md&#35;sec) [EscLit](foo\\&amp;bar.md) "
                b"[FragOnly](&#x23;top) [Ext](https&#58;//example.invalid)\n",
            )
            rc_eg, out_eg, _ = _run_main(["--root", str(root), "--paths", "docs/ent_good.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_eg, 0, out_eg)

            ent_bad = root / "docs" / "ent_bad.md"
            ent_bad.write_bytes(
                b"# Bad Entities\n"
                b"[NoTrunc](foo&#x23;1.md)\n"
                b"[EscNotEnt](bar\\&amp;baz.md)\n"
                b"[EntEsc](&#46;&#46;/&#46;&#46;/outside_ent.md)\n"
                b"[EntFile](file&#58;///etc/passwd)\n"
                b"[EntZero](foo&#0;bar.md)\n",
            )
            rc_eb, out_eb, _ = _run_main(["--root", str(root), "--paths", "docs/ent_bad.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_eb, 1, out_eb)
            eb_vios = json.loads(out_eb)["violations"]
            self.assertEqual(len(eb_vios), 5, eb_vios)
            self.assertTrue(all(v["code"] == "broken_link" for v in eb_vios))
            self.assertIn("escapes", eb_vios[2]["detail"])
            self.assertIn("file URI", eb_vios[3]["detail"])

            # Raw NUL byte in destination produces structured violations (never uncaught ValueError).
            nul_doc = root / "docs" / "nul_raw.md"
            nul_doc.write_bytes(b"[raw](bad\x00.md)\n")
            rc_nul, out_nul, _ = _run_main(["--root", str(root), "--paths", "docs/nul_raw.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_nul, 1, out_nul)
            nul_codes = {v["code"] for v in json.loads(out_nul)["violations"]}
            self.assertIn("broken_link", nul_codes)
            self.assertIn("control_char", nul_codes)

            # UNC, drive-letter, and percent-encoded normalized drive destinations are rejected BEFORE
            # Path.resolve() and os.lstat() in BOTH root-level and nested documents!
            unc_payload = (
                b"[unc1](\\\\server\\share\\doc.md) [unc2](//server/share/doc.md) "
                b"[drv](C:\\temp\\doc.md) [drv_par](C:\\(foo)\\bar.md) "
                b"[esc_drv](C\\:/temp/doc.md) [esc_unc](\\/\\/server/share/doc.md) "
                b"[ent_drv](C&#58;/temp/doc.md) [ent_unc](&#x5c;&#x5c;server/share/doc.md) "
                b"[pct_drv](./C%3A/temp/doc.md) [sub_drv](sub/C%3A/temp/doc.md)\n"
            )
            (root / "unc.md").write_bytes(unc_payload)
            (root / "docs" / "index.md").write_bytes(unc_payload)
            real_resolve = Path.resolve
            real_lstat = os.lstat
            root_res = root.resolve()

            def _norm_root_key(path_str: str) -> str:
                n = os.path.normcase(os.path.normpath(path_str))
                return n.rstrip("\\/") if len(n) > 1 and not (len(n) == 3 and n[1] == ":") else n

            roots_norm = tuple({_norm_root_key(str(p)) for p in (root, root_res)})

            def _check_safe_fs(path_obj: object, fn_name: str) -> None:
                norm_s = _norm_root_key(os.fspath(path_obj))
                is_bare_drive = len(norm_s) == 2 and norm_s[1] == ":"
                for r in roots_norm:
                    if norm_s == r or (
                        not is_bare_drive
                        and r.startswith(norm_s if norm_s.endswith(os.sep) else norm_s + os.sep)
                    ):
                        return
                    pref = r if r.endswith(os.sep) else r + os.sep
                    if norm_s.startswith(pref):
                        tail = norm_s[len(pref):]
                        break
                else:
                    tail = norm_s
                tail_low = tail.lower()
                if ("server" in tail_low or "temp" in tail_low or "(foo)" in tail_low
                        or "c:" in tail_low or "d:" in tail_low or "other.md" in tail_low
                        or "sub" in tail_low.replace("\\", "/").split("/")):
                    raise AssertionError(f"{fn_name} called on network/drive link: {os.fspath(path_obj)}")

            def guard_resolve(self_path: Path, *args, **kwargs):
                _check_safe_fs(self_path, "Path.resolve")
                return real_resolve(self_path, *args, **kwargs)

            def guard_lstat(path_obj, *args, **kwargs):
                _check_safe_fs(path_obj, "os.lstat")
                return real_lstat(path_obj, *args, **kwargs)

            for unc_rel in ("unc.md", "docs/index.md"):
                with (
                    self.subTest(unc_doc=unc_rel),
                    mock.patch.object(Path, "resolve", autospec=True, side_effect=guard_resolve),
                    mock.patch.object(hygiene.os, "lstat", side_effect=guard_lstat),
                ):
                    rc_unc, out_unc, _ = _run_main(["--root", str(root), "--paths", unc_rel, "--json"], hermetic_git=True)
                self.assertEqual(rc_unc, 1, (unc_rel, out_unc))
                self.assertEqual([v["code"] for v in json.loads(out_unc)["violations"]], ["broken_link"] * 10, unc_rel)

            # Symlink containment and POSIX semantics: drive-qualified target component, trailing '/' or '/.'
            # directory requirements on regular files, and POSIX literal backslash targets (inside\t.md).
            (root / "inside").mkdir()
            (root / "inside" / "t.md").write_bytes(b"# T\n")
            inside_dir_str = str(root_res / "inside")
            inside_file_str = str(root_res / "inside" / "t.md")
            real_readlink = os.readlink
            fake_lnk_st = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            fake_links = {
                str(root_res / "drv_sym.md"): "inside/D:other.md",
                str(root_res / "drv_win.md"): "inside\\D:other.md",
                str(root_res / "file_slash.md"): "top.md/",
                str(root_res / "file_dot.md"): "top.md/.",
                str(root_res / "dir_slash"): "docs/",
                str(root_res / "bs_sym.md"): "inside\\t.md",
            }
            lstat_seen: list[str] = []

            def fake_lstat(path_obj, *args, **kwargs):
                s = os.fspath(path_obj)
                lstat_seen.append(s)
                _check_safe_fs(path_obj, "os.lstat")
                if s in fake_links:
                    return fake_lnk_st
                if hygiene.os.name == "posix" and s == inside_file_str and inside_dir_str not in lstat_seen:
                    raise FileNotFoundError(s)
                return real_lstat(path_obj, *args, **kwargs)

            def fake_readlink(path_obj, *args, **kwargs):
                s = os.fspath(path_obj)
                if s in fake_links:
                    return fake_links[s]
                return real_readlink(path_obj, *args, **kwargs)

            with (
                mock.patch.object(hygiene.os, "lstat", side_effect=fake_lstat),
                mock.patch.object(hygiene.os, "readlink", side_effect=fake_readlink),
                mock.patch.object(Path, "resolve", autospec=True, side_effect=guard_resolve),
            ):
                self.assertEqual(hygiene._resolve_worktree_path(root_res, "drv_sym.md"), (None, "path_escape"))
                self.assertNotIn(inside_dir_str, lstat_seen)
                self.assertEqual(hygiene._resolve_worktree_path(root_res, "top.md/"), (None, "missing"))
                self.assertEqual(hygiene._resolve_worktree_path(root_res, "top.md/."), (None, "missing"))
                self.assertEqual(hygiene._resolve_worktree_path(root_res, "file_slash.md"), (None, "missing"))
                self.assertEqual(hygiene._resolve_worktree_path(root_res, "file_dot.md"), (None, "missing"))
                self.assertEqual(hygiene._resolve_worktree_path(root_res, "dir_slash")[1], "ok")
                self.assertEqual(hygiene._resolve_worktree_path(root_res, "dir_slash/target.md")[1], "ok")
                lstat_seen.clear()
                with mock.patch.object(hygiene.os, "name", "posix"):
                    self.assertEqual(hygiene._resolve_worktree_path(root_res, "bs_sym.md"), (None, "missing"))
                    self.assertNotIn(inside_dir_str, lstat_seen)
                lstat_seen.clear()
                with mock.patch.object(hygiene.os, "name", "nt"):
                    self.assertEqual(hygiene._resolve_worktree_path(root_res, "drv_win.md"), (None, "path_escape"))
                    self.assertNotIn(inside_dir_str, lstat_seen)
                    self.assertEqual(hygiene._resolve_worktree_path(root_res, "bs_sym.md")[1], "ok")
                    self.assertIn(inside_dir_str, lstat_seen)

            # Path traversal in --paths and symlink outside root (direct and via sub/up -> .. + ..) are refused.
            rc_esc, out_esc, _ = _run_main(["--root", str(root), "--paths", "../outside.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_esc, 1, out_esc)
            self.assertEqual(json.loads(out_esc)["violations"][0]["code"], "path_escape")

            outside = Path(tmp) / "outside_secret.md"
            outside.write_bytes(b"# Outside\n")
            sym_root = root / "subroot"
            sym_root.mkdir()
            sym_link = sym_root / "escape.md"
            try:
                os.symlink(outside, sym_link)
            except (OSError, NotImplementedError):
                sym_link = None
            if sym_link is not None:
                rc_sym, out_sym, _ = _run_main(["--root", str(sym_root), "--paths", "escape.md", "--json"], hermetic_git=True)
                self.assertEqual(rc_sym, 1, out_sym)
                self.assertEqual(json.loads(out_sym)["violations"][0]["code"], "path_escape")

                (sym_root / "sub").mkdir()
                (sym_root / "sub" / "victim.md").write_bytes(b"# Decoy\n")
                (sym_root / "top.md").write_bytes(b"# Top\n")
                os.symlink("..", sym_root / "sub" / "up", target_is_directory=True)
                os.symlink("top.md/", sym_root / "top_slash.md")
                os.symlink("top.md/.", sym_root / "top_dot.md")
                (sym_root / "bad_sym_dotdot.md").write_bytes(b"[Target](sub/up/../victim.md)\n")
                (sym_root / "bad_sym_dirreq.md").write_bytes(b"[S](top_slash.md) [D](top_dot.md)\n")
                (sym_root / "ok_sym_internal.md").write_bytes(b"[Top](sub/up/top.md)\n")
                rc_sd, out_sd, _ = _run_main(["--root", str(sym_root), "--paths", "bad_sym_dotdot.md", "--json"], hermetic_git=True)
                self.assertEqual(rc_sd, 1, out_sd)
                sd_v = json.loads(out_sd)["violations"]
                self.assertEqual([v["code"] for v in sd_v], ["broken_link"])
                self.assertIn("escapes", sd_v[0]["detail"])
                rc_dr, out_dr, _ = _run_main(["--root", str(sym_root), "--paths", "bad_sym_dirreq.md", "--json"], hermetic_git=True)
                self.assertEqual(rc_dr, 1, out_dr)
                self.assertEqual([v["code"] for v in json.loads(out_dr)["violations"]], ["broken_link", "broken_link"])
                if os.name != "nt":
                    (sym_root / "inside").mkdir()
                    (sym_root / "inside" / "t.md").write_bytes(b"# T\n")
                    os.symlink("inside\\t.md", sym_root / "bs_literal.md")
                    (sym_root / "bad_sym_bs.md").write_bytes(b"[BS](bs_literal.md)\n")
                    rc_bs, out_bs, _ = _run_main(["--root", str(sym_root), "--paths", "bad_sym_bs.md", "--json"], hermetic_git=True)
                    self.assertEqual(rc_bs, 1, out_bs)
                    self.assertEqual([v["code"] for v in json.loads(out_bs)["violations"]], ["broken_link"])
                rc_so, out_so, _ = _run_main(["--root", str(sym_root), "--paths", "ok_sym_internal.md", "--json"], hermetic_git=True)
                self.assertEqual(rc_so, 0, out_so)

    def test_inline_code_and_bracket_parser_is_non_vacuous_and_linear(self) -> None:
        # Prefix with "x " so backticks are never parsed as a fenced code block opener;
        # verify trailing broken link is still discovered and 5k -> 40k scales linearly.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            probe = root / "probe.md"
            probe.write_bytes(("x " + ("`" * 20000) + " [caught](missing.md)\n").encode("ascii"))
            rc, out, _ = _run_main(["--root", str(root), "--paths", "probe.md", "--json"], hermetic_git=True)
            self.assertEqual(rc, 1, out)
            self.assertEqual([v["code"] for v in json.loads(out)["violations"]], ["broken_link"])

        def _time_parse(size: int) -> float:
            text = "x " + ("`a``b" * (size // 5)) + " " + ("[a](" * (size // 5)) + "x)\n"
            t0 = time.perf_counter()
            links = hygiene._iter_markdown_links(text)
            dt = time.perf_counter() - t0
            self.assertEqual(len(links), 1)
            return dt

        dt_small = max(_time_parse(5000), 1e-4)
        dt_large = _time_parse(40000)
        self.assertLess(dt_large, 0.5, f"40k parse too slow: {dt_large:.4f}s")
        self.assertLess(dt_large / dt_small, 25.0, f"superlinear scaling: 5k={dt_small:.4f}s 40k={dt_large:.4f}s")

        # Unmatched angle brackets inside parentheses and 40k-line unclosed titles must stay linear.
        t0_ang = time.perf_counter()
        self.assertEqual(hygiene._match_parens("(" + ("<" * 4000)), {})
        dt_ang = time.perf_counter() - t0_ang
        self.assertLess(dt_ang, 0.05, f"angle-bracket paren scan non-linear: {dt_ang:.4f}s")

        unclosed_title = '[r]: target.md "start\n' + ("plain line\n" * 40000)
        t0_title = time.perf_counter()
        self.assertEqual(hygiene._iter_markdown_links(unclosed_title), [])
        dt_title = time.perf_counter() - t0_title
        self.assertLess(dt_title, 0.5, f"40k-line unclosed title too slow: {dt_title:.4f}s")

        # Repeated blockquote+tab prefixes must strip in linear O(N) time with exact tab-stop columns.
        t0_bq = time.perf_counter()
        self.assertEqual(hygiene._strip_blockquotes(">\t" * 40000), (40000, 159998, "  "))
        dt_bq = time.perf_counter() - t0_bq
        self.assertLess(dt_bq, 0.5, f"40k blockquote+tab strip too slow: {dt_bq:.4f}s")

    def test_ref_def_cannot_interrupt_paragraph(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_bytes(b"# Root\n")
            (root / "cont_broken.md").write_bytes(b"> para\n> [r]: README.md\n>     [Ex](missing.md)\n")
            (root / "cont_plain.md").write_bytes(b"> para\n> [r]: missing.md\n")
            (root / "standalone.md").write_bytes(b"> [r]: missing.md\n")
            (root / "bq_interrupt.md").write_bytes(b"para\n> [r]: missing.md\n")

            rc1, out1, _ = _run_main(["--root", str(root), "--paths", "cont_broken.md", "--json"], hermetic_git=True)
            self.assertEqual(rc1, 1, out1)
            self.assertEqual([v["code"] for v in json.loads(out1)["violations"]], ["broken_link"])
            self.assertIn("missing.md", json.loads(out1)["violations"][0]["detail"])

            rc2, out2, _ = _run_main(["--root", str(root), "--paths", "cont_plain.md", "--json"], hermetic_git=True)
            self.assertEqual(rc2, 0, out2)
            self.assertEqual(json.loads(out2)["violations"], [])

            for rel in ("standalone.md", "bq_interrupt.md"):
                rc_s, out_s, _ = _run_main(["--root", str(root), "--paths", rel, "--json"], hermetic_git=True)
                self.assertEqual(rc_s, 1, (rel, out_s))
                self.assertEqual([v["code"] for v in json.loads(out_s)["violations"]], ["broken_link"], rel)

    def test_git_rev_symlinks_git_dir_isolation_and_autocrlf_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            seed = Path(tmp) / "seed"
            seed.mkdir()
            _git_hermetic(seed, "init", "-q")
            _git_hermetic(seed, "config", "user.name", "Tester")
            _git_hermetic(seed, "config", "user.email", "tester@example.invalid")
            _git_hermetic(seed, "config", "commit.gpgsign", "false")
            _git_hermetic(seed, "config", "core.autocrlf", "false")
            (seed / "docs").mkdir()
            (seed / "sub").mkdir()
            (seed / "sub" / "victim.md").write_bytes(b"# Decoy\n")
            (seed / "docs" / "target.md").write_bytes(b"# Target\n")
            (seed / "docs" / "foo(1).md").write_bytes(b"# Parens\n")
            (seed / "docs" / "foo&bar.md").write_bytes(b"# Amp\n")
            (seed / "docs" / "foo-bar.md").write_bytes(b"# Dash\n")
            (seed / "docs" / "foo&amp;bar.md").write_bytes(b"# EscAmp\n")
            (seed / "docs" / "foo&").write_bytes(b"# Decoy\n")
            (seed / "docs" / "a`b`.md").write_bytes(b"# Ticks\n")
            (seed / "docs" / "guide.md").write_bytes(
                b"# Guide\nSee [Target](target.md), [Esc](foo\\(1\\).md), [Alias](ok_alias.md), "
                b"[Amp](foo&amp;bar.md#sec), [Dash](foo&#45;bar.md), [Hex](target.md&#x23;sec), "
                b"[EscAmp](foo\\&amp;bar.md), [Ticks](a`b`.md), [Ang](<a`b`.md>), and [`lbl`](target.md).\n\n"
                b"> ~~~markdown\n> [Example](missing_quoted.md)\n> ~~~\n\n"
                b"- ~~~markdown\n  [ListEx](missing_list.md)\n  ~~~\n\n"
                b">     [Indented](missing_indent.md)\n"
            )
            (seed / "docs" / "link_ent_bad.md").write_bytes(
                b"# EntBad\n[NoTrunc](foo&#x23;1.md) [Esc](&#46;&#46;/&#46;&#46;/outside.md)\n"
            )
            (seed / "docs" / "link_dangling.md").write_bytes(b"# Dangling\nSee [D](dangling_sym.md).\n")
            (seed / "docs" / "link_escape.md").write_bytes(b"# Escape\nSee [E](escape_sym.md).\n")
            (seed / "docs" / "link_chained.md").write_bytes(b"# Chained\nSee [C](../chained_alias.md).\n")
            (seed / "docs" / "link_dirreq.md").write_bytes(b"# DirReq\nSee [S](slash_file_sym.md) [D](dot_file_sym.md).\n")
            (seed / "docs" / "link_drv.md").write_bytes(b"# Drive\nSee [V](drv_sym.md).\n")
            (seed / "docs" / "dirty_crlf.md").write_bytes(b"# Dirty\r\nLine\r\n")
            (seed / "docs" / "dirty_tws.md").write_bytes(b"# Trailing   \n")
            _git_hermetic(seed, "add", "-A")

            # Stage real Git mode-120000 symlink entries (including chained sub/up -> .. escape).
            for rel_sym, target_bytes in (
                ("docs/ok_alias.md", b"target.md"),
                ("docs/dangling_sym.md", b"nonexistent.md"),
                ("docs/escape_sym.md", b"../../outside.md"),
                ("docs/slash_file_sym.md", b"target.md/"),
                ("docs/dot_file_sym.md", b"target.md/."),
                ("docs/drv_sym.md", b"inside/D:other.md"),
                ("sub/up", b".."),
                ("chained_alias.md", b"sub/up/../victim.md"),
            ):
                oid = _git_hermetic(seed, "hash-object", "-w", "--stdin", stdin=target_bytes).stdout.decode().strip()
                _git_hermetic(seed, "update-index", "--add", "--cacheinfo", f"120000,{oid},{rel_sym}")
            _git_hermetic(seed, "commit", "-q", "--no-verify", "-m", "seed docs and symlinks")

            # Valid internal mode-120000 symlink passes; working-tree deletion does not affect --rev HEAD.
            (seed / "docs" / "guide.md").unlink()
            rc_rev, out_rev, _ = _run_main(["--root", str(seed), "--rev", "HEAD", "--paths", "docs/guide.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_rev, 0, out_rev)

            # Dangling, escaping, drive-qualified, and file-as-dir mode-120000 symlinks fail in --rev HEAD.
            for bad_rel, expected_codes in (
                ("docs/link_dangling.md", ["broken_link"]),
                ("docs/link_escape.md", ["broken_link"]),
                ("docs/link_chained.md", ["broken_link"]),
                ("docs/link_dirreq.md", ["broken_link", "broken_link"]),
                ("docs/link_ent_bad.md", ["broken_link", "broken_link"]),
                ("docs/link_drv.md", ["broken_link"]),
                ("docs/drv_sym.md", ["path_escape"]),
                ("docs/escape_sym.md", ["path_escape"]),
                ("chained_alias.md", ["path_escape"]),
            ):
                rc_s, out_s, _ = _run_main(["--root", str(seed), "--rev", "HEAD", "--paths", bad_rel, "--json"], hermetic_git=True)
                self.assertEqual(rc_s, 1, (bad_rel, out_s))
                v_list = json.loads(out_s)["violations"]
                self.assertEqual([v["code"] for v in v_list], expected_codes, bad_rel)
                if bad_rel == "docs/link_drv.md":
                    self.assertIn("escapes", v_list[0]["detail"])

            # Committed CRLF and trailing whitespace fail --rev HEAD.
            rc_cr, out_cr, _ = _run_main(["--root", str(seed), "--rev", "HEAD", "--paths", "docs/dirty_crlf.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_cr, 1, out_cr)
            self.assertEqual([v["code"] for v in json.loads(out_cr)["violations"]], ["crlf_or_cr"])

            rc_tws, out_tws, _ = _run_main(["--root", str(seed), "--rev", "HEAD", "--paths", "docs/dirty_tws.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_tws, 1, out_tws)
            self.assertEqual([v["code"] for v in json.loads(out_tws)["violations"]], ["trailing_whitespace"])

            # Inherited GIT_DIR pointing at seed must NOT redirect --rev HEAD for an unrelated or second root!
            unrelated = Path(tmp) / "not_a_repo"
            unrelated.mkdir()
            poisoned_env = _hermetic_git_env({"GIT_DIR": str(seed / ".git"), "GIT_WORK_TREE": str(seed)})
            proc_poison = subprocess.run(
                [sys.executable, "-X", "utf8", "-B", str(ROOT / "tools" / "check_public_hygiene.py"),
                 "--root", str(unrelated), "--rev", "HEAD", "--paths", "docs/guide.md", "--json"],
                cwd=ROOT, env=poisoned_env, capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(proc_poison.returncode, 2, proc_poison.stdout + proc_poison.stderr)
            self.assertIn("ERROR:", proc_poison.stderr)

            other_repo = Path(tmp) / "other_repo"
            other_repo.mkdir()
            _git_hermetic(other_repo, "init", "-q")
            _git_hermetic(other_repo, "config", "user.name", "Tester")
            _git_hermetic(other_repo, "config", "user.email", "tester@example.invalid")
            _git_hermetic(other_repo, "config", "commit.gpgsign", "false")
            (other_repo / "only_other.md").write_bytes(b"# Other\n")
            _git_hermetic(other_repo, "add", "-A")
            _git_hermetic(other_repo, "commit", "-q", "--no-verify", "-m", "other")
            other_sha = _git_hermetic(other_repo, "rev-parse", "HEAD").stdout.decode().strip()
            proc_other = subprocess.run(
                [sys.executable, "-X", "utf8", "-B", str(ROOT / "tools" / "check_public_hygiene.py"),
                 "--root", str(other_repo), "--rev", "HEAD", "--paths", "only_other.md", "--json"],
                cwd=ROOT, env=poisoned_env, capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(proc_other.returncode, 0, proc_other.stdout + proc_other.stderr)
            self.assertEqual(json.loads(proc_other.stdout)["rev"], other_sha)

            # Invalid --rev exits 2.
            rc_bad_rev, _out_br, err_br = _run_main(["--root", str(seed), "--rev", "no-such-ref-xyz"], hermetic_git=True)
            self.assertEqual(rc_bad_rev, 2)
            self.assertIn("ERROR:", err_br)

            # Autocrlf=true checkout of LF-committed target.md stays clean on Windows; committed CRLF fails.
            clone = Path(tmp) / "clone_crlf"
            _git_hermetic(Path(tmp), "-c", "core.autocrlf=true", "-c", "core.eol=crlf", "clone", "-q", str(seed), str(clone))
            _git_hermetic(clone, "config", "core.autocrlf", "true")
            if os.name == "nt":
                self.assertIn(b"\r\n", (clone / "docs" / "target.md").read_bytes())
                rc_wt, out_wt, _ = _run_main(["--root", str(clone), "--paths", "docs/target.md", "--json"], hermetic_git=True)
                self.assertEqual(rc_wt, 0, out_wt)
            rc_cl_cr, out_cl_cr, _ = _run_main(["--root", str(clone), "--paths", "docs/dirty_crlf.md", "--json"], hermetic_git=True)
            self.assertEqual(rc_cl_cr, 1, out_cl_cr)
            self.assertIn("crlf_or_cr", {v["code"] for v in json.loads(out_cl_cr)["violations"]})

    def test_cli_subprocess_and_ci_gate_accounting(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", str(ROOT / "tools" / "check_public_hygiene.py"), "--rev", "HEAD", "--json"],
            cwd=ROOT, env=_hermetic_git_env(), capture_output=True, text=True, check=False, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["checked_count"], len(hygiene.DEFAULT_PUBLIC_DOCS))

        rc_pass, out_pass, _ = _run_main(
            ["--paths", "tools/check_public_hygiene.py", "tools/_public_hygiene_md.py"],
            hermetic_git=True, keep_system=True,
        )
        self.assertEqual(rc_pass, 0, out_pass)
        self.assertTrue(out_pass.startswith("PASS:"), out_pass)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "bad.md").write_bytes(b"# Bad   \n")
            rc_fail, out_fail, _ = _run_main(["--root", tmp, "--paths", "bad.md"], hermetic_git=True)
            self.assertEqual(rc_fail, 1, out_fail)
            self.assertTrue(out_fail.startswith("FAIL:"), out_fail)
            self.assertIn("[trailing_whitespace]", out_fail)

        accounted = ci_gate.assert_tests_accounted()
        self.assertIn("tools/test_public_hygiene.py", accounted)


if __name__ == "__main__":
    unittest.main()
