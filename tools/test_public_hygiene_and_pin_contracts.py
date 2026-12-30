"""Offline contracts for public documents, product pins and release licence files."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import check_product_pin as pin
from tools import check_public_hygiene as hygiene
from tools.release import licence_checks as licence


def _diagnostic_text(value):
    # Under an ASCII filesystem encoding, undecodable path bytes become surrogates.
    return str(value).encode("utf-8", "backslashreplace").decode("utf-8")


class FixtureTree(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def python(self, expected, *args, mode=None):
        mode = mode or ("utf8" if sys.flags.utf8_mode else "utf8=0")
        proc = subprocess.run(
            [sys.executable, "-X", mode, "-B", *args], cwd=ROOT,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            capture_output=True, encoding="utf-8", timeout=30,
        )
        self.assertEqual(proc.returncode, expected, (proc.stdout, proc.stderr))
        if expected != 2:
            self.assertEqual(proc.stderr, "")
        return proc


class HygieneContracts(FixtureTree):
    def check(self, data, rel="docs/guide.md", **options):
        raw = data if isinstance(data, bytes) else data.encode("ascii")
        return hygiene.check_document_bytes(rel, raw, self.root, **options)

    def test_bom_detection_consumes_only_the_full_signature(self):
        for signature, codec in (
            (b"\xef\xbb\xbf", "utf-8"),
            (b"\xff\xfe", "utf-16-le"),
            (b"\xfe\xff", "utf-16-be"),
            (b"\xff\xfe\x00\x00", "utf-32-le"),
            (b"\x00\x00\xfe\xff", "utf-32-be"),
        ):
            with self.subTest(codec=codec):
                self.assertEqual(self.check(signature + b"ok\n"), [
                    ("docs/guide.md", 1, "bom", f"unexpected {codec} byte-order mark"),
                ])

    def test_byte_rules_and_line_numbers_after_mixed_endings(self):
        self.assertEqual(self.check("a\tb\n\n"), [])
        self.assertEqual(self.check(b""), [("docs/guide.md", 1, "empty_file", "document is empty")])
        found = self.check(b"ok\nbad \t\r\n\x00\n\x7f\r\xff\nlast ")
        self.assertCountEqual([(v.line, v.code) for v in found], [
            (2, "crlf_or_cr"), (2, "trailing_whitespace"), (3, "control_char"),
            (4, "control_char"), (5, "non_ascii"),
            (6, "missing_trailing_lf"), (6, "trailing_whitespace"),
        ])

    def test_host_and_process_token_boundaries(self):
        # Assemble positive examples so this file itself passes the public checker.
        hosts = (
            "C:" + r"\Users\fixture", "d:/" + "users/fixture", "/" + "home/fixture",
            "file:///" + "Users/fixture", "WSL.exe" + " -d demo",
            "100." + "64.0.0", "100." + "127.255.255",
        )
        jargon = (
            "Entry " + "123", "m" + "10", "M" + "999", "PRRT" + "_kw-example", "sw-" + "push12",
            "liaison-" + "alignment", "csl-" + "research", "CSL" + "-42", "W3." + "2a",
        )
        for code, tokens in (("local_host_path", hosts), ("internal_jargon", jargon)):
            with self.subTest(code=code):
                found = self.check("\n".join(tokens) + "\n")
                self.assertEqual([(v.line, v.code) for v in found],
                                 [(n, code) for n in range(1, len(tokens) + 1)])
        self.assertEqual(self.check(
            "Entry 12 Entry 1234 M1 M1234 XM12 W3.2ab\n"
            "100.63.255.255 100.128.0.0 100.64.256.0 100.64.1.2.3 v100.64.1.2\n"
            "https://example.invalid/home/fixture ~/work wsl --help\n"
        ), [])

    def test_aliases_and_link_separators_share_one_clean_report(self):
        target = self.write("docs/assets/a (1).md", "Target\n")
        self.write("docs/start.MD", (
            "[posix](assets/a%20(1).md?view=1#top)\n"
            "[windows](<assets\\a (1).md>) [parent](../NOTICE) [dir](assets/)\n"
            "[here](#here) [web](https://example.invalid) [empty]()\n"
        ))
        self.write("NOTICE", "[plain text](missing)\n")
        paths = [r".\docs\start.MD", " docs//./start.MD ", "docs/assets/../start.MD", "NOTICE"]
        report = hygiene.run_check(self.root, paths)
        self.assertEqual(report, {
            "ok": True, "checked_count": 2, "checked_paths": ["NOTICE", "docs/start.MD"],
            "violation_count": 0, "violations": [], "rev": None, "root": self.root.as_posix(),
        })
        result = self.python(0, hygiene.__file__, "--root", self.root, "--json", "--paths", *paths)
        self.assertEqual(json.loads(result.stdout), report)
        target.unlink()
        broken = hygiene.run_check(self.root, paths)
        self.assertEqual([(v["path"], v["line"], v["code"]) for v in broken["violations"]], [
            ("docs/start.MD", 1, "broken_link"), ("docs/start.MD", 2, "broken_link"),
        ])

    def test_separator_variants_preserve_unresolved_components(self):
        self.write("docs/guide.md", "OK\n")
        for sep in ("/", "\\"):
            for component in (".", "missing/..", "guide.md/.."):
                path = f"docs/{component}/guide.md".replace("/", sep)
                with self.subTest(path=path):
                    result = hygiene.run_check(self.root, [path])
                    if component == ".":
                        self.assertEqual(result["checked_paths"], ["docs/guide.md"])
                        self.assertEqual(result["violations"], [])
                    else:
                        label = f"docs/{component}/guide.md"
                        self.assertEqual(result["checked_paths"], [label])
                        self.assertEqual([(v["path"], v["code"]) for v in result["violations"]],
                                         [(label, "missing_file")])

    def test_rooted_and_escaping_inputs_are_never_checked(self):
        for path in ("", "  ", ".", "a/..", "..", "../doc", r"a\..\..\doc", "/doc",
                     r"\doc", r"\\server\share", r"C:\doc", "d:doc", "a\0b"):
            with self.subTest(path=path):
                report = hygiene.run_check(self.root, [path])
                self.assertFalse(report["ok"])
                self.assertEqual(report["checked_paths"], [])
                self.assertEqual(report["violations"], [{
                    "path": path, "line": 0, "code": "path_escape",
                    "detail": "path must be relative and stay inside root",
                }])

    def test_failing_tree_is_sorted_and_checks_components_before_dotdot(self):
        self.write("docs/a.md", "ok\n[link](gone) \n")
        self.write("empty", b"")
        paths = ["empty", "docs", "missing/../empty", r"docs\a.md", "empty/../empty", "docs/a.md"]
        report = hygiene.run_check(self.root, paths)
        self.assertFalse(report["ok"])
        self.assertEqual(report["checked_count"], 5)
        self.assertEqual(report["violation_count"], 6)
        self.assertEqual([(v["path"], v["line"], v["code"]) for v in report["violations"]], [
            ("docs", 0, "missing_file"), ("docs/a.md", 2, "broken_link"),
            ("docs/a.md", 2, "trailing_whitespace"), ("empty", 1, "empty_file"),
            ("empty/../empty", 0, "missing_file"), ("missing/../empty", 0, "missing_file"),
        ])
        result = self.python(1, hygiene.__file__, "--root", self.root, "--json", "--paths", *reversed(paths))
        self.assertEqual(json.loads(result.stdout), report)

    def test_revision_error_is_distinct_from_document_failure(self):
        result = self.python(2, hygiene.__file__, "--root", self.root, "--rev", "HEAD", "--json")
        report = json.loads(result.stdout)
        self.assertFalse(report["ok"])
        self.assertEqual(report["rev"], "HEAD")
        self.assertEqual(report["violations"], [])
        self.assertIn("not a git repository root", report["error"])
        self.assertEqual(result.stderr, f"ERROR: {_diagnostic_text(report['error'])}\n")

    def test_link_rejections_include_decoded_destinations(self):
        self.write("docs/guide.md", "ok\n")
        for dest, reason in (
            ("../../outside", "escapes repository root"),
            ("..%5C..%5Coutside", "escapes repository root"),
            ("&#47;root", "rooted or drive-letter"),
            ("a/%43%3A/file", "rooted, UNC, or drive-letter"),
            ("//server/file", "UNC or scheme-relative"),
            (r"\\server\file", "UNC or scheme-relative"),
            (r"D:\file", "drive-letter"), ("file&colon;///doc", "file URI"),
            ("guide.md%00", "encoded NUL"), ("guide.md/", "unresolved link target"),
        ):
            with self.subTest(dest=dest):
                found = self.check(f"Intro\n[link]({dest})\n")
                self.assertEqual([(v.line, v.code) for v in found], [(2, "broken_link")])
                self.assertIn(reason, found[0].detail)

    def test_multiline_links_and_first_reference_definition_win(self):
        found = self.check(
            '[two\nlines](\n  missing.md\n  "title [ignore](hidden)")\n\n'
            '[Key]:\n  icon.png\n  "caption"\n[KEY]: shadow.png\n\n![pic][key]\n'
        )
        self.assertEqual([(v.line, v.code, v.detail) for v in found], [
            (2, "broken_link", "unresolved link target: missing.md"),
            (7, "broken_link", "unresolved link target: icon.png"),
        ])

    def test_masked_links_resume_at_block_and_inline_boundaries(self):
        for prefix in (
            "~~~~txt\n~~~\n[hidden](a)\n~~~~\n",
            "````text\n~~~~\n[hidden](b)\n`````\n",
            "> ~~~\n> [hidden](c)\n",
            "    [hidden](d)\n\n",
            "<!--\n[hidden](e)\n-->\n",
            "text <!-- [hidden](f)\n[hidden](g) --> ",
            "``code\n[hidden](h)`` ",
        ):
            with self.subTest(prefix=prefix):
                found = self.check(prefix + "[visible](live.md)\n")
                self.assertEqual(found, [
                    ("docs/guide.md", prefix.count("\n") + 1, "broken_link",
                     "unresolved link target: live.md"),
                ])

    def test_unclosed_blocks_hide_links_but_do_not_exempt_raw_text(self):
        for opener in ("~~~", "<!--"):
            with self.subTest(opener=opener):
                found = self.check(opener + "\n[ignore](absent) M" + "12 100." + "64.1.2 \n")
                self.assertCountEqual([(v.line, v.code) for v in found], [
                    (2, "local_host_path"), (2, "internal_jargon"), (2, "trailing_whitespace"),
                ])

    def test_commit_links_use_snapshot_even_if_disk_disagrees(self):
        self.write("docs/disk.md", "ok\n")
        found = self.check(
            "[disk](disk.md) [commit](other.md) [alias](alias) [loop](loop)\r\n",
            commit_blobs={"docs/other.md": "blob"},
            commit_symlinks={"docs/alias": "one", "docs/loop": "two"},
            sym_targets={"docs/alias": "other.md", "docs/loop": "loop"},
        )
        self.assertEqual([(v.code, v.detail) for v in found], [
            ("crlf_or_cr", "carriage return found (LF required)"),
            ("broken_link", "unresolved link target: disk.md"),
            ("broken_link", "unresolved link target: loop"),
        ])


class ProductPinContracts(FixtureTree):
    def setUp(self):
        super().setUp()
        self.pinned = {
            "format": "csl-product-pin/v1",
            "repository": "CSL-Laboratories/csl-" + "research",
            "status": "pinned",
            "commit": "0123456789abcdef" * 2 + "deadbeef",
            "sha256": "0123456789abcdef" * 4,
            "path": "contracts/PRODUCT.md",
            "claim": "Exact bytes.",
            "limitations": "Fixture only.",
        }
        self.awaiting = dict(self.pinned, status="awaiting", path=None, commit=None, sha256=None, claim=None)

    def run_pin(self, data, expected, *options):
        path = self.write("pin.json", data if isinstance(data, bytes) else json.dumps(data))
        return self.python(expected, pin.__file__, "--pin", path, *options).stdout

    def test_only_the_exact_format_version_is_accepted(self):
        for version in ("v0", "v2", "v01", "1", "V1", "v1.0", "v1\n", "v1/extra"):
            with self.subTest(version=version):
                data = dict(self.pinned, format="csl-product-pin/" + version)
                self.assertEqual(pin.errors(data), ["format must be 'csl-product-pin/v1'"])
        for wrong in (1, "csl-product-pin/v2"):
            with self.subTest(wrong=wrong):
                self.assertEqual(self.run_pin(dict(self.pinned, format=wrong), 1),
                                 "FAIL: format must be 'csl-product-pin/v1'\n")

    def test_required_keys_and_unknown_keys_reported_together_in_order(self):
        data = dict(self.awaiting, version=1, accepted=True)
        del data["sha256"], data["claim"]
        self.assertEqual(self.run_pin(data, 1),
                         "FAIL: missing keys: claim, sha256\nFAIL: unknown keys: accepted, version\n")
        self.assertEqual(self.run_pin(dict(self.pinned, extra=None), 1), "FAIL: unknown keys: extra\n")
        for value in (None, [], False, "pinned", 1):
            with self.subTest(value=value):
                self.assertEqual(pin.errors(value), ["pin must be a JSON object"])

    def test_status_controls_all_four_fields_and_vault_access(self):
        self.assertEqual(self.run_pin(self.pinned, 0), "PASS: product pin is pinned\n")
        self.assertEqual(self.run_pin(self.awaiting, 0, "--vault", self.root / "absent"),
                         "PASS: product pin is awaiting\n")
        for key in ("path", "commit", "sha256", "claim"):
            with self.subTest(key=key):
                self.assertEqual(pin.errors({**self.awaiting, key: self.pinned[key]}),
                                 [f"{key} must be null while status is awaiting"])
        self.assertEqual(pin.errors(dict(self.pinned, status="accepted")),
                         ["status must be 'awaiting' or 'pinned'"])

    def test_missing_pin_key_is_invalid_even_when_its_value_would_be_null(self):
        for key in self.awaiting:
            with self.subTest(key=key):
                data = self.awaiting.copy()
                del data[key]
                self.assertIn(f"missing keys: {key}", pin.errors(data))

    def test_pinned_field_types_lengths_and_case(self):
        for key, size, problem in (
            ("commit", 40, "commit must be a full 40-hex lowercase SHA"),
            ("sha256", 64, "sha256 must be 64 lowercase hex characters"),
        ):
            good = "a" * size
            for bad in (None, 0, good[:-1], good + "0", good.upper(), good + "\n", "g" * size):
                with self.subTest(key=key, bad=bad):
                    self.assertEqual(pin.errors({**self.pinned, key: bad}), [problem])
        for key in ("claim", "limitations"):
            for bad in ("", " \t\n", None, []):
                with self.subTest(key=key, bad=bad):
                    self.assertEqual(pin.errors({**self.pinned, key: bad}),
                                     [f"{key} must be a non-empty string"])
        self.assertEqual(pin.errors(dict(self.pinned, repository="other")),
                         [f"repository must be {self.pinned['repository']!r}"])

    def test_path_segments_and_unsafe_text(self):
        for path in ("", None, False, "/a", "a/", "a//b", "./a", "a/../b", r"a\b", ".."):
            with self.subTest(path=path):
                reason = "a relative posix path inside the repository" if path else "a non-empty string"
                self.assertEqual(pin.errors(dict(self.pinned, path=path)), [f"path must be {reason}"])
        for char in ("\0", "\n", "\x7f", "\x85", "\ud800"):
            with self.subTest(char=ascii(char)):
                self.assertEqual(pin.errors(dict(self.pinned, path=f"a{char}b")),
                                 ["path must not contain control characters or lone surrogates"])

    def test_missing_unreadable_json_and_usage_have_distinct_exits(self):
        missing = self.root / "missing.json"
        result = self.python(1, pin.__file__, "--pin", missing)
        self.assertTrue(result.stdout.startswith(f"FAIL: cannot read {_diagnostic_text(missing)}: "))
        pin_path = _diagnostic_text(self.root / "pin.json")
        for data in (b"{", b'{"x":"\xff"}', b"\xef\xbb\xbf{}"):
            with self.subTest(data=data):
                output = self.run_pin(data, 1)
                self.assertTrue(output.startswith(f"FAIL: cannot read {pin_path}: "))
        usage = self.python(2, pin.__file__, "--pin")
        self.assertEqual(usage.stdout, "")
        self.assertIn("--pin", usage.stderr)

    def test_vault_compares_exact_bytes_and_uses_pinned_object(self):
        blob = b"line\r\n\xff"
        data = dict(self.pinned, sha256=hashlib.sha256(blob).hexdigest())
        spec = f"{data['commit']}:{data['path']}"
        with mock.patch.object(pin.subprocess, "run") as git:
            git.return_value.stdout = blob
            self.assertEqual(pin.vault_errors(data, self.root), [])
            git.assert_called_once_with(
                ["git", "-C", str(self.root), "cat-file", "blob", spec],
                check=True, capture_output=True, timeout=pin.GIT_TIMEOUT_SECONDS,
            )
            git.return_value.stdout = blob.replace(b"\r\n", b"\n")
            mismatch, = pin.vault_errors(data, self.root)
            self.assertIn(f"sha256 mismatch for {spec}", mismatch)
            git.side_effect = subprocess.CalledProcessError(1, "git", stderr=b"missing blob\n")
            self.assertEqual(pin.vault_errors(data, self.root),
                             [f"cannot read {spec} from {_diagnostic_text(self.root)}: missing blob"])


class LicenceContracts(FixtureTree):
    def setUp(self):
        super().setUp()
        for name in ("LICENSE", "NOTICE", "CONTRIBUTING.md", "SECURITY.md"):
            self.write(name, (ROOT / name).read_bytes().replace(b"\r\n", b"\n"))
        self.notice = (self.root / "NOTICE").read_bytes()

    def test_project_metadata_and_packaged_licence_files_agree(self):
        with (ROOT / "pyproject.toml").open("rb") as source:
            metadata = tomllib.load(source)
        project = metadata["project"]
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertCountEqual(project["license-files"], ["LICENSE", "NOTICE"])
        included = metadata["tool"]["uv"]["build-backend"]["source-include"]
        for name in project["license-files"]:
            self.assertIn(name, included)
            packaged = (ROOT / "core" / "recursion_core" / name).read_bytes()
            self.assertEqual(packaged.replace(b"\r\n", b"\n"), (self.root / name).read_bytes())
        self.assertEqual(self.notice.decode("utf-8"), licence.NOTICE_TEXT)
        self.assertEqual(licence.NOTICE_TEXT.splitlines()[:2], ["Recursion", licence.COPYRIGHT])
        self.assertEqual(licence.COPYRIGHT.split(" ", 2)[2], licence.HOLDER)
        self.assertEqual(licence.release_problems(self.root), [])

    def test_notice_normalizes_endings_and_reports_first_changed_line(self):
        for ending in (b"\n", b"\r\n", b"\r"):
            with self.subTest(ending=ending):
                self.write("NOTICE", self.notice.replace(b"\n", ending))
                self.assertEqual(licence.notice_problems(self.root), [])
        for data, line in (
            (b"", 1), (b"\xef\xbb\xbf" + self.notice, 1), (b"\xff" + self.notice, 1),
            (self.notice.replace(b"Copyright", b"Copyright (c)"), 2),
            (self.notice.replace(b"\n\n", b"\n \n"), 3),
            (self.notice.replace(b"2.0", b"2.1"), 4),
            (self.notice + b"extra\n", 7), (self.notice.rstrip(b"\n"), 7),
        ):
            with self.subTest(data=data):
                self.write("NOTICE", data)
                self.assertEqual(licence.notice_problems(self.root), [
                    f"NOTICE is not NOTICE_TEXT (from line {line}): the holder is HOLDER and nothing is added",
                ])

    def test_wrong_license_and_missing_notice_are_both_reported(self):
        data = (self.root / "LICENSE").read_bytes()
        self.write("LICENSE", data.replace(b"\n", b"\r\n"))
        (self.root / "NOTICE").unlink()
        self.assertEqual(licence.problems(self.root), [
            "LICENSE is not the published Apache License 2.0 text, byte for byte",
            "NOTICE is missing",
        ])

    def test_multiline_holder_and_copyright_in_comments_and_code(self):
        wrapped = licence.HOLDER.replace(" ", "\n")
        self.write("CONTRIBUTING.md", f"<!-- {licence.COPYRIGHT} -->\nCopyright holder\nis {wrapped}.\n")
        self.assertEqual(licence.holder_problems(self.root), [])
        self.write("CONTRIBUTING.md", "<!-- Copyright holders\nare Other. -->\n~~~\n\u00a9 Other\n~~~\n")
        self.assertEqual(licence.holder_problems(self.root), [
            "CONTRIBUTING.md has a copyright line that is not COPYRIGHT (line 4)",
            "CONTRIBUTING.md names a copyright holder that is not HOLDER (line 1)",
        ])

    def test_hidden_sign_off_heading_does_not_count(self):
        for opener in ("<!--\n", "~~~~\n"):
            with self.subTest(opener=opener):
                self.write("CONTRIBUTING.md", opener + licence.SIGN_OFF_HEADING + licence.SIGN_OFF)
                self.assertEqual(licence.contributing_problems(self.root), [
                    "CONTRIBUTING.md's sign-off heading is not a line of its own outside comments and fences",
                ])

    def test_release_adds_contact_policy_to_otherwise_valid_metadata(self):
        contact = "reports@example.invalid"
        security = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        self.write("SECURITY.md", security.replace(licence.CONTACT, contact))
        with mock.patch.object(licence, "CONTACT", contact):
            self.assertEqual(licence.problems(self.root), [])
            problem, = licence.release_problems(self.root)
            self.assertIn("SECURITY.md's contact (CONTACT) is not an address", problem)

    def test_release_diagnostics_in_both_interpreter_encoding_modes(self):
        # The copyright sign needs UTF-8 decoding even when the locale defaults to ASCII.
        self.write("NOTICE", self.notice.replace(b"Copyright", b"\xc2\xa9"))
        probe = (
            "import json, sys\n"
            "from tools.release import licence_checks as lc\n"
            "print(json.dumps([sys.flags.utf8_mode, lc.release_problems(sys.argv[1])]))"
        )
        for mode, flag in (("utf8", 1), ("utf8=0", 0)):
            with self.subTest(mode=mode):
                result = self.python(0, "-c", probe, self.root, mode=mode)
                self.assertEqual(json.loads(result.stdout), [flag, [
                    "NOTICE is not NOTICE_TEXT (from line 2): the holder is HOLDER and nothing is added",
                    "NOTICE has a copyright line that is not COPYRIGHT (line 2)",
                ]])


if __name__ == "__main__":
    unittest.main()
