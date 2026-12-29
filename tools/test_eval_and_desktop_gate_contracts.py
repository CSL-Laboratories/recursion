#!/usr/bin/env python3
"""Offline CLI contracts for the eval, desktop, public scope and product pin gates."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from functools import cached_property
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


class Sandbox(unittest.TestCase):
    """Run unmodified scripts with their repository-relative defaults in a fresh tree."""

    def setUp(self):
        self.scratch = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.scratch / "fixture repo"
        self.tool = self.write("tools/" + self.script, Path(__file__).with_name(self.script).read_bytes())
        # Even a caller inside a Git hook must not redirect the index or object store.
        self.env = {k: v for k, v in os.environ.items()
                    if not k.upper().startswith(("GIT_", "PYTHON"))}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0",
                        PYTHONIOENCODING="utf-8:surrogateescape", PYTHONNOUSERSITE="1",
                        NO_COLOR="1", PYTHON_COLORS="0")

    def write(self, rel, data):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def cli(self, *args, code=0):
        flags = ["-X", "gil=0"] if sys._xoptions.get("gil") == "0" else []
        cmd = [sys.executable, *flags, "-X", f"utf8={sys.flags.utf8_mode}", "-B", self.tool, *args]
        result = subprocess.run(cmd, cwd=self.root, env=self.env, capture_output=True,
                                encoding="utf-8", timeout=45)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        return result.stdout

    @cached_property
    def entrypoint(self):
        # Load the fixture copy once per test so __file__, ROOT and PIN agree.
        return runpy.run_path(str(self.tool))["main"]

    def main(self, *args, code=0):
        # Repeated cases share the interpreter. Git and the checks still run as
        # real processes with the same isolated environment as the CLI tests.
        with (patch.dict(os.environ, self.env, clear=True),
              redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err):
            result = self.entrypoint(list(args))
        self.assertEqual(result, code, out.getvalue() + err.getvalue())
        self.assertEqual(err.getvalue(), "")
        return out.getvalue()

    def git(self, *args, data=b""):
        result = subprocess.run(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
             "-c", "core.autocrlf=false", "-c", "core.attributesFile=", "-c", "core.excludesFile=", *args],
            cwd=self.repo, env=self.env, input=data, capture_output=True, timeout=45,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.decode("utf-8").strip()

    def init_repo(self, path):
        self.repo = path
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "--template=", "--object-format=sha1")

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")


FROZEN = {
    "FROZEN.sha256": ("PROTOCOL.md", "analyze.py", "passk.py"),
    "competition/FROZEN.sha256": (
        "competition/COMPETITION-PROTOCOL.md", "competition/attribution.py",
        "competition/receipt.py", "competition/supervisor.py", "scorecard/stats.py",
    ),
}
EVAL = "eval/tests/tests_score.py"
DESKTOP = "desktop/tests/check_view.py"
CHECK_C = "tools/check_c_trial.py"
CHECK = """\
from pathlib import Path
import unittest

class Contract(unittest.TestCase):
    def test_input(self):
        self.assertEqual(Path(__file__).with_suffix(".txt").read_bytes(), b"ready")
"""
MAIN = """
if __name__ == "__main__":
    unittest.main()
"""


class EvalDesktopContracts(Sandbox):
    script = "check_eval_and_desktop_gates.py"

    def frozen(self):
        for manifest, names in FROZEN.items():
            lines = []
            for name in names:
                data = f"# {name}\n".encode("ascii")
                self.write("eval/" + name, data)
                lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
            self.write("eval/" + manifest, "".join(lines))

    def check(self, path):
        # Exercise both unittest discovery and the guarded script entry point.
        source = self.write(path, CHECK + (MAIN if path.startswith("desktop/") else ""))
        data = source.with_suffix(".txt")
        data.write_bytes(b"ready")
        return data

    def report(self, *args, code=0, via_cli=False):
        invoke = self.cli if via_cli else self.main
        raw = invoke(*args, "--json", code=code)
        doc = json.loads(raw)
        self.assertEqual(raw, json.dumps(doc, sort_keys=True) + "\n")
        self.assertIs(doc["passed"], code == 0)
        self.assertEqual(doc["platform"], sys.platform)
        for gate in doc["gates"].values():
            rows = gate["files"]
            self.assertEqual(gate["total"], len(rows))
            for status in ("passed", "failed", "skipped"):
                self.assertEqual(gate[status], sum(r["status"] == status for r in rows))
        return doc

    def test_cli_rejects_invalid_combinations_and_timeouts(self):
        cases = [
            ([], "select at least one gate or --all"),
            (["--eval", "--include-check-c"], "--include-check-c requires --all"),
            (["--desktop", "--eval-filter", "*"], "eval options require --eval or --all"),
            (["--compile", "--platform-safe"], "eval options require --eval or --all"),
            (["--eval", "--strict-raw-lf"], "--strict-raw-lf requires --frozen or --all"),
            (["--desk"], "unrecognized arguments: --desk"),
        ]
        for value in ("0", "86401", "nan"):
            cases.append((["--eval", "--timeout", value],
                          "--timeout must be positive and at most 86400 seconds"))
        for flags, message in cases:
            with self.subTest(flags=flags), redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as raised:
                    self.entrypoint(flags)
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("usage:", err.getvalue())
                self.assertTrue(err.getvalue().endswith("error: " + message + "\n"), err.getvalue())

    def test_all_selects_exact_inventory_and_check_c_is_opt_in(self):
        self.frozen()
        self.check(EVAL)
        self.check(DESKTOP)
        self.write(CHECK_C, "raise SystemExit(17)\n")
        frozen = ["eval/" + name for names in FROZEN.values() for name in names]
        expected = {
            "frozen": frozen,
            "compile": sorted([EVAL, DESKTOP] + [p for p in frozen if p.endswith(".py")]),
            "desktop": [DESKTOP],
            "eval": [EVAL],
        }
        gates = self.report("--all")["gates"]
        self.assertEqual(set(gates), set(expected))
        for name, paths in expected.items():
            self.assertEqual([r["path"] for r in gates[name]["files"]], paths)
            self.assertEqual(gates[name]["passed"], len(paths))
        with_c = self.report("--all", "--include-check-c", code=1)["gates"]
        self.assertEqual(set(with_c), set(expected) | {"check-c"})
        row, = with_c["check-c"]["files"]
        self.assertEqual((row["path"], row["status"], row["reason"], row["returncode"]),
                         (CHECK_C, "failed", "exit 17", 17))
        self.write(CHECK_C, "print('campaign finished')\n")
        self.assertEqual(self.report("--check-c")["gates"]["check-c"]["passed"], 1)
        self.assertEqual(list(self.root.rglob("*.pyc")), [])

    def test_empty_discovery_fails_each_gate_independently(self):
        for name in ("eval", "desktop", "compile", "check-c"):
            with self.subTest(gate=name):
                gates = self.report("--" + name, code=1)["gates"]
                self.assertEqual(gates, {name: dict(total=0, passed=0, failed=0, skipped=0,
                                                    files=[], error="no files discovered")})

    def test_missing_desktop_check_fails_even_when_compilation_passes(self):
        self.check(DESKTOP)
        args = ("--compile", "--desktop")
        self.assertEqual(self.report(*args)["gates"]["desktop"]["passed"], 1)
        (self.root / DESKTOP).rename(self.root / "desktop/tests/helper.py")
        gates = self.report(*args, code=1)["gates"]
        self.assertEqual(gates["compile"]["passed"], 1)
        self.assertEqual(gates["desktop"]["error"], "no files discovered")

    def test_timeout_is_distinct_from_a_child_exit(self):
        self.write(EVAL, 'import time\nif __name__ == "__main__":\n    time.sleep(2)\n')
        gate = self.report("--eval", "--timeout", "0.1", code=1)["gates"]["eval"]
        row, = gate["files"]
        self.assertEqual((row["path"], row["status"], row["reason"]), (EVAL, "failed", "timeout after 0.1s"))
        self.assertEqual(row["cleanup_error"], "")

    def test_one_changed_input_turns_each_passing_check_red(self):
        for gate, path in (("eval", EVAL), ("desktop", DESKTOP)):
            with self.subTest(gate=gate):
                data = self.check(path)
                flag = "--" + gate
                good, = self.report(flag, via_cli=True)["gates"][gate]["files"]
                self.assertEqual((good["path"], good["status"], good["returncode"]), (path, "passed", 0))
                self.assertIn("Ran 1 test in ", good["output"])
                data.write_bytes(b"regression")
                bad, = self.report(flag, code=1, via_cli=True)["gates"][gate]["files"]
                self.assertEqual((bad["path"], bad["status"], bad["reason"], bad["returncode"]),
                                 (path, "failed", "exit 1", 1))
                self.assertIn("AssertionError: b'regression' != b'ready'", bad["output"])
                self.assertIn("FAILED (failures=1)", bad["output"])

    def test_zero_exit_without_collection_is_a_failure(self):
        self.write(EVAL, 'import unittest\nif __name__ == "__main__":\n'
                         '    unittest.TextTestRunner().run(unittest.TestSuite())\n')
        self.write(DESKTOP, 'if __name__ == "__main__":\n    print("OK")\n')
        gates = self.report("--desktop", "--eval", code=1)["gates"]
        for name, path in (("desktop", DESKTOP), ("eval", EVAL)):
            row, = gates[name]["files"]
            self.assertEqual((row["path"], row["status"], row["returncode"], row["reason"]),
                             (path, "failed", 0, "no tests collected"))
        self.assertIn("Ran 0 tests in ", gates["eval"]["files"][0]["output"])

    def test_parallel_desktop_report_is_sorted_and_repeatable(self):
        paths = ["desktop/tests/check_a.py", DESKTOP, "desktop/tests/check_z.py"]
        for path in (paths[2], paths[0]):
            self.check(path)
        self.write(DESKTOP, 'if __name__ == "__main__":\n    print("fault \\u2603")\n    raise SystemExit(23)\n')
        self.write("desktop/tests/helper.py", "raise SystemExit(9)\n")
        reports = []
        for _ in range(2):
            doc = self.report("--desktop", code=1)
            rows = doc["gates"]["desktop"]["files"]
            self.assertEqual([r["path"] for r in rows], paths)
            self.assertEqual([r["status"] for r in rows], ["passed", "failed", "passed"])
            self.assertEqual((rows[1]["reason"], rows[1]["output"]), ("exit 23", "fault \u2603\n"))
            for row in rows:
                self.assertGreaterEqual(row.pop("duration_s"), 0)
            for row in (rows[0], rows[2]):
                row["output"], count = re.subn(r"Ran 1 test in [0-9.]+s", "Ran 1 test", row["output"])
                self.assertEqual(count, 1)
            reports.append(doc)
        self.assertEqual(reports[0], reports[1])

    def test_repeated_filters_select_union_and_cannot_hide_empty_selection(self):
        self.check(EVAL)
        other = "eval/tests/tests_extra.py"
        self.check(other)
        self.write("eval/tests/tests_unwanted.py", "raise AssertionError('must be skipped')\n")
        gate = self.report("--eval", "--eval-filter", "score", "--eval-filter", "tests_ex*.py",
                           "--platform-safe")["gates"]["eval"]
        self.assertEqual([(r["path"], r["status"]) for r in gate["files"]],
                         [(other, "passed"), (EVAL, "passed"), ("eval/tests/tests_unwanted.py", "skipped")])
        self.assertEqual(gate["files"][-1]["reason"], "excluded by --eval-filter")
        text = self.cli("--eval", "--eval-filter", "absent", code=1)
        self.assertIn("eval: 0 passed, 0 failed, 3 skipped\nno files selected\n", text)
        self.assertTrue(text.endswith("\nFAIL\n"), text)

    def test_platform_safe_excludes_linux_only_suite_before_launch(self):
        path = "eval/tests/tests_runner.py"
        self.write(path, 'if __name__ == "__main__":\n    raise SystemExit(29)\n')
        normal, = self.report("--eval", code=1)["gates"]["eval"]["files"]
        self.assertEqual((normal["path"], normal["reason"]), (path, "exit 29"))
        gate = self.report("--eval", "--platform-safe", code=1)["gates"]["eval"]
        row, = gate["files"]
        if sys.platform == "linux":
            self.assertEqual((row["status"], row["reason"]), ("failed", "exit 29"))
        else:
            self.assertEqual((row["status"], row["reason"]), ("skipped", "--platform-safe: requires Linux /proc"))
            self.assertEqual(gate["error"], "no files selected")
            self.assertNotIn("returncode", row)

    def test_compile_reports_only_the_broken_source_without_executing_it(self):
        self.write(EVAL, "raise SystemExit(19)\n")
        path = self.write(DESKTOP, "value = 1\n")
        text = self.cli("--compile")
        self.assertIn("compile: 2 passed, 0 failed, 0 skipped\n", text)
        self.assertTrue(text.endswith("\nPASS\n"), text)
        path.write_bytes(b"value =\n")
        rows = self.report("--compile", code=1)["gates"]["compile"]["files"]
        self.assertEqual([(r["path"], r["status"]) for r in rows], [(DESKTOP, "failed"), (EVAL, "passed")])
        self.assertIn("SyntaxError", rows[0]["reason"])
        self.assertEqual(list(self.root.rglob("*.pyc")), [])

    def test_frozen_distinguishes_raw_drift_from_changed_content(self):
        self.frozen()
        path = self.root / "eval/scorecard/stats.py"
        original = path.read_bytes()
        path.write_bytes(original.replace(b"\n", b"\r\n"))
        doc = self.report("--frozen")
        self.assertEqual(doc["crlf_drift"], ["eval/scorecard/stats.py"])
        strict = self.report("--frozen", "--strict-raw-lf", code=1)
        failed, = [r for r in strict["gates"]["frozen"]["files"] if r["status"] == "failed"]
        self.assertEqual((failed["path"], failed["reason"]), ("eval/scorecard/stats.py", "raw bytes contain CRLF"))
        path.write_bytes(b"# altered\n")
        gate = self.report("--frozen", code=1)["gates"]["frozen"]
        failed, = [r for r in gate["files"] if r["status"] == "failed"]
        self.assertEqual(failed["path"], "eval/scorecard/stats.py")
        self.assertEqual(failed["reason"], f"LF SHA-256 mismatch: expected {hashlib.sha256(original).hexdigest()}, "
                         f"got {hashlib.sha256(path.read_bytes()).hexdigest()}")

    def test_truncated_manifest_cannot_shrink_frozen_inventory(self):
        self.frozen()
        manifest = self.root / "eval/FROZEN.sha256"
        manifest.write_bytes(b"".join(manifest.read_bytes().splitlines(keepends=True)[:-1]))
        gate = self.report("--frozen", code=1)["gates"]["frozen"]
        self.assertEqual((gate["total"], gate["passed"], gate["failed"]), (8, 7, 1))
        failed, = [r for r in gate["files"] if r["status"] == "failed"]
        self.assertEqual((failed["path"], failed["reason"]),
                         ("eval/passk.py", "missing entry in eval/FROZEN.sha256"))


# Build an independent known identifier without putting it in repository text.
PRIVATE = "-".join(("golden", "stallion"))
TREE_PASS = "PASS: no other-project identifiers found in repository text files\n"


class PublicScopeContracts(Sandbox):
    script = "check_public_scope.py"

    def setUp(self):
        super().setUp()
        self.init_repo(self.root)

    def revision(self, rev, commit, *, code=0):
        out = self.cli("--rev", rev, code=code)
        header = f"scope gate: reading the files of commit {commit} ('{rev}'), not the working tree\n"
        self.assertTrue(out.startswith(header), out)
        return out.removeprefix(header)

    def assert_clean_revision(self, rev, commit, count):
        self.assertEqual(self.revision(rev, commit),
                         f"PASS: no other-project identifiers found in the {count} files read from commit {commit}\n")

    def violation(self, detail, commit=None):
        where = f"commit {commit}" if commit else "the public repository"
        return f"FAIL: other-project identifiers present in {where}\n - {detail}\n\n1 violation(s)\n"

    def test_rev_reads_named_snapshot_despite_tracked_and_untracked_changes(self):
        path = self.write("notes.md", "public\n")
        clean = self.commit()
        self.assertEqual(self.cli(), TREE_PASS)
        self.assert_clean_revision("HEAD", clean, 1)
        path.write_bytes(f"public\n  private {PRIVATE}  \n".encode("utf-16"))
        detail = f"notes.md:2: '{PRIVATE}': private {PRIVATE}"
        self.assertEqual(self.cli(code=1), self.violation(detail))
        self.assert_clean_revision("HEAD", clean, 1)
        dirty = self.commit()
        path.write_bytes(b"public again\n")
        self.assertEqual(self.main(), TREE_PASS)
        self.write("untracked.txt", PRIVATE)
        self.assertEqual(self.main(code=1), self.violation(f"untracked.txt:1: '{PRIVATE}': {PRIVATE}"))
        self.assertEqual(self.revision("HEAD", dirty, code=1), self.violation(detail, dirty))
        self.assert_clean_revision("HEAD~1", clean, 1)

    def test_path_alone_fails_with_literal_unicode_spaces_and_metacharacters(self):
        word = PRIVATE.replace("-", "_").upper()
        rel = f"-notes [1] \u96ea & #/{word}/plain.md"
        # Under a POSIX C locale with UTF-8 mode off, preserve the raw filename bytes.
        self.write(os.fsdecode(rel.encode("utf-8")), "ordinary text\n")
        commit = self.commit()
        detail = f"{rel}: '{word}': in the path"
        self.assertEqual(self.cli(code=1), self.violation(detail))
        self.assertEqual(self.revision(commit, commit, code=1), self.violation(detail, commit))

    def test_self_and_skipped_inputs_do_not_mask_a_neighbouring_leak(self):
        self.write("node_modules/sample.txt", PRIVATE)
        self.write("image.PNG", PRIVATE)
        self.write("visible.md", "clean")
        first = self.commit()
        self.assertEqual(self.main(), TREE_PASS)
        self.assert_clean_revision("HEAD", first, 1)
        self.write("visible.md", b"\xff\n" + PRIVATE.encode("utf-16-le"))
        second = self.commit()
        detail = f"visible.md:2: '{PRIVATE}': {PRIVATE}"
        self.assertEqual(self.main(code=1), self.violation(detail))
        self.assertEqual(self.revision("HEAD", second, code=1), self.violation(detail, second))

    def test_invalid_revision_stops_without_falling_back_to_worktree(self):
        self.write("notes.txt", PRIVATE)
        for rev, why in (("absent-ref", "'absent-ref' names no commit of this repository"),
                         ("-bad", "a commit name may not be empty or begin with '-'"),
                         ("", "a commit name may not be empty or begin with '-'")):
            with self.subTest(rev=rev):
                self.assertEqual(
                    self.cli("--rev=" + rev, code=2),
                    f"STOP: the scope gate could not read commit '{rev}': {why}. "
                    "Name a commit of this repository (for example public/recursion-v3), "
                    "or run the gate with no option to read the working tree.\n",
                )

    def test_revision_scans_link_blob_even_without_native_symlink_privileges(self):
        # Stage mode 120000 directly. No link or target exists in the checkout.
        target = f"../{PRIVATE}/outside.md"
        oid = self.git("hash-object", "-w", "--stdin", data=target.encode("ascii"))
        self.git("update-index", "--add", "--cacheinfo", f"120000,{oid},alias")
        self.git("commit", "-qm", "link")
        commit = self.git("rev-parse", "HEAD")
        self.assertEqual(self.main(), TREE_PASS)
        self.assertEqual(self.revision("HEAD", commit, code=1),
                         self.violation(f"alias:1: '{PRIVATE}': {target}", commit))

    def test_worktree_outside_file_and_dangling_link_fail(self):
        outside = self.scratch / "outside.md"
        outside.write_bytes(PRIVATE.encode("ascii"))
        link = self.root / "alias.md"
        try:
            link.symlink_to(Path("..") / "outside.md")
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows symlink privilege unavailable")
            raise
        self.assertEqual(link.read_bytes(), outside.read_bytes())
        # Require failure without requiring the gate to print external file contents.
        out = self.main(code=1)
        self.assertTrue(out.startswith("FAIL: "), out)
        self.assertIn(" - alias.md:", out)
        outside.unlink()
        self.assertEqual(self.main(code=1),
                         "FAIL: 1 path(s) could not be read, so the scope gate cannot pass\n"
                         " - alias.md: FileNotFoundError\n")


PIN = {
    "format": "csl-product-pin/v1",
    "repository": "CSL-Laboratories/csl-research",
    "status": "pinned",
    "path": "contracts/PRODUCT.md",
    "claim": "Fixture contract",
    "limitations": "Synthetic data only",
    "commit": "a" * 40,
    "sha256": "b" * 64,
}
PIN_PASS = "PASS: product pin is pinned\n"


class ProductPinContracts(Sandbox):
    script = "check_product_pin.py"

    def test_default_pin_and_independent_schema_mismatches(self):
        # This schema versions the format and identifies a repository. Python
        # distribution metadata is outside the contract and must be rejected.
        path = "contract/PRODUCT.pin.json"
        self.write(path, json.dumps(PIN))
        self.assertEqual(self.cli(), PIN_PASS)
        for field, value, why in (
            ("format", "csl-product-pin/v2", "format must be 'csl-product-pin/v1'"),
            ("repository", "CSL-Laboratories/other", "repository must be 'CSL-Laboratories/csl-research'"),
            ("version", "2.0", "unknown keys: version"),
            ("name", "other-package", "unknown keys: name"),
            ("commit", "a" * 39, "commit must be a full 40-hex lowercase SHA"),
            ("sha256", "B" * 64, "sha256 must be 64 lowercase hex characters"),
            ("path", "../PRODUCT.md", "path must be a relative posix path inside the repository"),
        ):
            with self.subTest(field=field):
                self.write(path, json.dumps({**PIN, field: value}))
                self.assertEqual(self.main(code=1), f"FAIL: {why}\n")

    def test_vault_verifies_exact_blob_at_pinned_commit(self):
        self.init_repo(self.root / "local vault")
        body = b"version = 1\r\nname = fixture\r\n"
        doc = self.write("local vault/" + PIN["path"], body)
        first = self.commit()
        digest = hashlib.sha256(body).hexdigest()
        pin = dict(PIN, commit=first, sha256=digest)
        candidate = self.write("candidate.json", json.dumps(pin))
        args = ("--pin", str(candidate), "--vault", str(self.repo))
        self.assertEqual(self.cli(*args), PIN_PASS)
        wrong = "0" * 64
        self.write("candidate.json", json.dumps(dict(pin, sha256=wrong)))
        self.assertEqual(self.cli(*args, code=1),
                         f"FAIL: sha256 mismatch for {first}:{pin['path']}: pinned {wrong}, vault has {digest}\n")
        self.write("candidate.json", json.dumps(pin))
        for changed in (body.replace(b"1", b"2"), body.replace(b"fixture", b"other"),
                        body.replace(b"\r\n", b"\n")):
            with self.subTest(body=changed):
                doc.write_bytes(changed)
                head = self.commit()
                self.assertEqual(self.main(*args), PIN_PASS)
                self.write("candidate.json", json.dumps(dict(pin, commit=head)))
                self.assertEqual(self.main("--pin", str(candidate)), PIN_PASS)
                self.assertEqual(self.main(*args, code=1),
                                 f"FAIL: sha256 mismatch for {head}:{pin['path']}: pinned {digest}, "
                                 f"vault has {hashlib.sha256(changed).hexdigest()}\n")
                self.write("candidate.json", json.dumps(pin))


if __name__ == "__main__":
    unittest.main()
