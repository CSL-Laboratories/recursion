#!/usr/bin/env python3
"""End-to-end two-edit child-suite rerun tests for COPYRIGHT and standard CONTACT edits."""
from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
RELEASE_DIR = TOOLS_DIR / "release"


def _load_licence_checks():
    spec = importlib.util.spec_from_file_location("licence_checks_reruns_sut", RELEASE_DIR / "licence_checks.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["licence_checks_reruns_sut"] = mod
    spec.loader.exec_module(mod)
    return mod


lc = _load_licence_checks()


def _other(value: str, allowed: str | None = None) -> str:
    target = lc.CONTACT if allowed is None else allowed
    return value if value != target else value[:1] + "x" + value[1:]


def _named_in(source: str, constant: str, old: str, new: str) -> str:
    nodes = [
        node for node in ast.parse(source).body
        if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name) and node.targets[0].id == constant
    ]
    if len(nodes) != 1:
        raise AssertionError(f"{constant} is not assigned once at the top of the file")
    if ast.literal_eval(nodes[0].value) != old:
        raise AssertionError(f"{constant} value mismatch")
    statement = ast.get_source_segment(source, nodes[0])
    start = sum(len(line) for line in re.split(r"(?<=\n)", source)[:nodes[0].lineno - 1])
    if not (statement and source.startswith(statement, start)):
        raise AssertionError(f"{constant} statement segment mismatch")
    return source[:start] + f"{constant} = {new!r}" + source[start + len(statement):]


def _run_child_tree(
    base_files: dict[str, bytes],
    parent_dir: Path,
    constant: str,
    old: str,
    rel: str,
    new: str,
    edits: tuple[tuple[str, str, str], ...] | None = None,
) -> tuple[int, str]:
    source = Path(lc.__file__).read_text(encoding="utf-8")
    tree = Path(tempfile.mkdtemp(prefix="named-", dir=parent_dir))
    for name, raw in base_files.items():
        (tree / name).write_bytes(raw)
    (tree / "tools/release").mkdir(parents=True)
    for helper in ("_licence_html.py", "_licence_markdown.py", "_licence_holders.py"):
        (tree / "tools/release" / helper).write_bytes((RELEASE_DIR / helper).read_bytes())
    for test_path in sorted(TOOLS_DIR.glob("test_licence_checks_*.py")):
        (tree / "tools" / test_path.name).write_bytes(test_path.read_bytes())
    (tree / "tools/release/licence_checks.py").write_text(
        _named_in(source, constant, old, new), encoding="utf-8", newline="\n",
    )
    for name, was, now in edits if edits is not None else ((rel, old, new),):
        text = (tree / name).read_text(encoding="utf-8")
        if was not in text:
            raise AssertionError(f"{was!r} not found in {name}")
        (tree / name).write_text(text.replace(was, now), encoding="utf-8", newline="\n")
    flags = [f"-X{k}" if v is True else f"-X{k}={v}" for k, v in sys._xoptions.items()]
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as err_file:
        run = subprocess.run(
            [sys.executable, *flags, "-B", str(tree / "tools/release/licence_checks.py")],
            cwd=tree, stdout=subprocess.DEVNULL, stderr=err_file, timeout=600,
            env={**os.environ, "LICENCE_CHECKS_CHILD": "1", "PYTHONDONTWRITEBYTECODE": "1"},
        )
        err_file.seek(0)
        stderr = err_file.read()
    return run.returncode, stderr[-3000:]


class ConstantReplacementTests(unittest.TestCase):
    """AST-based top-level constant rewriting handles arbitrary Python string spellings."""

    def test_a_constant_is_found_however_its_value_is_spelled(self) -> None:
        value = '"audit desk"@example.invalid'
        for spelled in (
            '"\\"audit desk\\"@example.invalid"',
            repr(value),
            '"\\x22audit desk\\x22@example.invalid"',
            '(\n    "\\"audit desk\\""\n    "@example.invalid")',
        ):
            with self.subTest(spelled=spelled):
                source = f"HOLDER = 'h'\nCONTACT = {spelled}  # named\nOTHER = 1\n"
                self.assertEqual(
                    _named_in(source, "CONTACT", value, "x@example.invalid"),
                    "HOLDER = 'h'\nCONTACT = 'x@example.invalid'  # named\nOTHER = 1\n",
                )


class NamedEditRerunTests(unittest.TestCase):
    """Editing COPYRIGHT or standard CONTACT keeps the entire split suite green."""

    _scratch: tempfile.TemporaryDirectory[str] | None = None
    _results: dict[str, tuple[int, str]] = {}
    _skip_reason: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._results = {}
        cls._skip_reason = None
        if os.environ.get("LICENCE_CHECKS_CHILD"):
            cls._skip_reason = "this is that run"
            return
        unusable = [
            rel for rel in lc.FILES
            if not (lc.ROOT / rel).is_file() or (lc.ROOT / rel).stat().st_size > lc.SIZE_LIMIT
        ]
        if unusable:
            cls._skip_reason = f"missing or oversized in the repository: {unusable}"
            return
        cls._scratch = tempfile.TemporaryDirectory(prefix="licence-reruns-")
        base_files = {rel: (lc.ROOT / rel).read_bytes().replace(b"\r\n", b"\n") for rel in lc.FILES}
        parent_dir = Path(cls._scratch.name)
        holder = _other(" ".join(("Jane", "Doe", "Holdings")), lc.HOLDER)
        line = lc.COPYRIGHT.replace(lc.HOLDER, holder)
        jobs: list[tuple[str, tuple]] = [
            (
                "holder",
                (
                    "COPYRIGHT", lc.COPYRIGHT, "NOTICE", line,
                    (
                        ("NOTICE", lc.COPYRIGHT, line),
                        ("CONTRIBUTING.md", f"holder is {lc.HOLDER}.", f"holder is {holder}."),
                    ),
                ),
            ),
            ("approved", ("CONTACT", lc.CONTACT, "SECURITY.md", _other("security@example.invalid"), None)),
            ("negative_fixture", ("CONTACT", lc.CONTACT, "SECURITY.md", "jane.doe@example.org", None)),
        ]
        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = {
                key: pool.submit(_run_child_tree, base_files, parent_dir, *spec)
                for key, spec in jobs
            }
            for key, fut in futs.items():
                cls._results[key] = fut.result()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._scratch is not None:
            cls._scratch.cleanup()
            cls._scratch = None

    def _assert_rerun_ok(self, key: str) -> None:
        if self._skip_reason is not None:
            self.skipTest(self._skip_reason)
        rc, stderr = self._results[key]
        self.assertEqual(rc, 0, stderr)

    def test_a_new_holder_is_one_edit_of_copyright_and_of_its_files(self) -> None:
        self._assert_rerun_ok("holder")

    def test_approved_contact_two_edits_keep_suite_green(self) -> None:
        for constant in ("CONTACT",):
            with self.subTest(constant=constant):
                self._assert_rerun_ok("approved")

    def test_contact_may_equal_a_negative_fixture(self) -> None:
        for constant in ("CONTACT",):
            with self.subTest(constant=constant):
                self._assert_rerun_ok("negative_fixture")


if __name__ == "__main__":
    unittest.main()
