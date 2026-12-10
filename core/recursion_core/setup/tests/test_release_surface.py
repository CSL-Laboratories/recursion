"""The release surface of the distribution (Check 13: D1, D4 and D5).

LICENSE and NOTICE go with both archives: the sdist takes the root files (``source-include``) and the wheel
takes their byte-equal copies in ``core/recursion_core/``. No comment of ``pyproject.toml`` names a person with
a dated quote; the backend ships that file verbatim as ``pyproject.toml.orig`` in every sdist. One version is
answered by ``recursion_core.__version__``, ``recursiond --version`` and ``recursion-control --version``, on
every system, before any platform check, with exit 0.

The archive tests run when ``RECURSION_PACKAGING_UV`` names a uv binary, as in ``test_packaging``: they build
outside the checkout with ``uv build --offline``, so nothing is fetched and the tree is not touched. They do
not need Linux: ``--version`` answers on every system.
"""

from __future__ import annotations

import contextlib
import importlib.metadata
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from unittest import mock

import recursion_core
from recursion_core import _entrypoints
from recursion_core.control import cli

PACKAGE_DIR = os.path.dirname(os.path.abspath(recursion_core.__file__))
CORE = os.path.dirname(PACKAGE_DIR)
REPO = os.path.dirname(CORE)
UV = os.environ.get("RECURSION_PACKAGING_UV", "")
LEGAL = ("LICENSE", "NOTICE")
# A comment that names someone and dates a quote ("Name, Nov 11, 2026:"). Decisions are cited by role and date.
NAMED_QUOTE = re.compile(r"#.*\b[A-Z][a-z]+, [A-Z][a-z]{2} \d{1,2}, \d{4}:")


def _bytes(*parts: str) -> bytes:
    with open(os.path.join(*parts), "rb") as handle:
        return handle.read()


def _toml(*parts: str) -> dict:
    with open(os.path.join(*parts), "rb") as handle:
        return tomllib.load(handle)


def _named_quotes(text: str) -> list[str]:
    return [line for line in text.splitlines() if NAMED_QUOTE.search(line)]


def _expected_version() -> str:
    try:
        return importlib.metadata.version(recursion_core.DISTRIBUTION)
    except importlib.metadata.PackageNotFoundError:
        return recursion_core.UNKNOWN_VERSION


def _child_env() -> dict:
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    env["PYTHONPATH"] = CORE
    return env


class LegalFilesTests(unittest.TestCase):
    def test_the_package_copies_are_the_root_files_byte_for_byte(self):
        for name in LEGAL:
            with self.subTest(name=name):
                self.assertEqual(_bytes(PACKAGE_DIR, name), _bytes(REPO, name))

    def test_the_sdist_takes_the_root_files(self):
        backend = _toml(REPO, "pyproject.toml")["tool"]["uv"]["build-backend"]
        self.assertEqual(sorted(set(LEGAL) - set(backend.get("source-include", []))), [])

    def test_the_core_list_names_the_copies_as_other_files(self):
        rules = _toml(REPO, "core", "CORE-PACKAGES.toml")["rules"]
        self.assertEqual(sorted(set(LEGAL) - set(rules["other_files"])), [])


class PyprojectCommentTests(unittest.TestCase):
    def test_no_comment_names_someone_with_a_dated_quote(self):
        with open(os.path.join(REPO, "pyproject.toml"), encoding="utf-8") as handle:
            self.assertEqual(_named_quotes(handle.read()), [])

    def test_the_pattern_finds_the_form_it_refuses_and_passes_role_and_date(self):
        self.assertEqual(len(_named_quotes('# Name, Nov 11, 2026: "a quote"\nkey = 1\n')), 1)
        self.assertEqual(_named_quotes("# The owner, 2026-11-11: a decision\n"), [])


class VersionTests(unittest.TestCase):
    def test_the_package_version_is_the_installed_metadata_or_unknown(self):
        self.assertEqual(recursion_core.__version__, _expected_version())

    def test_without_usable_metadata_the_version_is_unknown(self):
        missing = importlib.metadata.PackageNotFoundError(recursion_core.DISTRIBUTION)
        for patch in ({"side_effect": missing}, {"return_value": ""}, {"return_value": None}):
            with self.subTest(patch=patch), mock.patch("importlib.metadata.version", **patch):
                self.assertEqual(recursion_core.__version__, "0+unknown")

    def test_another_missing_attribute_is_still_an_attribute_error(self):
        self.assertFalse(hasattr(recursion_core, "no_such_name"))
        with self.assertRaises(AttributeError):
            recursion_core.no_such_name  # noqa: B018

    def test_importing_the_package_reads_no_metadata(self):
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import recursion_core; "
                "print(sorted(m for m in ('importlib.metadata', 'email', 'zipfile') if m in sys.modules))")
        with tempfile.TemporaryDirectory() as cwd:
            done = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, CORE], cwd=cwd,
                                  capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "[]\n", ""))

    def test_recursiond_version_answers_on_every_system_with_exit_0(self):
        for linux in (True, False):
            with self.subTest(linux=linux), mock.patch.object(_entrypoints, "_linux", return_value=linux), \
                    mock.patch("recursion_core.control.commands.setup.dispatch") as dispatch:
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = _entrypoints.main(["--version"])
                self.assertEqual((code, out.getvalue()), (0, _expected_version() + "\n"))
                dispatch.assert_not_called()

    def test_recursion_control_version_runs_no_factory_and_makes_no_call(self):
        factory = mock.Mock(side_effect=AssertionError("the factory ran"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.run(["--version"], factory)
        self.assertEqual((code, out.getvalue()), (0, _expected_version() + "\n"))
        factory.assert_not_called()
        api, out, err = mock.Mock(), io.StringIO(), io.StringIO()
        self.assertEqual(cli.main(["--version"], api, out, err), 0)
        self.assertEqual((out.getvalue(), err.getvalue()), (_expected_version() + "\n", ""))
        api.call.assert_not_called()

    def test_version_after_a_command_is_still_a_usage_error(self):
        api, out, err = mock.Mock(), io.StringIO(), io.StringIO()
        self.assertEqual(cli.main(["list", "--version"], api, out, err), 2)
        self.assertIn("usage error", err.getvalue())
        api.call.assert_not_called()

    def test_both_module_entries_answer_version_in_a_child_process(self):
        for module in ("recursion_core._entrypoints", "recursion_core.control"):
            with self.subTest(module=module), tempfile.TemporaryDirectory() as cwd:
                done = subprocess.run([sys.executable, "-B", "-m", module, "--version"], cwd=cwd, env=_child_env(),
                                      capture_output=True, text=True)
                self.assertEqual((done.returncode, done.stderr), (0, ""))
                self.assertRegex(done.stdout, r"\A[0-9][0-9A-Za-z.+!-]*\n\Z")


@unittest.skipUnless(UV and os.path.isfile(UV), "set RECURSION_PACKAGING_UV to a uv binary to build the archives")
class BuiltArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="release-")
        cls.tmp = cls._tmp.name
        dist = os.path.join(cls.tmp, "dist")
        env = dict(os.environ, UV_CACHE_DIR=os.path.join(cls.tmp, "uv-cache"), UV_NO_CONFIG="1")
        built = subprocess.run([UV, "build", "--offline", "--no-config", "--out-dir", dist], cwd=REPO, env=env,
                               capture_output=True, text=True)
        if built.returncode != 0:
            raise AssertionError(f"uv build failed: {built.stderr[-2000:]}")
        names = os.listdir(dist)
        cls.wheel = os.path.join(dist, next(name for name in names if name.endswith(".whl")))
        cls.sdist = os.path.join(dist, next(name for name in names if name.endswith(".tar.gz")))
        cls.version = os.path.basename(cls.wheel).split("-")[1]

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_the_wheel_carries_license_and_notice_byte_for_byte(self):
        with zipfile.ZipFile(self.wheel) as wheel:
            for name in LEGAL:
                with self.subTest(name=name):
                    self.assertEqual(wheel.read(f"recursion_core/{name}"), _bytes(REPO, name))

    def test_the_sdist_carries_license_and_notice_and_no_named_quote(self):
        with tarfile.open(self.sdist) as sdist:
            top = sdist.getnames()[0].split("/", 1)[0]
            files = {member.name.split("/", 1)[1]: member for member in sdist.getmembers() if member.isfile()}
            for name in LEGAL:
                with self.subTest(name=name):
                    self.assertEqual(sdist.extractfile(files[name]).read(), _bytes(REPO, name))
            for name in ("pyproject.toml", "pyproject.toml.orig"):
                if name in files:
                    with self.subTest(name=name):
                        text = sdist.extractfile(files[name]).read().decode("utf-8")
                        self.assertEqual(_named_quotes(text), [])
        self.assertTrue(top.startswith("csl_recursion-"))

    def test_the_installed_commands_answer_version_with_exit_0_from_an_empty_folder(self):
        venv = os.path.join(self.tmp, "venv")
        subprocess.run([sys.executable, "-m", "venv", venv], check=True, capture_output=True)
        bindir = os.path.join(venv, "Scripts" if os.name == "nt" else "bin")
        python = os.path.join(bindir, "python")
        clean = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
        subprocess.run([python, "-m", "pip", "install", "--no-index", "--no-deps", "--no-cache-dir", "-q", self.wheel],
                       check=True, capture_output=True, env=clean)
        empty = os.path.join(self.tmp, "empty")
        os.mkdir(empty)
        for argv in ([os.path.join(bindir, "recursiond"), "--version"],
                     [os.path.join(bindir, "recursion-control"), "--version"],
                     [python, "-I", "-c", "import recursion_core; print(recursion_core.__version__)"]):
            with self.subTest(command=os.path.basename(argv[0])):
                done = subprocess.run(argv, cwd=empty, env=clean, capture_output=True, text=True)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, self.version + "\n", ""))


if __name__ == "__main__":
    unittest.main()
