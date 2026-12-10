"""The release files of D29 and the free-threaded package workflow (Ruling 4) keep their pins and their form.

* ``requirements-runtime.txt``: every pin is the release ``requirements-ci.txt`` pins, with the same hash set, and
  the ``cryptography`` pin satisfies the ``plugins`` extra and ``plugin_security/requirements.txt``.
* ``requirements-release.txt``: every requirement is pinned ``==`` with at least one sha256, and it pins the two
  release tools ``requirements-release.in`` names.
* ``tools/release/check_tag.py``: a tag names the project version as ``v<version>``, nothing else.
* The new workflows: every action outside ``./.github/`` is pinned to a 40-hex commit with a ``# vX.Y.Z`` comment,
  every pip install is ``python -P -m pip install --only-binary=:all:``, no ``${{`` sits on a ``run:`` line, no
  ``cache: pip``, the top-level token is read-only, and the jobs are the ones named here.
"""

from __future__ import annotations

import io
import os
import re
import subprocess
import sys
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools" / "release"))
import check_tag  # noqa: E402

WORKFLOWS = ROOT / ".github" / "workflows"
NEW_WORKFLOWS = ("linux-314t-package.yml", "release-build.yml", "release.yml")
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==(\S+) \\$")
HASH = re.compile(r"^    --hash=sha256:([0-9a-f]{64})( \\)?$")
USES = re.compile(r"^\s*(?:- )?uses:\s*(\S+)(.*)$")

try:
    import yaml
except ImportError:  # the gate's requirements do not carry PyYAML; the text checks below still run
    yaml = None


def pins(path: Path) -> dict:
    """name -> (version, frozenset of sha256) of a hash-pinned requirements file; refuses any other form."""
    found, name = {}, None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            name = None
            continue
        pin = PIN.match(line)
        if pin:
            name = re.sub(r"[-_.]+", "-", pin.group(1)).lower()
            if name in found:
                raise AssertionError(f"{path.name}:{number}: {name} pinned twice")
            found[name] = (pin.group(2), set())
            continue
        digest = HASH.match(line)
        if digest is None or name is None:
            raise AssertionError(f"{path.name}:{number}: not a pin or a hash line: {line!r}")
        found[name][1].add(digest.group(1))
        if digest.group(2) is None:
            name = None
    return {key: (version, frozenset(hashes)) for key, (version, hashes) in found.items()}


def jobs(text: str) -> list[str]:
    """The ids of the top-level jobs of a workflow (two-space keys under ``jobs:``)."""
    body = text.split("\njobs:\n", 1)[1]
    return re.findall(r"^  ([A-Za-z0-9_-]+):\s*$", body, re.M)


class RequirementsTests(unittest.TestCase):
    def test_every_runtime_pin_is_the_ci_release_with_the_same_hashes(self):
        runtime, ci = pins(ROOT / "requirements-runtime.txt"), pins(ROOT / "requirements-ci.txt")
        self.assertEqual(set(runtime), {"cryptography", "cffi", "pycparser"})
        for name, pinned in runtime.items():
            with self.subTest(name=name):
                self.assertIn(name, ci)
                self.assertEqual(pinned, ci[name])
                self.assertTrue(pinned[1])

    def test_the_cryptography_pin_satisfies_the_plugins_extra_and_the_plugin_requirements(self):
        version = tuple(int(part) for part in pins(ROOT / "requirements-runtime.txt")["cryptography"][0].split("."))
        with open(ROOT / "pyproject.toml", "rb") as handle:
            project = tomllib.load(handle)["project"]
        specs = list(project["optional-dependencies"]["plugins"]) + [
            line.strip() for line in (ROOT / "core/recursion_core/plugin_security/requirements.txt").read_text(
                encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
        for spec in specs:
            with self.subTest(spec=spec):
                self.assertTrue(spec.startswith("cryptography"), spec)
                for clause in spec[len("cryptography"):].split(","):
                    op, bound = re.fullmatch(r"\s*(>=|<|==|<=|>)\s*([0-9.]+)\s*", clause).groups()
                    bound = tuple(int(part) for part in bound.split("."))
                    width = max(len(version), len(bound))
                    left, right = version + (0,) * (width - len(version)), bound + (0,) * (width - len(bound))
                    self.assertTrue({">=": left >= right, "<": left < right, "==": left == right,
                                     "<=": left <= right, ">": left > right}[op], (version, clause))

    def test_the_release_tools_are_pinned_with_hashes(self):
        release = pins(ROOT / "requirements-release.txt")
        wanted = [line.strip() for line in (ROOT / "requirements-release.in").read_text(encoding="utf-8").splitlines()
                  if line.strip() and not line.startswith("#")]
        self.assertEqual(wanted, ["twine", "cyclonedx-bom"])
        for name in wanted:
            self.assertIn(name, release)
        for name, (version, hashes) in release.items():
            with self.subTest(name=name):
                self.assertRegex(version, r"^[0-9][0-9A-Za-z.+!-]*$")
                self.assertTrue(hashes)

    @staticmethod
    def _git_blob(relpath: str) -> bytes | None:
        if not (ROOT / ".git").exists():
            return None
        try:
            done = subprocess.run(
                ["git", "-C", str(ROOT), "show", f"HEAD:{relpath}"],
                capture_output=True, timeout=30, check=False,
            )
        except OSError:
            return None
        return done.stdout if done.returncode == 0 else None

    def test_requirements_files_are_ascii_lf(self):
        for name in ("requirements-release.in", "requirements-release.txt", "requirements-runtime.txt"):
            raw = (ROOT / name).read_bytes()
            blob = self._git_blob(name)
            with self.subTest(name=name):
                self.assertTrue(raw.isascii())
                self.assertTrue(raw.endswith(b"\n"))
                if blob is not None:
                    self.assertNotIn(b"\r", blob)
                    self.assertTrue(blob.endswith(b"\n"))
                if os.name != "nt":
                    self.assertNotIn(b"\r", raw)


class CheckTagTests(unittest.TestCase):
    def test_only_v_and_the_exact_version_is_accepted(self):
        self.assertTrue(check_tag.check("v0.1.0", "0.1.0"))
        for tag in ("0.1.0", "v0.1.1", "v0.1.0rc1", "V0.1.0", "v0.1.0 ", "", "vv0.1.0"):
            with self.subTest(tag=tag):
                self.assertFalse(check_tag.check(tag, "0.1.0"))

    def test_the_command_reads_the_project_version(self):
        version = check_tag.project_version()
        with open(ROOT / "pyproject.toml", "rb") as handle:
            self.assertEqual(version, tomllib.load(handle)["project"]["version"])
        self.assertEqual(check_tag.main(["v" + version]), 0)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(check_tag.main(["v" + version + "rc1"]), 1)
        self.assertEqual(out.getvalue(), f"tag v{version}rc1 does not name version {version}\n")
        done = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "tools/release/check_tag.py"), "nope"],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual((done.returncode, done.stdout), (1, f"tag nope does not name version {version}\n"))


class NewWorkflowTests(unittest.TestCase):
    def text(self, name):
        return (WORKFLOWS / name).read_text(encoding="utf-8")

    def test_every_action_is_pinned_to_a_commit_with_its_version(self):
        for name in NEW_WORKFLOWS:
            for number, line in enumerate(self.text(name).splitlines(), 1):
                use = USES.match(line)
                if use is None or use.group(1).startswith("./.github/"):
                    continue
                with self.subTest(workflow=name, line=number):
                    self.assertRegex(use.group(1), r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
                    self.assertRegex(use.group(2), r"^ # v[0-9]+\.[0-9]+\.[0-9]+$")

    def test_every_pip_install_is_isolated_and_takes_wheels_only(self):
        for name in NEW_WORKFLOWS:
            for number, line in enumerate(self.text(name).splitlines(), 1):
                if "pip install" not in line or line.lstrip().startswith("#"):
                    continue
                with self.subTest(workflow=name, line=number):
                    self.assertRegex(line, r'python"? -P -m pip install --only-binary=:all: ')

    def test_no_expression_on_a_run_line_and_no_pip_cache(self):
        for name in NEW_WORKFLOWS:
            text = self.text(name)
            self.assertNotIn("cache: pip", text)
            self.assertNotIn("anthropics/claude-code", text)
            for number, line in enumerate(text.splitlines(), 1):
                if line.lstrip().startswith(("run:", "- run:")):
                    with self.subTest(workflow=name, line=number):
                        self.assertNotIn("${{", line)
            self.assertIn("\npermissions:\n  contents: read\n", text)
            self.assertTrue(text.isascii())
            self.assertNotIn("\r", text)

    def test_the_jobs_are_the_named_ones(self):
        self.assertEqual(jobs(self.text("linux-314t-package.yml")), ["linux-314t", "package"])
        self.assertEqual(jobs(self.text("release-build.yml")), ["build"])
        self.assertEqual(jobs(self.text("release.yml")), ["build", "publish", "github-release"])

    def test_the_free_threaded_leg_and_the_package_job(self):
        text = self.text("linux-314t-package.yml")
        leg = text.split("\n  linux-314t:\n", 1)[1].split("\n  package:\n", 1)[0]
        self.assertIn("continue-on-error: true", leg)
        self.assertIn('python-version: "3.14t"', leg)
        self.assertIn("tools/ci_gate.py --force", leg)
        package = text.split("\n  package:\n", 1)[1]
        self.assertNotIn("continue-on-error", package)
        self.assertIn('version: "0.13.13"', package)
        self.assertIn("twine check --strict", package)
        for module in ("test_packaging", "test_release_surface", "test_packaging_release"):
            self.assertIn(f"recursion_core.setup.tests.{module}", package)
        self.assertIn("a built-wheel test was skipped", package)

    def test_the_release_builds_once_attests_and_publishes_by_trusted_publishing(self):
        build = self.text("release-build.yml")
        self.assertIn("\non:\n  workflow_call:\n", build)
        self.assertIn("--spec-version 1.7", build)
        self.assertIn("tools/release/check_tag.py", build)
        self.assertIn("actions/attest-build-provenance@", build)
        self.assertIn("actions/attest-sbom@", build)
        release = self.text("release.yml")
        self.assertIn('\non:\n  push:\n    tags: ["v*"]\n', release)
        self.assertIn("uses: ./.github/workflows/release-build.yml", release)
        publish = release.split("\n  publish:\n", 1)[1].split("\n  github-release:\n", 1)[0]
        self.assertIn("environment: pypi", publish)
        self.assertIn("permissions:\n      id-token: write\n", publish)
        self.assertNotIn("password", publish)
        self.assertNotIn("secrets.", release)

    @unittest.skipUnless(yaml is not None, "PyYAML is not installed")
    def test_each_new_workflow_parses_as_yaml(self):
        for name in NEW_WORKFLOWS:
            with self.subTest(workflow=name):
                data = yaml.safe_load(self.text(name))
                self.assertEqual(list(data["jobs"]), jobs(self.text(name)))
                self.assertEqual(data["permissions"], {"contents": "read"})


if __name__ == "__main__":
    unittest.main()
