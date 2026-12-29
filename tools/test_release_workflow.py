"""Offline contracts for the D29 builder and its two Trusted Publishing callers."""

import ast
import io
import itertools
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
PROD, TEST, BUILD = "release.yml", "release-testpypi.yml", "release-build.yml"
CALL = "./.github/workflows/release-build.yml"
BUILD_PERMISSIONS = {"contents": "read", "id-token": "write", "attestations": "write"}
VERSION_ENV = {
    "GITHUB_REF_TYPE": "${{ github.ref_type }}",
    "TAG": "${{ github.ref_name }}",
    "EXPECTED_VERSION": "${{ inputs.expected_version }}",
}
SBOM = "sbom/csl-recursion.cdx.json"


def _git_blob(relpath: str, root: Path = ROOT) -> bytes | None:
    if not (root / ".git").exists():
        return None
    try:
        done = subprocess.run(
            ["git", "-C", str(root), "show", f"HEAD:{relpath}"],
            capture_output=True, timeout=30, check=False,
        )
    except OSError:
        return None
    return done.stdout if done.returncode == 0 else None


def _workflow_text(raw: bytes) -> str:
    return raw.decode("ascii").replace("\r\n", "\n")


def fields(block):
    """Read one mapping level, retaining nested blocks and literal scripts as text."""
    result = {}
    lines = textwrap.dedent(block).splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip() or line.startswith("#"):
            continue
        key, sep, value = line.partition(":")
        if not sep or not re.fullmatch(r"[\w-]+", key) or key in result:
            raise AssertionError(f"Unexpected or duplicate field: {line}")
        start = i
        while i < len(lines) and (not lines[i].strip() or lines[i].startswith(" ")):
            i += 1
        body = textwrap.dedent("\n".join(lines[start:i])).strip("\n")
        value = value.strip()
        if body and value not in ("", "|"):
            raise AssertionError(f"Unexpected block below {line}")
        result[key] = body or value
    return result


def steps(job):
    chunks = re.split(r"(?m)^- ", job["steps"])
    if chunks[0].strip():
        raise AssertionError("Expected a list of workflow steps")
    return [fields("  " + chunk) for chunk in chunks[1:]]


def allows(guard, event, ref, target):
    """Evaluate only the boolean operators and predicates used by the three job guards."""
    values = {"github.event_name": event, "github.ref": ref, "inputs.target": target}

    def check(node):
        if isinstance(node, ast.BoolOp):
            results = [check(item) for item in node.values]
            return all(results) if isinstance(node.op, ast.And) else any(results)
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
            return values[ast.unparse(node.left)] == ast.literal_eval(node.comparators[0])
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "startsWith" and not node.keywords:
            field, prefix = node.args
            return values[ast.unparse(field)].startswith(ast.literal_eval(prefix))
        raise AssertionError(f"Unsupported predicate: {ast.unparse(node)}")

    expression = guard.replace("&&", "and").replace("||", "or")
    return check(ast.parse(expression, mode="eval").body)


class ReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {name: (WORKFLOWS / name).read_bytes() for name in (PROD, TEST, BUILD)}
        cls.text = {name: _workflow_text(data) for name, data in cls.raw.items()}
        cls.docs = {name: fields(text) for name, text in cls.text.items()}
        cls.jobs = {name: {key: fields(body) for key, body in fields(doc["jobs"]).items()}
                    for name, doc in cls.docs.items()}
        cls.build = steps(cls.jobs[BUILD]["build"])

    def check_workflow_bytes(self, raw: bytes, *, blob: bytes | None, os_name: str = os.name) -> None:
        self.assertTrue(raw.isascii())
        self.assertTrue(raw.endswith(b"\n"))
        if blob is not None:
            self.assertTrue(blob.isascii())
            self.assertNotIn(b"\r", blob)
            self.assertTrue(blob.endswith(b"\n"))
        # Windows core.autocrlf may add CRLF pairs, but never bare CRs.
        self.assertNotIn(b"\r", raw.replace(b"\r\n", b"\n") if os_name == "nt" else raw)

    def test_bytes_and_workflow_structure(self):
        expected = {BUILD: ["build"], PROD: ["build", "publish", "github-release"],
                    TEST: ["build", "publish-testpypi"]}
        for name, data in self.raw.items():
            with self.subTest(workflow=name):
                blob = _git_blob(f".github/workflows/{name}")
                self.check_workflow_bytes(data, blob=blob)
                self.assertEqual(list(self.jobs[name]), expected[name])
                self.assertEqual(fields(self.docs[name]["permissions"]), {"contents": "read"})
                if yaml is not None:
                    parsed = yaml.load(self.text[name], Loader=yaml.BaseLoader)
                    self.assertEqual(list(parsed["jobs"]), expected[name])
                    self.assertEqual(set(parsed["on"]), set(fields(self.docs[name]["on"])))

    def test_line_ending_policy(self):
        lf, crlf = b"jobs:\n", b"jobs:\r\n"
        self.check_workflow_bytes(crlf, blob=lf, os_name="nt")
        with self.assertRaises(AssertionError):
            self.check_workflow_bytes(crlf, blob=lf, os_name="posix")
        for platform in ("nt", "posix"):
            for blob in (crlf, b"\xff\n", b"jobs:"):
                with self.subTest(platform=platform, blob=blob), self.assertRaises(AssertionError):
                    self.check_workflow_bytes(lf, blob=blob, os_name=platform)
            for raw in (b"jobs:\rbuild:\n", b"\xff\n", b"jobs:"):
                with self.subTest(platform=platform, raw=raw), self.assertRaises(AssertionError):
                    self.check_workflow_bytes(raw, blob=lf, os_name=platform)

    def test_git_blob(self):
        relpath = f".github/workflows/{PROD}"
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(_git_blob(relpath, root=Path(tmp)))
        if (ROOT / ".git").exists():
            blob = _git_blob(relpath)
            self.assertIsNotNone(blob)
            self.assertNotIn(b"\r", blob)
            self.assertTrue(blob.endswith(b"\n"))

    def test_crlf_checkout_parsing(self):
        for name, data in self.raw.items():
            with self.subTest(workflow=name):
                lf = data.replace(b"\r\n", b"\n")
                crlf = lf.replace(b"\n", b"\r\n")
                self.check_workflow_bytes(crlf, blob=lf, os_name="nt")
                text = _workflow_text(crlf)
                self.assertNotIn("\r", text)
                self.assertEqual(fields(text), self.docs[name])
                self.check_action_pins(text)

    def check_action_pins(self, text):
        uses = re.findall(r"(?m)^ *(?:- )?uses: *(.*)$", text)
        self.assertTrue(uses)
        for use in uses:
            if use != CALL:
                self.assertRegex(use, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$")

    def test_action_pins_and_script_isolation(self):
        for name, text in self.text.items():
            with self.subTest(workflow=name):
                self.assertNotRegex(text, r"(?i)secrets\s*[.\[]|password|TWINE_USERNAME|"
                                          r"(?:TEST_)?PYPI_API_TOKEN|pypi-[A-Za-z0-9_-]{16,}")
                self.assertNotIn("cache: pip", text)
                self.check_action_pins(text)
                for job in self.jobs[name].values():
                    if "steps" not in job:
                        continue
                    for step in steps(job):
                        script = step.get("run", "")
                        self.assertNotIn("${{", script)
                        # Check every invocation, including a second install on the same line.
                        remaining = re.sub(r'\bpython"? -P -m pip install --only-binary=:all: ', "", script)
                        self.assertNotRegex(remaining, r"\bpip\s+install\b")

    def test_triggers_and_dispatch_inputs(self):
        for name, target in ((PROD, "pypi"), (TEST, "testpypi"), (BUILD, None)):
            with self.subTest(workflow=name):
                events = fields(self.docs[name]["on"])
                if name == PROD:
                    self.assertEqual(fields(events.pop("push")), {"tags": '["v*"]'})
                event = "workflow_call" if name == BUILD else "workflow_dispatch"
                self.assertEqual(list(events), [event])
                inputs = fields(fields(events[event])["inputs"])
                version = fields(inputs.pop("expected_version"))
                self.assertEqual(version["type"], "string")
                self.assertEqual(version["required"], "false")
                self.assertEqual(version["default"], '""')
                if target:
                    choice = fields(inputs.pop("target"))
                    self.assertEqual(choice["type"], "choice")
                    self.assertEqual(choice["required"], "true")
                    self.assertEqual(choice["default"], "dry-run")
                    self.assertEqual(choice["options"].splitlines(), ["- dry-run", f"- {target}"])
                self.assertFalse(inputs)

    def test_job_guards(self):
        events = ("push", "workflow_dispatch", "pull_request", "pull_request_target", "schedule")
        version_refs = ("refs/tags/v0.1.0b1", "refs/tags/v1.2.3")
        refs = (*version_refs, "refs/heads/master", "refs/tags/other", "refs/heads/v1")
        targets = ("", "dry-run", "pypi", "testpypi")
        for event, ref, target in itertools.product(events, refs, targets):
            with self.subTest(event=event, ref=ref, target=target):
                tagged = event == "push" and ref in version_refs
                manual = event == "workflow_dispatch"
                for name, job, expected in (
                    (PROD, "publish", tagged or (manual and target == "pypi" and ref in version_refs)),
                    (TEST, "publish-testpypi", manual and target == "testpypi"),
                    (PROD, "github-release", tagged),
                ):
                    guard = self.jobs[name][job]["if"]
                    self.assertEqual(allows(guard, event, ref, target), expected, job)

    def test_shared_builder(self):
        for name, jobs in self.jobs.items():
            build = jobs["build"]
            self.assertEqual(fields(build["permissions"]), BUILD_PERMISSIONS)
            if name != BUILD:
                self.assertEqual(build["uses"], CALL)
                self.assertEqual(fields(build["with"]), {"expected_version": "${{ inputs.expected_version || '' }}"})
            for key, job in jobs.items():
                if "steps" in job:
                    self.assertEqual(job["runs-on"], "ubuntu-24.04")
                    self.assertEqual(job["timeout-minutes"], "20" if key == "build" else "10")

    def test_gated_publishers(self):
        for name, job, env in ((PROD, "publish", "pypi"), (TEST, "publish-testpypi", "testpypi")):
            publish = self.jobs[name][job]
            self.assertEqual(publish["needs"], "[build]")
            self.assertEqual(publish["environment"], env)
            self.assertEqual(fields(publish["permissions"]), {"id-token": "write", "contents": "read"})
            download, upload = steps(publish)
            self.check_download(download)
            self.assertTrue(upload["uses"].startswith("pypa/gh-action-pypi-publish@"))
            expected = {"packages-dir": "dist/", "attestations": "true"}
            if name == TEST:
                expected["repository-url"] = "https://test.pypi.org/legacy/"
            self.assertEqual(fields(upload["with"]), expected)

    def check_download(self, step):
        self.assertTrue(step["uses"].startswith("actions/download-artifact@"))
        self.assertEqual(fields(step["with"]), {"name": "release"})

    def test_github_release_and_prerelease_detection(self):
        job = self.jobs[PROD]["github-release"]
        self.assertEqual(job["needs"], "[publish]")
        self.assertEqual(fields(job["permissions"]), {"contents": "write"})
        download, create = steps(job)
        self.check_download(download)
        self.assertEqual(fields(create["env"]), {"GH_TOKEN": "${{ github.token }}",
                                                 "TAG": "${{ github.ref_name }}",
                                                 "REPO": "${{ github.repository }}"})
        script = create["run"]
        self.assertIn('gh release create "$TAG" dist/* sbom/csl-recursion.cdx.json SHA256SUMS.txt', script)
        self.assertIn('--repo "$REPO" --title "$TAG" --verify-tag "${flags[@]}"', script)
        match = re.search(r'if \[\[ "\$TAG" =~ (\S+) \]\]; then\s+flags\+=\(--prerelease\)\s+fi', script)
        self.assertIsNotNone(match)
        pattern = re.compile(match[1])
        for tag in ("v0.1.0", "v1.2.3", "v0.1.0.post1"):
            self.assertNotRegex(tag, pattern)
        for tag in ("v0.1.0a1", "v0.1.0b1", "v0.1.0rc1", "v0.1.0.dev1", "v0.1.0b1.dev0",
                    "v0.1.0rc1.post2.dev3"):
            self.assertRegex(tag, pattern)

    def test_build_gates_and_version_checks(self):
        checkout, python, gates, tools, uv, version, build, twine, parity = self.build[:9]
        self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
        self.assertEqual(fields(checkout["with"])["persist-credentials"], "false")
        self.assertTrue(python["uses"].startswith("actions/setup-python@"))
        self.assertEqual(fields(python["with"])["python-version"], '"3.12"')
        self.assertEqual(gates["run"].splitlines(), [
            "set -euo pipefail",
            "python -X utf8 -B tools/check_public_scope.py --rev HEAD",
            "python -X utf8 -B tools/check_product_pin.py",
            "python -X utf8 -B tools/check_wheel_reachability.py --json",
        ])
        self.assertIn("requirements-release.txt", tools["env"])
        self.assertIn('--require-hashes -r "$REQUIREMENTS_RELEASE"', tools["run"])
        self.assertTrue(uv["uses"].startswith("astral-sh/setup-uv@"))
        self.assertEqual(fields(uv["with"]), {"version": '"0.13.13"', "enable-cache": "false"})
        for step in (version, parity):
            self.assertEqual(fields(step["env"]), VERSION_ENV)
        for command in ('tools/release/check_tag.py "$TAG"', 'tools/release/check_tag.py "v$EXPECTED_VERSION"',
                        '"$TAG" != "v$EXPECTED_VERSION"', 'tomllib.load(source)["project"]["version"]'):
            self.assertIn(command, version["run"])
        self.assertIn("rm -rf dist sbom SHA256SUMS.txt", build["run"])
        self.assertIn("uv build --offline --no-config --out-dir dist", build["run"])
        self.assertIn("twine check --strict dist/*", twine["run"])
        self.assertIn("PKG-INFO", parity["run"])
        self.assertIn("METADATA", parity["run"])

    def test_isolated_wheel_smoke(self):
        smoke = self.build[9]
        self.assertEqual(smoke["working-directory"], "${{ runner.temp }}")
        self.assertEqual(fields(smoke["env"]), {"DIST": "${{ github.workspace }}/dist",
                                               "PYPROJECT": "${{ github.workspace }}/pyproject.toml"})
        script = smoke["run"]
        for part in ("unset PYTHONPATH", 'python -m venv "$RUNNER_TEMP/smoke-env"',
                     '--no-index --no-deps "$DIST"/*.whl', '"$RUNNER_TEMP/smoke-env/bin/python" -I -B -',
                     'raise RuntimeError("outbound network forbidden during import")',
                     "import recursion_core\n", "import recursion_core._entrypoints",
                     "import recursion_core.control.__main__", "recursion_core.__version__ != version"):
            self.assertIn(part, script)
        for cmd in ("recursiond", "recursion-control"):
            for flag in ("--help", "--version"):
                self.assertIn(f'"$RUNNER_TEMP/smoke-env/bin/{cmd}" {flag}', script)
        self.assertIn('if [[ -x "$RUNNER_TEMP/smoke-env/bin/recursion" ]]; then', script)
        self.assertIn('"$RUNNER_TEMP/smoke-env/bin/recursion" --help', script)
        for func in ("socket.socket", "socket.create_connection", "socket.getaddrinfo", "urllib.request.urlopen"):
            self.assertLess(script.index(f"{func} = forbidden"), script.index("import recursion_core"))

    def test_checksums_sbom_attestations_and_artifact(self):
        sums, sbom, provenance, attest, upload = self.build[10:]
        self.assertEqual(sums["run"].splitlines(), [
            "set -euo pipefail",
            "(cd dist && LC_ALL=C sha256sum -- * > ../SHA256SUMS.txt)",
            "(cd dist && sha256sum -c ../SHA256SUMS.txt)",
        ])
        self.assertIn("cyclonedx-py", sbom["run"])
        self.assertIn("--spec-version 1.7 --output-reproducible", sbom["run"])
        self.assertIn('$SBOM/csl-recursion.cdx.json', sbom["run"])
        self.assertTrue(provenance["uses"].startswith("actions/attest-build-provenance@"))
        self.assertEqual(fields(provenance["with"]), {"subject-path": "dist/*"})
        self.assertTrue(attest["uses"].startswith("actions/attest-sbom@"))
        self.assertEqual(fields(attest["with"]), {"subject-path": "dist/*.whl", "sbom-path": SBOM})
        self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))
        self.assertEqual(fields(upload["with"]), {
            "name": "release", "path": "dist/\nsbom/\nSHA256SUMS.txt", "if-no-files-found": "error",
        })

    def test_inline_archive_parity(self):
        step = next(s for s in self.build if s.get("name") == "Verify sdist PKG-INFO and wheel METADATA parity")
        script = step["run"].split("python -X utf8 -B - <<'PY'\n", 1)[1].removesuffix("\nPY")
        name, version = "csl-recursion", "0.1.0b1"

        def metadata(project=name, release=version):
            return f"Metadata-Version: 2.4\nName: {project}\nVersion: {release}\n\n".encode("ascii")

        def run(root, *, sdist=metadata(), wheel=metadata(), tag="v0.1.0b1", expected=version, stray=False):
            dist = root / "dist"
            dist.mkdir()
            (root / "pyproject.toml").write_bytes(f'[project]\nname = "{name}"\nversion = "{version}"\n'.encode())
            stem = f"csl_recursion-{version}"
            with tarfile.open(dist / f"{stem}.tar.gz", "w:gz") as archive:
                info = tarfile.TarInfo(f"{stem}/PKG-INFO")
                info.size = len(sdist)
                archive.addfile(info, io.BytesIO(sdist))
            with zipfile.ZipFile(dist / f"{stem}-py3-none-any.whl", "w") as archive:
                archive.writestr(f"{stem}.dist-info/METADATA", wheel)
            if stray:
                (dist / ".stray").touch()
            env = dict(os.environ, GITHUB_REF_TYPE="tag" if tag else "branch",
                       TAG=tag or "master", EXPECTED_VERSION=expected)
            return subprocess.run([sys.executable, "-I", "-B", "-"], input=script, text=True, cwd=root,
                                  env=env, capture_output=True, timeout=30)

        wrong_version = metadata(release="0.1.0")
        wrong_name = metadata(project="other")
        for changes, error in (
            ({}, None),
            ({"expected": ""}, None),
            ({"tag": ""}, None),
            ({"tag": "", "expected": ""}, None),
            ({"sdist": wrong_version}, "Version"),
            ({"wheel": wrong_version}, "Version"),
            ({"sdist": wrong_version, "wheel": wrong_version, "tag": "", "expected": ""}, "Version"),
            ({"sdist": wrong_name}, "Name"),
            ({"sdist": wrong_name, "wheel": wrong_name}, "Name"),
            ({"wheel": metadata(project="csl_recursion")}, "Name"),
            ({"tag": "v0.1.0"}, "Tag"),
            ({"tag": "", "expected": "0.1.0"}, "Expected version"),
            ({"stray": True}, "Expected only one sdist and one wheel"),
        ):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as tmp:
                result = run(Path(tmp), **changes)
                self.assertEqual(result.returncode, 1 if error else 0, result.stderr)
                if error:
                    self.assertIn(error, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
