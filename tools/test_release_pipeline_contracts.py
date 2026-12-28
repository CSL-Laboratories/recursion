"""Offline checks for the release build, its SBOMs and both publishing workflows."""

import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).absolute().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
BUILD = "release-build.yml"
PROD = "release.yml"
TEST = "release-testpypi.yml"
CALL = "./.github/workflows/release-build.yml"
WHEEL = "csl-recursion.cdx.json"
PLUGINS = "csl-recursion-plugins-cp312-linux.cdx.json"
PYTHON = '"$RUNNER_TEMP/release-tools/bin/python"'
HEREDOC = "python -X utf8 -B - <<'PY'\n"
BUILD_ACCESS = {"contents": "read", "id-token": "write", "attestations": "write"}
TAG_PUSH = "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"


def fields(text):
    """Read one level of the workflows' block mappings, retaining scripts as text."""
    result = {}
    for block in re.split(r"(?m)^(?=\S)", textwrap.dedent(text)):
        if not block.strip() or block.startswith("#"):
            continue
        line, _, body = block.partition("\n")
        key, sep, value = line.partition(":")
        if not sep or not re.fullmatch(r"[\w-]+", key) or key in result:
            raise AssertionError(f"Unexpected or repeated field {line!r}")
        body = textwrap.dedent(body).strip("\n")
        if body and value.strip() not in ("", "|"):
            raise AssertionError(f"Unexpected block under {line!r}")
        result[key] = body or value.strip()
    return result


def steps(job):
    head, *blocks = re.split(r"(?m)^- ", job["steps"])
    if head.strip() or not blocks:
        raise AssertionError("Expected a non-empty step list")
    return [fields("  " + block) for block in blocks]


def action(step):
    return step["uses"].split("@", 1)[0]


class ReleasePipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = {}
        cls.jobs = {}
        for name in (BUILD, PROD, TEST):
            doc = fields((WORKFLOWS / name).read_text(encoding="ascii"))
            cls.docs[name] = doc
            cls.jobs[name] = {key: fields(body) for key, body in fields(doc["jobs"]).items()}
        cls.build = steps(cls.jobs[BUILD]["build"])

    def test_workflow_bytes(self):
        for name in self.docs:
            path = WORKFLOWS / name
            with self.subTest(workflow=name):
                data = path.read_bytes()
                self.assertFalse(data.startswith(b"\xef\xbb\xbf"))
                self.assertTrue(data.isascii() and data.endswith(b"\n"))
                # Windows may add CRLF pairs on checkout. The Git blob must be LF only.
                self.assertNotIn(b"\r", data.replace(b"\r\n", b"\n") if os.name == "nt" else data)
                if (ROOT / ".git").exists():
                    blob = subprocess.run(
                        ["git", "-c", "core.longpaths=true", "show", f"HEAD:{path.relative_to(ROOT).as_posix()}"],
                        cwd=ROOT, capture_output=True, check=True, timeout=30,
                    ).stdout
                    self.assertTrue(blob.isascii() and blob.endswith(b"\n"))
                    self.assertNotIn(b"\r", blob)

    def test_access_action_pins_and_scripts(self):
        for name, doc in self.docs.items():
            with self.subTest(workflow=name):
                self.assertEqual(fields(doc["permissions"]), {"contents": "read"})
                self.assertEqual(fields(self.jobs[name]["build"]["permissions"]), BUILD_ACCESS)
                self.assertNotRegex(doc["jobs"], r"""(?im)^\s*cache:\s*['"]?pip\b""")
                for job in self.jobs[name].values():
                    if "uses" in job:
                        self.assertEqual(job["uses"], CALL)
                        self.assertNotIn("steps", job)
                        continue
                    for step in steps(job):
                        self.assertNotIn("${{", step.get("run", ""))
                        self.assertNotIn("continue-on-error", step)
                        self.assertNotIn("if", step)
                        if "uses" in step:
                            self.assertRegex(step["uses"], r"^[\w.-]+/[\w.-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$")
                            self.assertNotIn("run", step)
                        else:
                            self.assertEqual(step["shell"], "bash")
                            self.assertTrue(step["run"].startswith("set -euo pipefail\n"))

    def test_builder_layout(self):
        self.assertEqual(list(self.jobs[BUILD]), ["build"])
        self.assertEqual([action(s) if "uses" in s else s["name"] for s in self.build], [
            "actions/checkout",
            "actions/setup-python",
            "Pre-build repository gates",
            "Install the release tools",
            "astral-sh/setup-uv",
            "Verify tag or expected version names the project version",
            "Build",
            "Check the archives",
            "Verify sdist PKG-INFO and wheel METADATA parity",
            "Clean-venv wheel install smoke and zero-outbound-network import check",
            "Generate and verify SHA256SUMS.txt",
            "SBOMs for the wheel and optional plugins",
            "actions/attest-build-provenance",
            "actions/attest-sbom",
            "actions/upload-artifact",
        ])
        self.assertEqual(fields(self.build[0]["with"])["persist-credentials"], "false")
        self.assertEqual(fields(self.build[1]["with"])["python-version"], '"3.12"')
        self.assertEqual(self.jobs[BUILD]["build"]["runs-on"], "ubuntu-24.04")

    def test_repository_and_archive_gates(self):
        self.assertEqual(self.build[2]["run"].splitlines(), [
            "set -euo pipefail",
            "python -X utf8 -B tools/check_public_scope.py --rev HEAD",
            "python -X utf8 -B tools/check_product_pin.py",
            "python -X utf8 -B tools/check_wheel_reachability.py --json",
        ])
        self.assertEqual(self.build[7]["run"].splitlines(), [
            "set -euo pipefail",
            f"{PYTHON} -P -m twine check --strict dist/*",
            "python -X utf8 -B tools/release/licence_checks.py --release",
            "python -X utf8 -B tools/check_beta_packaging.py --json --dist-dir dist",
        ])

    def test_pip_policy(self):
        # Match whole commands so a second install cannot borrow the first one's flags.
        installs = []
        for index, step in enumerate(self.build):
            for line in step.get("run", "").replace("\\\n", "").splitlines():
                if re.search(r"\bpip[0-9.]*\b.*\binstall\b", line):
                    installs.append(index)
                    self.assertRegex(
                        line.strip(),
                        r'^"\$RUNNER_TEMP/(?:release-tools|smoke-env)/bin/python" -P -m pip '
                        r'(?:--python "\$RUNNER_TEMP/sbom-(?:wheel|plugins)-env/bin/python" )?'
                        r'install --only-binary=:all: (?:--require-hashes -r "\$REQUIREMENTS_(?:RELEASE|RUNTIME)"'
                        r'|--no-index --no-deps "\$DIST"/\*\.whl)$',
                    )
        self.assertEqual(installs, [3, 9, 11, 11, 11])

    def test_installed_commands(self):
        smoke = self.build[9]
        self.assertEqual(smoke["working-directory"], "${{ runner.temp }}")
        script = smoke["run"]
        commands = [line.strip() for line in script.splitlines()]
        for name in ("recursion", "recursiond", "recursion-control"):
            cmd = f'"$RUNNER_TEMP/smoke-env/bin/{name}"'
            for args in ("--help >/dev/null", "--version"):
                self.assertIn(f"{cmd} {args}", commands)
        self.assertRegex(
            script,
            r'(?m)^if \[\[ -x "\$RUNNER_TEMP/smoke-env/bin/recursion" \]\]; then\n'
            r'  "\$RUNNER_TEMP/smoke-env/bin/recursion" --help >/dev/null\n'
            r'  "\$RUNNER_TEMP/smoke-env/bin/recursion" --version\n'
            r'else\n  echo "[^"\n]+" >&2\n  exit 1\nfi$',
        )

    def test_sbom_inputs_and_outputs(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.assertEqual(project["dependencies"], [])
        step = self.build[11]
        self.assertEqual(step["working-directory"], "${{ runner.temp }}")
        self.assertEqual(fields(step["env"]), {
            "REQUIREMENTS_RUNTIME": "${{ github.workspace }}/requirements-runtime.txt",
            "DIST": "${{ github.workspace }}/dist",
            "SBOM": "${{ github.workspace }}/sbom",
        })
        setup, validator = step["run"].split(HEREDOC)
        self.assertTrue(validator.endswith("\nPY"))
        wheel = "$RUNNER_TEMP/sbom-wheel-env"
        plugins = "$RUNNER_TEMP/sbom-plugins-env"
        pip = f"{PYTHON} -P -m pip --python"
        local = 'install --only-binary=:all: --no-index --no-deps "$DIST"/*.whl'
        locked = 'install --only-binary=:all: --require-hashes -r "$REQUIREMENTS_RUNTIME"'
        emit = ('"$RUNNER_TEMP/release-tools/bin/cyclonedx-py" environment --spec-version 1.7 '
                '--output-reproducible --output-format JSON --output-file')
        self.assertEqual(setup.splitlines(), [
            "set -euo pipefail",
            "unset PYTHONPATH",
            f'rm -rf "{wheel}" "{plugins}"',
            f'python -m venv --without-pip "{wheel}"',
            f'{pip} "{wheel}/bin/python" {local}',
            f'python -m venv --without-pip "{plugins}"',
            f'{pip} "{plugins}/bin/python" {locked}',
            f'{pip} "{plugins}/bin/python" {local}',
            'mkdir -p "$SBOM"',
            f'{emit} "$SBOM/{WHEEL}" "{wheel}/bin/python"',
            f'{emit} "$SBOM/{PLUGINS}" "{plugins}/bin/python"',
        ])
        self.assertEqual(fields(self.build[13]["with"]), {
            "subject-path": "dist/*.whl", "sbom-path": f"sbom/{WHEEL}",
        })
        self.assertEqual(fields(self.build[14]["with"]), {
            "name": "release", "path": "dist/\nsbom/\nSHA256SUMS.txt", "if-no-files-found": "error",
        })

    def test_inline_sbom_validator(self):
        _, script = self.build[11]["run"].split(HEREDOC)
        source, end, tail = script.rpartition("\nPY")
        self.assertEqual((end, tail), ("\nPY", ""))

        def bom(*names, **changes):
            return {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "components": [{"name": name} for name in names],
                **changes,
            }

        name = "csl-recursion"
        packages = (name, "cryptography", "cffi", "pycparser")
        pins = "# ignore==1\ncryptography==50.0.2 \\\n    --hash=sha256:1234\ncffi==2.1.1\npycparser==3.12\n"
        base = bom(name, dependencies=[{"ref": name, "dependsOn": []}])
        plugins = bom(*packages)
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "sbom"
            reports.mkdir()
            runtime = Path(tmp) / "requirements-runtime.txt"
            env = dict(os.environ, SBOM=str(reports), REQUIREMENTS_RUNTIME=str(runtime))

            def check(wheel=base, extra=plugins, requirements=pins, error=None):
                (reports / WHEEL).write_bytes(json.dumps(wheel).encode("ascii"))
                (reports / PLUGINS).write_bytes(json.dumps(extra).encode("ascii"))
                runtime.write_bytes(requirements.encode("ascii"))
                result = subprocess.run(
                    [sys.executable, "-I", "-B", "-"], input=source, text=True,
                    cwd=tmp, env=env, capture_output=True, timeout=30,
                )
                self.assertEqual(result.returncode, 1 if error else 0, result.stderr)
                if error:
                    self.assertIn(error, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)

            check()
            check(bom(name, dependencies=[{"ref": name}]))
            check(bom("csl_recursion"), bom("Csl._Recursion", *reversed(packages[1:])))
            check(extra=bom(name, "other-dist"), requirements="Other_Dist==2\nignored>=3\n")
            for package in ("pip", "cryptography", "cffi", "pycparser", "other", "csl_recursion", name):
                with self.subTest(unwanted=package):
                    check(bom(name, package), error="wheel SBOM")
            edge = {"ref": name, "dependsOn": ["cryptography"]}
            check(bom(name, dependencies=[edge]), error="dependency edges")
            check(bom(name, dependencies=[{"ref": name}, edge]), error="dependency edges")
            for changes, message in (
                ({"specVersion": "1.6"}, "CycloneDX 1.7"),
                ({"bomFormat": "Other"}, "CycloneDX 1.7"),
                ({"components": []}, "component list"),
                ({"components": {"name": name}}, "component list"),
                ({"components": [name]}, "string name"),
                ({"components": [{}]}, "string name"),
                ({"components": [{"name": 42}]}, "string name"),
            ):
                with self.subTest(changes=changes):
                    check({**base, **changes}, error=message)
                    check(extra={**plugins, **changes}, error=message)
            for bad in (
                bom(*packages, "pip"), bom(name, "cffi", "pycparser"), bom(*packages[1:]),
                bom(*packages, "other"), bom(*packages, "CFFI"), bom(*packages[:3], "other"),
            ):
                with self.subTest(plugins=bad):
                    check(extra=bad, error="plugins SBOM")
            check(extra=bom(*packages, "pip"), requirements=pins + "pip==1\n", error="omit pip")
            check(extra=bom(name), requirements="# ignored==1\nother>=2\n", error="No runtime pins")

    def test_shared_build_and_publishers(self):
        events = fields(self.docs[BUILD]["on"])
        self.assertEqual(list(events), ["workflow_call"])
        inputs = fields(fields(events["workflow_call"])["inputs"])
        version = fields(inputs["expected_version"])
        contract = {"type": "string", "required": "false", "default": '""'}
        for field, value in contract.items():
            self.assertEqual(version[field], value)
        for name, target, key in ((PROD, "pypi", "publish"), (TEST, "testpypi", "publish-testpypi")):
            with self.subTest(workflow=name):
                events = fields(self.docs[name]["on"])
                inputs = fields(fields(events["workflow_dispatch"])["inputs"])
                caller = fields(inputs["expected_version"])
                for field in contract:
                    self.assertEqual(caller[field], version[field])
                choice = fields(inputs["target"])
                self.assertEqual(choice["default"], "dry-run")
                self.assertEqual(choice["options"].splitlines(), ["- dry-run", f"- {target}"])
                build = self.jobs[name]["build"]
                self.assertEqual(build["uses"], CALL)
                self.assertEqual(fields(build["with"]), {"expected_version": "${{ inputs.expected_version || '' }}"})
                publish = self.jobs[name][key]
                self.assertEqual(publish["needs"], "[build]")
                self.assertEqual(publish["environment"], target)
                self.assertEqual(fields(publish["permissions"]), {"contents": "read", "id-token": "write"})
                manual = f"github.event_name == 'workflow_dispatch' && inputs.target == '{target}'"
                if name == TEST:
                    self.assertEqual(publish["if"], manual)
                else:
                    tag_manual = f"{manual} && startsWith(github.ref, 'refs/tags/v')"
                    self.assertIn(publish["if"], (f"({TAG_PUSH}) || ({manual})", f"({TAG_PUSH}) || ({tag_manual})"))
                download, upload = steps(publish)
                self.check_download(download)
                self.assertEqual(action(upload), "pypa/gh-action-pypi-publish")
                options = {"packages-dir": "dist/", "attestations": "true"}
                if name == TEST:
                    options["repository-url"] = "https://test.pypi.org/legacy/"
                self.assertEqual(fields(upload["with"]), options)

    def check_download(self, step):
        self.assertEqual(action(step), "actions/download-artifact")
        self.assertEqual(fields(step["with"]), {"name": "release"})

    def test_testpypi_is_manual_and_isolated(self):
        self.assertEqual(list(fields(self.docs[TEST]["on"])), ["workflow_dispatch"])
        self.assertEqual(list(self.jobs[TEST]), ["build", "publish-testpypi"])
        text = self.docs[TEST]["jobs"]
        self.assertNotRegex(text, r"""(?i)https?://(?:upload\.)?pypi\.org\b|['"]pypi['"]""")
        self.assertNotRegex(text, r"(?i)github-release|gh\s+release|(?m:^\s*(?:- )?run:)")
        self.assertNotIn("env", self.docs[TEST])
        self.assertNotIn("env", self.jobs[TEST]["publish-testpypi"])
        for step in steps(self.jobs[TEST]["publish-testpypi"]):
            self.assertNotIn("env", step)

    def test_tag_release_assets_and_flags(self):
        self.assertEqual(list(self.jobs[PROD]), ["build", "publish", "github-release"])
        self.assertEqual(fields(fields(self.docs[PROD]["on"])["push"]), {"tags": '["v*"]'})
        job = self.jobs[PROD]["github-release"]
        self.assertEqual(job["needs"], "[publish]")
        self.assertEqual(job["if"], TAG_PUSH)
        self.assertEqual(fields(job["permissions"]), {"contents": "write"})
        download, create = steps(job)
        self.check_download(download)
        self.assertEqual(create["name"], "Create the release")
        self.assertEqual(fields(create["env"])["TAG"], "${{ github.ref_name }}")
        script = create["run"]
        match = re.search(r'flags=\(\)\nif \[\[ "\$TAG" =~ (\S+) \]\]; then\n  flags\+=\(--prerelease\)\nfi', script)
        self.assertIsNotNone(match)
        for tag in ("v1.0a1", "v1.2.3b2", "v1.2.3rc1", "v1.2.3.dev4", "v1.2rc2.post1.dev3"):
            self.assertRegex(tag, match[1])
        for tag in ("v1.0", "v1.2.3", "v1.2.3.post1"):
            self.assertNotRegex(tag, match[1])
        self.assertEqual(script.count("gh release create"), 1)
        self.assertEqual(script[match.end():].splitlines(), [
            "",
            f"test -f sbom/{WHEEL}",
            f"test -f sbom/{PLUGINS}",
            f'gh release create "$TAG" dist/* sbom/{WHEEL} SHA256SUMS.txt \\',
            f'  sbom/{PLUGINS} \\',
            '  --repo "$REPO" --title "$TAG" --verify-tag "${flags[@]}"',
        ])


if __name__ == "__main__":
    unittest.main()
