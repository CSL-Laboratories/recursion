"""Release SBOM serial numbers, the release commit guard and the package job's Beta packaging check.

* The SBOM validator of ``release-build.yml`` stamps both ``--output-reproducible`` SBOMs with a
  deterministic name-based ``urn:uuid`` serialNumber, writes canonical UTF-8 JSON with LF, and
  refuses a missing, blank or wrong serialNumber. It runs before both attestation steps.
* ``tools/check_release_commit.py`` runs before the build: a commit off ``origin/master``
  or without green ``linux``, ``windows``, ``package`` and ``linux-314t`` checks never builds.
  A dry-run is no exception, because the builder's attestations are public in every mode.
* The guard reads only HTTP 200 answers and counts distinct check-run ids over all pages.
* The hosted ``package`` job runs ``tools/check_beta_packaging.py --dist-dir`` on its archives.

Offline: git runs on temporary repositories and the GitHub API is a fake.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import http.client
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest import mock

try:
    import yaml
except ImportError:  # the gate's requirements do not carry PyYAML; the text parser below still runs
    yaml = None

ROOT = Path(__file__).absolute().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
BUILD, PROD, TEST, PACKAGE = "release-build.yml", "release.yml", "release-testpypi.yml", "linux-314t-package.yml"
CALL = "./.github/workflows/release-build.yml"
WHEEL = "csl-recursion.cdx.json"
PLUGINS = "csl-recursion-plugins-cp312-linux.cdx.json"
GUARD_COMMAND = "python -X utf8 -B tools/check_release_commit.py"
BETA_COMMAND = 'python -X utf8 -B tools/check_beta_packaging.py --json --dist-dir "$RUNNER_TEMP/dist"'
STAMP_LINE = 'doc["serialNumber"] = serial_number(doc, kind)'
SERIAL = re.compile(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
SERIAL_BASE = "https://csl-laboratories.com/recursion/sbom/"
PINS = "# ignored==1\ncryptography==50.0.2 \\\n    --hash=sha256:1234\ncffi==2.1.1\npycparser==3.12\n"
REPO = "CSL-Laboratories/recursion"
API = "https://api.github.com"
NEW_FILES = ("tools/check_release_commit.py", "tests/test_release_sbom_and_tag_guards.py")


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The parser the release pipeline contracts already use, and the guard under test.
PIPELINE = _load("release_pipeline_parser_for_guards", "tools/test_release_pipeline_contracts.py")
GUARD = _load("check_release_commit_under_test", "tools/check_release_commit.py")


def workflow_jobs(name: str) -> tuple[dict, dict]:
    doc = PIPELINE.fields((WORKFLOWS / name).read_text(encoding="ascii"))
    return doc, {key: PIPELINE.fields(body) for key, body in PIPELINE.fields(doc["jobs"]).items()}


def step_label(step: dict) -> str:
    return step["uses"].split("@", 1)[0] if "uses" in step else step["name"]


def expected_serial(doc: dict, kind: str) -> str:
    body = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    name = SERIAL_BASE + hashlib.sha256(body).hexdigest() + "/" + kind
    return "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, name))


def wheel_bom(version: str = "0.1.0b1") -> dict:
    # The shape of cyclonedx-py --output-reproducible: no serialNumber and no timestamp.
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {"component": {"bom-ref": "root-component", "type": "application",
                                   "name": "sbom-wheel-env", "description": "caf\u00e9 environment"}},
        "components": [{"bom-ref": f"csl-recursion=={version}", "type": "library", "name": "csl-recursion",
                        "version": version, "purl": f"pkg:pypi/csl-recursion@{version}"}],
        "dependencies": [{"ref": f"csl-recursion=={version}", "dependsOn": []}],
    }


def plugins_bom() -> dict:
    names = ("csl-recursion", "cryptography", "cffi", "pycparser")
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "components": [{"bom-ref": item, "type": "library", "name": item} for item in names]}


class SbomSerialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, jobs = workflow_jobs(BUILD)
        cls.steps = PIPELINE.steps(jobs["build"])
        cls.sbom_step = next(s for s in cls.steps if s.get("name") == "SBOMs for the wheel and optional plugins")
        setup, script = cls.sbom_step["run"].split(PIPELINE.HEREDOC)
        source, end, tail = script.rpartition("\nPY")
        assert (end, tail) == ("\nPY", ""), "the validator must be the one heredoc that ends the step"
        cls.setup, cls.source = setup, source

    def run_validator(self, wheel, plugins, *, source=None, utf8="utf8", raw=None):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "sbom"
            reports.mkdir()
            runtime = Path(tmp) / "requirements-runtime.txt"
            runtime.write_bytes(PINS.encode("ascii"))
            for filename, doc in ((WHEEL, wheel), (PLUGINS, plugins)):
                data = raw[filename] if raw and filename in raw else json.dumps(doc, indent=2).encode("utf-8")
                (reports / filename).write_bytes(data)
            env = {key: value for key, value in os.environ.items() if key != "PYTHONUTF8"}
            env.update(SBOM=str(reports), REQUIREMENTS_RUNTIME=str(runtime), PYTHONDONTWRITEBYTECODE="1")
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-X", utf8, "-"], input=source or self.source, text=True,
                cwd=tmp, env=env, capture_output=True, timeout=60,
            )
            outputs = {name: (reports / name).read_bytes() for name in (WHEEL, PLUGINS)}
        return result, outputs

    def assert_refused(self, result, message):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_stamps_a_deterministic_name_based_serial_on_both_sboms(self):
        for utf8 in ("utf8", "utf8=0"):
            with self.subTest(utf8=utf8):
                result, outputs = self.run_validator(wheel_bom(), plugins_bom(), utf8=utf8)
                self.assertEqual(result.returncode, 0, result.stderr)
                serials = {}
                for filename, original, kind in ((WHEEL, wheel_bom(), "wheel"), (PLUGINS, plugins_bom(), "plugins")):
                    data = outputs[filename]
                    self.assertFalse(data.startswith(b"\xef\xbb\xbf"))
                    self.assertNotIn(b"\r", data)
                    self.assertTrue(data.endswith(b"}\n"))
                    doc = json.loads(data.decode("utf-8"))
                    serial = doc.pop("serialNumber")
                    self.assertEqual(doc, original)
                    self.assertRegex(serial, SERIAL)
                    self.assertEqual(uuid.UUID(serial.split(":")[2]).version, 5)
                    self.assertEqual(serial, expected_serial(original, kind))
                    canonical = json.dumps({**original, "serialNumber": serial}, ensure_ascii=False,
                                           indent=2, sort_keys=True) + "\n"
                    self.assertEqual(data, canonical.encode("utf-8"))
                    serials[kind] = serial
                self.assertIn("caf\u00e9".encode("utf-8"), outputs[WHEEL])
                self.assertNotEqual(serials["wheel"], serials["plugins"])

    def test_the_stamp_is_byte_reproducible_and_follows_the_content(self):
        _, first = self.run_validator(wheel_bom(), plugins_bom())
        _, again = self.run_validator(wheel_bom(), plugins_bom())
        self.assertEqual(first, again)
        # Generator key order and whitespace do not change the bytes or the serial.
        shuffled = {key: wheel_bom()[key] for key in reversed(list(wheel_bom()))}
        raw = {WHEEL: json.dumps(shuffled, separators=(",", ":")).encode("utf-8")}
        result, reordered = self.run_validator(None, plugins_bom(), raw=raw)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(reordered, first)
        # Another release's content gets another serial.
        other = {**plugins_bom(), "version": 2}
        result, changed = self.run_validator(wheel_bom(), other)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(changed[WHEEL], first[WHEEL])
        serials = {json.loads(outputs[PLUGINS])["serialNumber"] for outputs in (first, changed)}
        self.assertEqual(len(serials), 2)

    def test_refuses_input_that_already_carries_a_serial_number(self):
        for value in ("", "  ", None, 42, "urn:uuid:" + str(uuid.uuid4()), expected_serial(wheel_bom(), "wheel")):
            for target in (WHEEL, PLUGINS):
                with self.subTest(value=value, target=target):
                    wheel, plugins = wheel_bom(), plugins_bom()
                    (wheel if target == WHEEL else plugins)["serialNumber"] = value
                    result, _ = self.run_validator(wheel, plugins)
                    self.assert_refused(result, f"{target} already has a serialNumber")

    def test_refuses_a_missing_blank_or_wrong_stamp(self):
        self.assertEqual(self.source.count(STAMP_LINE), 1)
        for broken in (
            'doc.pop("serialNumber", None)',
            'doc["serialNumber"] = ""',
            'doc["serialNumber"] = None',
            'doc["serialNumber"] = "urn:uuid:" + str(uuid.uuid4())',
            'doc["serialNumber"] = serial_number(doc, kind).upper()',
            'doc["serialNumber"] = serial_number({}, kind)',
            'doc["serialNumber"] = serial_number(doc, "other")',
        ):
            with self.subTest(stamp=broken):
                result, _ = self.run_validator(wheel_bom(), plugins_bom(),
                                               source=self.source.replace(STAMP_LINE, broken))
                self.assert_refused(result, f"{WHEEL} needs its urn:uuid serialNumber")

    def test_still_requires_cyclonedx_1_7(self):
        for changes in ({"bomFormat": "SPDX"}, {"specVersion": "1.6"}, {"specVersion": ""}):
            with self.subTest(changes=changes):
                result, outputs = self.run_validator({**wheel_bom(), **changes}, plugins_bom())
                self.assert_refused(result, "must be CycloneDX 1.7")
                self.assertNotIn(b"serialNumber", outputs[WHEEL])
        missing = wheel_bom()
        del missing["bomFormat"]
        result, _ = self.run_validator(missing, plugins_bom())
        self.assert_refused(result, "must be CycloneDX 1.7")

    def test_both_files_are_stamped_and_checked_before_any_attestation(self):
        labels = [step_label(step) for step in self.steps]
        sbom = labels.index("SBOMs for the wheel and optional plugins")
        provenance = labels.index("actions/attest-build-provenance")
        attest = labels.index("actions/attest-sbom")
        self.assertLess(sbom, provenance)
        self.assertLess(provenance, attest)
        self.assertEqual(labels.count("actions/attest-build-provenance") + labels.count("actions/attest-sbom"), 2)
        # Both generator runs precede the stamp, and the stamp covers both files.
        self.assertEqual(self.setup.count("--output-reproducible"), 2)
        self.assertIn(f'read_sbom("{WHEEL}", "wheel")', self.source)
        self.assertIn(f'read_sbom("{PLUGINS}", "plugins")', self.source)
        self.assertLess(self.source.index("doc = stamp(path, doc, kind)"), self.source.index('doc.get("components")'))
        self.assertEqual(PIPELINE.fields(self.steps[attest]["with"])["sbom-path"], f"sbom/{WHEEL}")
        for step in self.steps:
            self.assertNotIn("continue-on-error", step)
            if step is not self.sbom_step:
                self.assertNotIn("serialNumber", step.get("run", ""))


class GuardPlacementTests(unittest.TestCase):
    def test_the_builder_runs_the_guard_before_the_build_on_full_history(self):
        _, jobs = workflow_jobs(BUILD)
        steps = PIPELINE.steps(jobs["build"])
        labels = [step_label(step) for step in steps]
        checkout = PIPELINE.fields(steps[0]["with"])
        self.assertEqual(labels[0], "actions/checkout")
        self.assertEqual((checkout["fetch-depth"], checkout["persist-credentials"]), ("0", "false"))
        guarded = [index for index, step in enumerate(steps) if GUARD_COMMAND in step.get("run", "")]
        self.assertEqual(len(guarded), 1)
        version = steps[guarded[0]]
        self.assertEqual(version["name"], "Verify tag or expected version names the project version")
        lines = version["run"].splitlines()
        commands = [line for line in lines if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(commands[:2], ["set -euo pipefail", GUARD_COMMAND])
        for later in ("Build", "actions/attest-build-provenance", "actions/attest-sbom", "actions/upload-artifact"):
            self.assertLess(guarded[0], labels.index(later))

    def test_no_mode_reaches_a_public_attestation_without_the_guard(self):
        # Attestations are written to the public transparency log, so the guard has no way around it.
        _, jobs = workflow_jobs(BUILD)
        self.assertNotIn("if", jobs["build"])
        for step in PIPELINE.steps(jobs["build"]):
            self.assertNotIn("if", step)
            if GUARD_COMMAND in step.get("run", ""):
                self.assertEqual(set(PIPELINE.fields(step["env"])), {"GITHUB_REF_TYPE", "TAG", "EXPECTED_VERSION"})
        source = (ROOT / NEW_FILES[0]).read_text(encoding="ascii")
        for name in ("GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_REF", "INPUT"):
            self.assertNotIn(name, source)
        # The guarded builder is the only workflow that attests.
        attesting = [path.name for path in sorted(WORKFLOWS.glob("*.y*ml"))
                     if re.search(r"uses:\s*['\"]?actions/attest", path.read_text(encoding="utf-8"))]
        self.assertEqual(attesting, [BUILD])

    def test_every_publisher_waits_for_the_guarded_builder(self):
        for name, publishers in ((PROD, {"publish": "[build]", "github-release": "[publish]"}),
                                 (TEST, {"publish-testpypi": "[build]"})):
            with self.subTest(workflow=name):
                _, jobs = workflow_jobs(name)
                self.assertEqual(jobs["build"]["uses"], CALL)
                for job, needs in publishers.items():
                    self.assertEqual(jobs[job]["needs"], needs)

    def test_the_package_job_checks_the_beta_contract_on_its_archives(self):
        _, jobs = workflow_jobs(PACKAGE)
        self.assertNotIn("continue-on-error", jobs["package"])
        steps = PIPELINE.steps(jobs["package"])
        runs = [step.get("run", "") for step in steps]
        built = next(i for i, run in enumerate(runs) if 'uv build --offline --no-config --out-dir "$RUNNER_TEMP/dist"' in run)
        checked = [i for i, run in enumerate(runs) if run == BETA_COMMAND]
        self.assertEqual(len(checked), 1)
        self.assertGreater(checked[0], built)
        self.assertEqual(steps[checked[0]]["shell"], "bash")
        self.assertNotIn("if", steps[checked[0]])
        self.assertNotIn("check_beta_packaging", "".join(s.get("run", "") for s in PIPELINE.steps(jobs["linux-314t"])))

    def test_no_expression_reaches_a_script_and_the_workflows_parse(self):
        for name in (BUILD, PROD, TEST, PACKAGE):
            with self.subTest(workflow=name):
                text = (WORKFLOWS / name).read_text(encoding="ascii")
                doc, jobs = workflow_jobs(name)
                self.assertEqual(PIPELINE.fields(doc["permissions"]), {"contents": "read"})
                for job in jobs.values():
                    for step in PIPELINE.steps(job) if "steps" in job else ():
                        self.assertNotIn("${{", step.get("run", ""))
                self.assertNotRegex(text, r"(?m)^\s*(?:- )?run:.*\$\{\{")
                if yaml is not None:
                    parsed = yaml.load(text, Loader=yaml.BaseLoader)
                    self.assertEqual(list(parsed["jobs"]), list(jobs))
                    for key, job in parsed["jobs"].items():
                        for step in job.get("steps", []):
                            self.assertNotIn("${{", step.get("run", ""))
                        if key == "build" and name == BUILD:
                            scripts = [s.get("run", "") for s in job["steps"]]
                            self.assertIn(STAMP_LINE, "".join(scripts))
                            self.assertEqual(sum(GUARD_COMMAND in s for s in scripts), 1)

    def test_touched_files_are_ascii_lf_and_bounded(self):
        for rel in (*NEW_FILES, f".github/workflows/{BUILD}", f".github/workflows/{PACKAGE}"):
            with self.subTest(path=rel):
                data = (ROOT / rel).read_bytes()
                if os.name == "nt":
                    data = data.replace(b"\r\n", b"\n")
                self.assertTrue(data.isascii() and data.endswith(b"\n"))
                self.assertNotIn(b"\r", data)
                self.assertFalse(data.startswith(b"\xef\xbb\xbf"))
                self.assertFalse(re.search(rb"[ \t]$", data, re.M))
                self.assertLessEqual(data.count(b"\n"), 800)


def green_runs(sha: str, **overrides) -> list[dict]:
    runs = [{"id": 1000 + index, "name": name, "status": "completed", "conclusion": "success", "head_sha": sha,
             "app": {"slug": "github-actions"}} for index, name in enumerate(GUARD.REQUIRED_CHECKS)]
    runs.append({"id": 2000, "name": "macos", "status": "completed", "conclusion": "skipped", "head_sha": sha,
                 "app": {"slug": "github-actions"}})
    for run in runs:
        run.update(overrides.get(run["name"], {}))
    return runs


def many_runs(sha: str, count: int) -> list[dict]:
    """The green runs, then unrelated runs, ``count`` in all and each with its own id."""
    runs = green_runs(sha)
    return runs + [{**runs[-1], "id": 3000 + index, "name": f"other-{index}"} for index in range(count - len(runs))]


def paged(*pages: tuple[object, list]):
    """A fetch that answers page N with the Nth ``(total_count, check_runs)`` pair."""
    def fetch(url: str) -> dict:
        total, runs = pages[int(re.search(r"[?&]page=(\d+)$", url)[1]) - 1]
        return {"total_count": total, "check_runs": runs}
    return fetch


def answering(status: int, body: bytes, length: int | None = None):
    """Patch ``urlopen`` with the stock opener chain over a canned HTTPS answer; nothing is sent."""
    head = f"HTTP/1.1 {status} {http.client.responses[status]}\r\nContent-Type: application/json\r\n"
    data = head.encode("ascii") + b"Content-Length: %d\r\n\r\n" % (len(body) if length is None else length) + body

    class Canned(urllib.request.HTTPSHandler):
        def https_open(self, req):
            response = http.client.HTTPResponse(mock.Mock(makefile=lambda *args, **kwargs: io.BytesIO(data)))
            response.begin()
            response.url, response.msg = req.full_url, response.reason
            return response

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Canned)
    return mock.patch.object(GUARD.urllib.request, "urlopen", opener.open)


class FakeApi:
    def __init__(self, runs: list, page_size: int = 100, total: int | None = None):
        self.runs, self.page_size, self.total, self.urls = runs, page_size, total, []

    def __call__(self, url: str):
        self.urls.append(url)
        page = int(re.search(r"[?&]page=(\d+)$", url)[1])
        chunk = self.runs[(page - 1) * self.page_size:page * self.page_size]
        return {"total_count": len(self.runs) if self.total is None else self.total, "check_runs": chunk}


class CheckRunTests(unittest.TestCase):
    sha = "a" * 40

    def test_required_checks_must_all_be_completed_successes(self):
        GUARD.verify_checks(green_runs(self.sha), self.sha)
        sha = self.sha
        for runs, message in (
            ([r for r in green_runs(sha) if r["name"] != "windows"], "required check windows has not run"),
            (green_runs(sha, windows={"status": "in_progress", "conclusion": None}), "windows is in_progress/None"),
            (green_runs(sha, package={"conclusion": "failure"}), "package is completed/failure"),
            (green_runs(sha, **{"linux-314t": {"conclusion": "cancelled"}}), "linux-314t is completed/cancelled"),
            (green_runs(sha, linux={"conclusion": "skipped"}), "linux is completed/skipped"),
            (green_runs(sha) + [{**green_runs(sha)[0], "conclusion": "failure"}], "linux is completed/failure"),
            (green_runs(sha, linux={"app": {"slug": "spoofing-app"}}), "linux was not reported by GitHub Actions"),
            (green_runs(sha, windows={"app": None}), "windows was not reported by GitHub Actions"),
            (green_runs(sha, package={"head_sha": "b" * 40}), "package is for another commit"),
            ([], "required check linux has not run"),
            (["linux"], "a check run is malformed"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(GUARD.Refused, re.escape(message)):
                GUARD.verify_checks(runs, sha)

    def test_reads_every_page_and_refuses_partial_or_malformed_answers(self):
        runs = many_runs(self.sha, 150)
        fake = FakeApi(runs, page_size=100)
        self.assertEqual(GUARD.check_runs(fake, API, REPO, self.sha), runs)
        self.assertEqual(len(fake.urls), 2)
        self.assertEqual(fake.urls[0], f"{API}/repos/{REPO}/commits/{self.sha}/check-runs"
                                       f"?filter=latest&per_page=100&page=1")
        for fetch, message in (
            (FakeApi(runs[:5], total=9), "read 5 of 9 check runs"),
            (FakeApi(many_runs(self.sha, 1500), page_size=100), "read 1000 of 1500 check runs"),
            (FakeApi(runs[:5], total=4), "read 5 of 4 check runs"),
            (lambda url: {"check_runs": []}, "malformed"),
            (lambda url: {"total_count": True, "check_runs": []}, "malformed"),
            (lambda url: {"total_count": 1, "check_runs": {}}, "malformed"),
            (lambda url: [], "malformed"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(GUARD.Refused, message):
                GUARD.check_runs(fetch, API, REPO, self.sha)

    def test_only_http_200_answers_are_decoded(self):
        payload = {"total_count": 5, "check_runs": green_runs(self.sha)}
        body = json.dumps(payload).encode("ascii")
        with answering(200, body):
            self.assertEqual(GUARD.fetch_json(API + "/x"), payload)
        for status in (201, 202, 203, 206):
            # The status is refused before the body is decoded, whatever the body holds.
            for data in (body, b"{not json"):
                with self.subTest(status=status, data=data[:9]), answering(status, data), \
                        self.assertRaisesRegex(GUARD.Refused, f"answered HTTP {status}, not 200"):
                    GUARD.fetch_json(API + "/x")
        with answering(204, b""), self.assertRaisesRegex(GUARD.Refused, "answered HTTP 204, not 200"):
            GUARD.fetch_json(API + "/x")
        with answering(403, body), self.assertRaises(urllib.error.HTTPError):
            GUARD.fetch_json(API + "/x")
        statusless = mock.MagicMock(spec=["read", "__enter__", "__exit__"])
        statusless.__enter__.return_value = statusless
        with mock.patch.object(GUARD.urllib.request, "urlopen", return_value=statusless), \
                self.assertRaisesRegex(GUARD.Refused, "answered HTTP None, not 200"):
            GUARD.fetch_json(API + "/x")
        statusless.read.assert_not_called()


class GitOrigin:
    """An origin with master at A and a pushed side branch at B, plus a full clone of it."""

    def __init__(self, tmp: Path):
        config = tmp / "gitconfig"
        config.write_bytes(b"")
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
                        GIT_AUTHOR_NAME="Release Guard", GIT_AUTHOR_EMAIL="guard@example.invalid",
                        GIT_COMMITTER_NAME="Release Guard", GIT_COMMITTER_EMAIL="guard@example.invalid")
        self.origin, work, self.clone = tmp / "origin.git", tmp / "work", tmp / "clone"
        self.git(tmp, "init", "--bare", "-b", "master", str(self.origin))
        self.git(tmp, "init", "-b", "master", str(work))
        self.git(work, "commit", "--allow-empty", "-m", "first")
        self.git(work, "commit", "--allow-empty", "-m", "second")
        self.a = self.git(work, "rev-parse", "HEAD")
        self.git(work, "checkout", "-b", "side")
        self.git(work, "commit", "--allow-empty", "-m", "side")
        self.b = self.git(work, "rev-parse", "HEAD")
        self.git(work, "push", self.origin.as_uri(), "master", "side")
        self.git(tmp, "clone", "--quiet", self.origin.as_uri(), str(self.clone))

    def git(self, cwd: Path, *args: str) -> str:
        done = subprocess.run(["git", *args], cwd=cwd, env=self.env, capture_output=True, text=True,
                              timeout=60, check=True)
        return done.stdout.strip()

    def runner(self, cwd: Path):
        return functools.partial(subprocess.run, cwd=cwd, env=self.env)


class AncestryAndMainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = GitOrigin(Path(cls.tmp.name))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def checkout(self, sha: str):
        self.repo.git(self.repo.clone, "checkout", "--quiet", "--detach", sha)
        return self.repo.runner(self.repo.clone)

    def test_ancestry_on_origin_master(self):
        self.assertEqual(GUARD.check_ancestry(self.checkout(self.repo.a), self.repo.a), self.repo.a)
        with self.assertRaisesRegex(GUARD.Refused, f"commit {self.repo.b} is not on master"):
            GUARD.check_ancestry(self.checkout(self.repo.b), self.repo.b)
        with self.assertRaisesRegex(GUARD.Refused, "is not the commit"):
            GUARD.check_ancestry(self.checkout(self.repo.a), self.repo.b)
        with self.assertRaisesRegex(GUARD.Refused, "cannot read the commit of " + "c" * 40):
            GUARD.check_ancestry(self.checkout(self.repo.a), "c" * 40)

    def test_shallow_or_branchless_checkouts_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            shallow = Path(tmp) / "shallow"
            self.repo.git(Path(tmp), "clone", "--quiet", "--depth", "1", self.repo.origin.as_uri(), str(shallow))
            with self.assertRaisesRegex(GUARD.Refused, "full-history checkout"):
                GUARD.check_ancestry(self.repo.runner(shallow), self.repo.a)
            lone = Path(tmp) / "lone"
            self.repo.git(Path(tmp), "init", "-b", "master", str(lone))
            self.repo.git(lone, "commit", "--allow-empty", "-m", "only")
            head = self.repo.git(lone, "rev-parse", "HEAD")
            with self.assertRaisesRegex(GUARD.Refused, "cannot read the commit of refs/remotes/origin/master"):
                GUARD.check_ancestry(self.repo.runner(lone), head)

    def call_main(self, sha: str, *, event_name="push", ref="refs/tags/v0.1.0b1", event=None, fetch=None,
                  run=None, argv=(), **changes):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "event.json"
            path.write_bytes(json.dumps(event or {}).encode("ascii"))
            environ = {"GITHUB_EVENT_NAME": event_name, "GITHUB_REF": ref, "GITHUB_EVENT_PATH": str(path),
                       "GITHUB_SHA": sha, "GITHUB_REPOSITORY": REPO, "GITHUB_API_URL": API}
            environ.update(changes)
            environ = {key: value for key, value in environ.items() if value is not None}
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = GUARD.main(list(argv), environ=environ, run=run or self.checkout(sha),
                                  fetch=fetch or FakeApi(green_runs(sha)))
        return code, out.getvalue(), err.getvalue()

    def test_main_lets_a_green_master_commit_through(self):
        fake = FakeApi(green_runs(self.repo.a))
        for event_name, ref, event in (("push", "refs/tags/v0.1.0b1", {}),
                                       ("workflow_dispatch", "refs/tags/v0.1.0b1", {"inputs": {"target": "pypi"}}),
                                       ("workflow_dispatch", "refs/heads/master", {"inputs": {"target": "testpypi"}}),
                                       ("workflow_dispatch", "refs/heads/master", {"inputs": {"target": "dry-run"}})):
            with self.subTest(event=event_name, ref=ref):
                code, out, err = self.call_main(self.repo.a, event_name=event_name, ref=ref, event=event, fetch=fake)
                self.assertEqual((code, err), (0, ""))
                self.assertIn(f"commit {self.repo.a} is on master and its required checks are green", out)
        self.assertTrue(all(f"/commits/{self.repo.a}/check-runs?" in url for url in fake.urls))

    def assert_main_refuses(self, sha, message, **options):
        code, out, err = self.call_main(sha, **options)
        self.assertEqual((code, out), (1, ""))
        self.assertIn(message, err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_main_refuses_overlapping_pages(self):
        a = self.repo.a
        runs = many_runs(a, 101)
        failed = {**runs[0], "id": 9000, "conclusion": "failure"}
        code, _, err = self.call_main(a, fetch=paged((101, runs[:100]), (101, runs[100:])))
        self.assertEqual((code, err), (0, ""))
        # The run that the overlap hides is a failed required check: 101 rows, but only 100 distinct runs.
        self.assert_main_refuses(a, "linux is completed/failure", fetch=paged((101, runs[:100]), (101, [failed])))
        self.assert_main_refuses(a, f"check run {runs[99]['id']} was returned twice",
                                 fetch=paged((101, runs[:100]), (101, [runs[99]])))
        # The id decides, not the row; a repeat on one page is refused as well.
        self.assert_main_refuses(a, "was returned twice",
                                 fetch=paged((101, runs[:100]), (101, [{**failed, "id": runs[99]["id"]}])))
        self.assert_main_refuses(a, "was returned twice", fetch=paged((6, runs[:5] + runs[4:5])))

    def test_main_refuses_check_runs_without_a_valid_id(self):
        a = self.repo.a
        for bad in (None, True, False, 0, -1, 1.0, "1000", [], {}):
            with self.subTest(id=bad), self.assertRaisesRegex(GUARD.Refused, "no valid id"):
                GUARD.check_runs(FakeApi(green_runs(a, macos={"id": bad})), API, REPO, a)
        for bad in (None, True, "1000"):
            with self.subTest(main_id=bad):
                self.assert_main_refuses(a, "no valid id", fetch=FakeApi(green_runs(a, macos={"id": bad})))
        runs = green_runs(a)
        del runs[0]["id"]
        self.assert_main_refuses(a, "no valid id", fetch=FakeApi(runs))
        self.assert_main_refuses(a, "no valid id", fetch=FakeApi(green_runs(a) + ["linux"]))
        paging = many_runs(a, 101)
        del paging[100]["id"]
        self.assert_main_refuses(a, "no valid id", fetch=FakeApi(paging))

    def test_main_refuses_a_total_that_changes_between_pages(self):
        a = self.repo.a
        runs = many_runs(a, 102)
        for first, second in ((101, 102), (102, 101)):
            with self.subTest(first=first, second=second):
                self.assert_main_refuses(a, "changed while they were read",
                                         fetch=paged((first, runs[:100]), (second, runs[100:second])))

    def test_main_accepts_green_checks_only_over_http_200(self):
        a = self.repo.a
        body = json.dumps({"total_count": 5, "check_runs": green_runs(a)}).encode("ascii")
        with answering(200, body):
            code, out, err = self.call_main(a, fetch=GUARD.fetch_json)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("required checks are green", out)
        for status in (202, 206):
            with self.subTest(status=status), answering(status, body):
                self.assert_main_refuses(a, f"answered HTTP {status}, not 200", fetch=GUARD.fetch_json)
        with answering(200, body, length=len(body) + 1):
            self.assert_main_refuses(a, "IncompleteRead", fetch=GUARD.fetch_json)

    def test_main_holds_every_mode_to_the_same_rules(self):
        a, b = self.repo.a, self.repo.b
        red = green_runs(a, linux={"conclusion": "failure"})
        for event_name, ref, target in (
            ("workflow_dispatch", "refs/heads/side", "dry-run"),
            ("workflow_dispatch", "refs/heads/master", "dry-run"),
            ("workflow_dispatch", "refs/tags/v0.1.0b1", "dry-run"),
            ("workflow_dispatch", "refs/heads/side", "testpypi"),
            ("push", "refs/tags/v0.1.0b1", None),
        ):
            options = {"event_name": event_name, "ref": ref, "event": {"inputs": {"target": target}}}
            with self.subTest(event=event_name, ref=ref, target=target):
                self.assert_main_refuses(b, f"commit {b} is not on master", **options)
                self.assert_main_refuses(a, "linux is completed/failure", fetch=FakeApi(red), **options)

    def test_main_refuses_off_master_red_or_unreadable_commits(self):
        def unreachable(*args, **kwargs):
            raise AssertionError("must not be reached")

        def api_error(url):
            raise urllib.error.URLError("API rate limit exceeded")

        a, b = self.repo.a, self.repo.b
        testpypi = {"inputs": {"target": "testpypi"}}
        for sha, options, message in (
            (b, {}, f"commit {b} is not on master"),
            (b, {"event_name": "workflow_dispatch", "ref": "refs/heads/side", "event": testpypi}, "is not on master"),
            (a, {"fetch": FakeApi(green_runs(a, windows={"conclusion": "failure"}))}, "windows is completed/failure"),
            (a, {"fetch": api_error}, "API rate limit exceeded"),
            (a, {"GITHUB_SHA": None, "run": unreachable}, "GITHUB_SHA is not set"),
            (a, {"GITHUB_SHA": "HEAD", "run": unreachable}, "GITHUB_SHA is not a commit id"),
            (a, {"GITHUB_REPOSITORY": "a/b/c", "run": unreachable}, "not owner/name"),
            (a, {"GITHUB_API_URL": "http://api.github.com", "run": unreachable}, "not https"),
            (a, {"argv": ["--skip"], "run": unreachable}, "usage"),
        ):
            with self.subTest(message=message):
                self.assert_main_refuses(sha, message, **options)

    def test_the_script_entry_point_refuses_without_a_github_context(self):
        env = {key: value for key, value in os.environ.items() if not key.startswith("GITHUB_")}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "tools/check_release_commit.py")],
                                cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr.strip(), "release guard: GITHUB_SHA is not set")


if __name__ == "__main__":
    unittest.main()
