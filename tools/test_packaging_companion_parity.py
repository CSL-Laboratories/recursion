"""Keep the optional native companion and both packaging gates in step with the root package."""

from __future__ import annotations

import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
OS_CLASSIFIERS = {"Operating System :: MacOS", "Operating System :: Microsoft :: Windows",
                  "Operating System :: POSIX :: Linux"}
FREE_THREADING = "Programming Language :: Python :: Free Threading :: 2 - Beta"
FILES = ("pyproject.toml", "native/pyproject.toml", "native/Cargo.toml")


def _load(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, TOOLS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(TOOLS))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(TOOLS))
    return module


BETA = _load("check_beta_packaging", "companion_parity_beta")
MATRIX = _load("check_beta_wheel_matrix", "companion_parity_matrix")
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


class CompanionMetadataTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory(prefix="companion-")
        self.addCleanup(folder.cleanup)
        self.repo = Path(folder.name)
        (self.repo / "native").mkdir()
        for rel in FILES:
            shutil.copyfile(ROOT / rel, self.repo / rel)

    def test_companion_classifiers_match_the_root_package(self) -> None:
        native = tomllib.loads((ROOT / "native/pyproject.toml").read_text(encoding="utf-8"))["project"]
        classifiers = native["classifiers"]
        self.assertEqual({c for c in classifiers if c.startswith("Operating System ::")}, OS_CLASSIFIERS)
        self.assertIn(FREE_THREADING, classifiers)
        shared = ("Operating System ::", "Programming Language :: Python ::", "Development Status ::")
        self.assertEqual({c for c in classifiers if c.startswith(shared)},
                         {c for c in PROJECT["classifiers"] if c.startswith(shared)})
        self.assertEqual(len(classifiers), len(set(classifiers)))
        self.assertFalse(any(c.startswith("License ::") for c in classifiers))

    def test_gate_accepts_the_checkout_and_names_each_drift(self) -> None:
        self.assertEqual(BETA.native_companion_metadata(ROOT, PROJECT), {"version": PROJECT["version"]})
        for rel, old, new, error in (
            ("native/pyproject.toml", 'version = "0.1.0b1"', 'version = "0.1.0b2"', "version"),
            ("native/Cargo.toml", 'version = "0.1.0-beta.1"', 'version = "0.1.0-beta.2"', "version"),
            ("native/pyproject.toml", 'license = "Apache-2.0"', 'license = "MIT"', "license"),
            ("native/pyproject.toml", "dependencies = []", 'dependencies = ["x"]', "dependencies"),
            ("native/pyproject.toml", '    "Operating System :: MacOS",\n', "", "classifiers"),
            ("native/pyproject.toml", f'    "{FREE_THREADING}",\n', "", "classifiers"),
            ("native/pyproject.toml", "classifiers = [", 'classifiers = [\n    "License :: Other",', "classifiers"),
        ):
            with self.subTest(path=rel, error=error, new=new):
                original = (ROOT / rel).read_text(encoding="utf-8")
                self.assertIn(old, original)
                (self.repo / rel).write_text(original.replace(old, new, 1), encoding="utf-8", newline="\n")
                with self.assertRaisesRegex(ValueError, "companion.*" + error):
                    BETA.native_companion_metadata(self.repo, PROJECT)
                shutil.copyfile(ROOT / rel, self.repo / rel)
        scripts = {k: v for k, v in PROJECT["scripts"].items() if k != "recursion-control"}
        with self.assertRaisesRegex(ValueError, "console"):
            BETA.native_companion_metadata(ROOT, {**PROJECT, "scripts": scripts})

    def test_companion_drift_fails_the_whole_report(self) -> None:
        passed = mock.Mock(return_value={})
        names = ("metadata_parity", "wheel_contents_and_reachability", "isolated_venv_smoke", "zero_outbound_network")
        archives = BETA.Archives("made-up", Path("w"), Path("s"))
        (self.repo / "native/Cargo.toml").write_text('[workspace.package]\nversion = "9.9.9"\n', encoding="utf-8")
        with mock.patch.multiple(BETA, _acquire=mock.Mock(return_value=(archives, None)),
                                 **dict.fromkeys(names, passed)):
            self.assertTrue(BETA.run_checks(ROOT)["ok"])
            report = BETA.run_checks(self.repo)
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(BETA.main(["--repo", str(self.repo)]), 1)
        self.assertFalse(report["ok"])
        self.assertTrue(all(item["ok"] for item in report["checks"].values()))
        self.assertIn("version", report["native_companion_metadata"]["error"])
        self.assertIn("native_companion_metadata: FAIL", out.getvalue())


class SmokeTests(unittest.TestCase):
    def test_every_console_script_must_print_the_version(self) -> None:
        for broken in (None, *BETA.SCRIPTS):
            def fake(argv, cwd, env, *, check=True):
                name = Path(argv[0]).stem
                version = "0.0.0\n" if name == broken else "0.1.0b1\n"
                text = f"usage: {name} install serve" if argv[1] == "--help" else version
                absent = "recursion_core.setup.tests" in str(argv[-1])
                return subprocess.CompletedProcess(argv, int(absent), text, "ModuleNotFoundError" if absent else "")

            with (self.subTest(broken=broken), tempfile.TemporaryDirectory() as folder,
                  mock.patch.object(BETA, "_install"), mock.patch.object(BETA, "_run", side_effect=fake)):
                tmp = Path(folder)
                for name in BETA.SCRIPTS:
                    path = BETA._executable(tmp, name)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.touch()
                    path.chmod(0o755)
                if broken is None:
                    BETA.isolated_venv_smoke(Path("w"), tmp, tmp, "0.1.0b1")
                else:
                    with self.assertRaisesRegex(ValueError, f"unexpected {broken} version"):
                        BETA.isolated_venv_smoke(Path("w"), tmp, tmp, "0.1.0b1")

    def test_matrix_doctor_smoke_accepts_only_an_absent_wheel_and_a_known_sqlite_refusal(self) -> None:
        def report(ok=True, loaded=False, failed=()):
            return {"ok": ok, "native": {"module": "csl_recursion_native", "loaded": loaded, "disabled": False},
                    "checks": [{"id": name, "state": "fail"} for name in failed]}

        storage = ("storage.sqlite", "storage.event_store")
        for code, text, error in (
            (0, json.dumps(report()), None),
            (1, json.dumps(report(False, failed=storage)), None),
            (1, json.dumps(report(False, failed=("platform.host",))), "local-doctor"),
            (0, json.dumps(report(False, failed=storage)), "local-doctor"),
            (1, json.dumps(report(False))[:-1], ""),
            (0, json.dumps(report(loaded=True)), "native"),
        ):
            def fake(argv, cwd, env, label, expected=0, **_kwargs):
                self.assertEqual([str(a) for a in argv][-7:-4], ["local-doctor", "--show-native", "--json"])
                self.assertNotIn("RECURSION_NATIVE", env)
                (Path(env["PYTHONPATH"]) / "loaded").write_text("ready\n", encoding="ascii")
                return subprocess.CompletedProcess(argv, code, text, "")

            with (self.subTest(code=code, error=error), tempfile.TemporaryDirectory() as folder,
                  mock.patch.object(MATRIX, "run", side_effect=fake)):
                args = (["python"], Path(folder) / "recursion", Path(folder), Path(folder), {"RECURSION_NATIVE": "1"})
                if error is None:
                    MATRIX.check_native_doctor(*args)
                else:
                    with self.assertRaisesRegex(ValueError, error):
                        MATRIX.check_native_doctor(*args)


if __name__ == "__main__":
    unittest.main()
