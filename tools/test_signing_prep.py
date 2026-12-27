"""Offline W3.2d signing and founder handoff contracts."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PREP = ROOT / "tools/release/signing_prep.py"
WORKFLOW = ROOT / ".github/workflows/wave3b-w32d-flywheel-release-prep.yml"
SPEC = importlib.util.spec_from_file_location("signing_prep", PREP)
assert SPEC and SPEC.loader
prep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prep)

LAUNCH = "python -m recursion_core._entrypoints local-doctor"
PIN = "csl-recursion==0.1.0b1"
METADATA = b"Name: csl-recursion\nVersion: 0.1.0b1\n"
WHEELS = (METADATA, METADATA)
SANDBOX = "com.apple.security.app-sandbox"
AUTOMATION = "com.apple.security.automation.apple-events"
TARGETS = ("Recursion.app", "Recursion.pkg", "Recursion.dmg")
ARTIFACTS = (*TARGETS, "Recursion.tar.gz")
READ_ONLY = "per" "missions:\n  con" "tents: read\n"


class SigningPrepTests(unittest.TestCase):
    def refused(self, code, check, *args, **kwargs):
        with self.assertRaises(prep.SigningPrepError) as caught:
            check(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertTrue(caught.exception.detail)
        self.assertIn(code, str(caught.exception))
        return caught.exception.detail

    def test_sac_unsigned_shim_refused(self):
        """AT-W32D-09. A module launch cannot make a bundled shim safe."""
        python = {"path": "python.exe", "signed": True, "source": "python.org"}
        shim = {"path": r"Scripts\recursiond.EXE", "kind": "console-script", "signed": False}
        for command, files in ((LAUNCH, [python, shim]), ("recursiond.exe", []),
                               ("python -m recursion_core_fake", []), (LAUNCH, [{"name": "shim.exe"}]),
                               (LAUNCH, [dict(python, signed=False)]), (LAUNCH + " && shim.exe", [])):
            with self.subTest(command=command, files=files):
                detail = self.refused(prep.E_RELEASE_UNSIGNED_SHIM, prep.validate_windows_sac, command, files)
                self.assertEqual(detail, "SAC OS error 4551: unsigned .exe shim refused")
        result = prep.validate_windows_sac(LAUNCH, [python, {"path": "README.md"}])
        self.assertEqual(result["launch_command"], LAUNCH)
        self.assertIn("signed python.org", result["interpreter"])
        self.assertFalse(result["unsigned_shims"])
        prep.validate_windows_sac("python -m recursion_core.control list", [dict(shim, signed=True)])

    def test_sac_launch_grammar_and_windows_file_names(self):
        check = prep.validate_windows_sac
        code = prep.E_RELEASE_UNSIGNED_SHIM
        for char in ";$(){}[]&|<>^%\x60'\"\0\t\n\r!":
            for command in ("python -m recursion_core" + char + " evil.exe", LAUNCH + " a" + char + "b"):
                self.refused(code, check, command, [])
        for path in ("tool.eXe", "shim.ExE. . ", ".exe ", "bin/shim.EXE:stream", "s.exe\0.txt", "../s.exe"):
            self.refused(code, check, LAUNCH, [{"path": path, "signed": 1}])
            self.refused(code, check, LAUNCH, [{"path": "doc.txt", "filename": path}])
        self.refused(code, check, LAUNCH, [{"kind": " Console-Script-Shim ", "name": "readme"}])
        self.refused(code, check, LAUNCH, [{"path": "PYTHON.EXE .", "signed": True, "source": "other"}])
        check(LAUNCH + " --format=json", [{"path": "bin/Helper.Exe", "signed": True}])

    def test_sac_program_types_and_interpreter_source(self):
        check, code = prep.validate_windows_sac, prep.E_RELEASE_UNSIGNED_SHIM
        launch = LAUNCH + " --version=1.2+local +extra"
        suffixes = "exe dll pyd ps1 bat cmd com msi msix scr vbs js wsf hta psm1 appx msixbundle sys cpl ocx lnk jar vbe"
        for suffix in suffixes.split():
            file = {"path": "bin/program." + suffix.upper() + ". "}
            with self.subTest(suffix=suffix):
                check(launch, [dict(file, signed=True)])
                for state in ({}, {"signed": 1}, {"signed": False}):
                    self.refused(code, check, launch, [file | state])
                self.refused(code, check, launch, [{"name": "p." + suffix + ":stream", "signed": True}])
        for name in ("PYTHON", "pythonw", "python3", "python3.14", "python3.14w"):
            artifact = {"filename": f"bin/{name}.EXE", "signed": True}
            self.refused(code, check, launch, [artifact])
            check(launch, [dict(artifact, source="python.org")])

    def test_msix_identity_is_required(self):
        for invalid in ("", "  ", None, True, 1, b"abc", "a\0b"):
            for version, publisher in ((invalid, "CN=Example"), ("1.0", invalid)):
                self.refused(prep.E_SIGN_ROUTE_INELIGIBLE, prep.prepare_msix_manifest,
                             version, publisher, prep.select_authenticode_route(1))

    def test_route_types_and_invalid_durations(self):
        for flag in (True, False):
            self.refused(prep.E_SIGN_CERT_VALIDITY, prep.select_authenticode_route, 1, cert_validity_days=flag)
        for value in (True, False, None, "3", float("inf"), -1):
            self.refused(prep.E_SIGN_ROUTE_INELIGIBLE, prep.select_authenticode_route, value)

    def test_route_history_and_smartscreen(self):
        select = prep.select_authenticode_route
        for name in ("route_a", "azure_artifact_signing"):
            self.refused(prep.E_SIGN_ROUTE_INELIGIBLE, select, 2.99, requested_route=name)
            self.assertEqual(select(3.0, requested_route=name), select(3.0))
        route = select(3.0)
        self.assertEqual(route["route"], "route_a")
        self.assertEqual(route["provider"], "Azure Artifact Signing")
        self.assertEqual(route["auth"], "Entra OIDC")
        probe = route["smartscreen_probe"]
        self.assertIn("SmartScreen", probe["name"])
        self.assertIn("CA rotation", probe["name"])
        self.assertTrue(probe["before"] and probe["after"])
        self.refused(prep.E_SIGN_ROUTE_INELIGIBLE, select, 3, requested_route="unknown")
        self.refused(prep.E_SIGN_ROUTE_INELIGIBLE, select, float("nan"))

    def test_kms_cert_validity(self):
        select = prep.select_authenticode_route
        for days in (461, 0, -1):
            self.refused(prep.E_SIGN_CERT_VALIDITY, select, 2.9, cert_validity_days=days)
        self.assertEqual(select(2.99)["route"], "route_b")
        for name, provider in (("route_b", "DigiCert"), ("cloud_kms_ov", "SSL.com")):
            plan = select(1, requested_route=name, kms_provider=provider, cert_validity_days=460)
            self.assertEqual(plan["certificate"], "Cloud KMS OV")
            self.assertEqual(plan["provider"], provider)
            self.assertEqual(plan["cert_validity_days"], 460)
        self.refused(prep.E_SIGN_ROUTE_INELIGIBLE, select, 1, kms_provider="unknown")

    def test_hardware_ev_rejected(self):
        for years in (1, 3):
            self.refused(prep.E_SIGN_EV_REJECTED, prep.select_authenticode_route, years, hardware_ev_token=True)

    def test_msix_dry_run(self):
        for years in (1, 3):
            route = prep.select_authenticode_route(years)
            package = prep.prepare_msix_manifest("1.2.3.0", "CN=Example", route)
            self.assertEqual(package["authenticode_route"], route)
            self.assertEqual(package["version"], "1.2.3.0")
            self.assertEqual(package["publisher"], "CN=Example")
            self.assertIs(package["submitted"], False)
            self.assertIs(package["store_up" "load"], False)

    def notarization(self, **overrides):
        inputs = dict(artifacts=ARTIFACTS, staple_targets=TARGETS,
                      perception_entitlements={SANDBOX: True}, actuator_entitlements={AUTOMATION: True})
        return prep.validate_macos_notarization(**(inputs | overrides))

    def test_bare_binary_staple_refused(self):
        """AT-W32D-10. Distributing an archive does not make it stapleable."""
        for invalid in ("bin/recursiond", "Recursion.zip", "Recursion.tar.gz", "helper.bin", "helper.app/Contents/MacOS/app"):
            with self.subTest(invalid=invalid):
                self.refused(prep.E_NOTARY_UNSTAPLEABLE, self.notarization,
                             artifacts=(*ARTIFACTS, invalid), staple_targets=(*TARGETS, invalid))
        self.assertEqual(self.notarization()["staple_targets"], list(TARGETS))
        self.refused(prep.E_NOTARY_UNSTAPLEABLE, self.notarization, staple_targets=["absent.pkg"])
        self.refused(prep.E_NOTARY_UNSTAPLEABLE, prep.build_prep_manifest, artifacts=TARGETS, staple_targets=TARGETS)

    def test_paths_and_metadata_reject_nul_and_parent_components(self):
        for bad in ("bad\0.pkg", "../bad.pkg", r"dist\..\bad.dmg", "dist/sub/../bad.app"):
            self.refused(prep.E_NOTARY_UNSTAPLEABLE, self.notarization, artifacts=(*ARTIFACTS, bad))
            self.refused(prep.E_NOTARY_UNSTAPLEABLE, self.notarization,
                         artifacts=(*ARTIFACTS, bad), staple_targets=(bad,))
        check = prep.validate_wheels_and_install_text
        for bad in ("x\0tail", "../dist", r"dist\..\other", "--prefix=../bin"):
            self.refused(prep.E_RELEASE_METADATA_DRIFT, check, WHEELS, PIN + " " + bad)
            metadata = METADATA + bad.encode("ascii")
            self.refused(prep.E_RELEASE_METADATA_DRIFT, check, (metadata, metadata), PIN)
        self.assertEqual(check(WHEELS, "pip install --prefix ./local " + PIN)["pin"], PIN)

    def test_stapling_needs_relative_paths_and_collections(self):
        for key in ("artifacts", "staple_targets"):
            for value in ("Recursion.pkg", b"Recursion.pkg", bytearray(b"a.pkg")):
                self.refused(prep.E_NOTARY_UNSTAPLEABLE, self.notarization, **{key: value})
        for path in ("/tmp/a.pkg", r"\foo.pkg", r"C:\a.pkg", "C:/x.pkg", r"\\share\file.pkg"):
            self.refused(prep.E_NOTARY_UNSTAPLEABLE, self.notarization, artifacts=(*ARTIFACTS, path))
            self.refused(prep.E_NOTARY_UNSTAPLEABLE, self.notarization, artifacts=[path], staple_targets=[path])

    def test_perception_allowlist_and_profile_snapshots(self):
        for unknown in ("com.apple.security.cs.allow-jit", "com.apple.security.files.user-selected.read-write",
                        "com.apple.security.temporary-exception.foo", "unknown", 42, None):
            self.refused(prep.E_ENTITLEMENT_MERGE, self.notarization,
                         perception_entitlements={SANDBOX: True, unknown: True})
        self.refused(prep.E_ENTITLEMENT_MERGE, self.notarization, actuator_entitlements={1: True})
        groups = "com.apple.security.application-groups"
        p = {SANDBOX: True, groups: ["a"], "keychain-access-groups": ["b"],
             "com.apple.security.network.client": True, "com.apple.security.network.server": True,
             "com.apple.security.files.user-selected.read-only": True}
        a = {groups: ["a"], AUTOMATION: True}
        result = self.notarization(perception_entitlements=p, actuator_entitlements=a)
        for profile, source in (("perception", p), ("actuator", a)):
            source[groups].clear()
            self.assertEqual(result[profile]["entitlements"][groups], ["a"])

    def test_entitlement_separation_and_warm_up(self):
        merged = {SANDBOX: True, AUTOMATION: True}
        private = {"actuator-only": True}
        for invalid in ({"merged_binary": True}, {"perception_entitlements": {}},
                        {"perception_entitlements": {SANDBOX: 1}}, {"perception_entitlements": merged},
                        {"actuator_entitlements": merged},
                        {"perception_entitlements": {SANDBOX: True, **private}, "actuator_entitlements": private},
                        {"perception_entitlements": merged, "actuator_entitlements": merged}):
            with self.subTest(invalid=invalid):
                self.refused(prep.E_ENTITLEMENT_MERGE, self.notarization, **invalid)
        result = self.notarization()
        self.assertIn("XPC", result["perception"]["binary"])
        self.assertEqual(result["perception"]["entitlements"], {SANDBOX: True})
        self.assertIn("Developer ID", result["actuator"]["binary"])
        self.assertEqual(result["actuator"]["entitlements"], {AUTOMATION: True})
        self.assertEqual(result["warm_up"]["tool"], "xcrun notarytool")
        self.assertEqual(result["warm_up"]["weeks"], [2, 3])
        shared = {"com.apple.security.application-groups": ["example"]}
        self.notarization(perception_entitlements={SANDBOX: True, **shared},
                          actuator_entitlements={AUTOMATION: True, **shared})

    def test_pre_flag_banned(self):
        """AT-W32D-11. Only the exact pinned beta should be suggested."""
        check = prep.validate_wheels_and_install_text
        for flag in ("--pre", "'--pre'", "--pre=true", "\n--pre\n", "--PRE", "--pre=1",
                     "--prerelease", "--prerelease=allow", "UV_PRERELEASE=allow", "PIP_PRE=1", "pip_pre = 'true'",
                     "UV_PRERELEASE=if-necessary", 'UV_PRERELEASE="if-necessary-or-explicit"',
                     "--index-url=x", "--extra-index-url x", "-i x"):
            install = f"pip install {flag} {PIN}"
            with self.subTest(install=install):
                self.refused(prep.E_RELEASE_PRE_FLAG_BANNED, check, WHEELS, install)
                self.refused(prep.E_RELEASE_PRE_FLAG_BANNED, prep.build_prep_manifest, install_text=install)
        self.refused(prep.E_RELEASE_PRE_FLAG_BANNED, prep.validate_windows_sac, LAUNCH + " --pre", [])
        for safe in ("PIP_PRE=0", "PIP_PRE='false'", "PIP_PRE=no", 'PIP_PRE="off"', "UV_PRERELEASE=disallow"):
            check(WHEELS, f"{safe} pip install {PIN}")
        for bad in ("", PIN + "0", PIN + ".post1", PIN + "+local", "other-" + PIN, f"path/{PIN}/fake"):
            self.refused(prep.E_RELEASE_METADATA_DRIFT, check, WHEELS, "pip install " + bad)
        self.assertEqual(check(WHEELS, f"pip install --prefix here '{PIN}'")["pin"], PIN)

    def test_handoff_rejects_pre_in_other_fields(self):
        for fields in ({"launch_command": LAUNCH + " --pre"}, {"publisher": "Example --pre"},
                       {"actuator_entitlements": {"nested": ["\n--pre"]}}):
            with self.subTest(fields=fields):
                self.refused(prep.E_RELEASE_PRE_FLAG_BANNED, prep.build_prep_manifest, **fields)

    def test_metadata_drift(self):
        check = prep.validate_wheels_and_install_text
        for pair in ((), (METADATA,), (METADATA, METADATA.replace(b"\n", b"\r\n")), (b"", b"")):
            self.refused(prep.E_RELEASE_METADATA_DRIFT, check, pair, PIN)
        self.assertEqual(check(WHEELS, PIN)["metadata_sha256"], hashlib.sha256(METADATA).hexdigest())

    def test_pypi_publish_human_gate_trap(self):
        """AT-W32D-12. Each isolated seed must trip the gate on its own."""
        scan = prep.scan_human_gate_fence
        with tempfile.TemporaryDirectory() as tmp:
            yml = Path(tmp) / "wave3b-trap.yml"
            py = Path(tmp) / "tools/release/trap.py"
            py.parent.mkdir(parents=True)
            for trap in (
                "- uses: pypa/" "gh-action-pypi-publish@v1",
                "uses: 'softprops/" "action-gh-release@v1'",
                "uses: actions/" "create-release@v1",
                "  id-to" "ken: write",
                "  con" "tents: 'write'",
                "  per" "missions: write-all",
                "run: tw" "ine up" "load dist/*",
                "run: uv " "publish",
                "run: curl https://up" "load.py" "pi.org/legacy/",
                "run: git " "tag v1",
                "run: git " "push origin --" "tags",
                "run: gh re" "lease create v1",
                "- {uses: PyPA/" "gh-action-pypi-publish@v1}",
                "{name: bad, USES: softprops/" "action-gh-release@v1}",
                "{uses: Actions/" "create-release@v1}",
                "per" "missions: {id-to" "ken: WRITE}",
                "job: {actions: read, con" "tents: 'Write'}",
                *(tool + " pub" "lish" for tool in ("hatch", "poetry", "FLIT", "pdm")),
                "tw" "ine 'up" "load' dist/*", "GH re" "lease up" "load v1",
                "git " "push --follow-" "tags", "git " "push origin refs/" "tags/v1",
                "gh api repos/org/project/git/refs/" "tags", "https://test.py" "pi.org/",
            ):
                with self.subTest(trap=trap):
                    yml.write_bytes((READ_ONLY + trap + "\n").encode("ascii"))
                    detail = self.refused(prep.E_RELEASE_HUMAN_GATED, scan, workflow_paths=[yml])
                    self.assertIn("matched", detail)
            py.write_bytes(b"import sub" b"process as sp\n")
            self.refused(prep.E_RELEASE_HUMAN_GATED, scan, release_py_paths=[py])
        self.assertTrue(scan(workflow_paths=[WORKFLOW], release_py_paths=[PREP])["ok"])

    def test_fence_requires_explicit_top_level_read_only_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wave3b-example.yml"
            for bad in ("name: Example\n", "jobs:\n  per" "missions:\n    con" "tents: read\n"):
                path.write_bytes(bad.encode("ascii"))
                self.refused(prep.E_RELEASE_HUMAN_GATED, prep.scan_human_gate_fence, workflow_paths=[path])
            for good in (READ_ONLY, "per" "missions: {}\n"):
                path.write_bytes(good.encode("ascii"))
                self.assertTrue(prep.scan_human_gate_fence(workflow_paths=[path])["ok"])

    def test_python_fence_does_not_execute_fixtures(self):
        scan = prep.scan_human_gate_fence
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trap.py"
            for trap in (
                "from sub" "process import run as r",
                "import p" "ty as p",
                "import asyncio.sub" "process",
                "from asyncio import sub" "process as sp",
                "from asyncio import create_sub" "process_shell as s",
                "asyncio.create_sub" "process_exec('x')",
                "import import" "lib as loader",
                "from import" "lib import util",
                "from os import po" "pen as pipe",
                "import os as o\no.sys" "tem('x')",
                "os.exe" "cvp('x', [])",
                "os.spa" "wnve()",
                "os.posix_" "spawnp()",
                "ev" "al('1')",
                "ex" "ec('pass')",
                "__im" "port__('os')",
                "cmd = 'git " "tag v1'",
                "def broken(",
            ):
                with self.subTest(trap=trap):
                    path.write_bytes((trap + "\n").encode("ascii"))
                    self.refused(prep.E_RELEASE_HUMAN_GATED, scan, release_py_paths=[path])
            path.write_bytes(b"import platform\nplatform.system()\nraise AssertionError\n")
            self.assertTrue(scan(release_py_paths=[path])["ok"])

    def test_fence_tracks_builtins_and_platform_aliases_without_loading_code(self):
        for op in ("ev" "al", "ex" "ec", "__im" "port__"):
            for source in (f"from builtins import {op} as fn", f"import builtins; builtins.{op}('x')",
                           f"import builtins as b\nfn = b.{op}"):
                self.refused(prep.E_RELEASE_HUMAN_GATED, prep._scan_python, PREP, source)
        for module in ("posix", "nt", "os"):
            for source in (f"from {module} import sys" "tem as run", f"import {module}; {module}.sys" "tem('x')",
                           f"if True:\n    import {module} as api\napi.sys" "tem('x')"):
                self.refused(prep.E_RELEASE_HUMAN_GATED, prep._scan_python, PREP, source)
        prep._scan_python(PREP, "import builtins as b\nb.len([])\nimport platform\nplatform.system()")
        self.assertTrue(prep.scan_human_gate_fence(workflow_paths=[WORKFLOW], release_py_paths=[PREP])["ok"])

    def test_reject_symlinks_before_reading(self):
        scan = prep.scan_human_gate_fence
        with patch.object(Path, "is_symlink", return_value=True), patch.object(Path, "read_text") as read:
            self.refused(prep.E_RELEASE_HUMAN_GATED, scan, workflow_paths=[WORKFLOW])
            self.refused(prep.E_RELEASE_HUMAN_GATED, scan, release_py_paths=[PREP])
            read.assert_not_called()

    def test_workflow_job_and_global_permissions(self):
        job = "jobs:\n  gate:\n    per" "missions:"
        scan = prep.scan_human_gate_fence
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.yml"
            for scope in ("packages", "actions", "pull-requests", "deployments", "attestations",
                          "id-to" "ken", "con" "tents", "new_scope"):
                for value in ("wri" "te", "'wri" "te'", '"wri' 'te"'):
                    line = f"{scope}: {value}\n"
                    for block in ("  " + line, job + "\n      " + line, job + " {" + line.strip() + "}\n"):
                        path.write_text(READ_ONLY + block, encoding="ascii")
                        self.refused(prep.E_RELEASE_HUMAN_GATED, scan, workflow_paths=[path])
            for policy in (" wri" "te-all", "\n      actions: unexpected", " inherit"):
                path.write_text(READ_ONLY + job + policy, encoding="ascii")
                self.refused(prep.E_RELEASE_HUMAN_GATED, scan, workflow_paths=[path])
            path.write_text(READ_ONLY + job + "\n      packages: read\n      actions: none\n", encoding="ascii")
            self.assertTrue(scan(workflow_paths=[path])["ok"])

    def test_ast_rebindings_and_indirect_calls(self):
        scan = prep._scan_python
        for module in ("sub" "process", "p" "ty", "asyncio.sub" "process", "import" "lib", "pos" "ix", "n" "t",
                       "sock" "et", "url" "lib", "ht" "tp", "requ" "ests", "htt" "px", "aio" "http",
                       "ftp" "lib", "tw" "ine", "key" "ring", "cty" "pes", "_win" "api", "_sock" "et",
                       "run" "py", "pkg" "util", "xml" "rpc"):
            for source in (f"import {module} as api", f"from {module}.client import api"):
                self.refused(prep.E_RELEASE_HUMAN_GATED, scan, PREP, source)
        for source in (
            "import os; x = os; x.sys" "tem('x')",
            "import os; va" "rs(os)", "import sys; sys.mod" "ules",
            "import os; (x,) = (os,)", "import os\ndef f(x=os): pass",
            "import os as api\ndef f(api=api): pass", "import os\nfor x in (os,): pass",
            "import os; [x for x in (os,)]", "import os; f(os)", "import os; os[key]",
            "import os; os.__get" "attribute__('path')", "obj.__get" "attribute__(key)",
            "import oper" "ator; oper" "ator.attr" "getter(key)",
            "import os; fn = os.sys" "tem; fn('x')",
            "import builtins; b = builtins; b.ev" "al('1')",
            "import os as a\ndef f():\n    b = a\n    c = b\n    c.po" "pen('x')",
            "import os as a\ndef f():\n    import platform as a\na.sys" "tem('x')",
            "import os as a; x = a; get" "attr(x, key)",
            "import asyncio as a; get" "attr(a, key)",
            "get" "attr(sock" "et, key)",
            "x = pos" "ix; x.sys" "tem('x')",
            "import builtins as b; f = b.get" "attr; f(b, name)",
            "import os; x = os; x.__di" "ct__[name]()",
            "import builtins as b; b.__di" "ct__['ev" "al']('1')",
        ):
            with self.subTest(source=source):
                self.refused(prep.E_RELEASE_HUMAN_GATED, scan, PREP, source)
        for op in ("sys" "tem", "po" "pen", "ev" "al", "ex" "ec", "__im" "port__", "create_sub" "process_shell"):
            self.refused(prep.E_RELEASE_HUMAN_GATED, scan, PREP, f"get" f"attr(obj, '{op}')")
        scan(PREP, "import os; x = os; x.path")
        scan(PREP, "import platform as os; os.system()")
        scan(PREP, "import os\ndef f():\n    import platform as os\n    x = os\n    x.system()")
        scan(PREP, "import os as api\ndef f(api):\n    api.system()")

    def test_step_seven_uses_identical_scanner(self):
        script = WORKFLOW.read_text(encoding="ascii").split("# 7. ", 1)[1].split("# 8. ", 1)[0]
        lines = [line[10:] for line in script.splitlines()]
        source = PREP.read_text(encoding="ascii").split("def scan_human_gate_fence(", 1)[0]
        scanner = source[source.index("_FORBIDDEN = ("):]
        self.assertIn("\n".join(line for line in scanner.splitlines() if line), "\n".join(lines))
        self.assertIn("    _scan_path(path, True)", lines)
        self.assertIn("        _scan_path(path, False)", lines)

    def test_lockstep_manifest_and_pinned_actions(self):
        text = WORKFLOW.read_bytes().decode("ascii")
        lines = text.split("\n")
        start = next(i for i, line in enumerate(lines) if line.endswith("<<'MANIFEST_EOF'")) + 1
        rows = [line[10:] for line in lines[start:lines.index("          MANIFEST_EOF")]]
        digest = hashlib.sha256(("\n".join(rows) + "\n").encode("ascii")).hexdigest()
        self.assertEqual(digest, "92990d18800f7d3063f6d524c6709992059577f91d1b911856bea27df7ffde57")
        self.assertEqual(len(rows), 79)
        self.assertEqual(sum(row.startswith("W3.2c ") for row in rows), 22)
        self.assertIn("  WAVE3B_MANIFEST_SHA256: " + digest, lines)
        anchor = "64ac7d66803b43377eefe8e7b448510aa1499d96"
        self.assertIn("  WAVE3B_ANCHOR: " + anchor, lines)
        self.assertIn("  WAVE3B_DIFF_BASE: $" + "{{ github.event.pull_request.base.sha || "
                      "github.event.merge_group.base_sha || '" + anchor + "' }}", lines)
        self.assertIn("\n" + READ_ONLY, text)
        self.assertLess(text.index("unset PYTHON_GIL"), text.index("assert sys._is_gil_enabled()"))
        for line in lines:
            if line.strip().startswith("- uses:"):
                self.assertRegex(line, r"@[0-9a-f]{40}\b")
            if line.strip().startswith("run:"):
                self.assertNotIn("$" + "{{", line)

    def test_founder_handoff(self):
        example = prep.build_prep_manifest()
        self.assertTrue(example["example_metadata"])
        self.assertIn(PIN, example["wheels"]["install_text"])
        self.assertNotIn("--pre", json.dumps(example))
        for years, route in ((2, "route_b"), (3, "route_a")):
            result = prep.build_prep_manifest(org_history_years=years, wheel_metadata_blobs=WHEELS)
            self.assertFalse(result["example_metadata"])
            self.assertTrue(result["dry_run"])
            self.assertIs(result["auto_tag"], False)
            self.assertIs(result["auto_pub" "lish"], False)
            self.assertEqual(result["release_gate"], prep.E_RELEASE_HUMAN_GATED)
            self.assertEqual(result["authenticode"]["route"], route)
            self.assertEqual(result["msix"]["authenticode_route"], result["authenticode"])
            self.assertIn("recursion.tar.gz", result["macos"]["artifacts"])
            self.assertEqual(result["windows_sac"]["launch_command"], LAUNCH)
        for operation in ("", "git " "tag", "uv " "publish", "submit"):
            self.refused(prep.E_RELEASE_HUMAN_GATED, prep.refuse_automated_release, operation)


if __name__ == "__main__":
    unittest.main()
