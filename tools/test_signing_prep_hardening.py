"""Hardening regression tests for W3.2d release signing_prep and human-gate fence."""

from __future__ import annotations

from collections import UserList, UserString, deque
import importlib.util
from pathlib import Path
import tempfile
import textwrap
import time
from types import MappingProxyType
import unittest

ROOT = Path(__file__).resolve().parents[1]
PREP = ROOT / "tools/release/signing_prep.py"
WORKFLOW = ROOT / ".github/workflows/wave3b-w32d-flywheel-release-prep.yml"
SPEC = importlib.util.spec_from_file_location("signing_prep_hardening_target", PREP)
assert SPEC and SPEC.loader
prep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prep)

LAUNCH = "python -m recursion_core._entrypoints local-doctor"
PIN = "csl-recursion==0.1.0b1"
METADATA = b"Name: csl-recursion\nVersion: 0.1.0b1\n"
WHEELS = (METADATA, METADATA)
SANDBOX = "com.apple.security.app-sandbox"
AUTOMATION = "com.apple.security.automation.apple-events"
READ_ONLY = "per" "missions:\n  con" "tents: read\n"


class SigningPrepHardeningTests(unittest.TestCase):
    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(prep.SigningPrepError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertTrue(caught.exception.detail)
        return caught.exception.detail

    def test_windows_sac_matches_freethreaded_compact_launcher_and_debug_interpreters(self):
        interpreters = (
            "python3.14t.exe",
            "python3.14tw.exe",
            "python3.14wt.exe",
            "python3.13t.exe",
            "python3t.exe",
            "python314.exe",
            "python314t.exe",
            "python314tw.exe",
            "python314w.exe",
            "py.exe",
            "pyw.exe",
            "python_d.exe",
            "python3.14t_d.exe",
            "PYTHON3.14T.EXE",
        )
        for exe in interpreters:
            with self.subTest(exe=exe):
                artifact = {"path": f"bin/{exe}", "signed": True, "source": "third-party"}
                self.refused(prep.E_RELEASE_UNSIGNED_SHIM, prep.validate_windows_sac, LAUNCH, [artifact])
                ok = prep.validate_windows_sac(LAUNCH, [dict(artifact, source="python.org")])
                self.assertEqual(ok["artifacts_checked"], 1)

        # Non-interpreter signed binaries remain accepted without requiring source == python.org.
        for exe in ("helper.exe", "recursiond.exe", "pytest.exe"):
            with self.subTest(non_interpreter=exe):
                prep.validate_windows_sac(LAUNCH, [{"path": f"bin/{exe}", "signed": True, "source": "internal"}])

    def test_python_fence_blocks_transitive_reexports_compile_and_reflection(self):
        vectors = (
            "import sh" "util; sh" "util.os.sys" "tem('id')",
            "import pathlib; pathlib.os.sys" "tem('id')",
            "from pathlib import os as leaked\nleaked.sys" "tem('id')",
            "import s" "sl; s" "sl.sock" "et.create_connection(('127.0.0.1', 80))",
            "import multi" "processing\nmulti" "processing.Process(target=print)",
            "from concurrent.fut" "ures import ProcessPoolExecutor",
            "import concurrent\nconcurrent.fut" "ures.ProcessPoolExecutor()",
            "import web" "browser\nweb" "browser.open('https://example.com')",
            "loop.sub" "process_exec(proto, 'sh')",
            "loop.sub" "process_shell(proto, 'sh')",
            "comp" "ile('1+1', '<x>', 'ev" "al')",
            "import builtins as b\nb.comp" "ile('1+1', '<x>', 'ev" "al')",
            "().__class__.__base__.__sub" "classes__()",
            "f.__glo" "bals__['x']",
            "m.__loa" "der__.load_module('os')",
            "m.__sp" "ec__.loader",
            "__loa" "der__.load_module('os')",
            "__sp" "ec__.name",
            "get" "attr(obj, '__sub" "classes__')",
            "get" "attr(obj, '__glo" "bals__')",
            "get" "attr(obj, 'sub" "process_exec')",
            "get" "attr(obj, 'comp" "ile')",
            "get" "attr(obj, 'import" "_module')",
            "get" "attr(obj, 'os')",
            "get" "attr(obj, '__di" "ct__')",
            "obj.__di" "ct__['x']",
            "get" "attr(obj, dynamic_key)",
            "get" "attr(obj, 'sys' + 'tem')",
            "import p" "ip",
            "import co" "de",
        )
        for src in vectors:
            with self.subTest(src=src):
                self.refused(prep.E_RELEASE_HUMAN_GATED, prep._scan_python, PREP, src)

        # Benign code using .code, Config.os, imported class attributes, and getattr(err, 'code', 0) still pass.
        prep._scan_python(
            PREP,
            "import argparse\nfrom argparse import Namespace as Config\n"
            "Config.os = 'win32'\nprint(Config.os)\n"
            "class E:\n    def __init__(self, c):\n        self.code = c\n"
            "def f(cfg, err):\n    return (cfg.os, cfg.ssl, getattr(err, 'code', 0))\n",
        )
        release_files = [p for p in sorted((ROOT / "tools/release").glob("*.py")) if p.name != "licence_checks.py"]
        self.assertTrue(prep.scan_human_gate_fence(release_py_paths=release_files)["ok"])

    def test_workflow_fence_blocks_intervening_flags_without_false_positives_or_redos(self):
        traps = (
            "run: git -C . tag v1.0.0",
            "run: git -c foo=bar push origin --tags",
            "run: git --git-dir=/tmp/g -c user.name='a b' tag -s v1",
            "run: git --no-pager push origin refs/tags/v1",
            "run: tw" "ine --verbose up" "load dist/*",
            "run: tw" "ine -r pypi --non-interactive up" "load dist/*",
            "run: python -m tw" "ine up" "load dist/*",
            "run: python3 -P -m tw" "ine --verbose up" "load dist/*",
            "run: uv --frozen pub" "lish",
            "run: uv --no-config --offline pub" "lish",
            "run: hatch --env prod pub" "lish",
            "run: poetry -C pkg pub" "lish",
            "run: flit --debug pub" "lish",
            "run: pdm -v pub" "lish",
            "run: maturin --release pub" "lish",
            "run: gh --repo org/repo re" "lease create v1",
            "run: gh -R org/repo re" "lease --draft up" "load v1 dist/*",
            "run: gh --hostname github.com api repos/o/r/git/refs/tags",
            "run: git push \\\n  origin --tags",
            "run: gh api \\\n  repos/o/r/git/refs/tags",
        )
        with tempfile.TemporaryDirectory() as tmp:
            yml = Path(tmp) / "trap.yml"
            for trap in traps:
                with self.subTest(trap=trap):
                    yml.write_bytes((READ_ONLY + trap + "\n").encode("ascii"))
                    self.refused(prep.E_RELEASE_HUMAN_GATED, prep.scan_human_gate_fence, workflow_paths=[yml])

            # Long flag runs and repeated continued commands must evaluate in linear time (no quadratic blowup).
            many_flags = READ_ONLY + "run: git " + " ".join(f"--opt-{i}" for i in range(40)) + " status\n"
            yml.write_bytes(many_flags.encode("ascii"))
            started = time.monotonic()
            self.assertTrue(prep.scan_human_gate_fence(workflow_paths=[yml])["ok"])
            self.assertLess(time.monotonic() - started, 1.0)

            sep = " && \\\n  "
            for cmd in ("git push origin main", "gh api repos/o/r"):
                repeated = READ_ONLY + "run: " + sep.join([cmd] * 256) + "\n"
                yml.write_bytes(repeated.encode("ascii"))
                started = time.monotonic()
                self.assertTrue(prep.scan_human_gate_fence(workflow_paths=[yml])["ok"])
                self.assertLess(time.monotonic() - started, 0.5)

        # Zero false positives across all read-only repository workflows (including all wave3a/wave3b and ci.yml).
        ro_workflows = [
            p for p in sorted((ROOT / ".github/workflows").glob("*.yml"))
            if prep._read_only(p.read_text(encoding="utf-8"))
        ]
        self.assertGreaterEqual(len(ro_workflows), 15)
        self.assertIn(WORKFLOW, ro_workflows)
        self.assertTrue(prep.scan_human_gate_fence(workflow_paths=ro_workflows)["ok"])

    def test_wheel_metadata_name_and_version_must_match_release_pin(self):
        v1 = b"Name: csl-recursion\nVersion: 0.1.0b1\n"
        self.refused(
            prep.E_RELEASE_METADATA_DRIFT,
            prep.build_prep_manifest,
            version="0.1.0b2",
            install_text="pip install csl-recursion==0.1.0b2",
            wheel_metadata_blobs=(v1, v1),
        )
        bad_blobs = (
            b"Name: other-pkg\nVersion: 0.1.0b1\n",
            b"Name: csl-recursion\nVersion: 9.9.9\n",
            b"Name : csl-recursion\nVersion: 0.1.0b1\n",
            b"Name: csl-recursion\nVersion\t: 0.1.0b1\n",
            b"Name: csl-recursion\n",
            b"Version: 0.1.0b1\n",
            b"Name: csl-recursion\nVersion: 0.1.0b1\nVersion: 9.9.9\n",
            b"Name: csl-recursion\nName: csl-recursion\nVersion: 0.1.0b1\n",
            b"Name: csl-recursion\nVersion: 0.1.0b1\n  folded\n",
            b"  leading: space\nName: csl-recursion\nVersion: 0.1.0b1\n",
            b"\xffName: csl-recursion\nVersion: 0.1.0b1\n",
        )
        for blob in bad_blobs:
            with self.subTest(blob=blob):
                self.refused(
                    prep.E_RELEASE_METADATA_DRIFT,
                    prep.validate_wheels_and_install_text,
                    (blob, blob),
                    f"pip install {PIN}",
                )

        # Wildcard and non-PEP-440 release version pins must be refused.
        for bad_ver in ("0.1.*", "release-candidate", "1.0+", " 0.1.0b1"):
            with self.subTest(bad_ver=bad_ver):
                self.refused(
                    prep.E_RELEASE_METADATA_DRIFT,
                    prep.build_prep_manifest,
                    version=bad_ver,
                    install_text=f"pip install csl-recursion=={bad_ver}",
                )

        # Valid PEP-440 alternative spellings and RFC-5322 extension headers (e.g. X/Build) are accepted.
        for valid_ver in ("1.0.0beta1", "1.2-1", "1.2+linux_x86"):
            with self.subTest(valid_ver=valid_ver):
                out = prep.build_prep_manifest(
                    version=valid_ver,
                    install_text=f"pip install csl-recursion=={valid_ver}",
                )
                self.assertEqual(out["wheels"]["pin"], f"csl-recursion=={valid_ver}")

        rich = (
            "Metadata-Version: 2.3\n"
            "X/Build: 1\n"
            "Name: CSL_Recursion\n"
            "Version: 0.1.0b1\n"
            "Summary: offline\u2028prep\n"
            "\n"
            "Body mentioning Version: 9.9.9 is ignored.\n"
        ).encode("utf-8")
        out = prep.validate_wheels_and_install_text((rich, rich), f"pip install {PIN}")
        self.assertEqual(out["pin"], PIN)

    def test_alternate_index_env_vars_and_find_links_flags_refused(self):
        banned = (
            "PIP_INDEX_URL=https://mirror.example/simple",
            "PIP_EXTRA_INDEX_URL=https://mirror.example/simple",
            "PIP_FIND_LINKS=./wheelhouse",
            "PIP_CONFIG_FILE=./pip.conf",
            "UV_INDEX_URL=https://mirror.example/simple",
            "UV_DEFAULT_INDEX=https://mirror.example/simple",
            "UV_EXTRA_INDEX_URL=https://mirror.example/simple",
            "UV_FIND_LINKS=./wheelhouse",
            "UV_CONFIG_FILE=./uv.toml",
            "pip_index_url = 'https://mirror.example/simple'",
            "--find-links ./wheelhouse",
            "--find-link ./wheelhouse",
            "--find-links=https://mirror.example/wheels",
            "--extra-index https://mirror.example/simple",
            "--index-u https://mirror.example/simple",
            "--default-index https://mirror.example/simple",
            "--config-file ./pip.conf",
            "-f ./wheelhouse",
            "-fhttps://mirror.example/wheels",
            "-f/tmp/wheels",
            "-ffile:///tmp/wheels",
            "-ifile:///tmp/idx",
            r"-fC:\wheels",
            "-fwheelhouse",
        )
        for token in banned:
            install = f"{token} pip install {PIN}" if "=" in token and not token.startswith("-") else f"pip install {token} {PIN}"
            with self.subTest(install=install):
                self.refused(prep.E_RELEASE_PRE_FLAG_BANNED, prep.validate_wheels_and_install_text, WHEELS, install)
                self.refused(prep.E_RELEASE_PRE_FLAG_BANNED, prep.build_prep_manifest, install_text=install)

        # Nested set, frozenset, deque, UserList, and UserString values inside handoff fields are inspected.
        for container in (
            {"--pre"},
            frozenset({"PIP_INDEX_URL=https://mirror.example/simple"}),
            deque(["--pre"]),
            UserList(["--pre"]),
            UserString("--pre"),
        ):
            self.refused(
                prep.E_RELEASE_PRE_FLAG_BANNED,
                prep.build_prep_manifest,
                actuator_entitlements={"nested": container},
            )
        # Benign UserString and self-referential containers must not recurse infinitely.
        ok_manifest = prep.build_prep_manifest(actuator_entitlements={"nested": UserString("ok")})
        self.assertTrue(ok_manifest["dry_run"])
        cyc: list[object] = []
        cyc.append(cyc)
        prep._check_pre_flag(cyc)

        # uv run / uv tool run options before the child command and child pip invocations remain blocked.
        for bad_uv in (
            f"uv run -f ./wheels python -c 1 && uv pip install {PIN}",
            f"uv run -f./wheels python -c 1 && uv pip install {PIN}",
            f"uv run pip install -f ./wheels {PIN}",
            f"uv run python -m pip install -f ./wheels {PIN}",
            f"uv tool run -f ./wheels pytest && uv pip install {PIN}",
            f"uv run --color never pip install -i https://mirror.example/simple {PIN}",
            f"uv run --color=never pip install -i https://mirror.example/simple {PIN}",
            f"uv run --no-group dev -f ./w python -c 1 && uv pip install {PIN}",
            f"uv run -vv pip install -i https://mirror.example/simple {PIN}",
            f"uv run -qq pip install -i https://mirror.example/simple {PIN}",
            f"uv run -n pip install -i https://mirror.example/simple {PIN}",
            f"uv run -p3.12 pip install -i https://mirror.example/simple {PIN}",
            "uv run " * 1024 + f"pip install -f ./w {PIN}",
        ):
            with self.subTest(bad_uv=bad_uv[:80]):
                self.refused(prep.E_RELEASE_PRE_FLAG_BANNED, prep.validate_wheels_and_install_text, WHEELS, bad_uv)

        # Official pinned install commands, uv run child flags, quoted paths, shell predicates, and -I pass.
        for safe in (
            f"pip install {PIN}",
            f"pip install -I {PIN}",
            f"test -f approved.txt && pip install {PIN}",
            f"test -d ./pip -a -f approved.txt && pip install {PIN}",
            f"uv pip install {PIN} && uv run python -m unittest -f",
            f"uv run test -f approved.txt && uv pip install {PIN}",
            f"uv run --no-dev test -f approved.txt && uv pip install {PIN}",
            f"uv run --color=never test -f approved.txt && uv pip install {PIN}",
            f"uv run -vv test -f approved.txt && uv pip install {PIN}",
            f"uv run -qq test -f approved.txt && uv pip install {PIN}",
            f"uv run -n test -f approved.txt && uv pip install {PIN}",
            f"uv run -p3.12 test -f approved.txt && uv pip install {PIN}",
            f"uv tool run pytest -f && uv pip install {PIN}",
            "uv run " * 1024 + f"pip install {PIN}",
            f"pip install --prefix ./build/-f/ {PIN}",
            f'pip install --prefix "./build -final/" {PIN}',
            f'pip install --prefix "./release -internal/" {PIN}',
            rf"pip install --prefix ./build\ -final/ {PIN}",
            f"PIP_PRE=0 UV_PRERELEASE=disallow pip install --prefix ./local {PIN}",
        ):
            self.assertEqual(prep.validate_wheels_and_install_text(WHEELS, safe)["pin"], PIN)

        # Repeated pip/ path segments scale linearly in O(n) time.
        long_path = "pip install --prefix ./" + "pip/" * 512 + f" {PIN}"
        started = time.monotonic()
        self.assertEqual(prep.validate_wheels_and_install_text(WHEELS, long_path)["pin"], PIN)
        self.assertLess(time.monotonic() - started, 0.2)

    def test_public_entrypoints_refuse_none_and_wrong_types_with_signing_prep_error(self):
        for bad_route in (None, 123, [], "route_a"):
            self.refused(
                prep.E_SIGN_ROUTE_INELIGIBLE,
                prep.prepare_msix_manifest,
                "0.1.0b1",
                "CN=CSL Laboratories",
                bad_route,
            )

        for bad_artifacts in (None, 123, "python.exe", b"python.exe", {"path": "python.exe"}):
            self.refused(prep.E_RELEASE_UNSIGNED_SHIM, prep.validate_windows_sac, LAUNCH, bad_artifacts)

        for bad_flag in (None, 1, "yes"):
            self.refused(
                prep.E_SIGN_ROUTE_INELIGIBLE,
                prep.select_authenticode_route,
                3.0,
                hardware_ev_token=bad_flag,
            )
        self.refused(prep.E_SIGN_ROUTE_INELIGIBLE, prep.select_authenticode_route, 3.0, requested_route=123)
        self.refused(prep.E_SIGN_ROUTE_INELIGIBLE, prep.select_authenticode_route, 1.0, kms_provider=None)

        for bad_seq in (None, 123, "Recursion.pkg"):
            self.refused(
                prep.E_NOTARY_UNSTAPLEABLE,
                prep.validate_macos_notarization,
                bad_seq,
                staple_targets=("Recursion.pkg",),
                perception_entitlements={SANDBOX: True},
                actuator_entitlements={AUTOMATION: True},
            )
            self.refused(
                prep.E_NOTARY_UNSTAPLEABLE,
                prep.validate_macos_notarization,
                ("Recursion.pkg",),
                staple_targets=bad_seq,
                perception_entitlements={SANDBOX: True},
                actuator_entitlements={AUTOMATION: True},
            )
        self.refused(
            prep.E_ENTITLEMENT_MERGE,
            prep.validate_macos_notarization,
            ("Recursion.pkg",),
            staple_targets=("Recursion.pkg",),
            perception_entitlements={SANDBOX: True},
            actuator_entitlements={AUTOMATION: True},
            merged_binary="no",
        )

        for bad_blobs in (None, 123, b"ab", "ab", {0: METADATA, 1: METADATA}):
            self.refused(prep.E_RELEASE_METADATA_DRIFT, prep.validate_wheels_and_install_text, bad_blobs, PIN)

        for bad_paths in (None, 123, WORKFLOW, str(WORKFLOW), [None], [""], ["a\0b"], [Path("tools/invalid\0.yml")], [b"path"]):
            self.refused(prep.E_RELEASE_HUMAN_GATED, prep.scan_human_gate_fence, workflow_paths=bad_paths)
            self.refused(prep.E_RELEASE_HUMAN_GATED, prep.scan_human_gate_fence, release_py_paths=bad_paths)
        self.assertTrue(prep.scan_human_gate_fence(workflow_paths=[str(WORKFLOW)], release_py_paths=[str(PREP)])["ok"])

        # Isolated surrogates and non-deepcopyable entitlement payloads raise SigningPrepError cleanly.
        self.refused(prep.E_SIGN_ROUTE_INELIGIBLE, prep.build_prep_manifest, version=chr(0xD800))
        for bad_val in (memoryview(b"1"), MappingProxyType({"k": "v"})):
            self.refused(
                prep.E_ENTITLEMENT_MERGE,
                prep.build_prep_manifest,
                actuator_entitlements={"x": bad_val},
            )

    def test_workflow_fence_blocks_folded_and_multiline_yaml_commands(self):
        folded_traps = (
            "jobs:\n  t:\n    steps:\n      - run: >-\n          git\n          tag v1.2.3\n",
            "jobs:\n  t:\n    steps:\n      - run: >\n          git\n          -c user.name=bot\n          push\n          origin\n          --tags\n",
            "jobs:\n  t:\n    steps:\n      - run: >2- # comment\n          gh\n          re" "lease\n          create v1.0.0\n",
            "jobs:\n  t:\n    steps:\n      - run: >+\n          tw" "ine\n          up" "load dist/*\n",
            "jobs:\n  t:\n    steps:\n      - run: >-\n\n          uv\n          --frozen\n          pub" "lish\n",
            "jobs:\n  t:\n    steps:\n      - run: git\n          tag v1.2.3\n",
            "jobs:\n  t:\n    steps:\n      - run:\n          git\n          tag v1.2.3\n",
            'jobs:\n  t:\n    steps:\n      - run: "git\n          push origin https://example.com --tags"\n',
            'jobs:\n  t:\n    steps:\n      - run: "gh\n          re' 'lease \\\n          create v1.2.3"\n',
            'jobs:\n  t:\n    steps:\n      - run: "gh\n        re' 'lease \\\n        create v1.2.3"\n',
            'jobs:\n  t:\n    steps:\n      - run: "git\\\n          tag v1.2.3"\n',
            'jobs:\n  t:\n    steps:\n      - run: "g\\\n          it tag v1.2.3"\n',
            'jobs:\n  t:\n    steps:\n      - run: "git\\\n          \\ tag v1.2.3"\n',
            'jobs:\n  t:\n    steps:\n      - run: "git\\\n          \\ \\ tag v1.2.3"\n',
            'jobs:\n  t:\n    steps:\n      - run: "git\\\n          \\  \\ tag v1.2.3"\n',
            'jobs:\n  t:\n    steps:\n      - run: "git\\\n          \\t\\ttag v1.2.3"\n',
            'jobs:\n  t:\n    steps:\n      - run: "git\\\n          \\\ttag v1.2.3"\n',
            'jobs:\n  t:\n    steps:\n      - run:\n          "gh\n          re' 'lease \\\n          create v1.2.3"\n',
            "jobs:\n  t:\n    steps:\n      - run: 'gh\n        re" "lease create v1.2.3'\n",
        )
        literal_safe = "jobs:\n  t:\n    steps:\n      - run: |\n          git push origin main\n          echo --tags\n"
        safe_folded = (
            "jobs:\n  t:\n    steps:\n      - run: >-\n          git push origin main\n\n          echo --tags\n",
            literal_safe,
            "jobs:\n  t:\n    steps:\n      - run: >-\n          git status\n        env:\n          NOTE: tag\n",
            'jobs:\n  t:\n    steps:\n      - run: "git status \\\n          && echo --tags"\n',
            'jobs:\n  t:\n    steps:\n      - run: "echo git \\\n          status"\n',
        )
        wf_text = WORKFLOW.read_text(encoding="utf-8")
        step7 = wf_text.split("# 7. Human-gated", 1)[1].split("python - <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0]
        step7_ns: dict[str, object] = {}
        exec(textwrap.dedent(step7.split("\n          for path in sorted(", 1)[0]), step7_ns)
        step7_scan = step7_ns["_scan_path"]
        with tempfile.TemporaryDirectory() as tmp:
            yml = Path(tmp) / "folded.yml"
            for body in folded_traps:
                with self.subTest(body=body):
                    yml.write_bytes((READ_ONLY + body).encode("ascii"))
                    self.refused(prep.E_RELEASE_HUMAN_GATED, prep.scan_human_gate_fence, workflow_paths=[yml])
                    with self.assertRaises(SystemExit) as step7_exc:
                        step7_scan(yml, True)
                    self.assertIn(prep.E_RELEASE_HUMAN_GATED, str(step7_exc.exception))
            yml.write_bytes((READ_ONLY + literal_safe.replace("run: |", "run: >")).encode("ascii"))
            self.refused(prep.E_RELEASE_HUMAN_GATED, prep.scan_human_gate_fence, workflow_paths=[yml])
            with self.assertRaises(SystemExit) as step7_exc:
                step7_scan(yml, True)
            self.assertIn(prep.E_RELEASE_HUMAN_GATED, str(step7_exc.exception))
            for body in safe_folded:
                with self.subTest(safe=body):
                    yml.write_bytes((READ_ONLY + body).encode("ascii"))
                    self.assertTrue(prep.scan_human_gate_fence(workflow_paths=[yml])["ok"])
                    step7_scan(yml, True)

    def test_wrapper_options_consumed_before_installer_short_flag_check(self):
        traps = (
            f"env -u PIP_PRE pip install -i https://mirror.example/simple {PIN}",
            f"/usr/bin/env -u PIP_PRE pip install -i https://mirror.example/simple {PIN}",
            f"env --unset=PIP_PRE pip install -i https://mirror.example/simple {PIN}",
            f"env --unset PIP_PRE -C /tmp pip install -f ./wheels {PIN}",
            f"env -iu PIP_PRE -C/tmp -- pip install -i https://mirror.example/simple {PIN}",
            f"env -i -0 -- FOO=1 pip install -f ./wheels {PIN}",
            f"env - pip install -i https://mirror.example/simple {PIN}",
            f'env -S "pip install -i https://mirror.example/simple {PIN}"',
            f'env --split-string="pip install -f ./wheels {PIN}"',
            f'env -S "pip install" -i https://mirror.example/simple {PIN}',
            f'env -S "-u PIP_PRE pip install" -f ./wheels {PIN}',
            f'env "-Spip install -i https://mirror.example/simple {PIN}"',
            f'env "-iSpip install -f ./wheels {PIN}"',
            f"sudo -E -u root pip install -i https://mirror.example/simple {PIN}",
            f"command -p env -u PIP_PRE python -m pip install -i https://mirror.example/simple {PIN}",
            f"exec -a mypip pip install -f ./wheels {PIN}",
            f"time -p env -u PIP_PRE uv pip install -i https://mirror.example/simple {PIN}",
        )
        safe = (
            f"env -u PIP_PRE pip install {PIN}",
            f"env --unset=PIP_PRE -C /tmp -- pip install {PIN}",
            f"env -u PIP_PRE test -f approved.txt && pip install {PIN}",
            f'env -S "pip install" {PIN}',
            f'env "-Spip install {PIN}"',
            f"sudo -E -u root pip install {PIN}",
        )
        for cmd in traps:
            with self.subTest(trap=cmd):
                self.refused(prep.E_RELEASE_PRE_FLAG_BANNED, prep.validate_wheels_and_install_text, WHEELS, cmd)
                self.refused(prep.E_RELEASE_PRE_FLAG_BANNED, prep.build_prep_manifest, install_text=cmd)
        for cmd in safe:
            with self.subTest(safe=cmd):
                self.assertEqual(prep.validate_wheels_and_install_text(WHEELS, cmd)["pin"], PIN)


if __name__ == "__main__":
    unittest.main()
