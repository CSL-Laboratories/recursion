"""D43 PR-1: lazy cryptography backend seam (T1, T1b, T2, T3, T4, T5, S1 to S4, S8/C18).

Every backend-state test runs in a fresh subprocess so module-level backend selection in the test
process (C17: support.py calls backend_available() at import) never leaks into another state.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import subprocess
import sys
import sysconfig
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
CORE = HERE.parents[3]
PACKAGE = CORE / "recursion_core"

ENTRY = (
    "recursion_core",
    "recursion_core.settings",
    "recursion_core._entrypoints",
    "recursion_core.control",
    "recursion_core.control.__main__",
    "recursion_core.control.commands.setup",
    "recursion_core.plugin_security",
    "recursion_core.plugin_security.signing",
    "recursion_core.plugin_security.manifest",
    "recursion_core.plugin_security.authority",
    "recursion_core.daemon_install",
    "recursion_core.daemon_install.install",
    "recursion_core.setup.doctor",
    "recursion_core.daemon.plugins",
    "recursion_core.daemon.control_adapter",
)

ALLOWED_LOCAL_SITES = frozenset({
    ("plugin_security/signing.py", "_load_cryptography"),
    ("daemon_install/install.py", "_ed25519"),
    ("daemon/evidence_e2e.py", "install_test_plugins"),
})

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None


def _python_cmd() -> list[str]:
    cmd = [sys.executable, "-B", "-X", "utf8"]
    if sysconfig.get_config_var("Py_GIL_DISABLED"):
        cmd += ["-X", "gil=0"]
    return cmd


def _run_py(code: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(CORE) if not existing else str(CORE) + os.pathsep + existing
    return subprocess.run([*_python_cmd(), "-c", code, *args], env=env, capture_output=True,
                          text=True, timeout=120, check=False)


class ColdImportTests(unittest.TestCase):
    def test_t1_no_entry_module_imports_cryptography(self) -> None:
        code = (
            "import json, sys\n"
            "for name in sys.argv[1:]:\n"
            "    __import__(name)\n"
            "from recursion_core.plugin_security import signing\n"
            "kid = signing.key_id('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')\n"
            "before = sorted(m for m in sys.modules if m.split('.')[0] == 'cryptography')\n"
            "avail = signing.backend_available()\n"
            "after = sorted(m for m in sys.modules if m.split('.')[0] == 'cryptography')\n"
            "print(json.dumps({'kid': kid, 'before': before, 'avail': avail, 'after_count': len(after)}))\n"
        )
        done = _run_py(code, *ENTRY)
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(done.stdout.strip())
        self.assertTrue(data["kid"].startswith("ed25519:"))
        self.assertEqual(data["before"], [])
        if HAS_CRYPTOGRAPHY:
            self.assertTrue(data["avail"])
            self.assertGreater(data["after_count"], 0)
        else:
            self.assertFalse(data["avail"])
            self.assertEqual(data["after_count"], 0)

    def test_t1b_ast_has_zero_module_level_and_only_allowlisted_local_cryptography_imports(self) -> None:
        module_level: list[str] = []
        function_local: set[tuple[str, str]] = set()

        def is_crypto(name: str | None) -> bool:
            return bool(name) and name.split(".")[0] == "cryptography"

        def walk(node: ast.AST, rel: str, func: str | None) -> None:
            if isinstance(node, ast.Import):
                if any(is_crypto(alias.name) for alias in node.names):
                    if func is None:
                        module_level.append(rel)
                    else:
                        function_local.add((rel, func))
            elif isinstance(node, ast.ImportFrom):
                if is_crypto(node.module):
                    if func is None:
                        module_level.append(rel)
                    else:
                        function_local.add((rel, func))
            next_func = node.name if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else func
            for child in ast.iter_child_nodes(node):
                walk(child, rel, next_func)

        for path in sorted(PACKAGE.rglob("*.py")):
            rel = path.relative_to(PACKAGE).as_posix()
            parts = rel.split("/")
            if "tests" in parts or path.name.startswith("test_"):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            walk(tree, rel, None)

        self.assertEqual(module_level, [])
        self.assertLessEqual(function_local, ALLOWED_LOCAL_SITES)
        self.assertIn(("plugin_security/signing.py", "_load_cryptography"), function_local)


LIVE_CODE = (
    "import json, sys\n"
    "try:\n"
    "    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey\n"
    "    has_mldsa = True\n"
    "except ImportError:\n"
    "    has_mldsa = False\n"
    "from recursion_core.plugin_security import signing\n"
    "from recursion_core.plugin_security.errors import Refused\n"
    "avail = signing.backend_available()\n"
    "report = signing.backend_report()\n"
    "priv_cls, ser = signing.signing_backend()\n"
    "try:\n"
    "    mldsa = signing.mldsa65_verifier()\n"
    "    mldsa_refusal = None\n"
    "except Refused as exc:\n"
    "    mldsa, mldsa_refusal = None, exc.code\n"
    "before = set(m for m in sys.modules if m.split('.')[0] == 'cryptography')\n"
    "v1 = signing.verify(signing._KAT_KEY.hex(), signing._KAT_SIG.hex(), b'')\n"
    "v2 = None if mldsa is None else mldsa(bytes(signing._MLDSA65_KEY_BYTES), bytes(signing._MLDSA65_SIG_BYTES), b'')\n"
    "after = set(m for m in sys.modules if m.split('.')[0] == 'cryptography')\n"
    "print(json.dumps({'avail': avail, 'reason': signing.unavailable_reason(), 'report': report, "
    "'priv': priv_cls.__name__, 'v1': v1, 'v2': v2, 'has_mldsa': has_mldsa, 'mldsa_refusal': mldsa_refusal, "
    "'new_mods': sorted(after - before)}))\n"
)
NO_MLDSA = "import sys\nsys.modules['cryptography.hazmat.primitives.asymmetric.mldsa'] = None\n"


class BackendMatrixTests(unittest.TestCase):
    def test_t2_missing_cryptography_refuses_and_never_falls_back(self) -> None:
        code = (
            "import json, sys\n"
            "sys.modules['cryptography'] = None\n"
            "from recursion_core.plugin_security import signing\n"
            "from recursion_core.plugin_security.errors import Refused\n"
            "out = {'avail': signing.backend_available(), 'reason': signing.unavailable_reason(), "
            "'report': signing.backend_report()}\n"
            "for label, fn in (\n"
            "    ('verify', lambda: signing.verify('d7' * 32, '00' * 64, b'')),\n"
            "    ('signing', signing.signing_backend),\n"
            "    ('mldsa65', signing.mldsa65_verifier),\n"
            "):\n"
            "    try:\n"
            "        fn()\n"
            "        out[label] = 'ok'\n"
            "    except Refused as exc:\n"
            "        out[label] = exc.code\n"
            "print(json.dumps(out))\n"
        )
        done = _run_py(code)
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(done.stdout.strip())
        self.assertFalse(data["avail"])
        self.assertIsNone(data["reason"])
        self.assertEqual(data["verify"], "signature_backend_unavailable")
        self.assertEqual(data["signing"], "signing_backend_unavailable")
        self.assertEqual(data["mldsa65"], "pqc_backend_unavailable")
        self.assertEqual(data["report"]["setting"], "auto")
        self.assertEqual(data["report"]["ed25519_verify"], "unavailable: signature_backend_unavailable")
        self.assertEqual(data["report"]["signing"], "refused: signing_backend_unavailable")
        self.assertIn("pqc_backend_unavailable", data["report"]["mldsa65_verify"])

    def test_t2_stdlib_absent_in_pr1_refuses_typed_without_importing_cryptography(self) -> None:
        code = (
            "import json, sys\n"
            "from recursion_core.plugin_security import signing\n"
            "from recursion_core.plugin_security.errors import Refused\n"
            "signing.configure(signing.STDLIB)\n"
            "out = {'avail': signing.backend_available(), 'reason': signing.unavailable_reason(), "
            "'report': signing.backend_report(), "
            "'crypto_imported': any(m.split('.')[0] == 'cryptography' for m in sys.modules)}\n"
            "for label, fn in (\n"
            "    ('verify', lambda: signing.verify('d7' * 32, '00' * 64, b'')),\n"
            "    ('signing', signing.signing_backend),\n"
            "    ('mldsa65', signing.mldsa65_verifier),\n"
            "):\n"
            "    try:\n"
            "        fn()\n"
            "        out[label] = 'ok'\n"
            "    except Refused as exc:\n"
            "        out[label] = exc.code\n"
            "print(json.dumps(out))\n"
        )
        done = _run_py(code)
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(done.stdout.strip())
        self.assertFalse(data["avail"])
        self.assertEqual(data["reason"], "verifier_backend_not_gated")
        self.assertEqual(data["verify"], "verifier_backend_not_gated")
        self.assertEqual(data["signing"], "signing_refused_verify_only_backend")
        self.assertEqual(data["mldsa65"], "pqc_refused_verify_only_backend")
        self.assertFalse(data["crypto_imported"])
        self.assertEqual(data["report"]["setting"], "stdlib_ed25519_verify_only")

    def _run_live(self, preamble: str = "") -> dict:
        done = _run_py(preamble + LIVE_CODE)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout.strip())

    def _assert_live(self, data: dict) -> str:
        """Ed25519 checks always run; the ML-DSA checks follow the same import probe the product uses."""
        self.assertTrue(data["avail"])
        self.assertIsNone(data["reason"])
        self.assertEqual(data["priv"], "Ed25519PrivateKey")
        self.assertTrue(data["v1"])
        self.assertEqual(data["new_mods"], [])
        self.assertEqual(data["report"]["signing"], "cryptography")
        self.assertTrue(data["report"]["ed25519_verify"].startswith("cryptography "))
        if data["has_mldsa"]:
            self.assertIsNone(data["mldsa_refusal"])
            self.assertFalse(data["v2"])
            self.assertEqual(data["report"]["mldsa65_verify"], "cryptography")
            return "mldsa65_live"
        self.assertEqual(data["mldsa_refusal"], "pqc_backend_unavailable")
        self.assertIsNone(data["v2"])
        self.assertIn("needs cryptography>=48", data["report"]["mldsa65_verify"])
        return "mldsa65_refused"

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography installed")
    def test_t2_pyca_live_and_43_to_47_simulation_and_inv5_preload(self) -> None:
        self._assert_live(self._run_live())

        code_old = (
            "import json, sys\n"
            "sys.modules['cryptography.hazmat.primitives.asymmetric.mldsa'] = None\n"
            "from recursion_core.plugin_security import signing\n"
            "from recursion_core.plugin_security.errors import Refused\n"
            "out = {'avail': signing.backend_available(), 'report': signing.backend_report()}\n"
            "try:\n"
            "    signing.mldsa65_verifier()\n"
            "    out['mldsa'] = 'ok'\n"
            "except Refused as exc:\n"
            "    out['mldsa'] = exc.code\n"
            "print(json.dumps(out))\n"
        )
        done_old = _run_py(code_old)
        self.assertEqual(done_old.returncode, 0, done_old.stderr)
        old = json.loads(done_old.stdout.strip())
        self.assertTrue(old["avail"])
        self.assertEqual(old["mldsa"], "pqc_backend_unavailable")
        self.assertIn("needs cryptography>=48", old["report"]["mldsa65_verify"])

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography installed")
    def test_t2_pyca_live_without_mldsa65_capability_keeps_ed25519_and_takes_typed_refusal(self) -> None:
        data = self._run_live(NO_MLDSA)
        self.assertFalse(data["has_mldsa"])
        self.assertEqual(self._assert_live(data), "mldsa65_refused")
        self.assertTrue(data["v1"])
        self.assertEqual(data["mldsa_refusal"], "pqc_backend_unavailable")

    def test_t3_configure_semantics_and_concurrent_single_build(self) -> None:
        code = (
            "import json, threading\n"
            "from recursion_core.plugin_security import signing\n"
            "from recursion_core.plugin_security.errors import Refused\n"
            "def call(fn):\n"
            "    try:\n"
            "        fn()\n"
            "        return 'ok'\n"
            "    except Refused as exc:\n"
            "        return exc.code\n"
            "bad = [call(lambda x=x: signing.configure(x)) for x in ('Auto', '', 1, ['auto'])]\n"
            "pre = [call(lambda: signing.configure('cryptography')), call(lambda: signing.configure('auto'))]\n"
            "builds = 0\n"
            "real_build = signing._build\n"
            "def counting(name):\n"
            "    global builds\n"
            "    builds += 1\n"
            "    return real_build(name)\n"
            "signing._build = counting\n"
            "barrier = threading.Barrier(16)\n"
            "seen = []\n"
            "def worker():\n"
            "    barrier.wait()\n"
            "    seen.append(signing.backend_available())\n"
            "threads = [threading.Thread(target=worker) for _ in range(16)]\n"
            "for t in threads: t.start()\n"
            "for t in threads: t.join()\n"
            "post = [call(lambda: signing.configure('auto')), call(lambda: signing.configure('cryptography')), "
            "call(lambda: signing.configure(signing.STDLIB))]\n"
            "print(json.dumps({'bad': bad, 'pre': pre, 'builds': builds, 'same': len(set(seen)) == 1, 'post': post}))\n"
        )
        done = _run_py(code)
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(done.stdout.strip())
        self.assertEqual(data["bad"], ["verifier_backend_unknown"] * 4)
        self.assertEqual(data["pre"], ["ok", "ok"])
        self.assertEqual(data["builds"], 1)
        self.assertTrue(data["same"])
        self.assertEqual(data["post"], ["ok", "ok", "verifier_backend_already_resolved"])

    def test_t4_known_answer_fault_and_raising_kat_and_doctor_host_wording(self) -> None:
        code = (
            "import json\n"
            "from unittest import mock\n"
            "from recursion_core.plugin_security import signing\n"
            "from recursion_core.plugin_security.errors import Refused\n"
            "builds = 0\n"
            "def fake_load():\n"
            "    global builds\n"
            "    builds += 1\n"
            "    def boom(k, s, m):\n"
            "        raise RuntimeError('kat boom')\n"
            "    return boom, (object, object), boom, '99.0'\n"
            "signing._load_cryptography = fake_load\n"
            "avails = [signing.backend_available() for _ in range(3)]\n"
            "out = {'avails': avails, 'builds': builds, 'reason': signing.unavailable_reason(), "
            "'report': signing.backend_report()}\n"
            "for label, fn in (\n"
            "    ('verify', lambda: signing.verify('d7' * 32, '00' * 64, b'')),\n"
            "    ('signing', signing.signing_backend),\n"
            "    ('mldsa65', signing.mldsa65_verifier),\n"
            "):\n"
            "    try:\n"
            "        fn()\n"
            "        out[label] = 'ok'\n"
            "    except Refused as exc:\n"
            "        out[label] = exc.code\n"
            "import recursion_core.setup.doctor as doctor\n"
            "with mock.patch.object(doctor, '_folder_status', return_value=('ok', '/p', '', None, ['p1'])), \\\n"
            "     mock.patch.object(doctor, '_revocation', return_value=('/r', 'ok', '', None)), \\\n"
            "     mock.patch.object(doctor, '_peek_plugin', return_value=('demo.plugin', '1.0')):\n"
            "    rows = doctor._probe_plugins()\n"
            "out['doctor_detail'] = rows[0]['detail']\n"
            "out['doctor_next'] = rows[0]['fix']\n"
            "print(json.dumps(out))\n"
        )
        done = _run_py(code)
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(done.stdout.strip())
        self.assertEqual(data["avails"], [False, False, False])
        self.assertEqual(data["builds"], 1)
        self.assertEqual(data["reason"], "verifier_self_test_failed")
        self.assertEqual(data["verify"], "verifier_self_test_failed")
        self.assertEqual(data["signing"], "verifier_self_test_failed")
        self.assertEqual(data["mldsa65"], "verifier_self_test_failed")
        self.assertIn("verifier_self_test_failed; see crypto.verifier_backend", data["doctor_detail"])
        self.assertNotIn("cryptography missing", data["doctor_detail"])
        self.assertEqual(data["doctor_next"], "check crypto.verifier_backend in settings.toml")

    def test_t5_backend_report_is_plain_json_with_expected_keys(self) -> None:
        code = (
            "import json\n"
            "from recursion_core.plugin_security import signing\n"
            "rep = signing.backend_report()\n"
            "encoded = json.dumps(rep)\n"
            "print(encoded)\n"
        )
        done = _run_py(code)
        self.assertEqual(done.returncode, 0, done.stderr)
        rep = json.loads(done.stdout.strip())
        self.assertEqual(set(rep), {"setting", "ed25519_verify", "signing", "mldsa65_verify"})
        self.assertTrue(all(type(v) is str for v in rep.values()))

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography installed")
    def test_c18_plugin_host_initializes_backend_even_when_verification_available_is_injected(self) -> None:
        code = (
            "import json, sys, tempfile\n"
            "from pathlib import Path\n"
            "from unittest import mock\n"
            "from recursion_core.daemon import plugins\n"
            "from recursion_core.plugin_security.tests.support import FakeGilProbe\n"
            "before = len([m for m in sys.modules if m.split('.')[0] == 'cryptography'])\n"
            "with tempfile.TemporaryDirectory() as td:\n"
            "    root = Path(td)\n"
            "    with mock.patch.object(plugins, 'require_launcher_platform', lambda: None), \\\n"
            "         mock.patch.object(plugins.PluginHost, '_sources', return_value=[]):\n"
            "        host = plugins.PluginHost(root / 'cfg', root / 'state', gil_probe=FakeGilProbe(),\n"
            "                                  verification_available=lambda: True)\n"
            "after = len([m for m in sys.modules if m.split('.')[0] == 'cryptography'])\n"
            "print(json.dumps({'before': before, 'after': after, 'ver': host.verification}))\n"
        )
        done = _run_py(code)
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(done.stdout.strip())
        self.assertGreater(data["after"], 0)
        self.assertEqual(data["ver"], "available")


if __name__ == "__main__":
    unittest.main()
