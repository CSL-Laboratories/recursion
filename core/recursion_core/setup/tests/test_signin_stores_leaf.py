"""setup.deny reads the sign-in stores from a module that imports nothing (CSL-238).

``SIGNIN_STORES`` and ``ENGINE_STORE_ENTRIES`` stand in ``setup/signin_stores.py``. ``daemon.engine_user`` and
``subscription_routes.policy`` (and the ``subscription_routes`` package) re-export the same objects by the same names,
so every reader keeps its import, while ``setup.deny`` (and ``setup.open_guard`` and ``setup.observe`` through it) no
longer imports the daemon package or the subscription routes.
"""
from __future__ import annotations

import ast
import json
import os
import pathlib
import subprocess
import sys
import unittest

CORE = pathlib.Path(__file__).resolve().parents[3]
LEAF = CORE / "recursion_core" / "setup" / "signin_stores.py"
HEAVY = ("recursion_core.daemon", "recursion_core.subscription_routes", "recursion_core.child_env", "pathlib")


def fresh(code: str) -> dict:
    script = "import json, sys\nsys.path.insert(0, %r)\n%s\n" % (str(CORE), code)
    done = subprocess.run([sys.executable, "-S", "-B", "-c", script], capture_output=True, text=True, cwd=str(CORE),
                          timeout=120)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout.strip().splitlines()[-1])


class SigninStoresLeafTests(unittest.TestCase):
    def test_the_re_exports_are_the_same_objects(self):
        from recursion_core import subscription_routes
        from recursion_core.daemon import engine_user
        from recursion_core.setup import deny, signin_stores
        from recursion_core.subscription_routes import policy

        self.assertIs(engine_user.SIGNIN_STORES, signin_stores.SIGNIN_STORES)
        self.assertIs(deny.SIGNIN_STORES, signin_stores.SIGNIN_STORES)
        self.assertIs(policy.ENGINE_STORE_ENTRIES, signin_stores.ENGINE_STORE_ENTRIES)
        self.assertIs(subscription_routes.ENGINE_STORE_ENTRIES, signin_stores.ENGINE_STORE_ENTRIES)
        self.assertIs(deny.ENGINE_STORE_ENTRIES, signin_stores.ENGINE_STORE_ENTRIES)
        self.assertIn("ENGINE_STORE_ENTRIES", policy.__all__)
        self.assertIn("ENGINE_STORE_ENTRIES", subscription_routes.__all__)

    def test_the_values_are_the_ones_the_daemon_and_the_routes_named(self):
        from recursion_core.setup import signin_stores

        self.assertEqual(signin_stores.ENGINE_STORE_ENTRIES,
                         (".pi", ".hermes", ".local/share/opencode", ".config/opencode", ".codex/auth.json"))
        self.assertEqual(sorted(signin_stores.SIGNIN_STORES), ["claude_code", "codex"])
        self.assertEqual(signin_stores.SIGNIN_STORES["claude_code"]["store_path"], "unconfirmed")
        self.assertEqual(signin_stores.SIGNIN_STORES["codex"]["store_path"], "~/.codex/auth.json")
        self.assertIn("CSL-712", signin_stores.SIGNIN_STORES["codex"]["store_evidence"])

    def test_the_leaf_imports_nothing(self):
        tree = ast.parse(LEAF.read_text(encoding="utf-8"))
        self.assertEqual([node for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))], [])

    def test_importing_deny_imports_neither_the_daemon_nor_the_routes(self):
        got = fresh("import recursion_core.setup.deny as d\n"
                    "print(json.dumps({'heavy': {n: n in sys.modules for n in %r},\n"
                    "                  'core': sorted(m for m in sys.modules\n"
                    "                                 if m.startswith('recursion_core'))}))" % (HEAVY,))
        self.assertEqual(got["heavy"], {name: False for name in HEAVY})
        self.assertEqual(got["core"], ["recursion_core", "recursion_core.setup", "recursion_core.setup.deny",
                                       "recursion_core.setup.signin_stores"])

    def test_importing_observe_imports_neither_the_daemon_nor_the_routes(self):
        got = fresh("import recursion_core.setup.observe\n"
                    "print(json.dumps({n: n in sys.modules for n in %r}))" % (HEAVY,))
        self.assertEqual(got, {name: False for name in HEAVY})

    def test_deny_in_a_fresh_interpreter_equals_the_re_exports_of_a_full_import(self):
        got = fresh(
            "from recursion_core.setup import deny\n"
            "alone = {'stores': deny.SIGNIN_STORES, 'entries': list(deny.ENGINE_STORE_ENTRIES),\n"
            "         'denied': list(deny.denied_paths('/home/someone'))}\n"
            "from recursion_core.daemon.engine_user import SIGNIN_STORES\n"
            "from recursion_core.subscription_routes.policy import ENGINE_STORE_ENTRIES\n"
            "print(json.dumps({'alone': alone, 'same': [deny.SIGNIN_STORES is SIGNIN_STORES,\n"
            "                  deny.ENGINE_STORE_ENTRIES is ENGINE_STORE_ENTRIES],\n"
            "                  'full': {'stores': SIGNIN_STORES, 'entries': list(ENGINE_STORE_ENTRIES)}}))")
        self.assertEqual(got["same"], [True, True])
        self.assertEqual(got["alone"]["stores"], got["full"]["stores"])
        self.assertEqual(got["alone"]["entries"], got["full"]["entries"])
        self.assertIn(os.path.abspath(os.path.join("/home/someone", ".codex", "auth.json")), got["alone"]["denied"])


if __name__ == "__main__":
    unittest.main()
