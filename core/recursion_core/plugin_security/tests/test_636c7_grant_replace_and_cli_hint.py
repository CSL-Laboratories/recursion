"""A grant that replaces another drops the old developer key binding, and every printed command can be run.

(G) A plugin installed unsigned with a grant bound to developer key A, then installed again signed by a trusted
key B with a yes, keeps the new grant as written: the binding to A is not copied onto it, so the grant read back
from ``install.json`` gives the permissions the install reported (``effective_permissions`` returns them, not
``grant_developer_key_mismatch``). An install that writes no new grant keeps the old grant and its binding.
(C) The commands the install prints, and the usage line, name ``python -m recursion_core.plugin_security``: no
console script ``recursion`` is installed, so a printed ``recursion plugin ...`` could not be run. The printed
unpin command runs as printed in a child interpreter.
"""
from __future__ import annotations

import os
import shlex
import subprocess
import sys
import unittest
from pathlib import Path

from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.tests.support import Key, needs_crypto
from recursion_core.plugin_security.tests.test_plugin_cli_install import LINUX, LINUX_ONLY
from recursion_core.plugin_security.tests.test_plugin_install_pinned import PLUGIN, _PinCase

CORE = Path(__file__).resolve().parents[3]
MODULE = ["python", "-m", "recursion_core.plugin_security"]


def _grant_of(data: dict, plugin_id: str = PLUGIN) -> dict:
    (item,) = [item for item in data["grants"] if item["plugin_id"] == plugin_id]
    return item


def _effective(config: Path, item: dict, trust: str, signer: str | None):
    """What the grant read back from install.json gives the installed release, as the loader computes it."""
    from recursion_core.plugin_security.install import _parse_grant
    from recursion_core.plugin_security.manifest import effective_permissions, parse_manifest

    manifest = parse_manifest((config / "plugins" / PLUGIN / "manifest.json").read_bytes())
    return effective_permissions(manifest, trust, signer, _parse_grant(item))


@unittest.skipUnless(LINUX, LINUX_ONLY)
class GrantReplacedTests(_PinCase):
    def unsigned_then_signed(self, write_grant):
        """Install unsigned under developer key A with a yes, then a release signed by trusted key B."""
        from recursion_core.daemon.tests import plugin_fixture as fx

        first, second = Key(), Key()
        fx.write_install(self.config, trusted={"developer": second.public})
        fx.ensure_revocation_store(self.state)
        self.release("unsigned", key=first, source=b"VALUE = 1\n")
        self.assertEqual("unsigned", self.install(PLUGIN, write_grant=True)["trust"])
        self.assertEqual(key_id(first.public), _grant_of(self.live_json()).get("developer_key_id"))
        self.release("signed", key=second, signature="real", source=b"VALUE = 2\n", version="1.1.0")
        result = self.install(PLUGIN, write_grant=write_grant)
        self.assertEqual("signed", result["trust"])
        return first, second, result

    @needs_crypto
    def test_a_signed_grant_that_replaces_a_bound_unsigned_grant_gives_its_permissions(self):
        _first, second, result = self.unsigned_then_signed(True)
        item = _grant_of(self.live_json())
        self.assertEqual(key_id(second.public), item["signer_key_id"])
        permissions, dropped = _effective(self.config, item, "signed", key_id(second.public))
        self.assertEqual([], dropped)
        self.assertNotIn("developer_key_id", item)
        self.assertEqual({"read", "panel"}, set(permissions))
        reported = next(item["detail"] for item in result["findings"] if item.get("code") == "effective_permissions")
        self.assertEqual(set(reported.split(",")), set(permissions), "what the install said is what it wrote")

    @needs_crypto
    def test_the_grant_read_back_is_the_one_the_install_admitted(self):
        from recursion_core.plugin_security.install import _parse_grant

        self.unsigned_then_signed(True)
        grant = _parse_grant(_grant_of(self.live_json()))
        self.assertIsNone(grant.developer_key_id)
        self.assertEqual(("read", "panel"), grant.permissions)

    @needs_crypto
    def test_an_install_that_writes_no_grant_keeps_the_old_grant_bound(self):
        from recursion_core.daemon.tests import plugin_fixture as fx

        first = Key()
        fx.write_install(self.config, trusted={})
        fx.ensure_revocation_store(self.state)
        self.release("unsigned", key=first, source=b"VALUE = 1\n")
        self.install(PLUGIN, write_grant=True)
        before = _grant_of(self.live_json())
        self.assertEqual(key_id(first.public), before["developer_key_id"])
        self.install(PLUGIN, write_grant=False)        # the same release again, no new grant
        after = _grant_of(self.live_json())
        self.assertEqual(before, after)
        self.assertEqual([], _effective(self.config, after, "unsigned", None)[1])


@unittest.skipUnless(LINUX, LINUX_ONLY)
class PrintedCommandTests(_PinCase):
    def test_the_command_builder_names_the_module_invocation(self):
        from recursion_core.plugin_security._entrypoints import COMMAND, _config_dir
        from recursion_core.plugin_security.install import _command

        self.assertEqual("python -m recursion_core.plugin_security", COMMAND)
        line = _command(self.config, "quarantine", "list")
        self.assertEqual([*MODULE, "plugin", "quarantine", "list", "--config", str(self.config.absolute())],
                         shlex.split(line))
        self.assertEqual([*MODULE, "plugin", "unpin", PLUGIN],
                         shlex.split(_command(_config_dir(None), "unpin", PLUGIN)))
        self.assertNotIn("recursion plugin", line)

    def test_the_usage_line_names_the_module_invocation(self):
        status, said, _out = self.main(["plugin"])
        self.assertEqual(2, status)
        self.assertTrue(said.startswith("usage: python -m recursion_core.plugin_security plugin install|"), said)
        status, said, _out = self.main(["plugin", "install"])
        self.assertEqual(2, status)
        self.assertIn("usage: python -m recursion_core.plugin_security plugin install <plugin_id>", said)
        self.assertNotIn("recursion plugin", said)

    def test_the_module_invocation_runs_in_a_child_interpreter(self):
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, (str(CORE), os.environ.get("PYTHONPATH")))))
        ran = subprocess.run([sys.executable, *MODULE[1:], "plugin", "list", "--config", str(self.config),
                              "--state", str(self.state)], capture_output=True, text=True, env=env, timeout=60)
        self.assertNotIn("No module named", ran.stderr)
        ran = subprocess.run([sys.executable, *MODULE[1:]], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(2, ran.returncode, ran.stderr)
        self.assertTrue(ran.stderr.startswith("usage: python -m recursion_core.plugin_security plugin "), ran.stderr)

    @needs_crypto
    def test_a_printed_unpin_runs_as_printed(self):
        self.signed_install(Key())
        self.release("unsigned", source=b"VALUE = 7\n", version="1.1.0")
        status, said, _out = self.main(self.install_argv())
        self.assertEqual(1, status, said)
        printed = shlex.split(said.split("or run: ", 1)[1].split(" (it asks", 1)[0])
        self.assertEqual([*MODULE, "plugin", "unpin", PLUGIN, "--config", str(self.config.absolute())], printed)
        stub = self.state.parent / "sqlite-stub"
        stub.mkdir(exist_ok=True)
        (stub / "sitecustomize.py").write_text('import sqlite3\nsqlite3.sqlite_version = "3.53.1"\n', encoding="ascii")
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, (str(stub), str(CORE), os.environ.get("PYTHONPATH")))))
        ran = subprocess.run([sys.executable, *printed[1:], "--state", str(self.state)], input="yes\n",
                             capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(0, ran.returncode, ran.stderr)
        self.assertEqual({}, self.live_json()["pins"])

    def test_the_command_builder_preserves_non_default_state_and_omits_default_state(self):
        from recursion_core.plugin_security._entrypoints import _state_dir
        from recursion_core.plugin_security.install import _command

        with_state = _command(self.config, "quarantine", "accept", PLUGIN, state=self.state)
        self.assertEqual([*MODULE, "plugin", "quarantine", "accept", PLUGIN,
                          "--config", str(self.config.absolute()), "--state", str(self.state.absolute())],
                         shlex.split(with_state))
        default_state = _command(self.config, "quarantine", "accept", PLUGIN, state=_state_dir(None))
        self.assertEqual([*MODULE, "plugin", "quarantine", "accept", PLUGIN,
                          "--config", str(self.config.absolute())],
                         shlex.split(default_state))

    @needs_crypto
    def test_a_printed_quarantine_accept_preserves_state_and_runs_as_printed(self):
        from recursion_core.plugin_security.tests.test_plugin_install_quarantine import NEXT_SOURCE, _asking

        signer = Key()
        self.signed_install(signer)
        self.release("more", key=signer, signature="real", source=NEXT_SOURCE,
                     manifest=_asking(signer.public), version="1.1.0")
        status, said, _out = self.main(self.install_argv())
        self.assertEqual(0, status, said)
        printed = shlex.split(said.split("To install it run: ", 1)[1].split(" (it asks", 1)[0])
        self.assertEqual([*MODULE, "plugin", "quarantine", "accept", PLUGIN,
                          "--config", str(self.config.absolute()), "--state", str(self.state.absolute())],
                         printed)
        stub = self.state.parent / "sqlite-stub"
        stub.mkdir(exist_ok=True)
        (stub / "sitecustomize.py").write_text('import sqlite3\nsqlite3.sqlite_version = "3.53.1"\n', encoding="ascii")
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, (str(stub), str(CORE), os.environ.get("PYTHONPATH")))))
        ran = subprocess.run([sys.executable, *printed[1:]], input="yes\n",
                             capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(0, ran.returncode, ran.stderr)
        self.assertNotIn("revocation_store_missing", ran.stderr)
        self.assertEqual("1.1.0", self.live_json()["pins"][PLUGIN]["version"])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401


if __name__ == "__main__":
    unittest.main()
