"""``recursiond install`` makes the install's own authority key and binds the ledger to it.

The owner answered that the authority ledger is anchored by the install's own key: made on the user's
machine at install, its private half owner-only under ``~/.config/recursion/authority/``, never printed,
logged or answered, and no copy kept anywhere. Run again with key and ledger agreeing, install writes
nothing; a key, a ledger and ``install.json``'s ``authority_anchor`` that disagree are refused, typed, and
nothing is written. Each test runs with ``XDG_STATE_HOME`` unset and set to an absolute temporary folder.
Linux-only: on Windows install and upgrade refuse ``platform_unsupported`` before they read a path
(test_unit_surrogate.py).
"""

from __future__ import annotations

import contextlib
import errno
import importlib
import io
import json
import logging
import os
import sqlite3
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

import recursion_core
from recursion_core.control.commands import setup
from recursion_core.daemon_install import Roots, daemon_exec_args, install as install_function, owned_paths
from recursion_core.daemon_install.tests.test_daemon_install import POSIX_PATHS
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401
from recursion_core.plugin_security.signing import backend_available, key_id

# The module, not the package attribute ``install``, which is the function.
install_module = importlib.import_module("recursion_core.daemon_install.install")
PY = "/opt/recursion/venv/bin/python3.14t"
PACKAGE = recursion_core.__file__
NEEDS_BACKEND = "needs the cryptography package to make this install's authority key (csl-recursion[plugins])"

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:  # the optional plugins extra: the key tests need it, the no-backend test does not
    Ed25519PrivateKey = serialization = None

needs_crypto = unittest.skipUnless(backend_available() and Ed25519PrivateKey is not None,
                                   "cryptography is not importable in this interpreter")


def _probe(interpreter):
    return {"implementation": "cpython", "version": [3, 14], "free_threaded_build": True, "package": PACKAGE}


def _other_public_key() -> str:
    key = Ed25519PrivateKey.generate()
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


@unittest.skipUnless(POSIX_PATHS, "the unit's interpreter path is not absolute on this host")
@unittest.skipUnless(sys.platform.startswith("linux"), "the installer is Linux-only; on Windows install and upgrade refuse "
                     "platform_unsupported, tested in test_unit_surrogate.py")
class AnchorKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="anchor-key-")
        self.addCleanup(self._tmp.cleanup)
        self._count = 0

    def profiles(self):
        """One fresh home per state-folder choice: unset, and an absolute temporary folder."""
        for chosen in (False, True):
            self._count += 1
            root = os.path.join(self._tmp.name, f"p{self._count}")
            os.mkdir(root, 0o700)
            home = os.path.join(root, "home")
            os.mkdir(home, 0o700)
            environ = {"XDG_STATE_HOME": os.path.join(root, "chosen-state")} if chosen else {}
            yield root, home, environ

    def run_action(self, home, environ, action="install"):
        out, err = io.StringIO(), io.StringIO()
        code = setup.run(action, out=out, err=err, roots=Roots(home=home), interpreter=PY, package=PACKAGE,
                         probe=_probe, environ=environ)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 1, lines)
        return code, json.loads(lines[0]), err.getvalue()

    def paths(self, home, environ):
        return owned_paths(Roots(home=home, state_home=environ.get("XDG_STATE_HOME")))

    @staticmethod
    def snapshot(root):
        """Every entry under ``root``: its type and mode, and for a file or a link its bytes and mtime, without
        following a link. A folder's mtime is left out: reading a ledger (WAL) makes and removes its side
        files, which moves its folder's mtime and writes nothing."""
        found = {}
        for folder, dirs, files in os.walk(root):
            for name in dirs + files:
                path = os.path.join(folder, name)
                info = os.lstat(path)
                data = None
                if stat.S_ISREG(info.st_mode):
                    with open(path, "rb") as handle:
                        data = handle.read()
                elif stat.S_ISLNK(info.st_mode):
                    data = os.readlink(path).encode()
                mtime = None if stat.S_ISDIR(info.st_mode) else info.st_mtime_ns
                found[os.path.relpath(path, root)] = (stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode), data, mtime)
        return found

    @staticmethod
    def public_of(key_path):
        with open(key_path, "rb") as handle:
            key = serialization.load_pem_private_key(handle.read(), password=None)
        return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    @staticmethod
    def ledger_anchor(ledger):
        from recursion_core.plugin_security import stores
        db = stores.open_store(ledger, stores.LEDGER_MAGIC)
        try:
            return db.execute("SELECT v FROM meta WHERE k='anchor'").fetchone()[0]
        finally:
            db.close()

    def write_install_json(self, home, anchor):
        folder = os.path.join(home, ".config", "recursion", "plugins")
        os.makedirs(folder, 0o700, exist_ok=True)
        with open(os.path.join(folder, "install.json"), "w", encoding="utf-8") as handle:
            json.dump({"authority_anchor": anchor}, handle)

    @needs_crypto
    def test_a_fresh_install_makes_the_key_and_the_ledger_and_the_daemon_composes(self):
        from recursion_core.daemon.control_adapter import _installed_profile_store_refusal
        from recursion_core.plugin_security import Refused
        from recursion_core.plugin_security.authority import Authority
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)
                code, answer, err = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (0, "ok"), answer)
                self.assertEqual(answer["ledger"], {"kind": "ledger", "path": paths.ledger, "created": True,
                                                    "detail": ""})
                key = os.path.join(home, ".config", "recursion", "authority", "anchor.key")
                self.assertEqual(paths.anchor_key, key)
                self.assertEqual(stat.S_IMODE(os.lstat(key).st_mode), 0o600)
                self.assertTrue(stat.S_ISREG(os.lstat(key).st_mode))
                self.assertEqual(stat.S_IMODE(os.lstat(os.path.dirname(key)).st_mode), 0o700)
                with open(key, "rb") as handle:
                    self.assertTrue(handle.read().startswith(b"-----BEGIN PRIVATE KEY-----\n"))  # PKCS#8 PEM
                public = self.public_of(key)
                self.assertRegex(public, r"\A[0-9a-f]{64}\Z")
                self.assertEqual(self.ledger_anchor(paths.ledger), key_id(public))
                self.assertEqual(err, install_module.ANCHOR_MADE.format(path=key) + "\n")
                self.assertEqual(err.count("\n"), 1)
                # The installed profile now starts: its store refusal is gone, and an Authority composes.
                self.assertIsNone(_installed_profile_store_refusal(paths.state, environ={"HOME": home}))
                authority = Authority(public, paths.ledger, lambda: 0)
                authority.close()
                with self.assertRaises(Refused) as caught:
                    Authority(_other_public_key(), paths.ledger, lambda: 0)
                self.assertEqual(caught.exception.code, "ledger_anchor_mismatch")

    @needs_crypto
    def test_a_second_install_and_an_upgrade_write_nothing(self):
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                self.run_action(home, environ)
                before = self.snapshot(root)
                for action in ("install", "upgrade"):
                    code, answer, err = self.run_action(home, environ, action)
                    self.assertEqual((code, answer["changed"], answer["ledger"]["created"], err),
                                     (0, False, False, ""), answer)
                    self.assertEqual(self.snapshot(root), before)

    @needs_crypto
    def test_each_disagreement_is_refused_and_writes_nothing(self):
        from recursion_core.plugin_security import stores
        cases = ("key without ledger", "ledger without key", "ledger bound to another key",
                 "anchor without key", "anchor naming another key")
        for root, home, environ in self.profiles():
            for case in cases:
                with self.subTest(environ=environ, case=case):
                    case_home = os.path.join(root, case.replace(" ", "-"))
                    os.mkdir(case_home, 0o700)
                    case_environ = dict(environ)
                    if environ:
                        case_environ["XDG_STATE_HOME"] = os.path.join(root, case.replace(" ", "-") + "-state")
                    paths = self.paths(case_home, case_environ)
                    if case != "anchor without key":
                        self.run_action(case_home, case_environ)
                    if case == "key without ledger":
                        os.unlink(paths.ledger)
                        expected = "no ledger"
                    elif case == "ledger without key":
                        os.unlink(paths.anchor_key)
                        expected = "no key is at"
                    elif case == "ledger bound to another key":
                        os.unlink(paths.ledger)
                        stores.create_ledger(paths.ledger, _other_public_key())
                        expected = "bound to another key"
                    elif case == "anchor without key":
                        self.write_install_json(case_home, _other_public_key())
                        expected = "no key is at"
                    else:
                        self.write_install_json(case_home, _other_public_key())
                        expected = "not the public half"
                    before = self.snapshot(root)
                    for action in ("install", "upgrade"):
                        if action == "upgrade" and case == "anchor without key":
                            continue  # no unit yet: upgrade refuses unit_missing first
                        code, answer, err = self.run_action(case_home, case_environ, action)
                        self.assertEqual((code, answer["code"]), (1, "authority_anchor_disagrees"), answer)
                        self.assertIn(expected, answer["detail"])
                        self.assertEqual(err, "")
                        self.assertEqual(self.snapshot(root), before)

    @needs_crypto
    def test_a_key_or_an_anchor_on_csls_list_is_refused(self):
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                self.run_action(home, environ)
                paths = self.paths(home, environ)
                listed = frozenset({key_id(self.public_of(paths.anchor_key))})
                before = self.snapshot(root)
                with mock.patch.object(install_module, "CSL_KEY_IDS", listed):
                    code, answer, _ = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (1, "anchor_is_csl_key"))
                self.assertEqual(self.snapshot(root), before)
                fresh = os.path.join(root, "fresh")
                os.mkdir(fresh, 0o700)
                other = _other_public_key()
                self.write_install_json(fresh, other)
                before = self.snapshot(root)
                with mock.patch.object(install_module, "CSL_KEY_IDS", frozenset({key_id(other)})):
                    code, answer, _ = self.run_action(fresh, {})
                self.assertEqual((code, answer["code"]), (1, "anchor_is_csl_key"))
                self.assertEqual(self.snapshot(root), before)

    @needs_crypto
    def test_a_link_or_an_open_folder_at_the_key_path_is_refused(self):
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ, where="a link at the key"):
                paths = self.paths(home, environ)
                target = os.path.join(root, "target")
                with open(target, "wb") as handle:
                    handle.write(b"not a key\n")
                os.chmod(target, 0o600)
                os.makedirs(paths.authority_dir, 0o700)
                os.symlink(target, paths.anchor_key)
                before = self.snapshot(root)
                code, answer, _ = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (1, "not_regular"))
                self.assertEqual(self.snapshot(root), before)  # the link's target untouched, no store made
                os.unlink(paths.anchor_key)
            with self.subTest(environ=environ, where="a link at the folder"):
                os.rmdir(paths.authority_dir)
                elsewhere = os.path.join(root, "elsewhere")
                os.mkdir(elsewhere, 0o700)
                os.symlink(elsewhere, paths.authority_dir)
                before = self.snapshot(root)
                code, answer, _ = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (1, "symlink_refused"))
                self.assertEqual(self.snapshot(root), before)
                self.assertEqual(os.listdir(elsewhere), [])
                os.unlink(paths.authority_dir)
            for mode in (0o770, 0o750, 0o500):
                with self.subTest(environ=environ, where=f"the folder {oct(mode)}"):
                    os.mkdir(paths.authority_dir, 0o700)
                    os.chmod(paths.authority_dir, mode)
                    before = self.snapshot(root)
                    code, answer, _ = self.run_action(home, environ)
                    self.assertEqual((code, answer["code"]), (1, "folder_untrusted"))
                    self.assertEqual(self.snapshot(root), before)
                    os.chmod(paths.authority_dir, 0o700)
                    os.rmdir(paths.authority_dir)

    @needs_crypto
    def test_a_key_file_open_to_others_or_not_a_key_is_refused_without_its_bytes(self):
        for root, home, environ in self.profiles():
            paths = self.paths(home, environ)
            self.run_action(home, environ)
            with self.subTest(environ=environ, where="mode 0644"):
                os.chmod(paths.anchor_key, 0o644)
                before = self.snapshot(root)
                code, answer, _ = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (1, "anchor_key_untrusted"))
                self.assertEqual(self.snapshot(root), before)
                self.assertNotIn("BEGIN", answer["detail"])
                os.chmod(paths.anchor_key, 0o600)
            with self.subTest(environ=environ, where="not a key"):
                os.unlink(paths.anchor_key)
                with open(paths.anchor_key, "wb") as handle:
                    handle.write(b"secret-looking-garbage-0123\n")
                os.chmod(paths.anchor_key, 0o600)
                before = self.snapshot(root)
                code, answer, _ = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (1, "anchor_key_invalid"))
                self.assertNotIn("garbage", answer["detail"])
                self.assertEqual(self.snapshot(root), before)

    @needs_crypto
    def test_no_output_log_or_answer_holds_the_private_key(self):
        records = []

        class Keep(logging.Handler):
            def emit(self, record):
                records.append(self.format(record))
        handler = Keep(logging.DEBUG)
        logger = logging.getLogger()
        old_level = logger.level
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        self.addCleanup(logger.setLevel, old_level)
        self.addCleanup(logger.removeHandler, handler)
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)
                shown = []
                for action in ("install", "install", "upgrade"):
                    _, answer, err = self.run_action(home, environ, action)
                    shown += [json.dumps(answer), err]
                os.chmod(paths.anchor_key, 0o640)
                _, answer, err = self.run_action(home, environ)  # a refusal names the path, never the bytes
                shown += [json.dumps(answer), err]
                os.chmod(paths.anchor_key, 0o600)
                with open(paths.anchor_key, "rb") as handle:
                    pem = handle.read()
                key = serialization.load_pem_private_key(pem, password=None)
                raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                        serialization.NoEncryption()).hex()
                body = [line for line in pem.decode().splitlines() if line and not line.startswith("-----")]
                text = "\n".join(shown + records)
                self.assertNotIn("PRIVATE KEY", text)
                self.assertNotIn(raw, text)
                self.assertNotIn(raw.upper(), text)
                for line in body:
                    self.assertNotIn(line, text)

    def test_without_cryptography_no_key_and_no_ledger_are_made(self):
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)
                with mock.patch.object(install_module, "_ed25519", return_value=None):
                    code, answer, err = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (0, "ok"))
                self.assertEqual(answer["ledger"], {"kind": "ledger", "path": paths.ledger, "created": False,
                                                    "detail": NEEDS_BACKEND})
                self.assertEqual(err, "")
                self.assertFalse(os.path.lexists(paths.ledger))
                self.assertFalse(os.path.lexists(paths.authority_dir))

    @needs_crypto
    def test_a_key_made_is_removed_again_when_the_ledger_cannot_be_made(self):
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)

                def failing(paths_, anchor):
                    if anchor:
                        raise install_module.InstallRefused("store_not_created", "the disk is full")
                    return (paths_.ledger, False, install_module.NEEDS_ANCHOR)
                with mock.patch.object(install_module, "ensure_ledger", side_effect=failing):
                    code, answer, err = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (1, "store_not_created"))
                self.assertFalse(os.path.lexists(paths.anchor_key))
                self.assertEqual(err, "")
                code, answer, _ = self.run_action(home, environ)  # run again: a whole key and ledger
                self.assertEqual((code, answer["ledger"]["created"]), (0, True))

    def assert_neither_then_whole(self, root, home, environ, paths, answer, err):
        """After a failure between the key and the ledger: no key and no ledger, no line, and the next run
        makes both, agreeing."""
        self.assertFalse(os.path.lexists(paths.anchor_key), answer)
        self.assertFalse(os.path.lexists(paths.ledger), answer)
        self.assertEqual(err, "")
        code, again, err = self.run_action(home, environ)
        self.assertEqual((code, again["code"], again["ledger"]["created"]), (0, "ok", True), again)
        self.assertEqual(self.ledger_anchor(paths.ledger), key_id(self.public_of(paths.anchor_key)))
        self.assertEqual(err, install_module.ANCHOR_MADE.format(path=paths.anchor_key) + "\n")

    @needs_crypto
    def test_a_key_linked_and_then_its_temporary_name_not_removed_is_removed_again(self):
        layout_module = importlib.import_module("recursion_core.daemon_install.layout")
        real_unlink = os.unlink
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)
                calls = []

                def unlink(name, *args, **kwargs):
                    base = os.path.basename(str(name))
                    if base.startswith(".anchor.key.") and base.endswith(".tmp") and not calls:
                        calls.append(name)
                        raise OSError(5, "Input/output error (injected)", name)
                    return real_unlink(name, *args, **kwargs)
                with mock.patch.object(layout_module.os, "unlink", side_effect=unlink):
                    code, answer, err = self.run_action(home, environ)
                self.assertEqual(len(calls), 1)
                self.assertEqual((code, answer["code"]), (1, "filesystem_error"), answer)
                for name in calls:  # the temporary name the injected failure left
                    real_unlink(name)
                self.assert_neither_then_whole(root, home, environ, paths, answer, err)

    @needs_crypto
    def test_a_key_linked_and_then_its_folder_not_synced_is_removed_again(self):
        layout_module = importlib.import_module("recursion_core.daemon_install.layout")
        real_fsync_dir = layout_module._fsync_dir
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)
                calls = []

                def fsync_dir(folder):
                    if folder == paths.authority_dir and not calls:
                        calls.append(folder)
                        raise OSError(5, "Input/output error (injected)")
                    return real_fsync_dir(folder)
                with mock.patch.object(layout_module, "_fsync_dir", side_effect=fsync_dir):
                    code, answer, err = self.run_action(home, environ)
                self.assertEqual(len(calls), 1)
                self.assertEqual((code, answer["code"]), (1, "filesystem_error"), answer)
                self.assert_neither_then_whole(root, home, environ, paths, answer, err)

    @needs_crypto
    def test_a_ledger_step_failing_after_the_ledger_was_built_removes_the_key_made_with_it(self):
        from recursion_core.plugin_security import stores
        real_create = stores.create_ledger
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)

                def create_then_fail(path, anchor):
                    real_create(path, anchor)
                    raise OSError(5, "Input/output error (injected)", path)
                with mock.patch.object(stores, "create_ledger", side_effect=create_then_fail):
                    code, answer, err = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (1, "store_not_created"), answer)
                self.assertFalse(os.path.lexists(paths.anchor_key))  # nothing this run made is left
                self.assertFalse(os.path.lexists(paths.ledger))
                self.assertEqual(err, "")  # no key is said to be made: none is kept
                code, again, err = self.run_action(home, environ)
                self.assertEqual((code, again["code"], again["ledger"]["created"], err),
                                 (0, "ok", True, install_module.ANCHOR_MADE.format(path=paths.anchor_key) + "\n"), again)
                self.assertEqual(self.ledger_anchor(paths.ledger), key_id(self.public_of(paths.anchor_key)))

    @needs_crypto
    def test_no_made_line_is_shown_when_a_later_step_fails_and_the_key_is_removed(self):
        if os.geteuid() == 0:
            self.skipTest("root writes into a folder whose mode refuses its owner")
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)
                systemd = os.path.join(home, ".config", "systemd")
                os.makedirs(systemd, 0o700)
                os.chmod(systemd, 0o500)  # the person's folder, not writable: the unit cannot be written
                self.addCleanup(os.chmod, systemd, 0o700)
                code, answer, err = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (1, "filesystem_error"), answer)
                self.assertFalse(os.path.lexists(paths.ledger))  # nothing this run made is left
                self.assertFalse(os.path.lexists(paths.anchor_key))
                self.assertEqual(err, "")  # no key is said to be made: none is kept
                os.chmod(systemd, 0o700)
                code, again, err = self.run_action(home, environ)
                self.assertEqual((code, again["code"], err),
                                 (0, "ok", install_module.ANCHOR_MADE.format(path=paths.anchor_key) + "\n"), again)

    @needs_crypto
    def test_a_key_or_a_ledger_alone_is_refused_with_a_next_step_that_works(self):
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ, case="key without ledger"):
                paths = self.paths(home, environ)
                self.run_action(home, environ)
                os.unlink(paths.ledger)
                code, answer, err = self.run_action(home, environ)
                self.assertEqual((code, answer["code"], err), (1, "authority_anchor_disagrees", ""), answer)
                detail = answer["detail"]
                self.assertIn(f"the key at {paths.anchor_key} is there and no ledger is at {paths.ledger}", detail)
                self.assertNotIn("nothing was written", detail)
                self.assertIn("this run wrote nothing", detail)
                self.assertIn(f"move {paths.anchor_key} out of {paths.authority_dir}", detail)
                self.assertIn("XDG_STATE_HOME", detail)
                os.rename(paths.anchor_key, os.path.join(root, "old.key"))  # the step the text names
                code, answer, err = self.run_action(home, environ)
                self.assertEqual((code, answer["code"], answer["ledger"]["created"]), (0, "ok", True), answer)
            with self.subTest(environ=environ, case="ledger without key"):
                moved = os.path.join(root, "kept.key")
                os.rename(paths.anchor_key, moved)
                before = self.snapshot(root)
                code, answer, err = self.run_action(home, environ)
                self.assertEqual((code, answer["code"], err), (1, "authority_anchor_disagrees", ""), answer)
                self.assertEqual(self.snapshot(root), before)
                detail = answer["detail"]
                self.assertIn(f"{paths.ledger} is there and no key is at {paths.anchor_key}", detail)
                self.assertNotIn("nothing was written", detail)
                self.assertIn("this run wrote nothing", detail)
                self.assertIn(f"put it back at {paths.anchor_key}", detail)
                os.rename(moved, paths.anchor_key)  # the step the text names
                code, answer, err = self.run_action(home, environ)
                self.assertEqual((code, answer["code"], answer["ledger"]["created"], err), (0, "ok", False, ""),
                                 answer)

    @needs_crypto
    def test_a_key_found_with_its_ledger_never_gets_a_new_ledger(self):
        # A second actor moves the closed ledger aside after the look (find_anchor) and before the ledger step.
        real_find = install_module.find_anchor
        for root, home, environ in self.profiles():
            paths = self.paths(home, environ)
            code, answer, err = self.run_action(home, environ)  # a first install: key and ledger, both made
            self.assertEqual((code, answer["code"], answer["ledger"]["created"]), (0, "ok", True), answer)
            self.assertEqual(self.ledger_anchor(paths.ledger), key_id(self.public_of(paths.anchor_key)))
            db = sqlite3.connect(paths.ledger)
            try:
                db.execute("INSERT INTO meta(k, v) VALUES ('spend-history-marker', 'kept')")
                db.commit()
            finally:
                db.close()
            aside = os.path.join(root, "ledger-aside")
            os.mkdir(aside, 0o700)
            folder, base = os.path.split(paths.ledger)
            for action in ("install", "upgrade"):
                with self.subTest(environ=environ, action=action):
                    with open(paths.anchor_key, "rb") as handle:
                        key_bytes = handle.read()
                    moved = []

                    def find_then_move(paths_):
                        found = real_find(paths_)
                        for name in sorted(os.listdir(folder)):  # the closed ledger and any side file of it
                            if name == base or name.startswith(base + "-"):
                                os.rename(os.path.join(folder, name), os.path.join(aside, name))
                                moved.append(name)
                        return found
                    with mock.patch.object(install_module, "find_anchor", side_effect=find_then_move):
                        code, answer, err = self.run_action(home, environ, action)
                    self.assertIn(base, moved)
                    self.assertEqual((code, answer["code"], err), (1, "authority_anchor_disagrees", ""), answer)
                    self.assertIn(f"{paths.ledger} was there with the key at {paths.anchor_key}", answer["detail"])
                    self.assertIn("is never given a new ledger", answer["detail"])
                    self.assertFalse(os.path.lexists(paths.ledger))  # nothing created in its place
                    with open(paths.anchor_key, "rb") as handle:
                        self.assertEqual(handle.read(), key_bytes)  # the key untouched
                    db = sqlite3.connect(os.path.join(aside, base))
                    try:  # the moved ledger untouched: its history is still in it
                        self.assertEqual(db.execute("SELECT v FROM meta WHERE k='spend-history-marker'").fetchone(),
                                         ("kept",))
                    finally:
                        db.close()
                    for name in moved:  # put back, as the text says: the next run agrees and writes no ledger
                        os.rename(os.path.join(aside, name), os.path.join(folder, name))
                    code, answer, err = self.run_action(home, environ, action)
                    self.assertEqual((code, answer["code"], answer["ledger"]["created"], err), (0, "ok", False, ""),
                                     answer)

    @needs_crypto
    def test_the_roll_back_keeps_a_key_put_at_the_path_after_it_read_the_key(self):
        # A second actor moves another key onto the path after the roll-back read the key and before its unlink.
        real_read = install_module.read_regular_and_stat
        real_held = install_module.held_regular
        replacement = b"a stand-in for another key, moved onto the path by a second actor\n"
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)
                staged = os.path.join(root, "staged")
                os.mkdir(staged, 0o700)
                swapped = []

                def swap(path):
                    if path == paths.anchor_key and not swapped:
                        other = os.path.join(staged, "replacement")
                        fd = os.open(other, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        try:
                            os.write(fd, replacement)
                        finally:
                            os.close(fd)
                        os.replace(other, paths.anchor_key)  # no other copy is left anywhere
                        swapped.append(path)

                def read(path):
                    result = real_read(path)
                    swap(path)
                    return result

                @contextlib.contextmanager
                def held(path):
                    with real_held(path) as result:
                        swap(path)
                        yield result

                def failing(paths_, anchor):
                    if anchor:
                        raise install_module.InstallRefused("store_not_created", "the disk is full")
                    return (paths_.ledger, False, install_module.NEEDS_ANCHOR)
                with mock.patch.object(install_module, "ensure_ledger", side_effect=failing), \
                        mock.patch.object(install_module, "read_regular_and_stat", side_effect=read), \
                        mock.patch.object(install_module, "held_regular", held):
                    code, answer, err = self.run_action(home, environ)
                self.assertEqual(swapped, [paths.anchor_key])
                self.assertEqual((code, answer["code"], err), (1, "store_not_created", ""), answer)
                self.assertTrue(os.path.lexists(paths.anchor_key), "the replacement key was removed")
                with open(paths.anchor_key, "rb") as handle:
                    self.assertEqual(handle.read(), replacement)

    @needs_crypto
    def test_the_folders_made_for_the_key_are_synced_in_their_parents(self):
        if not os.path.isdir(os.path.join(os.sep, "proc", "self", "fd")) or not hasattr(os, "O_DIRECTORY"):
            self.skipTest("no descriptor names to trace, or no directory sync on this platform")
        real_fsync = os.fsync
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)
                synced = []

                def fsync(fd):
                    try:
                        name = os.readlink(os.path.join(os.sep, "proc", "self", "fd", str(fd)))
                        synced.append(os.path.realpath(name))
                    except OSError:
                        pass
                    return real_fsync(fd)
                with mock.patch.object(os, "fsync", side_effect=fsync):
                    code, answer, err = self.run_action(home, environ)
                self.assertEqual((code, answer["code"]), (0, "ok"), answer)
                parent = os.path.realpath(os.path.dirname(paths.authority_dir))
                self.assertIn(os.path.realpath(paths.authority_dir), synced)  # the key's entry, as before
                self.assertIn(parent, synced)  # the authority folder's own entry in its parent
                self.assertIn(os.path.realpath(home), synced)  # ~/.config, made by this run, in the home

    def test_the_installer_function_without_make_anchor_makes_no_key(self):
        # A caller that passes neither a key nor make_anchor keeps the old step (test_ledger_step.py).
        for root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                roots = Roots(home=home, state_home=environ.get("XDG_STATE_HOME"))
                plan = install_function(roots, daemon_exec_args(PY))
                self.assertEqual((plan.ledger[1], plan.ledger[2], plan.anchor), (False, install_module.NEEDS_ANCHOR,
                                                                                  None))
                self.assertFalse(os.path.lexists(owned_paths(roots).authority_dir))
                with self.assertRaises(install_module.InstallRefused) as caught:
                    install_function(roots, daemon_exec_args(PY), anchor_public_key="11" * 32, make_anchor=True)
                self.assertEqual(caught.exception.kind, "anchor_public_key")


    def test_fifo_install_json_is_refused_without_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("os.mkfifo is not available on this platform")
        for _root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)
                plugins_dir = os.path.join(paths.config, "plugins")
                for folder in (os.path.join(home, ".config"), paths.config, plugins_dir):
                    os.makedirs(folder, 0o700, exist_ok=True)
                    os.chmod(folder, 0o700)
                fifo_path = os.path.join(plugins_dir, "install.json")
                os.mkfifo(fifo_path, 0o600)
                box = {}

                def run_lookup():
                    try:
                        box["value"] = install_module._configured_anchor(paths)
                    except BaseException as exc:
                        box["exc"] = exc

                thread = threading.Thread(target=run_lookup, daemon=True)
                thread.start()
                thread.join(5.0)
                if thread.is_alive():
                    try:
                        fd = os.open(fifo_path, os.O_WRONLY | os.O_NONBLOCK)
                        os.close(fd)
                    except OSError:
                        pass
                    self.fail("_configured_anchor blocked on FIFO install.json")
                exc = box.get("exc")
                self.assertIsInstance(exc, install_module.InstallRefused, box)
                self.assertEqual(exc.kind, "plugin_file_untrusted", exc.detail)
                self.assertIn("FIFO", exc.detail)

    @needs_crypto
    def test_failing_or_missing_stderr_never_aborts_setup_or_pollutes_stdout(self):
        class BrokenErr:
            def __init__(self, exc):
                self._exc = exc

            def write(self, _text):
                raise self._exc

            def flush(self):
                pass

        closed_err = io.StringIO()
        closed_err.close()

        cases = (
            ("broken_pipe", BrokenErr(BrokenPipeError(errno.EPIPE, "broken pipe")), False),
            ("closed_stream", closed_err, False),
            ("unicode_encode", BrokenErr(UnicodeEncodeError("ascii", "\udcff", 0, 1, "surrogates not allowed")), False),
            ("none_stderr", None, True),
        )
        for label, err_stream, patch_sys_stderr_none in cases:
            for _root, home, environ in self.profiles():
                with self.subTest(case=label, environ=environ):
                    paths = self.paths(home, environ)
                    out = io.StringIO()
                    fake_stdout = io.StringIO()
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(mock.patch.object(sys, "stdout", fake_stdout))
                        if patch_sys_stderr_none:
                            stack.enter_context(mock.patch.object(sys, "stderr", None))
                        code = setup.run(
                            "install",
                            out=out,
                            err=err_stream,
                            roots=Roots(home=home),
                            interpreter=PY,
                            package=PACKAGE,
                            probe=_probe,
                            environ=environ,
                        )
                    lines = out.getvalue().splitlines()
                    self.assertEqual(len(lines), 1, lines)
                    answer = json.loads(lines[0])
                    self.assertEqual((code, answer["code"]), (0, "ok"), answer)
                    self.assertTrue(os.path.isfile(paths.unit), "unit was not written")
                    self.assertTrue(os.path.isfile(paths.anchor_key), "anchor key was not written")
                    self.assertTrue(os.path.isfile(paths.ledger), "ledger was not written")
                    self.assertEqual(fake_stdout.getvalue(), "", "anchor notice leaked to sys.stdout")

    def test_emit_anchor_made_handles_errors_and_none_without_polluting_stdout(self):
        class BrokenErr:
            def __init__(self, exc):
                self._exc = exc

            def write(self, _text):
                raise self._exc

            def flush(self):
                pass

        closed_err = io.StringIO()
        closed_err.close()
        fake_stdout = io.StringIO()
        with mock.patch.object(sys, "stdout", fake_stdout):
            setup._emit_anchor_made(None, "/tmp/anchor.key")
            setup._emit_anchor_made(BrokenErr(BrokenPipeError(errno.EPIPE, "broken pipe")), "/tmp/anchor.key")
            setup._emit_anchor_made(closed_err, "/tmp/anchor.key")
            setup._emit_anchor_made(
                BrokenErr(UnicodeEncodeError("ascii", "\udcff", 0, 1, "surrogates not allowed")),
                "/tmp/anchor.key",
            )
        self.assertEqual(fake_stdout.getvalue(), "")

    @needs_crypto
    def test_retry_after_sync_parents_failure_still_syncs_parent_directories(self):
        if not hasattr(os, "O_DIRECTORY"):
            self.skipTest("no directory sync on this platform")
        real_fsync_dir = install_module._fsync_dir
        for _root, home, environ in self.profiles():
            with self.subTest(environ=environ):
                paths = self.paths(home, environ)
                target_parent = os.path.realpath(os.path.dirname(paths.authority_dir))
                failed_once = [False]
                synced_on_retry = []

                def failing_once(path):
                    if not failed_once[0] and os.path.realpath(path) == target_parent:
                        failed_once[0] = True
                        raise OSError(errno.EIO, "simulated parent sync failure")
                    if failed_once[0]:
                        synced_on_retry.append(os.path.realpath(path))
                    return real_fsync_dir(path)

                with mock.patch.object(install_module, "_fsync_dir", side_effect=failing_once):
                    code1, ans1, _err1 = self.run_action(home, environ)
                    self.assertEqual((code1, ans1["code"]), (1, "filesystem_error"), ans1)
                    self.assertTrue(os.path.isdir(paths.authority_dir))
                    self.assertFalse(os.path.lexists(paths.anchor_key))
                    code2, ans2, _err2 = self.run_action(home, environ)
                self.assertEqual((code2, ans2["code"]), (0, "ok"), ans2)
                self.assertTrue(os.path.isfile(paths.anchor_key))
                self.assertIn(target_parent, synced_on_retry,
                              "retry skipped _sync_parents because authority_dir already existed")

if __name__ == "__main__":
    unittest.main()
