"""The risks a person may accept (recursion_core/control/accept_risk.py and the rows of recursion_core/settings.py
that carry ``risk``): one family, every row off as shipped, lockable by the organization's policy file, and in this
build NO row in force by any road: ``--accept`` is a refusal that says what is true and what comes, no confirmation
is read from any file, the reading that stays fails closed, and a refusal always holds under one lock.

Every path is made inside the test's own temporary folder; the policy file is always given by its path, so the
machine's own is never read for a value. The rows that let a risk happen are rows this test declares; none ships.
One test starts the settings command at a pseudo-terminal it owns, as a run that left its unit could; it is
bounded by a timeout and ends with the test.
"""

from __future__ import annotations

import copy
import dataclasses
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import unittest
from types import MappingProxyType
from unittest import mock

from recursion_core import settings
from recursion_core.control import accept_risk

POSIX_ONLY = "the owner check needs a uid"
UTC = dt.timezone.utc
T0 = dt.datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
COMMAND = "python -m recursion_core.settings"
ROUNDS = 50   # racing rounds of each race test

FLAG = settings.Setting(
    "accept_risk.stand_in_flag", bool, False, "Whether the stand-in risk is accepted; a row of this test only.",
    risk="This lets the stand-in do a thing for you without asking you first; a row of this test only.",
    policy_key="accept_risk.stand_in_flag")
PLUGINS = settings.Setting(
    "accept_risk.stand_in_plugins", tuple, (), "Which plugins the stand-in risk names; a row of this test only.",
    risk="This lets the named plugins do a thing for you without asking you first; a row of this test only.",
    policy_key="accept_risk.stand_in_plugins")
STAND_INS = (FLAG, PLUGINS)


def refused_words(row: str) -> str:
    return (f"Not turned on: {row} stays off. Accepting a risk is not available in this build: every row of "
            "[accept_risk] stays off, whatever your settings file or any other file says.\n"
            f"What you can do today: see each row and what it would allow with {COMMAND} --risks, and set nothing.\n"
            "Accepting becomes available with a confirming step that proves you are present, which a program "
            "running as you cannot take in your place. Nothing changed.\n")


def set_words(name: str, written: str, default: str) -> str:
    """The one line the settings command's listing and the daemon's start log give a row the file sets."""
    return (f"{name} is set in your settings file to {written} and is NOT in force: accepting a risk is not "
            f"available in this build, so a daemon takes its default {default}; there is nothing to do today, and "
            f"{COMMAND} --risks shows what it would allow")


def forged_digest(name: str, value, until=None) -> str:
    """What a forger computes from public data alone: the digest an earlier frame kept a confirmation under."""
    shown = until.astimezone(UTC).isoformat() if until is not None else None
    plain = list(value) if isinstance(value, tuple) else value
    text = json.dumps({"row": name, "value": plain, "until": shown}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def registry(case: unittest.TestCase, rows) -> None:
    rows = tuple(rows)
    for name, value in (("SETTINGS", rows), ("DECLARED", MappingProxyType({row.name: row for row in rows}))):
        patcher = mock.patch.object(settings, name, value)
        patcher.start()
        case.addCleanup(patcher.stop)


class _Folder(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        (self.tmp / "config" / "recursion").mkdir(parents=True, mode=0o700)
        (self.tmp / "home").mkdir(mode=0o700)
        self.environ = {"XDG_CONFIG_HOME": str(self.tmp / "config"), "HOME": str(self.tmp / "home"),
                        "XDG_STATE_HOME": str(self.tmp / "state")}
        self.file = self.tmp / "config" / "recursion" / "settings.toml"
        self.none = accept_risk.Policy(str(self.tmp / "no-policy.toml"), False, frozenset(), None)
        registry(self, settings.SETTINGS + STAND_INS)

    def put(self, text: str, path: Path | None = None, mode: int = 0o600) -> Path:
        path = path or self.file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        os.chmod(path, mode)
        return path

    def policy_file(self, text: str, mode: int = 0o644, folder_mode: int = 0o755) -> str:
        folder = self.tmp / "etc-recursion"
        folder.mkdir(exist_ok=True)
        path = self.put(text, folder / "policy.toml", mode)
        os.chmod(folder, folder_mode)
        return str(path)

    def honoured(self, text: str) -> accept_risk.Policy:
        """A policy file the test makes, read as the system account's (the test's own uid stands in for it)."""
        return accept_risk.read_policy(self.policy_file(text), system_uid=os.geteuid())

    def in_force(self, name: str, policy=None, now=T0) -> bool:
        return accept_risk.in_force(settings.load(self.environ), name, self.environ,
                                    policy=self.none if policy is None else policy, now=now)

    def words(self, name: str, policy=None, now=T0) -> str:
        found = accept_risk.states(settings.load(self.environ), self.environ,
                                   policy=self.none if policy is None else policy, now=now)
        return {s.name: s.words for s in found}[name]

    def store(self) -> Path:
        return self.tmp / "state" / "recursion" / "accept_risk" / "confirmations.json"

    def refusals_file(self) -> Path:
        return self.tmp / "state" / "recursion" / "accept_risk" / "refusals.json"

    def forge(self, records: dict, mode: int = 0o600) -> Path:
        """A confirmations file written straight into the state folder, as any program of the person could."""
        self.store().parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.store().parent, 0o700)
        return self.put(json.dumps({"version": 1, "rows": records}), self.store(), mode)

    def matching(self, row, value, until=None, at=T0 - dt.timedelta(hours=2)) -> dict:
        return {"sha256": forged_digest(row.name, value, until), "confirmed_at": at.isoformat()}

    def start_lines(self, policy=None, now=T0) -> list[str]:
        return accept_risk.start_lines(settings.load(self.environ), self.environ,
                                       policy=self.none if policy is None else policy, now=now)

    def command(self, *argv) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(accept_risk, "read_policy", return_value=self.none):
            code = settings.main(list(argv), self.environ, out, err)
        return code, out.getvalue(), err.getvalue()


class TheFamilyIsOneTable(unittest.TestCase):
    def test_every_row_of_the_registry_keeps_the_familys_rule(self) -> None:
        self.assertEqual([], accept_risk.family_faults(settings.SETTINGS))
        self.assertEqual([], accept_risk.family_faults(settings.SETTINGS + STAND_INS))

    def test_a_row_that_breaks_the_rule_is_named_with_what_to_do(self) -> None:
        risk = "This lets a thing happen; a row of this test only."
        says = "A row of this test only."
        cases = (
            (settings.Setting("elsewhere.flag", bool, False, says, risk=risk, policy_key="elsewhere.flag"),
             "is not named accept_risk.<words>"),
            (settings.Setting("accept_risk.on_flag", bool, True, says, risk=risk, policy_key="accept_risk.on_flag"),
             "does not ship off"),
            (settings.Setting("accept_risk.some", tuple, ("a.b",), says, risk=risk, policy_key="accept_risk.some"),
             "does not ship off"),
            (settings.Setting("accept_risk.mode", str, "on", says, choices=("on", "off"), risk=risk,
                              policy_key="accept_risk.mode"), "does not ship off"),
            (settings.Setting("accept_risk.count", int, 0, says, risk=risk, policy_key="accept_risk.count"),
             "does not ship off"),
            (settings.Setting("accept_risk.no_key", bool, False, says, risk=risk), "has no policy key"),
            (settings.Setting("accept_risk.plain", bool, False, says), "says no risk"),
            (settings.Setting("accept_risk.words", bool, False, says, risk="It does a thing.",
                              policy_key="accept_risk.words"), "not one sentence beginning"),
        )
        for row, words in cases:
            with self.subTest(row=row.name):
                faults = accept_risk.family_faults(settings.SETTINGS + (row,))
                self.assertEqual(1, len(faults), faults)
                self.assertIn(repr(row.name), faults[0])
                self.assertIn(words, faults[0])

    def test_the_familys_own_row_is_the_bound_and_ships_with_no_limit(self) -> None:
        row = settings.DECLARED["accept_risk.longest_hours"]
        self.assertEqual((int, 0, 0, None, None), (row.type, row.default, row.floor, row.ceiling, row.risk))
        self.assertEqual(("accept_risk.longest_hours",), settings.FAMILY_ROWS)
        self.assertEqual((), accept_risk.rows())  # the product declares no row that lets a risk happen yet

    def test_an_ordinary_row_carries_no_risk(self) -> None:
        self.assertIsNone(settings.DECLARED["plugin_host.gil_check"].risk)
        self.assertIsNone(settings.DECLARED["plugin_host.gil_check"].policy_key)


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class TheListType(_Folder):
    def test_a_list_of_ids_is_read_as_a_tuple_and_shown(self) -> None:
        self.put('version = 1\n[accept_risk]\nstand_in_plugins = ["demo.plugin", "other-one"]\n')
        loaded = settings.load(self.environ)
        self.assertEqual([], [n.code for n in loaded.notes])
        self.assertEqual(("demo.plugin", "other-one"), loaded.set_in_file("accept_risk.stand_in_plugins").value)
        self.assertEqual((), loaded["accept_risk.stand_in_plugins"])
        self.assertIn("accept_risk.stand_in_plugins = [] (default []; source: default)", settings.lines(loaded))
        self.assertIn(set_words("accept_risk.stand_in_plugins", "['demo.plugin', 'other-one']", "[]"),
                      self.start_lines())

    def test_the_empty_list_is_the_default(self) -> None:
        loaded = settings.load(self.environ)
        self.assertEqual((), loaded["accept_risk.stand_in_plugins"])
        self.assertIn("accept_risk.stand_in_plugins = [] (default []; source: default)", settings.lines(loaded))

    def test_a_list_that_is_not_ids_each_once_keeps_the_default_and_says_what_to_write(self) -> None:
        for written in ('"demo.plugin"', '["Demo"]', '["a"]', '["demo.plugin", "demo.plugin"]', "[1]", "true",
                        '["x" ]'.replace("x", "a" * 70)):
            with self.subTest(found=written):
                self.put(f"version = 1\n[accept_risk]\nstand_in_plugins = {written}\n")
                loaded = settings.load(self.environ)
                self.assertEqual((), loaded["accept_risk.stand_in_plugins"])
                self.assertEqual([settings.OUT_OF_RANGE], [n.code for n in loaded.notes])
                self.assertIn("allowed: a list of ids, each once, each a lower-case letter and then 1 to 63 "
                              "lower-case letters, digits, '.', '_' or '-'; the default [] stays in force",
                              loaded.notes[0].detail)

    def test_the_id_form_is_the_plugin_loaders(self) -> None:
        from recursion_core.plugin_security import manifest
        self.assertEqual(manifest._ID.pattern, settings.LIST_ID.pattern)


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class NothingCanBeAcceptedYet(_Folder):
    """--accept is a refusal for every caller; no file puts a row in force."""

    def test_accept_is_a_refusal_whose_words_say_what_is_true_and_what_comes(self) -> None:
        self.put('version = 1\n[accept_risk]\nstand_in_flag = true\nstand_in_plugins = ["demo.plugin"]\n')
        for asked, row in (("stand_in_flag", "stand_in_flag"), ("accept_risk.stand_in_plugins", "stand_in_plugins")):
            with self.subTest(row=asked):
                code, out, err = self.command("--accept", asked)
                self.assertEqual((1, "", refused_words(row)), (code, out, err))
        self.assertFalse((self.tmp / "state").exists())  # nothing written, not even a folder
        for row in STAND_INS:
            self.assertFalse(self.in_force(row.name))

    def test_accept_of_a_name_that_is_no_row_says_so_and_the_same(self) -> None:
        code, out, err = self.command("--accept", "no_such_row")
        self.assertEqual(2, code)
        self.assertEqual(f"no_such_row is not a row that lets a risk happen; {COMMAND} --risks lists them\n"
                         + refused_words("no_such_row"), err)

    def test_at_a_terminal_of_its_own_outside_any_run_unit_it_is_still_refused(self) -> None:
        """What a run that left its unit does: a pseudo-terminal of its own, the id typed back. Still refused."""
        import pty
        self.put('version = 1\n[accept_risk]\nstand_in_plugins = ["demo.plugin"]\n')
        wrapper = self.put(
            "import sys\nfrom types import MappingProxyType\nfrom recursion_core import settings\n"
            "row = settings.Setting('accept_risk.stand_in_plugins', tuple, (), 'a stand-in of this test only',\n"
            f"    risk={PLUGINS.risk!r}, policy_key='accept_risk.stand_in_plugins')\n"
            "settings.SETTINGS = settings.SETTINGS + (row,)\n"
            "settings.DECLARED = MappingProxyType({r.name: r for r in settings.SETTINGS})\n"
            "sys.exit(settings.main(sys.argv[1:]))\n", self.tmp / "wrapper.py")
        core = str(Path(settings.__file__).resolve().parents[1])
        environ = {**self.environ, "PYTHONPATH": core, "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        flags = ["-X", "gil=0"] if sysconfig.get_config_var("Py_GIL_DISABLED") else []
        master, slave = pty.openpty()
        try:
            child = subprocess.Popen([sys.executable, "-X", "utf8", "-B", *flags, str(wrapper), "--accept",
                                      "stand_in_plugins"], stdin=slave, stdout=slave, stderr=slave, env=environ,
                                     close_fds=True, cwd=self.tmp)
        finally:
            os.close(slave)
        said, typed, deadline = b"", False, time.monotonic() + 30
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.2)
                if ready:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    said += chunk
                    if not typed and b"to turn it on:" in said:
                        os.write(master, b"demo.plugin\n")
                        typed = True
                elif child.poll() is not None:
                    break
        finally:
            os.close(master)
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=10)
        text = said.decode("utf-8", "replace").replace("\r", "")
        self.assertEqual(1, child.returncode, text)
        self.assertEqual(refused_words("stand_in_plugins"), text)
        self.assertFalse(typed)  # it never asked for anything to be typed
        self.assertFalse(self.in_force(PLUGINS.name))
        self.assertFalse(self.store().exists())

    def test_a_forged_confirmations_file_is_ignored_with_one_line_never_trusted_never_deleted(self) -> None:
        self.put('version = 1\n[accept_risk]\nstand_in_flag = true\nstand_in_plugins = ["demo.plugin"]\n')
        self.forge({FLAG.name: self.matching(FLAG, True), PLUGINS.name: self.matching(PLUGINS, ("demo.plugin",))})
        before = self.store().read_bytes()
        for row in STAND_INS:
            self.assertFalse(self.in_force(row.name))
            self.assertEqual("set in your settings file, not in force: accepting a risk is not available in this "
                             "build", self.words(row.name))
        self.assertEqual([f"warning: {self.store()} is ignored: accepting a risk is not available in this build, and "
                          "no file can confirm one; the record of stand_in_flag would match your settings file, but "
                          "no record is trusted; the record of stand_in_plugins would match your settings file, but "
                          "no record is trusted. Every row of [accept_risk] stays off; the file is not used and not "
                          "deleted.", set_words(FLAG.name, "true", "false"),
                          set_words(PLUGINS.name, "['demo.plugin']", "[]")], self.start_lines())
        code, out, _ = self.command()
        self.assertNotIn("Risks you accepted", out)
        self.assertIn(f"warning: {self.store()} is ignored", out.splitlines()[-3])
        code, out, _ = self.command("--risks")
        self.assertIn("accept_risk.stand_in_flag: set in your settings file, not in force", out)
        self.assertNotIn(": on", out)
        self.command("--accept", "stand_in_flag")
        self.command("--refuse", "stand_in_flag")
        self.assertEqual(before, self.store().read_bytes())  # never written, never deleted

    def test_no_source_but_the_person_and_no_file_puts_a_row_in_force(self) -> None:
        """Every leftover record form at once, beside every value form of the file: no row in force."""
        for written in ("true", "{ value = true }", "{ value = true, until = 2027-01-01T00:00:00Z }"):
            with self.subTest(written=written):
                self.put(f"version = 1\n[accept_risk]\nstand_in_flag = {written}\nlongest_hours = 0\n")
                found = settings.load(self.environ).set_in_file(FLAG.name)
                self.forge({FLAG.name: self.matching(FLAG, True, found.until)})
                self.assertFalse(self.in_force(FLAG.name))
                self.assertFalse(self.in_force(FLAG.name, now=T0 + dt.timedelta(days=3650)))


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class TheReadingThatStaysFailsClosed(_Folder):
    """Each leftover record or file that could look like a confirmation is NO confirmation, with its own words."""

    def setUp(self) -> None:
        super().setUp()
        self.put("version = 1\n[accept_risk]\nstand_in_flag = true\n")

    def line(self, reasons: str) -> str:
        return (f"warning: {self.store()} is ignored: accepting a risk is not available in this build, and no file "
                f"can confirm one; {reasons}. Every row of [accept_risk] stays off; the file is not used and not "
                "deleted.")

    def assert_ignored(self, reasons: str) -> None:
        self.assertEqual([self.line(reasons), set_words(FLAG.name, "true", "false")], self.start_lines())
        self.assertFalse(self.in_force(FLAG.name))
        self.assertNotIn("Risks you accepted", self.command()[1])

    def test_a_record_with_no_readable_time(self) -> None:
        for at in (None, "yesterday", "2026-11-28T10:00:00"):
            with self.subTest(confirmed_at=at):
                record = {"sha256": forged_digest(FLAG.name, True)}
                if at is not None:
                    record["confirmed_at"] = at
                self.forge({FLAG.name: record})
                self.assert_ignored("the record of stand_in_flag has no readable time")

    def test_a_record_dated_later_than_now(self) -> None:
        self.forge({FLAG.name: self.matching(FLAG, True, at=T0 + dt.timedelta(hours=1))})
        self.assert_ignored("the record of stand_in_flag is dated later than now")

    def test_a_record_that_does_not_match_the_value(self) -> None:
        self.forge({FLAG.name: self.matching(FLAG, True, until=T0 + dt.timedelta(days=1))})
        self.assert_ignored("the record of stand_in_flag does not match the value in your settings file")

    def test_a_file_another_account_can_write(self) -> None:
        for mode, folder_mode in ((0o620, 0o700), (0o602, 0o700), (0o600, 0o770)):
            with self.subTest(mode=oct(mode), folder=oct(folder_mode)):
                self.forge({FLAG.name: self.matching(FLAG, True)}, mode)
                os.chmod(self.store().parent, folder_mode)
                self.assert_ignored("another account owns it or its folder, or can write either")

    def test_a_link(self) -> None:
        real = self.put(json.dumps({"version": 1, "rows": {FLAG.name: self.matching(FLAG, True)}}),
                        self.tmp / "elsewhere.json")
        self.store().parent.mkdir(parents=True, mode=0o700)
        os.symlink(real, self.store())
        self.assert_ignored("it is a link")

    def test_a_file_that_cannot_be_read_and_a_record_of_no_row(self) -> None:
        self.forge({})
        self.put("{not json", self.store())
        self.assert_ignored("it cannot be read (JSONDecodeError)")
        self.forge({"accept_risk.gone": self.matching(FLAG, True)})
        self.assert_ignored("accept_risk.gone names no row that lets a risk happen")

    def test_a_policy_file_that_is_a_link_is_ignored_with_its_own_words(self) -> None:
        real = self.policy_file('[accept_risk]\nstand_in_flag = "locked_off"\n')
        link = self.tmp / "etc-recursion" / "linked.toml"
        os.symlink(real, link)
        policy = accept_risk.read_policy(str(link), system_uid=os.geteuid())
        self.assertEqual((False, frozenset()), (policy.honoured, policy.locked))
        self.assertEqual((f"the policy file {link} is ignored: it is a link; no lock or limit of it is in force",),
                         policy.notes)


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class SevenSourcesThatAreNotThePerson(_Folder):
    """A plugin's message, a manifest, a project file, a run's environment, a routine record, a remote message and
    a command-line value of a run each try to set each row: none is in force."""

    def plant(self, source: str) -> dict:
        environ = dict(self.environ)
        values = {"accept_risk.stand_in_flag": True, "accept_risk.stand_in_plugins": ["demo.plugin"]}
        toml = 'version = 1\n[accept_risk]\nstand_in_flag = true\nstand_in_plugins = ["demo.plugin"]\n'
        if source == "a plugin's message":
            from recursion_core.plugin_security import host_channel
            self.assertNotIn("accept_risk", Path(host_channel.__file__).read_text(encoding="utf-8"))
        elif source == "a manifest":
            self.put(json.dumps({"name": "p", "settings": values, "accept_risk": values}),
                     self.tmp / "config" / "recursion" / "plugins" / "p" / "manifest.json")
        elif source == "a project file":
            for rel in ("recursion.toml", ".recursion/settings.toml", "settings.toml"):
                self.put(toml, self.tmp / "project" / rel)
            environ.update(PWD=str(self.tmp / "project"), RECURSION_PROJECT=str(self.tmp / "project"))
        elif source == "a run's environment":
            environ.update(RECURSION_ACCEPT_RISK="stand_in_flag", ACCEPT_RISK_STAND_IN_FLAG="true",
                           RECURSION_SETTINGS=str(self.put(toml, self.tmp / "run" / "settings.toml")))
        elif source == "a routine record":
            self.put(json.dumps({"record_kind": "routine", "settings": values, "elevated": list(values)}),
                     self.tmp / "state" / "recursion" / "routines" / "r1.json")
        elif source == "a remote message":
            table = json.loads((Path(settings.__file__).resolve().parents[2] / "schemas" / "control" / "v1"
                                / "methods.table.v1.json").read_text(encoding="utf-8"))
            names = json.dumps(table["methods"]).lower()
            self.assertNotIn("accept_risk", names)
            self.assertNotIn("setting", names)
        elif source == "a command-line value of a run":
            for argv in (["--set", "accept_risk.stand_in_flag=true"], ["--accept", "stand_in_flag", "--yes"],
                         ["--accept"], ["--risks", "--accept", "stand_in_flag"]):
                self.assertEqual(2, settings.main(argv, environ, io.StringIO(), io.StringIO()))
        return environ

    def test_no_source_but_the_person_puts_a_row_in_force(self) -> None:
        for source in ("a plugin's message", "a manifest", "a project file", "a run's environment",
                       "a routine record", "a remote message", "a command-line value of a run"):
            for row in STAND_INS:
                with self.subTest(source=source, row=row.name):
                    environ = self.plant(source)
                    loaded = settings.load(environ)
                    self.assertFalse(accept_risk.in_force(loaded, row.name, environ, policy=self.none, now=T0))
                    self.assertEqual(settings.SOURCE_DEFAULT, loaded.values[row.name].source)
                    self.assertFalse(self.store().exists())

    def test_no_method_of_a_plugins_connection_or_a_paired_device_confirms(self) -> None:
        repo = Path(settings.__file__).resolve().parents[2]
        ops = json.loads((repo / "core" / "recursion_core" / "plugin_security" / "protocol.json")
                         .read_text(encoding="utf-8"))["ops"]
        methods = json.loads((repo / "schemas" / "control" / "v1" / "methods.table.v1.json")
                             .read_text(encoding="utf-8"))["methods"]
        for names in (json.dumps(ops).lower(), json.dumps(methods).lower()):
            for word in ("accept_risk", "setting"):
                self.assertNotIn(word, names)


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class ARefusalAlwaysHolds(_Folder):
    def kept(self) -> dict:
        return accept_risk.refusals(self.environ)[0]

    def test_refuse_holds_at_once_and_prints_the_line_to_remove(self) -> None:
        self.put('version = 1\n[accept_risk]\nstand_in_plugins = ["demo.plugin"]\n')
        out = io.StringIO()
        self.assertEqual(0, accept_risk.refuse("stand_in_plugins", self.environ, out=out, err=io.StringIO(), now=T0))
        self.assertEqual([
            "Off now: stand_in_plugins is not in force, and your refusal is kept.",
            f"To keep it off, remove this line from {self.file} (under [accept_risk]): stand_in_plugins = "
            '["demo.plugin"]',
        ], out.getvalue().splitlines())
        self.assertEqual({PLUGINS.name: {"refused_at": T0.isoformat()}}, self.kept())
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.refusals_file()).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.refusals_file().parent).st_mode))
        self.assertFalse(self.store().exists())
        self.assertIn("confirmation: none, accepting a risk is not available in this build; refused "
                      "2026-11-28T12:00:00+00:00;", self.command("--risks")[1])

    def test_refuse_of_a_bounded_value_prints_the_table_as_written(self) -> None:
        self.put("version = 1\n[accept_risk]\nstand_in_flag = { value = true, until = 2026-12-01T09:00:00Z }\n")
        out = io.StringIO()
        self.assertEqual(0, accept_risk.refuse("stand_in_flag", self.environ, out=out, err=io.StringIO()))
        self.assertIn("stand_in_flag = { value = true, until = 2026-12-01T09:00:00Z }", out.getvalue())

    def race(self, first, second) -> None:
        """Both callables at once, each write slowed between its read and its replace, so that without one lock
        the later replace would drop the earlier one's change."""
        real = os.replace

        def slow(*args, **kwargs):
            time.sleep(0.01)
            return real(*args, **kwargs)

        gate = threading.Barrier(2)
        errors = []

        def run(call):
            try:
                gate.wait(timeout=10)
                call()
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        with mock.patch.object(accept_risk.os, "replace", slow):
            threads = [threading.Thread(target=run, args=(call,)) for call in (first, second)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
        self.assertEqual([], errors)
        self.assertFalse(any(t.is_alive() for t in threads))

    def test_two_racing_refusals_both_hold(self) -> None:
        quiet = dict(out=io.StringIO(), err=io.StringIO())
        for round_ in range(ROUNDS):
            with self.subTest(round=round_):
                if self.refusals_file().exists():
                    self.refusals_file().unlink()
                self.race(lambda: accept_risk.refuse("stand_in_flag", self.environ, **quiet),
                          lambda: accept_risk.refuse("stand_in_plugins", self.environ, **quiet))
                self.assertEqual({FLAG.name, PLUGINS.name}, set(self.kept()))

    def test_a_refusal_wins_any_tie_with_another_write_of_the_familys_state(self) -> None:
        quiet = dict(out=io.StringIO(), err=io.StringIO())
        writers = (lambda kept: {}, lambda kept: {**kept, FLAG.name: {"confirmed": "yes"}},
                   lambda kept: {FLAG.name: "on"}, lambda kept: None)
        for round_ in range(ROUNDS):
            writer = writers[round_ % len(writers)]
            with self.subTest(round=round_):
                if self.refusals_file().exists():
                    self.refusals_file().unlink()
                self.race(lambda: accept_risk.refuse("stand_in_flag", self.environ, **quiet),
                          lambda: accept_risk.change_state(self.environ, writer))
                self.assertIn("refused_at", self.kept().get(FLAG.name, {}))
                accept_risk.change_state(self.environ, writer)  # and after it, in order
                self.assertIn("refused_at", self.kept().get(FLAG.name, {}))

    def test_a_refusals_file_that_is_not_the_persons_is_not_used(self) -> None:
        accept_risk.refuse("stand_in_flag", self.environ, out=io.StringIO(), err=io.StringIO())
        os.chmod(self.refusals_file(), 0o622)
        self.assertEqual({}, self.kept())
        self.assertEqual([f"warning: {self.refusals_file()} is not used: another account owns it or its folder, or "
                          "can write either; every row stays off"], self.start_lines())


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class TheStateOfARow(_Folder):
    def test_a_value_in_the_file_is_set_and_not_in_force_and_shown_so(self) -> None:
        self.put("version = 1\n[accept_risk]\nstand_in_flag = true\n")
        self.assertEqual("set in your settings file, not in force: accepting a risk is not available in this build",
                         self.words(FLAG.name))
        self.assertFalse(self.in_force(FLAG.name))

    def test_a_bound_is_shown_as_written_and_a_passed_one_said_so(self) -> None:
        self.put("version = 1\n[accept_risk]\nstand_in_flag = { value = true, until = 2026-11-28T13:00:00Z }\n")
        self.assertEqual("set in your settings file, not in force: accepting a risk is not available in this build",
                         self.words(FLAG.name, now=T0))
        self.assertEqual("set in your settings file, its bound passed at 2026-11-28 13:00 UTC; not in force",
                         self.words(FLAG.name, now=T0 + dt.timedelta(hours=2)))
        self.assertIn("bound: 2026-11-28 13:00 UTC", self.command("--risks")[1])

    def test_a_time_without_its_offset_or_another_key_keeps_the_row_off(self) -> None:
        for table in ("{ value = true, until = 2026-11-28T13:00:00 }", "{ value = true, until = 2026-11-28 }",
                      "{ value = true, why = 1 }", "{ until = 2026-11-28T13:00:00Z }", '{ value = "yes" }'):
            with self.subTest(table=table):
                self.put(f"version = 1\n[accept_risk]\nstand_in_flag = {table}\n")
                loaded = settings.load(self.environ)
                self.assertEqual((False, [settings.OUT_OF_RANGE]), (loaded[FLAG.name], [n.code for n in loaded.notes]))
                self.assertIn("or a table with that value as value and until as a time with its offset",
                              loaded.notes[0].detail)


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class ThePolicyFile(_Folder):
    def test_a_locked_row_is_refused_at_start_with_words_that_name_the_file(self) -> None:
        self.put("version = 1\n[accept_risk]\nstand_in_flag = true\n")
        policy = self.honoured('[accept_risk]\nstand_in_flag = "locked_off"\n')
        self.assertFalse(self.in_force(FLAG.name, policy=policy))
        self.assertEqual([f"warning: accept_risk.stand_in_flag is refused: it is locked off by the policy file "
                          f"{policy.path}, and only its administrator can change that; it stays off"],
                         self.start_lines(policy))

    def test_a_policy_file_another_account_can_write_is_ignored_with_one_status_line(self) -> None:
        for mode, folder_mode in ((0o664, 0o755), (0o644, 0o775), (0o646, 0o755)):
            with self.subTest(mode=oct(mode), folder=oct(folder_mode)):
                path = self.policy_file('[accept_risk]\nstand_in_flag = "locked_off"\n', mode, folder_mode)
                policy = accept_risk.read_policy(path, system_uid=os.geteuid())
                self.assertEqual((False, frozenset()), (policy.honoured, policy.locked))
                self.assertEqual([f"the policy file {path} is ignored: it and its folder must belong to the system "
                                  "account and be writable by no other account; no lock or limit of it is in force"],
                                 list(policy.notes))
                self.assertEqual(["warning: " + policy.notes[0]], self.start_lines(policy))

    def test_a_policy_file_of_the_persons_own_account_is_not_the_system_accounts(self) -> None:
        path = self.policy_file('[accept_risk]\nlongest_hours = 1\n')
        policy = accept_risk.read_policy(path)  # the system account is uid 0, and the test does not run as it
        if os.geteuid() != 0:
            self.assertFalse(policy.honoured)
            self.assertEqual(1, len(policy.notes))

    def test_a_policy_that_cannot_be_read_locks_every_row(self) -> None:
        policy = self.honoured('[accept_risk\n')
        self.assertEqual(frozenset(row.name for row in STAND_INS), policy.locked)
        self.assertIn("cannot be read", policy.notes[0])

    def test_unknown_keys_are_skipped_with_a_note_and_no_file_is_no_policy(self) -> None:
        policy = self.honoured('[accept_risk]\nnot_a_row = "locked_off"\nstand_in_flag = "on"\nlongest_hours = -1\n'
                               '[plugin_host]\nallow_unwalled = false\n')
        self.assertEqual((frozenset(), None, 3), (policy.locked, policy.longest_hours, len(policy.notes)))
        self.assertEqual(accept_risk.Policy(str(self.tmp / "none.toml"), False, frozenset(), None),
                         accept_risk.read_policy(str(self.tmp / "none.toml")))

    def test_the_places_of_the_policy_file(self) -> None:
        self.assertEqual("/etc/recursion/policy.toml", accept_risk.POLICY_PATHS["linux"])
        self.assertEqual("/Library/Application Support/Recursion/policy.toml", accept_risk.POLICY_PATHS["darwin"])
        self.assertEqual("%ProgramData%\\Recursion\\policy.toml", accept_risk.POLICY_PATHS["win32"])


# Every way a reader of the loaded settings can take a row's value. No code of this head hands the settings to a
# child's environment; the last two are the forms one would take, as a launcher writes them.
ACCESSORS = {
    "loaded[name]": lambda loaded, name: loaded[name],
    "values[name]": lambda loaded, name: loaded.values[name].value,
    "values.get(name)": lambda loaded, name: loaded.values.get(name).value,
    "iteration of values()": lambda loaded, name: {v.name: v.value for v in loaded.values.values()}[name],
    "iteration of items()": lambda loaded, name: dict(loaded.values.items())[name].value,
    "iteration of the names": lambda loaded, name: next(loaded.values[k] for k in loaded.values if k == name).value,
    "dict(values)": lambda loaded, name: dict(loaded.values)[name].value,
    "a copy": lambda loaded, name: copy.copy(loaded)[name],
    "dataclasses.replace": lambda loaded, name: dataclasses.replace(loaded)[name],
    "a child's environment as JSON": lambda loaded, name: json.loads(json.dumps(
        {v.name: list(v.value) if isinstance(v.value, tuple) else v.value for v in loaded.values.values()}))[name],
    "a child's environment as text": lambda loaded, name: {
        "RECURSION_" + v.name.upper().replace(".", "_"): str(v.value) for v in loaded.values.values()}[
        "RECURSION_" + name.upper().replace(".", "_")],
}
# A third stand-in, of the choices kind, declared only here: the tests below never name it.
MODE = settings.Setting(
    "accept_risk.stand_in_mode", str, "off", "Which approvals the stand-in skips; a row of this test only.",
    choices=("off", "routines", "launch"),
    risk="This lets the stand-in skip approvals of the named kind; a row of this test only.",
    policy_key="accept_risk.stand_in_mode")
MARK = "only.in.the.file"   # an id only the file holds: it must reach no reader that takes values


def written_on(row) -> str:
    """What a person writes to turn ``row`` on, in TOML; a list names the marked id."""
    if row.type is tuple:
        return f'["{MARK}"]'
    if row.type is str:
        return json.dumps(next(choice for choice in row.choices if choice != row.default))
    return "true"


def plain(value):
    return list(value) if isinstance(value, tuple) else value


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class NoReaderOfTheSettingsIsHandedARiskAsOn(_Folder):
    """For every row that carries ``risk`` (each declared now or later: the loop takes them from the registry), set in
    the file to a value that would turn it on: every accessor of the loaded settings hands out its off default, and
    only ``set_in_file`` shows what the file sets."""

    def setUp(self) -> None:
        super().setUp()
        registry(self, settings.SETTINGS + (MODE,))   # after the stand-ins _Folder declares

    def set_every_row(self, until: str | None = None) -> settings.Loaded:
        lines = ["version = 1", "[accept_risk]"]
        for row in accept_risk.rows():
            on = written_on(row)
            lines.append(f"{accept_risk.short(row.name)} = " + (f"{{ value = {on}, until = {until} }}" if until else on))
        self.put("\n".join(lines) + "\n")
        loaded = settings.load(self.environ)
        self.assertEqual([], [n.code for n in loaded.notes])
        return loaded

    def test_every_accessor_hands_out_off_for_every_risk_row_set_in_the_file(self) -> None:
        for until in (None, "2099-01-01T00:00:00Z"):
            loaded = self.set_every_row(until)
            self.assertLessEqual({FLAG, PLUGINS, MODE}, set(accept_risk.rows()))
            for row in accept_risk.rows():
                self.assertFalse(accept_risk.in_force(loaded, row.name, self.environ, policy=self.none, now=T0))
                for accessor, read in ACCESSORS.items():
                    with self.subTest(row=row.name, accessor=accessor, until=until):
                        taken = read(loaded, row.name)
                        if accessor.endswith("as text"):
                            self.assertEqual(str(row.default), taken)
                        else:
                            self.assertEqual(plain(row.default), plain(taken))
                with self.subTest(row=row.name, accessor="source and bound"):
                    self.assertEqual((settings.SOURCE_DEFAULT, None),
                                     (loaded.values[row.name].source, loaded.values[row.name].until))
                with self.subTest(row=row.name, accessor="settings.lines"):
                    shown = settings._shown(row.default)
                    self.assertIn(f"{row.name} = {shown} (default {shown}; source: default)", settings.lines(loaded))
            for dump in (repr(loaded), str(vars(loaded)), "\n".join(settings.lines(loaded)), str(loaded.values)):
                self.assertNotIn(MARK, dump)
                self.assertNotIn("launch", dump)
            self.assertIsNone(accept_risk.risk_line(accept_risk.states(loaded, self.environ, policy=self.none,
                                                                        now=T0)))

    def test_only_set_in_file_shows_what_the_file_sets_and_says_it_is_not_in_force(self) -> None:
        loaded = self.set_every_row("2099-01-01T00:00:00Z")
        for row in accept_risk.rows():
            with self.subTest(row=row.name):
                found = loaded.set_in_file(row.name)
                self.assertEqual((settings.SOURCE_FILE, dt.datetime(2099, 1, 1, tzinfo=UTC)), (found.source, found.until))
                self.assertNotEqual(plain(row.default), plain(found.value))
                self.assertEqual(found.value, accept_risk.as_written(loaded, row.name).value)
        self.assertIsNone(loaded.set_in_file("plugin_host.gil_check"))   # an ordinary row: what is in force
        self.assertIsNone(loaded.set_in_file("accept_risk.longest_hours"))
        self.assertIsNone(settings.load({**self.environ, "XDG_CONFIG_HOME": str(self.tmp / "none")})
                          .set_in_file(MODE.name))

    def test_a_loaded_made_by_hand_is_held_the_same(self) -> None:
        """Not only what load returns: any Loaded built from values hands out a risk row's off default."""
        values = {row.name: settings.Value(row.name, row.default, row.default, settings.SOURCE_DEFAULT)
                  for row in settings.SETTINGS}
        values[MODE.name] = settings.Value(MODE.name, "launch", "off", settings.SOURCE_FILE)
        loaded = settings.Loaded("/nowhere", MappingProxyType(values), ())
        self.assertEqual("off", loaded[MODE.name])
        self.assertEqual("launch", loaded.set_in_file(MODE.name).value)


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class WhereASetRiskRowIsListedItIsSaidNotInForce(_Folder):
    """The settings command's listing of the values a daemon would take, and the daemon's start log: for every row
    the file sets, one line that says it is set and not in force, and why."""

    FILE = ('version = 1\n[accept_risk]\nstand_in_flag = true\nstand_in_plugins = ["demo.plugin"]\n'
            'stand_in_mode = "routines"\n')

    def setUp(self) -> None:
        super().setUp()
        registry(self, settings.SETTINGS + (MODE,))   # after the stand-ins _Folder declares

    def expected(self) -> list[str]:
        return [set_words(FLAG.name, "true", "false"), set_words(PLUGINS.name, "['demo.plugin']", "[]"),
                set_words(MODE.name, "'routines'", "'off'")]

    def test_the_settings_commands_listing(self) -> None:
        self.put(self.FILE)
        code, out, err = self.command()
        shown = out.splitlines()
        self.assertEqual((0, ""), (code, err))
        self.assertTrue(shown[1].startswith("These are the values a daemon started from this environment would take"))
        for row, line in zip((FLAG, PLUGINS, MODE), self.expected()):
            off = settings._shown(row.default)
            self.assertIn(f"{row.name} = {off} (default {off}; source: default)", shown)
            self.assertEqual(1, shown.count(line))
        self.assertEqual(self.expected(), shown[-3:])
        self.assertNotIn("source: settings file", out)

    def test_the_daemons_start_log(self) -> None:
        from recursion_core.daemon import __main__ as daemon_main
        self.put(self.FILE)

        class Reached(Exception):
            pass
        with mock.patch.dict(os.environ, self.environ), \
                mock.patch.object(accept_risk, "read_policy", return_value=self.none), \
                mock.patch.object(daemon_main, "require_posix"), \
                mock.patch.object(daemon_main, "require_free_threaded"), \
                mock.patch.object(daemon_main, "refuse_engine_user"), \
                mock.patch.object(daemon_main, "check_operator_linger"), \
                mock.patch.object(daemon_main.logging, "basicConfig"), \
                mock.patch.object(daemon_main.signal, "signal"), \
                mock.patch.object(daemon_main, "UserLock"), \
                mock.patch.object(daemon_main, "Registry", side_effect=Reached), \
                self.assertLogs("recursion_core.daemon", "INFO") as logs, \
                self.assertRaises(Reached):
            daemon_main.main()
        logged = [record.getMessage() for record in logs.records]
        for row, line in zip((FLAG, PLUGINS, MODE), self.expected()):
            off = settings._shown(row.default)
            self.assertIn(f"settings: {row.name} = {off} (default {off}; source: default)", logged)
            self.assertEqual(1, logged.count("settings: " + line))
        self.assertFalse(any("source: settings file" in message for message in logged))

    def test_a_locked_row_has_its_one_line_and_a_row_set_off_none(self) -> None:
        self.put('version = 1\n[accept_risk]\nstand_in_flag = true\nstand_in_plugins = []\n')
        policy = self.honoured('[accept_risk]\nstand_in_flag = "locked_off"\n')
        self.assertEqual([f"warning: accept_risk.stand_in_flag is refused: it is locked off by the policy file "
                          f"{policy.path}, and only its administrator can change that; it stays off"],
                         self.start_lines(policy))
        self.assertEqual([set_words(FLAG.name, "true", "false")], self.start_lines())


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class TheWords(_Folder):
    def on_states(self):
        """States as a later confirming step would give them; no road of this build makes one."""
        make = accept_risk.RowState
        return (make(FLAG.name, True, settings.SOURCE_FILE, None, False, False, False, True, "on"),
                make(PLUGINS.name, ("demo.plugin", "b.c"), settings.SOURCE_FILE, None, False, False, False, True,
                     "on"))

    def test_the_status_line_word_for_word(self) -> None:
        self.assertEqual(f"Risks you accepted: 2 on (stand_in_flag; stand_in_plugins for demo.plugin, b.c). See: "
                         f"{COMMAND} --risks", accept_risk.risk_line(self.on_states()))

    def test_the_start_line_of_a_run_names_the_runs_own_rows_only(self) -> None:
        found = self.on_states()
        self.assertEqual(f"Risks you accepted: 1 on (stand_in_plugins for demo.plugin, b.c). See: {COMMAND} --risks",
                         accept_risk.risk_line(found, names={PLUGINS.name}))
        self.assertIsNone(accept_risk.risk_line(found, names=set()))

    def test_risks_lists_every_row_off_with_its_four_lines(self) -> None:
        self.put('version = 1\n[accept_risk]\nstand_in_flag = true\nstand_in_plugins = ["demo.plugin", "b.c"]\n')
        code, out, _ = self.command("--risks")
        shown = out.splitlines()
        self.assertEqual(0, code)
        self.assertEqual([
            "accept_risk.stand_in_flag: set in your settings file, not in force: accepting a risk is not available "
            "in this build",
            "  " + FLAG.risk,
            "  " + accept_risk.NEVER,
            f"  This list shows it at any time, on or off: {COMMAND} --risks",
            f"  To turn this off in one step: {COMMAND} --refuse stand_in_flag",
            "  source: settings file; scope: this daemon; confirmation: none, accepting a risk is not available in "
            "this build; bound: none; lock: none",
        ], shown[:6])
        self.assertIn("scope: for demo.plugin, b.c", shown[11])
        self.assertEqual("accept_risk.longest_hours = 0 (no limit of ours)", shown[12])
        self.assertEqual("Accepting a risk is not available in this build: every row above is off, whatever any "
                         "file says.", shown[13])
        self.assertEqual(14, len(shown))

    def test_the_settings_command_never_shows_the_line_while_nothing_is_in_force(self) -> None:
        for text in ("version = 1\n", 'version = 1\n[accept_risk]\nstand_in_flag = true\n'):
            with self.subTest(file=text):
                self.put(text)
                code, out, _ = self.command()
                self.assertEqual(0, code)
                self.assertNotIn("Risks", out)


if __name__ == "__main__":
    unittest.main()
