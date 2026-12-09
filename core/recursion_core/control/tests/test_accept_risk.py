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
        # the product declares no row that lets a risk happen yet, except a row --accept may confirm
        self.assertEqual((), tuple(r for r in accept_risk.rows() if r.name not in accept_risk.LIVE_ROWS))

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


class TheNoteWhenTheFileGoesAway(_Folder):
    """A confirmations file that is gone by the time it is read is no file: no line, and no TypeError."""

    def test_confirmations_note_returns_none_when_file_vanishes_during_read(self) -> None:
        loaded = settings.load(self.environ)
        self.assertIsNone(accept_risk.confirmations_note(loaded, self.environ, now=T0))   # no file at all
        self.forge({})
        self.assertTrue(self.store().exists())
        with mock.patch.object(accept_risk, "_json_rows", return_value=(None, None)):
            self.assertIsNone(accept_risk.confirmations_note(loaded, self.environ, now=T0))
            lines = accept_risk.start_lines(loaded, self.environ, policy=self.none, now=T0)
        self.assertFalse([line for line in lines if "confirmations.json" in line], lines)
        if hasattr(os, "geteuid"):
            # The real road: the folder opens, and the file is gone when it is opened inside it.
            real_open = os.open

            def gone(path, flags, *args, **kwargs):
                if os.fspath(path) == "confirmations.json" and kwargs.get("dir_fd") is not None:
                    raise FileNotFoundError(2, "No such file or directory", "confirmations.json")
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(accept_risk.os, "open", gone):
                self.assertIsNone(accept_risk.confirmations_note(loaded, self.environ, now=T0))
                self.assertEqual([], accept_risk.start_lines(loaded, self.environ, policy=self.none, now=T0))


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class DeepJsonFailsClosed(_Folder):
    """A file nested as deep as the size bound allows is refused with a line, never raised out of the reading."""

    DEPTH = settings.MAX_BYTES // 2 - 16   # the deepest list nesting that fits under MAX_BYTES

    def test_deeply_nested_json_confirmations_and_refusals_fail_closed_without_recursion_error(self) -> None:
        text = "[" * self.DEPTH + "]" * self.DEPTH
        self.assertLessEqual(len(text), settings.MAX_BYTES)
        try:
            json.loads(text)
            raises = False
        except RecursionError:
            raises = True   # this interpreter's own limit is reached (3.12); a stack-checked one parses it
        self.forge({})
        self.put(text, self.store())
        self.put(text, self.refusals_file())
        self.put('version = 1\n[accept_risk]\nstand_in_flag = true\n')

        def read_all():
            loaded = settings.load(self.environ)
            return (accept_risk.confirmations_note(loaded, self.environ, now=T0), accept_risk.refusals(self.environ),
                    self.start_lines())

        note, (kept, why), lines = read_all()
        self.assertIn("is ignored", note)
        self.assertEqual({}, kept)
        self.assertIn("is not used", why)
        self.assertIn(note, lines)
        self.assertIn(settings.WARNED + why, lines)
        if raises:
            self.assertIn("RecursionError", note)
            self.assertIn("RecursionError", why)
        for row in STAND_INS:
            self.assertFalse(self.in_force(row.name))
        # The same with the reader's RecursionError forced, so its words are held on every interpreter.
        with mock.patch.object(accept_risk.json, "loads", side_effect=RecursionError("maximum recursion depth")):
            note, (kept, why), lines = read_all()
            in_force = [self.in_force(row.name) for row in STAND_INS]
        self.assertIn("it cannot be read (RecursionError)", note)
        self.assertIn("it cannot be read (RecursionError)", why)
        self.assertEqual({}, kept)
        self.assertIn(note, lines)
        self.assertEqual([False, False], in_force)
        with mock.patch.object(accept_risk.tomllib, "loads", side_effect=RecursionError("maximum recursion depth")):
            policy = self.honoured("[accept_risk]\n")
        self.assertEqual(frozenset(row.name for row in accept_risk.rows()), policy.locked)
        self.assertIn("RecursionError", policy.notes[0])


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class TheReadingUsesDescriptors(_Folder):
    """_read_owned judges the folder and the file on open descriptors, never by a look before the open."""

    def setUp(self) -> None:
        super().setUp()
        self.dir = self.tmp / "owned"
        self.dir.mkdir(mode=0o700)
        os.chmod(self.dir, 0o700)
        self.good = self.put('{"version": 1, "rows": {}}', self.dir / "good.json")

    def read(self, path) -> tuple:
        return accept_risk._read_owned(str(path), owner=os.geteuid(), limit=settings.MAX_BYTES)

    def test_read_owned_uses_dir_fd_and_fstat_without_lstat_open_race(self) -> None:
        fds = Path("/proc/self/fd")
        before = len(os.listdir(fds)) if fds.is_dir() else None
        calls = []
        real_open = os.open

        def spy(path, flags, *args, **kwargs):
            calls.append((os.fspath(path), flags, kwargs.get("dir_fd")))
            return real_open(path, flags, *args, **kwargs)

        no_look = mock.Mock(side_effect=AssertionError("a look by path before the open"))
        with mock.patch.object(accept_risk.os, "open", spy), mock.patch.object(accept_risk.os, "lstat", no_look), \
                mock.patch.object(accept_risk.os, "stat", no_look):
            self.assertEqual((b'{"version": 1, "rows": {}}', None), self.read(self.good))
        no_look.assert_not_called()
        self.assertEqual([str(self.dir), "good.json"], [path for path, _, _ in calls])
        (_, dir_flags, dir_fd_of_dir), (_, file_flags, dir_fd_of_file) = calls
        self.assertIsNone(dir_fd_of_dir)
        self.assertIsInstance(dir_fd_of_file, int)
        for flag in ("O_DIRECTORY", "O_NOFOLLOW"):
            self.assertTrue(dir_flags & getattr(os, flag), flag)
        for flag in ("O_NOFOLLOW", "O_NONBLOCK"):
            self.assertTrue(file_flags & getattr(os, flag), flag)

        link_dir = self.tmp / "link-to-owned"
        os.symlink(self.dir, link_dir)
        self.assertEqual((None, "it is a link"), self.read(link_dir / "good.json"))
        os.symlink(self.good, self.dir / "link.json")
        self.assertEqual((None, "it is a link"), self.read(self.dir / "link.json"))

        os.mkfifo(self.dir / "pipe.json", 0o600)
        answer = []
        reader = threading.Thread(target=lambda: answer.append(self.read(self.dir / "pipe.json")), daemon=True)
        reader.start()
        reader.join(10)
        self.assertFalse(reader.is_alive(), "the reading waited on a pipe")
        self.assertEqual([(None, "it is not a plain file")], answer)

        other = "another account owns it or its folder, or can write either"
        for mode in (0o720, 0o702):
            with self.subTest(folder_mode=oct(mode)):
                os.chmod(self.dir, mode)
                self.assertEqual((None, other), self.read(self.good))
        os.chmod(self.dir, 0o700)
        for mode in (0o620, 0o602):
            with self.subTest(file_mode=oct(mode)):
                os.chmod(self.good, mode)
                self.assertEqual((None, other), self.read(self.good))
        os.chmod(self.good, 0o600)
        self.assertEqual((None, other), self.read(self.good / "under-a-file.json"))   # the folder is a file
        os.chmod(self.dir, 0o720)
        self.assertEqual((None, None), self.read(self.dir / "absent.json"))   # no file is no file, in any folder
        os.chmod(self.dir, 0o700)
        self.assertEqual((None, None), self.read(self.dir / "absent.json"))
        self.assertEqual((None, None), self.read(self.tmp / "absent-folder" / "absent.json"))
        self.put("x" * (settings.MAX_BYTES + 1), self.dir / "large.json")
        self.assertEqual((None, "it is too large"), self.read(self.dir / "large.json"))
        self.assertEqual((None, accept_risk.NO_OWNER_CHECK),
                         accept_risk._read_owned(str(self.good), owner=-1, limit=settings.MAX_BYTES))
        if before is not None:
            self.assertEqual(before, len(os.listdir(fds)), "a descriptor was left open")

    def test_duplicate_json_keys_fail_closed(self) -> None:
        twice = "it cannot be read (a key is written twice)"
        for text in ('{"version": 1, "version": 1, "rows": {}}',
                     '{"version": 1, "rows": {"accept_risk.stand_in_flag": {}, "accept_risk.stand_in_flag": {}}}',
                     '{"version": 1, "rows": {"a": {"refused_at": "x", "refused_at": "y"}}}'):
            with self.subTest(text=text):
                self.put(text, self.dir / "twice.json")
                self.assertEqual((None, twice), accept_risk._json_rows(str(self.dir / "twice.json"),
                                                                       owner=os.geteuid()))
        self.forge({})
        self.put('{"version": 1, "rows": {}, "rows": {}}', self.store())
        note = accept_risk.confirmations_note(settings.load(self.environ), self.environ, now=T0)
        self.assertIn(twice, note)


class WindowsUidCheckTests(unittest.TestCase):
    """On a system with no uid (Windows, or here with os.geteuid taken away) nothing of this family is read and
    nothing raises: no file is no file, and a file that is there is refused with a line."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        (self.tmp / "config" / "recursion").mkdir(parents=True)
        self.environ = {"XDG_CONFIG_HOME": str(self.tmp / "config"), "HOME": str(self.tmp),
                        "XDG_STATE_HOME": str(self.tmp / "state")}
        self.folder = self.tmp / "state" / "recursion" / "accept_risk"
        self.none = accept_risk.Policy(str(self.tmp / "no-policy.toml"), False, frozenset(), None)
        registry(self, settings.SETTINGS + STAND_INS)
        if hasattr(os, "geteuid"):
            real = os.geteuid
            del os.geteuid
            self.addCleanup(setattr, os, "geteuid", real)

    def check_every_reader(self) -> tuple:
        self.assertFalse(hasattr(os, "geteuid"))
        self.assertEqual(-1, accept_risk._uid())
        loaded = settings.load(self.environ)
        note = accept_risk.confirmations_note(loaded, self.environ, now=T0)
        kept, why = accept_risk.refusals(self.environ)
        policy = accept_risk.read_policy(str(self.tmp / "etc" / "policy.toml"))
        self.assertEqual((False, frozenset(), None), (policy.honoured, policy.locked, policy.longest_hours))
        lines = accept_risk.start_lines(loaded, self.environ, policy=self.none, now=T0)
        out, err = io.StringIO(), io.StringIO()
        code = settings.main([], self.environ, out, err)
        self.assertIsInstance(code, int)
        self.assertIn("settings file:", out.getvalue())
        self.assertEqual({}, kept)
        for live in (frozenset(), frozenset({FLAG.name})):
            with mock.patch.object(accept_risk, "LIVE_ROWS", live):
                for row in STAND_INS:
                    self.assertFalse(accept_risk.in_force(loaded, row.name, self.environ, policy=self.none, now=T0))
        return note, why, lines, out.getvalue()

    def test_absent_files_read_as_nothing_with_no_exception(self) -> None:
        note, why, lines, shown = self.check_every_reader()
        self.assertEqual((None, None, []), (note, why, lines))

    def test_present_files_fail_closed_on_a_system_with_no_owner_check(self) -> None:
        self.folder.mkdir(parents=True)
        record = {"sha256": forged_digest(FLAG.name, True), "confirmed_at": (T0 - dt.timedelta(hours=1)).isoformat()}
        (self.folder / "confirmations.json").write_text(json.dumps({"version": 1, "rows": {FLAG.name: record}}),
                                                        encoding="utf-8")
        (self.folder / "refusals.json").write_text(json.dumps({"version": 1, "rows": {}}), encoding="utf-8")
        for name in ("confirmations.json", "refusals.json"):
            self.assertEqual((None, accept_risk.NO_OWNER_CHECK),
                             accept_risk._read_owned(str(self.folder / name), owner=accept_risk._uid(),
                                                     limit=settings.MAX_BYTES))
        note, why, lines, shown = self.check_every_reader()
        self.assertIn(accept_risk.NO_OWNER_CHECK, note)
        self.assertIn(accept_risk.NO_OWNER_CHECK, why)
        self.assertIn(note, lines)
        self.assertIn(settings.WARNED + why, lines)
        self.assertIn(accept_risk.NO_OWNER_CHECK, shown)


class NoSideDoorAcceptsARisk(unittest.TestCase):
    """One table accepts risks: no row outside [accept_risk] carries a risk, a policy key or the family's word."""

    def test_no_setting_outside_accept_risk_can_accept_a_risk(self) -> None:
        outside = [row for row in settings.SETTINGS if not row.name.startswith("accept_risk.")]
        self.assertTrue(outside)
        for row in outside:
            with self.subTest(row=row.name):
                self.assertIsNone(row.risk)
                self.assertIsNone(row.policy_key)
                self.assertNotIn("accept_risk", row.name.lower())
                self.assertFalse([c for c in (row.choices or ()) if "accept_risk" in str(c).lower()])
        self.assertEqual([], accept_risk.bypass_faults(settings.SETTINGS))
        says = "What the stores do on an SQLite with the WAL-reset bug; a row of this test only."
        rogue = settings.Setting("stores.sqlite_wal_bug", str, "refuse", says, choices=("refuse", "accept_risk"))
        faults = accept_risk.bypass_faults(settings.SETTINGS + (rogue,))
        self.assertEqual(1, len(faults), faults)
        self.assertIn("'stores.sqlite_wal_bug'", faults[0])
        self.assertIn("offers accept_risk as a choice", faults[0])
        cases = (
            (settings.Setting("stores.flag", bool, False, says, risk="This lets a thing happen.",
                              policy_key="stores.flag"), "carries a risk, carries a policy key"),
            (settings.Setting("stores.accept_risk_mode", bool, False, says), "says accept_risk in its name"),
            (settings.Setting("stores.mode", str, "accept_risk", says, choices=("accept_risk", "refuse")),
             "says accept_risk in its default, offers accept_risk as a choice"),
        )
        for row, words in cases:
            with self.subTest(row=row.name):
                found = accept_risk.bypass_faults((row,))
                self.assertEqual(1, len(found), found)
                self.assertIn(words, found[0])
        self.assertEqual([], accept_risk.bypass_faults(STAND_INS))   # rows of the table are the table


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class ALiveRowIsConfirmedUnderTheLock(_Folder):
    """With a stand-in named in LIVE_ROWS (none is in this build): off by default, on only after --accept wrote a
    record for exactly the file's value under the one lock, and off again by a lock, a refusal, a change of value
    or bound, a passed bound or longest_hours."""

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch.object(accept_risk, "LIVE_ROWS", frozenset({FLAG.name}))
        patcher.start()
        self.addCleanup(patcher.stop)

    def at(self, moment, *argv, policy=None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(accept_risk, "read_policy", return_value=self.none if policy is None else policy), \
                mock.patch.object(accept_risk, "now_utc", return_value=moment):
            code = settings.main(list(argv), self.environ, out, err)
        return code, out.getvalue(), err.getvalue()

    def test_live_row_confirmation_lifecycle_under_lock(self) -> None:
        hours = dt.timedelta(hours=1)
        on_file = 'version = 1\n[accept_risk]\nstand_in_flag = true\n'
        self.assertFalse(self.in_force(FLAG.name))
        self.assertEqual("off", self.words(FLAG.name))
        code, out, err = self.at(T0 - 3 * hours, "--accept", "stand_in_flag")
        self.assertEqual((1, ""), (code, out))
        self.assertIn("Set it on in your settings file", err)
        self.assertFalse(self.store().exists())

        self.put(on_file)
        self.assertFalse(self.in_force(FLAG.name))
        self.assertIn("it has no confirmation", self.words(FLAG.name))
        self.assertIn("warning: accept_risk.stand_in_flag: set in your settings file, not in force: it has no "
                      f"confirmation; {COMMAND} --accept stand_in_flag confirms it", self.start_lines())

        taken = []
        real_flock = accept_risk.fcntl.flock

        def flock(fd, operation):
            taken.append((operation, (self.store().parent / ".lock").exists()))
            return real_flock(fd, operation)

        with mock.patch.object(accept_risk.fcntl, "flock", flock):
            code, out, err = self.at(T0 - 2 * hours, "--accept", "stand_in_flag")
        self.assertEqual((0, ""), (code, err))
        self.assertEqual([(accept_risk.fcntl.LOCK_EX, True)], taken)
        self.assertIn("On now: stand_in_flag is confirmed for the value true", out)
        self.assertIn(FLAG.risk, out)
        self.assertIn(f"kept in {self.store()}", out)
        self.assertIn("Bound: none", out)
        self.assertIn(f"{COMMAND} --refuse stand_in_flag", out)
        record = json.loads(self.store().read_text(encoding="utf-8"))["rows"][FLAG.name]
        self.assertEqual({"sha256": forged_digest(FLAG.name, True), "confirmed_at": (T0 - 2 * hours).isoformat()},
                         record)
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.store()).st_mode))
        self.assertTrue(self.in_force(FLAG.name))
        self.assertTrue(self.words(FLAG.name).startswith("on: confirmed at 2026-11-28 10:00 UTC"))
        self.assertIn(f"Risks you accepted: 1 on (stand_in_flag). See: {COMMAND} --risks", self.start_lines())
        self.assertIsNone(accept_risk.confirmations_note(settings.load(self.environ), self.environ, now=T0))
        self.assertFalse(self.in_force(PLUGINS.name))   # a row not named in LIVE_ROWS is never on
        code, out, err = self.command("--risks")
        self.assertIn(f"Only stand_in_flag may be confirmed, with {COMMAND} --accept <row>", out)

        locked = self.honoured('[accept_risk]\nstand_in_flag = "locked_off"\n')
        self.assertFalse(self.in_force(FLAG.name, policy=locked))
        code, out, err = self.at(T0, "--accept", "stand_in_flag", policy=locked)
        self.assertEqual(1, code)
        self.assertIn("is locked off by the policy file", err)
        self.assertFalse(self.in_force(FLAG.name, policy=self.honoured("[accept_risk]\nlongest_hours = 1\n")))
        self.assertTrue(self.in_force(FLAG.name, policy=self.honoured("[accept_risk]\nlongest_hours = 3\n")))
        self.put(on_file + "longest_hours = 1\n")
        self.assertFalse(self.in_force(FLAG.name))
        self.assertIn("older than 1 hours", self.words(FLAG.name))
        self.put(on_file)
        self.assertTrue(self.in_force(FLAG.name))

        self.put('version = 1\n[accept_risk]\nstand_in_flag = { value = true, until = 2026-11-29T00:00:00Z }\n')
        self.assertFalse(self.in_force(FLAG.name))
        self.assertIn("does not match the value in your settings file", self.words(FLAG.name))
        code, out, err = self.at(T0 - hours, "--accept", "stand_in_flag")
        self.assertEqual((0, ""), (code, err))
        self.assertIn("Bound: 2026-11-29 00:00 UTC", out)
        self.assertTrue(self.in_force(FLAG.name))
        self.assertFalse(self.in_force(FLAG.name, now=dt.datetime(2026, 11, 29, tzinfo=UTC)))
        code, out, err = self.at(dt.datetime(2026, 11, 29, 1, 0, tzinfo=UTC), "--accept", "stand_in_flag")
        self.assertEqual(1, code)
        self.assertIn("passed at 2026-11-29 00:00 UTC", err)

        code, out, err = self.at(T0 - hours / 2, "--refuse", "stand_in_flag")
        self.assertEqual(0, code)
        self.assertFalse(self.in_force(FLAG.name))
        self.assertIn("a refusal is as recent as its confirmation", self.words(FLAG.name))
        code, out, err = self.at(T0 - hours / 6, "--accept", "stand_in_flag")
        self.assertEqual(0, code)
        self.assertTrue(self.in_force(FLAG.name))
        self.assertIn(FLAG.name, json.loads(self.refusals_file().read_text(encoding="utf-8"))["rows"])
        self.put(json.dumps({"version": 1, "rows": {FLAG.name: {"refused_at": "not a time"}}}), self.refusals_file())
        self.assertFalse(self.in_force(FLAG.name))   # a refusal whose time cannot be read holds

    ON_FILE = 'version = 1\n[accept_risk]\nstand_in_flag = true\n'

    def clear_refusals(self) -> None:
        if os.path.lexists(self.refusals_file()):
            self.refusals_file().unlink()

    def confirmed(self) -> bytes:
        """The settings file sets the stand-in on and a record confirms it; with no refusals file it is in force."""
        self.put(self.ON_FILE)
        self.forge({FLAG.name: self.matching(FLAG, True)})
        return self.store().read_bytes()

    def held_off(self, case: str) -> list[str]:
        """The confirmed stand-in is off by every reader, and no reader raises; returns the start lines."""
        loaded = settings.load(self.environ)
        self.assertFalse(self.in_force(FLAG.name), case)
        found = {s.name: s for s in accept_risk.states(loaded, self.environ, policy=self.none, now=T0)}
        self.assertFalse(found[FLAG.name].in_force, case)
        lines = self.start_lines()
        self.assertFalse([line for line in lines if line.startswith("Risks you accepted")], lines)
        self.assertNotIn("Risks you accepted: 1 on", "\n".join(lines))
        shown = accept_risk.risks_lines(loaded, self.environ, policy=self.none, now=T0)
        self.assertIn("confirmation: none in force", "\n".join(shown))
        self.assertNotIn("kept, in force", "\n".join(shown))
        return lines

    def refused_accept(self, case: str, before: bytes | None) -> str:
        """--accept says no, exits 1, prints no On now and leaves the confirmations file as it was."""
        code, out, err = self.at(T0, "--accept", "stand_in_flag")
        self.assertEqual((1, ""), (code, out), case)
        self.assertNotIn("On now", out + err)
        self.assertIn("Nothing changed.", err)
        if before is None:
            self.assertFalse(self.store().exists(), case)
        else:
            self.assertEqual(before, self.store().read_bytes(), case)
        return err

    def unusable_refusals(self):
        """Each refusals file that cannot be used, by name, as a function that makes it."""
        folder = self.refusals_file().parent
        valid = json.dumps({"version": 1, "rows": {}})

        def corrupt():
            self.put("{not valid json", self.refusals_file())

        def twice():
            self.put('{"version": 1, "rows": {}, "rows": {}}', self.refusals_file())

        def link():
            target = self.put(valid, self.tmp / "elsewhere-refusals.json")
            os.symlink(target, self.refusals_file())

        def group_writable():
            self.put(valid, self.refusals_file(), mode=0o660)

        def make(build):
            def run():
                folder.mkdir(parents=True, exist_ok=True, mode=0o700)
                os.chmod(folder, 0o700)
                self.clear_refusals()
                build()
            return run

        return (("corrupt_json", make(corrupt), "it cannot be read (JSONDecodeError)"),
                ("duplicate_key", make(twice), "it cannot be read (a key is written twice)"),
                ("symlink", make(link), "it is a link"),
                ("group_writable_0o660", make(group_writable),
                 "another account owns it or its folder, or can write either"))

    def test_a_refusals_file_that_cannot_be_used_keeps_a_confirmed_row_off_and_accept_writes_nothing(self) -> None:
        self.confirmed()
        self.assertTrue(self.in_force(FLAG.name))   # the confirmed stand-in, with no refusals file
        for case, make, why in self.unusable_refusals():
            with self.subTest(case=case):
                if self.store().exists():
                    self.store().unlink()
                self.put(self.ON_FILE)
                make()
                self.refused_accept(case, None)   # no record is written beside a refusals file that is not used
                before = self.confirmed()
                lines = self.held_off(case)
                warned = (f"warning: {self.refusals_file()} is not used: {why}; every row stays off")
                self.assertIn(warned, lines)
                self.assertIn(f"warning: {FLAG.name}: set in your settings file, not in force: "
                              f"{self.refusals_file()} is not used: {why}; every row stays off", lines)
                self.assertIn(f"{self.refusals_file()} is not used", self.words(FLAG.name))
                err = self.refused_accept(case, before)
                self.assertIn(f"{self.refusals_file()} is not used: {why}", err)
                self.assertTrue(os.path.lexists(self.refusals_file()))   # never mended, never deleted
        self.clear_refusals()
        self.assertTrue(self.in_force(FLAG.name))

    def test_a_refusal_that_keeps_the_row_off_makes_accept_refuse_and_write_nothing(self) -> None:
        for case, refused_at in (("unparseable", "not a time"), ("future", (T0 + dt.timedelta(hours=1)).isoformat()),
                                 ("now", T0.isoformat())):
            with self.subTest(case=case):
                if self.store().exists():
                    self.store().unlink()
                self.put(self.ON_FILE)
                self.put(json.dumps({"version": 1, "rows": {FLAG.name: {"refused_at": refused_at}}}),
                         self.refusals_file())
                err = self.refused_accept(case, None)
                self.assertIn(f"{self.refusals_file()} holds a refusal of stand_in_flag", err)
                before = self.confirmed()
                self.held_off(case)
                self.refused_accept(case, before)
        # A refusal older than the moment of --accept is withdrawn by it, as before.
        self.put(json.dumps({"version": 1, "rows": {FLAG.name: {"refused_at": (T0 - dt.timedelta(hours=3))
                                                                  .isoformat()}}}), self.refusals_file())
        code, out, err = self.at(T0, "--accept", "stand_in_flag")
        self.assertEqual((0, ""), (code, err))
        self.assertIn("On now: stand_in_flag", out)
        self.assertTrue(self.in_force(FLAG.name))

    def test_a_malformed_refusal_of_a_confirmed_row_keeps_it_off(self) -> None:
        for case, record in (("missing_refused_at", {}), ("non_dict", "2026-11-28T11:30:00+00:00"),
                             ("null", None), ("list", ["2026-11-28T11:30:00+00:00"]),
                             ("refused_at_not_text", {"refused_at": 5})):
            with self.subTest(case=case):
                before = self.confirmed()
                self.put(json.dumps({"version": 1, "rows": {FLAG.name: record}}), self.refusals_file())
                kept, why = accept_risk.refusals(self.environ)
                self.assertIsNone(why)
                self.assertIn(FLAG.name, kept)   # every row the file names reaches the check of a refusal
                lines = self.held_off(case)
                self.assertEqual([f"warning: {FLAG.name}: set in your settings file, not in force: a refusal is as "
                                  f"recent as its confirmation; {COMMAND} --accept stand_in_flag confirms it"], lines)
                shown = "\n".join(accept_risk.risks_lines(settings.load(self.environ), self.environ,
                                                          policy=self.none, now=T0))
                self.assertIn("; refused", shown)
                code, out, err = self.command("--risks")
                self.assertEqual((0, ""), (code, err))
                self.assertNotIn(": on", out)
                self.refused_accept(case, before)
        self.clear_refusals()
        self.assertTrue(self.in_force(FLAG.name))

    def test_a_refusals_file_that_cannot_be_used_is_never_written_over(self) -> None:
        for case, make, why in self.unusable_refusals():
            with self.subTest(case=case):
                make()
                before = Path(self.refusals_file()).read_bytes() if not os.path.islink(self.refusals_file()) else None
                with self.assertRaises(PermissionError) as caught:
                    accept_risk.change_state(self.environ, lambda kept: {})
                self.assertIn("nothing was written", str(caught.exception))
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(1, accept_risk.refuse("stand_in_flag", self.environ, out=out, err=err, now=T0))
                self.assertEqual("", out.getvalue())
                self.assertIn("could not be kept", err.getvalue())
                self.assertIn(why, err.getvalue())
                if before is None:
                    self.assertTrue(os.path.islink(self.refusals_file()))
                else:
                    self.assertEqual(before, self.refusals_file().read_bytes())
                self.assertFalse(self.in_force(FLAG.name))
        # A malformed refusal is a refusal: a later write of the family's state keeps it.
        self.clear_refusals()
        self.put(json.dumps({"version": 1, "rows": {FLAG.name: {}, PLUGINS.name: "x"}}), self.refusals_file())
        kept = accept_risk.change_state(self.environ, lambda kept: {})
        self.assertEqual({FLAG.name, PLUGINS.name}, set(kept))
        self.assertEqual(0, accept_risk.refuse("stand_in_flag", self.environ, out=io.StringIO(), err=io.StringIO(),
                                               now=T0))
        self.assertEqual({"refused_at": T0.isoformat()}, accept_risk.refusals(self.environ)[0][FLAG.name])



@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class DirectoryEntriesFailSafely(_Folder):
    """A directory placed at confirmations.json, refusals.json or policy.toml yields a diagnostic and never raises
    IsADirectoryError or leaks a file descriptor."""

    def _run_settings(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(accept_risk, "read_policy", return_value=self.none):
            code = settings.main(argv, self.environ, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def test_directory_at_confirmations_refusals_and_policy_returns_diagnostic(self) -> None:
        fds = Path("/proc/self/fd")
        before = len(os.listdir(fds)) if fds.is_dir() else None
        self.put("version = 1\n[accept_risk]\nstand_in_flag = true\n")
        loaded = settings.load(self.environ)

        # 1. Directory at confirmations.json
        store = self.store()
        store.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(store.parent, 0o700)
        store.mkdir(mode=0o700)
        os.chmod(store, 0o700)
        self.assertEqual((None, "it is not a plain file"),
                         accept_risk._read_owned(str(store), owner=os.geteuid(), limit=settings.MAX_BYTES))
        note = accept_risk.confirmations_note(loaded, self.environ, now=T0, policy=self.none)
        self.assertIsNotNone(note)
        self.assertIn(str(store), note)
        self.assertIn("it is not a plain file", note)
        lines = accept_risk.start_lines(loaded, self.environ, policy=self.none, now=T0)
        self.assertTrue(any(str(store) in line and "it is not a plain file" in line for line in lines), lines)
        for argv in ([], ["--risks"]):
            code, out, err = self._run_settings(argv)
            self.assertEqual((0, ""), (code, err), argv)
            self.assertIn("it is not a plain file", out, argv)
        self.assertTrue(store.is_dir())
        store.rmdir()

        # 2. Directory at refusals.json (also holds a LIVE_ROWS stand-in off and stops change_state)
        ref = self.refusals_file()
        ref.mkdir(mode=0o700)
        os.chmod(ref, 0o700)
        self.assertEqual((None, "it is not a plain file"),
                         accept_risk._read_owned(str(ref), owner=os.geteuid(), limit=settings.MAX_BYTES))
        kept, why = accept_risk.refusals(self.environ)
        self.assertEqual({}, kept)
        self.assertIsNotNone(why)
        self.assertIn("it is not a plain file", why)
        self.assertIn("every row stays off", why)
        lines = accept_risk.start_lines(loaded, self.environ, policy=self.none, now=T0)
        self.assertTrue(any(str(ref) in line and "it is not a plain file" in line for line in lines), lines)
        for argv in ([], ["--risks"]):
            code, out, err = self._run_settings(argv)
            self.assertEqual((0, ""), (code, err), argv)
        with mock.patch.object(accept_risk, "LIVE_ROWS", frozenset({FLAG.name})):
            self.forge({FLAG.name: self.matching(FLAG, True, None)})
            self.assertFalse(accept_risk.in_force(loaded, FLAG.name, self.environ, policy=self.none, now=T0))
        with self.assertRaises(PermissionError) as caught:
            accept_risk.change_state(self.environ, lambda rows: rows)
        self.assertIn("it is not a plain file", str(caught.exception))
        self.assertTrue(ref.is_dir())
        ref.rmdir()

        # 3. Directory at policy.toml
        etc = self.tmp / "etc-dir-policy"
        etc.mkdir(mode=0o700)
        os.chmod(etc, 0o700)
        pol_dir = etc / "policy.toml"
        pol_dir.mkdir(mode=0o700)
        os.chmod(pol_dir, 0o700)
        self.assertEqual((None, "it is not a plain file"),
                         accept_risk._read_owned(str(pol_dir), owner=os.geteuid(), limit=settings.MAX_BYTES))
        policy = accept_risk.read_policy(str(pol_dir), system_uid=os.geteuid())
        self.assertEqual((False, frozenset()), (policy.honoured, policy.locked))
        self.assertEqual((f"the policy file {pol_dir} is ignored: it is not a plain file; "
                          "no lock or limit of it is in force",), policy.notes)
        lines = accept_risk.start_lines(loaded, self.environ, policy=policy, now=T0)
        self.assertIn(settings.WARNED + policy.notes[0], lines)

        if before is not None:
            self.assertEqual(before, len(os.listdir(fds)), "a descriptor was left open")

    def test_fstat_runs_before_fdopen_and_open_errors_release_descriptors(self) -> None:
        import errno
        fds = Path("/proc/self/fd")
        before = len(os.listdir(fds)) if fds.is_dir() else None
        owned = self.tmp / "owned-dir-check"
        owned.mkdir(mode=0o700)
        os.chmod(owned, 0o700)
        sub = owned / "confirmations.json"
        sub.mkdir(mode=0o700)
        os.chmod(sub, 0o700)
        plain = self.put('{"version": 1, "rows": {}}', owned / "plain.json")

        # Directory must be rejected via os.fstat(fd) before os.fdopen is ever called.
        no_fdopen = mock.Mock(side_effect=AssertionError("fdopen called on a directory descriptor"))
        with mock.patch.object(accept_risk.os, "fdopen", no_fdopen):
            self.assertEqual((None, "it is not a plain file"),
                             accept_risk._read_owned(str(sub), owner=os.geteuid(), limit=settings.MAX_BYTES))
        no_fdopen.assert_not_called()

        # Simulate os.open raising IsADirectoryError or PermissionError on a directory vs regular file.
        real_open = os.open

        def open_err(err_cls, target_name):
            def wrapped(p, flags, *args, **kwargs):
                if kwargs.get("dir_fd") is not None and os.fspath(p) == target_name:
                    raise err_cls(errno.EISDIR if err_cls is IsADirectoryError else errno.EACCES, "err")
                return real_open(p, flags, *args, **kwargs)
            return wrapped

        with mock.patch.object(accept_risk.os, "open", open_err(IsADirectoryError, "confirmations.json")):
            self.assertEqual((None, "it is not a plain file"),
                             accept_risk._read_owned(str(sub), owner=os.geteuid(), limit=settings.MAX_BYTES))
        with mock.patch.object(accept_risk.os, "open", open_err(PermissionError, "confirmations.json")):
            self.assertEqual((None, "it is not a plain file"),
                             accept_risk._read_owned(str(sub), owner=os.geteuid(), limit=settings.MAX_BYTES))
        with mock.patch.object(accept_risk.os, "open", open_err(PermissionError, "plain.json")):
            self.assertEqual((None, "it cannot be opened (PermissionError)"),
                             accept_risk._read_owned(str(plain), owner=os.geteuid(), limit=settings.MAX_BYTES))

        # fstat failure on the opened file descriptor must still release the descriptor.
        real_fstat = os.fstat
        seen = {"count": 0}

        def failing_second_fstat(fd):
            seen["count"] += 1
            if seen["count"] == 2:
                raise OSError(errno.EIO, "io failure")
            return real_fstat(fd)

        with mock.patch.object(accept_risk.os, "fstat", failing_second_fstat):
            self.assertEqual((None, "it cannot be read (OSError)"),
                             accept_risk._read_owned(str(plain), owner=os.geteuid(), limit=settings.MAX_BYTES))

        if before is not None:
            self.assertEqual(before, len(os.listdir(fds)), "a descriptor was left open")


class DirectoryWithoutOwnerCheckTests(unittest.TestCase):
    """On a system without os.geteuid (Windows), directories at family paths return non-plain-file diagnostics."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.environ = {"XDG_CONFIG_HOME": str(self.tmp / "config"), "HOME": str(self.tmp),
                        "XDG_STATE_HOME": str(self.tmp / "state")}
        self.folder = self.tmp / "state" / "recursion" / "accept_risk"
        self.none = accept_risk.Policy(str(self.tmp / "no-policy.toml"), False, frozenset(), None)
        registry(self, settings.SETTINGS + STAND_INS)
        if hasattr(os, "geteuid"):
            real = os.geteuid
            del os.geteuid
            self.addCleanup(setattr, os, "geteuid", real)

    def test_directories_return_non_plain_file_without_raising(self) -> None:
        (self.folder / "confirmations.json").mkdir(parents=True)
        (self.folder / "refusals.json").mkdir(parents=True)
        pol = self.tmp / "etc" / "policy.toml"
        pol.mkdir(parents=True)
        for target in (self.folder / "confirmations.json", self.folder / "refusals.json", pol):
            self.assertEqual((None, "it is not a plain file"),
                             accept_risk._read_owned(str(target), owner=accept_risk._uid(), limit=settings.MAX_BYTES))
        loaded = settings.load(self.environ)
        note = accept_risk.confirmations_note(loaded, self.environ, now=T0, policy=self.none)
        self.assertIn("it is not a plain file", note)
        kept, why = accept_risk.refusals(self.environ)
        self.assertEqual({}, kept)
        self.assertIn("it is not a plain file", why)
        lines = accept_risk.start_lines(loaded, self.environ, policy=self.none, now=T0)
        self.assertIn(note, lines)
        self.assertIn(settings.WARNED + why, lines)

if __name__ == "__main__":
    unittest.main()
