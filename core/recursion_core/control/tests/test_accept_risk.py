"""The risks a person may accept (recursion_core/control/accept_risk.py and the rows of recursion_core/settings.py
that carry ``risk``): one family, every row off as shipped, a value in force only once the person confirmed it at
a terminal, bounded in time, lockable by the organization's policy file, and shown in one line while on.

Every path is made inside the test's own temporary folder; the policy file is always given by its path, so the
machine's own is never read for a value. The rows that let a risk happen are rows this test declares; none ships.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import unittest
from types import MappingProxyType
from unittest import mock

from recursion_core import settings
from recursion_core.control import accept_risk

POSIX_ONLY = "the owner check needs a uid"
UTC = dt.timezone.utc
T0 = dt.datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
COMMAND = "python -m recursion_core.settings"

FLAG = settings.Setting(
    "accept_risk.stand_in_flag", bool, False, "Whether the stand-in risk is accepted; a row of this test only.",
    risk="This lets the stand-in do a thing for you without asking you first; a row of this test only.",
    policy_key="accept_risk.stand_in_flag")
PLUGINS = settings.Setting(
    "accept_risk.stand_in_plugins", tuple, (), "Which plugins the stand-in risk names; a row of this test only.",
    risk="This lets the named plugins do a thing for you without asking you first; a row of this test only.",
    policy_key="accept_risk.stand_in_plugins")
STAND_INS = (FLAG, PLUGINS)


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

    def state(self, name: str, policy=None, now=T0):
        loaded = settings.load(self.environ)
        kept, _ = accept_risk.read_confirmations(self.environ)
        return accept_risk.state(loaded, settings.DECLARED[name], confirmations=kept,
                                 policy=self.none if policy is None else policy, now=now)

    def confirm(self, name: str, typed: str, *, terminal=True, in_run_unit=False, policy=None, now=T0):
        out, err = io.StringIO(), io.StringIO()
        code = accept_risk.accept(name, self.environ, stdin=io.StringIO(typed + "\n"), out=out, err=err,
                                  terminal=terminal, in_run_unit=lambda pid: in_run_unit,
                                  policy=self.none if policy is None else policy, now=now)
        return code, out.getvalue(), err.getvalue()

    def store(self) -> Path:
        return self.tmp / "state" / "recursion" / "accept_risk" / "confirmations.json"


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
        self.assertEqual(("demo.plugin", "other-one"), loaded["accept_risk.stand_in_plugins"])
        self.assertIn("accept_risk.stand_in_plugins = ['demo.plugin', 'other-one'] (default []; source: settings "
                      "file)", settings.lines(loaded))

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
class InForceOnlyOnceConfirmed(_Folder):
    def test_with_no_file_no_row_is_in_force_and_status_says_nothing(self) -> None:
        for row in STAND_INS:
            self.assertFalse(self.state(row.name).in_force)
        self.assertIsNone(accept_risk.risk_line(accept_risk.states(settings.load(self.environ), self.environ,
                                                                   policy=self.none, now=T0)))

    def test_a_value_in_the_file_not_confirmed_is_not_in_force_and_shown_so(self) -> None:
        self.put("version = 1\n[accept_risk]\nstand_in_flag = true\n")
        found = self.state(FLAG.name)
        self.assertEqual((True, False, False), (found.value, found.confirmed, found.in_force))
        self.assertEqual(f"set, not in force: confirm with {COMMAND} --accept stand_in_flag", found.words)
        self.assertFalse(accept_risk.in_force(settings.load(self.environ), FLAG.name, self.environ, policy=self.none))

    def test_the_person_confirms_at_a_terminal_by_typing_the_name_back(self) -> None:
        self.put("version = 1\n[accept_risk]\nstand_in_flag = true\n")
        before = self.file.read_bytes()
        code, out, err = self.confirm(FLAG.name, "stand_in_flag")
        self.assertEqual((0, ""), (code, err))
        self.assertEqual([
            FLAG.risk,
            accept_risk.NEVER,
            f"What it allows stays on the record, and this list shows it at any time: {COMMAND} --risks",
            f"To turn this off in one step: {COMMAND} --refuse stand_in_flag",
            "Type its name (stand_in_flag) to turn it on: On: stand_in_flag.",
        ], out.splitlines())
        self.assertTrue(self.state(FLAG.name).in_force)
        self.assertEqual(before, self.file.read_bytes())  # the settings file is never written
        self.assertNotIn("sha256", self.file.read_text(encoding="utf-8"))
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.store()).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.store().parent).st_mode))

    def test_a_list_row_is_confirmed_by_typing_its_ids(self) -> None:
        self.put('version = 1\n[accept_risk]\nstand_in_plugins = ["demo.plugin"]\n')
        code, out, _ = self.confirm(PLUGINS.name, "nothing")
        self.assertEqual(1, code)
        self.assertFalse(self.state(PLUGINS.name).in_force)
        self.assertFalse(self.store().exists())
        code, out, _ = self.confirm("stand_in_plugins", "demo.plugin")
        self.assertEqual(0, code)
        self.assertIn("Type the plugin's id (demo.plugin) to turn it on: On: stand_in_plugins for demo.plugin.", out)
        self.assertTrue(self.state(PLUGINS.name).in_force)

    def test_a_changed_value_loses_its_confirmation(self) -> None:
        self.put('version = 1\n[accept_risk]\nstand_in_plugins = ["demo.plugin"]\n')
        self.assertEqual(0, self.confirm(PLUGINS.name, "demo.plugin")[0])
        self.assertTrue(self.state(PLUGINS.name).in_force)
        self.put('version = 1\n[accept_risk]\nstand_in_plugins = ["demo.plugin", "more.plugin"]\n')
        self.assertFalse(self.state(PLUGINS.name).in_force)
        self.put('version = 1\n[accept_risk]\nstand_in_plugins = ["demo.plugin"]\n')
        self.assertTrue(self.state(PLUGINS.name).in_force)  # the value confirmed is in force again, unchanged
        self.put('version = 1\n[accept_risk]\nstand_in_plugins = { value = ["demo.plugin"], until = '
                 '2026-12-01T00:00:00Z }\n')
        self.assertFalse(self.state(PLUGINS.name).in_force)  # a new bound is a new value

    def test_refuse_withdraws_at_once_and_prints_the_line_to_remove(self) -> None:
        self.put('version = 1\n[accept_risk]\nstand_in_plugins = ["demo.plugin"]\n')
        self.assertEqual(0, self.confirm(PLUGINS.name, "demo.plugin")[0])
        out = io.StringIO()
        self.assertEqual(0, accept_risk.refuse("stand_in_plugins", self.environ, out=out, err=io.StringIO()))
        self.assertEqual([
            "Off now: stand_in_plugins is no longer in force.",
            f"To keep it off, remove this line from {self.file} (under [accept_risk]): stand_in_plugins = "
            '["demo.plugin"]',
        ], out.getvalue().splitlines())
        found = self.state(PLUGINS.name)
        self.assertEqual((False, False), (found.confirmed, found.in_force))

    def test_a_confirmations_file_another_can_write_is_not_used(self) -> None:
        self.put("version = 1\n[accept_risk]\nstand_in_flag = true\n")
        self.assertEqual(0, self.confirm(FLAG.name, "stand_in_flag")[0])
        os.chmod(self.store(), 0o620)
        self.assertFalse(self.state(FLAG.name).in_force)
        lines = accept_risk.start_lines(settings.load(self.environ), self.environ, policy=self.none, now=T0)
        self.assertEqual([f"warning: {self.store()} is not used: it and its folder must be yours and writable by no "
                          "group or other; every accepted risk is off until you confirm it again"], lines)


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


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class AConfirmationOnlyFromThePersonAtATerminal(_Folder):
    def setUp(self) -> None:
        super().setUp()
        self.put("version = 1\n[accept_risk]\nstand_in_flag = true\n")

    def test_without_a_terminal_it_is_refused_with_words(self) -> None:
        code, out, err = self.confirm(FLAG.name, "stand_in_flag", terminal=False)
        self.assertEqual((1, ""), (code, out))
        self.assertEqual("Not turned on: stand_in_flag can be confirmed only by you, typing at a terminal; this "
                         "command was not given one, so nothing changed.\n", err)
        self.assertFalse(self.store().exists())
        stdin = io.StringIO("stand_in_flag\n")  # a plain stream is not a terminal: the command asks isatty itself
        self.assertEqual(1, accept_risk.accept(FLAG.name, self.environ, stdin=stdin, out=io.StringIO(),
                                               err=io.StringIO(), in_run_unit=lambda pid: False, policy=self.none))
        self.assertFalse(self.state(FLAG.name).in_force)

    def test_from_inside_a_run_unit_it_is_refused_with_words(self) -> None:
        code, out, err = self.confirm(FLAG.name, "stand_in_flag", in_run_unit=True)
        self.assertEqual((1, ""), (code, out))
        self.assertEqual("Not turned on: stand_in_flag can be confirmed only by you, not from inside a run; open a "
                         "terminal of your own and run the command there. Nothing changed.\n", err)
        self.assertFalse(self.store().exists())

    def test_the_predicate_is_the_control_doors_own_and_an_unreadable_one_refuses(self) -> None:
        from recursion_core.daemon import control_adapter
        for answer in (True, None, 1):
            with self.subTest(answer=answer), mock.patch.object(control_adapter, "peer_is_engine",
                                                                return_value=answer) as asked:
                out, err = io.StringIO(), io.StringIO()
                code = accept_risk.accept(FLAG.name, self.environ, stdin=io.StringIO("stand_in_flag\n"), out=out,
                                          err=err, terminal=True, policy=self.none)
                self.assertEqual(1, code)
                asked.assert_called_once_with(os.getpid())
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

    def test_a_locked_row_cannot_be_confirmed(self) -> None:
        policy = self.honoured('[accept_risk]\nstand_in_flag = "locked_off"\n')
        code, out, err = self.confirm(FLAG.name, "stand_in_flag", policy=policy)
        self.assertEqual(1, code)
        self.assertEqual(f"Not turned on: stand_in_flag is locked off by the policy file {policy.path}; only its "
                         "administrator can change that.\n", err)

    def test_a_row_that_is_off_in_the_file_cannot_be_confirmed(self) -> None:
        self.put("version = 1\n")
        code, _, err = self.confirm(FLAG.name, "stand_in_flag")
        self.assertEqual(1, code)
        self.assertIn("is off in your settings file", err)
        self.assertFalse(self.store().exists())


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class TheBound(_Folder):
    def test_a_bound_passed_during_a_run_turns_the_row_off_at_the_next_use(self) -> None:
        self.put("version = 1\n[accept_risk]\nstand_in_flag = { value = true, until = 2026-11-28T13:00:00Z }\n")
        self.assertEqual(0, self.confirm(FLAG.name, "stand_in_flag")[0])
        loaded = settings.load(self.environ)  # one read, as a run holds it; the clock moves
        policy = self.none
        self.assertTrue(accept_risk.in_force(loaded, FLAG.name, self.environ, policy=policy,
                                             now=T0 + dt.timedelta(minutes=59)))
        self.assertFalse(accept_risk.in_force(loaded, FLAG.name, self.environ, policy=policy,
                                              now=T0 + dt.timedelta(hours=1)))
        self.assertEqual("ended at 2026-11-28 13:00 UTC; it is off now",
                         self.state(FLAG.name, now=T0 + dt.timedelta(hours=2)).words)

    def test_a_time_without_its_offset_or_another_key_keeps_the_row_off(self) -> None:
        for table in ("{ value = true, until = 2026-11-28T13:00:00 }", "{ value = true, until = 2026-11-28 }",
                      "{ value = true, why = 1 }", "{ until = 2026-11-28T13:00:00Z }", '{ value = "yes" }'):
            with self.subTest(table=table):
                self.put(f"version = 1\n[accept_risk]\nstand_in_flag = {table}\n")
                loaded = settings.load(self.environ)
                self.assertEqual((False, [settings.OUT_OF_RANGE]), (loaded[FLAG.name], [n.code for n in loaded.notes]))
                self.assertIn("or a table with that value as value and until as a time with its offset",
                              loaded.notes[0].detail)

    def test_the_longest_hours_rows_cap_the_bound_from_the_confirmation(self) -> None:
        self.put("version = 1\n[accept_risk]\nlongest_hours = 2\nstand_in_flag = true\n")
        self.assertEqual(0, self.confirm(FLAG.name, "stand_in_flag")[0])
        self.assertTrue(self.state(FLAG.name, now=T0 + dt.timedelta(hours=1, minutes=59)).in_force)
        self.assertFalse(self.state(FLAG.name, now=T0 + dt.timedelta(hours=2)).in_force)
        policy = self.honoured("[accept_risk]\nlongest_hours = 1\n")
        self.assertEqual(1, policy.longest_hours)
        self.assertFalse(self.state(FLAG.name, policy=policy, now=T0 + dt.timedelta(hours=1)).in_force)
        self.assertTrue(self.state(FLAG.name, policy=policy, now=T0 + dt.timedelta(minutes=59)).in_force)

    def test_zero_sets_no_limit_of_ours(self) -> None:
        self.put("version = 1\n[accept_risk]\nstand_in_flag = true\n")
        self.assertEqual(0, self.confirm(FLAG.name, "stand_in_flag")[0])
        self.assertTrue(self.state(FLAG.name, now=T0 + dt.timedelta(days=3650)).in_force)


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class ThePolicyFile(_Folder):
    def test_a_locked_row_is_refused_at_start_with_words_that_name_the_file(self) -> None:
        self.put("version = 1\n[accept_risk]\nstand_in_flag = true\n")
        self.assertEqual(0, self.confirm(FLAG.name, "stand_in_flag")[0])
        policy = self.honoured('[accept_risk]\nstand_in_flag = "locked_off"\n')
        self.assertFalse(self.state(FLAG.name, policy=policy).in_force)
        lines = accept_risk.start_lines(settings.load(self.environ), self.environ, policy=policy, now=T0)
        self.assertEqual([f"warning: accept_risk.stand_in_flag is refused: it is locked off by the policy file "
                          f"{policy.path}, and only its administrator can change that; it stays off"], lines)

    def test_a_policy_file_another_account_can_write_is_ignored_with_one_status_line(self) -> None:
        for mode, folder_mode in ((0o664, 0o755), (0o644, 0o775), (0o646, 0o755)):
            with self.subTest(mode=oct(mode), folder=oct(folder_mode)):
                path = self.policy_file('[accept_risk]\nstand_in_flag = "locked_off"\n', mode, folder_mode)
                policy = accept_risk.read_policy(path, system_uid=os.geteuid())
                self.assertEqual((False, frozenset()), (policy.honoured, policy.locked))
                self.assertEqual([f"the policy file {path} is ignored: it and its folder must belong to the system "
                                  "account and be writable by no other account; no lock or limit of it is in force"],
                                 list(policy.notes))
                lines = accept_risk.start_lines(settings.load(self.environ), self.environ, policy=policy, now=T0)
                self.assertEqual(["warning: " + policy.notes[0]], lines)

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


@unittest.skipUnless(hasattr(os, "geteuid"), POSIX_ONLY)
class TheWordsWhileOn(_Folder):
    def on(self):
        self.put('version = 1\n[accept_risk]\nstand_in_flag = true\nstand_in_plugins = ["demo.plugin", "b.c"]\n')
        self.assertEqual(0, self.confirm(FLAG.name, "stand_in_flag")[0])
        self.assertEqual(0, self.confirm(PLUGINS.name, "demo.plugin b.c")[0])
        return accept_risk.states(settings.load(self.environ), self.environ, policy=self.none, now=T0)

    def test_the_status_line_word_for_word(self) -> None:
        self.assertEqual(f"Risks you accepted: 2 on (stand_in_flag; stand_in_plugins for demo.plugin, b.c). See: "
                         f"{COMMAND} --risks", accept_risk.risk_line(self.on()))

    def test_the_start_line_of_a_run_names_the_runs_own_rows_only(self) -> None:
        found = self.on()
        self.assertEqual(f"Risks you accepted: 1 on (stand_in_plugins for demo.plugin, b.c). See: {COMMAND} --risks",
                         accept_risk.risk_line(found, names={PLUGINS.name}))
        self.assertIsNone(accept_risk.risk_line(found, names=set()))

    def test_the_settings_command_shows_the_line_and_risks_lists_every_row(self) -> None:
        self.on()
        with mock.patch.object(accept_risk, "read_policy", return_value=self.none):
            out = io.StringIO()
            self.assertEqual(0, settings.main([], self.environ, out, io.StringIO()))
            self.assertEqual(f"Risks you accepted: 2 on (stand_in_flag; stand_in_plugins for demo.plugin, b.c). "
                             f"See: {COMMAND} --risks", out.getvalue().splitlines()[-1])
            out = io.StringIO()
            self.assertEqual(0, settings.main(["--risks"], self.environ, out, io.StringIO()))
        shown = out.getvalue().splitlines()
        self.assertEqual("accept_risk.stand_in_flag: on", shown[0])
        self.assertEqual("  " + FLAG.risk, shown[1])
        self.assertTrue(re.fullmatch(r"  source: settings file; scope: this daemon; confirmation: confirmed "
                                     r"2026-11-28T12:00:00\+00:00; bound: none; lock: none", shown[5]), shown[5])
        self.assertEqual("accept_risk.stand_in_plugins: on", shown[6])
        self.assertIn("scope: for demo.plugin, b.c", shown[11])
        self.assertEqual("accept_risk.longest_hours = 0 (no limit of ours)", shown[12])

    def test_off_says_nothing_on_the_status_command(self) -> None:
        self.put("version = 1\n")
        with mock.patch.object(accept_risk, "read_policy", return_value=self.none):
            out = io.StringIO()
            self.assertEqual(0, settings.main([], self.environ, out, io.StringIO()))
        self.assertNotIn("Risks", out.getvalue())


if __name__ == "__main__":
    unittest.main()
