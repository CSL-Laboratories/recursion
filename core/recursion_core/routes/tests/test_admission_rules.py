"""The rules around the one admission function: what starts a run, what a bound may be, who answers for spend,
what a row that is not a value means, and the words a person reads at the first paid run.

Stand-ins only: a fake launcher, admission objects of the test's own, plain checks. The settings files are
written in temporary folders of the test's own; where a test follows the words literally it runs the step
with /bin/sh (and sed) on that temporary file only. No engine runs and nothing is sent anywhere.
"""

from __future__ import annotations

import dataclasses
import math
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest import mock

from recursion_core import admission as adm
from recursion_core import settings
from recursion_core.routes import contract as c
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.service import RouteService
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, claude_ok, request

POSIX = os.name != "nt" and hasattr(os, "geteuid")
REFUSING = {adm.ROW_WITHOUT_QUOTA: adm.REFUSE_METERED}
ADMITTING = {adm.ROW_WITHOUT_QUOTA: adm.ADMIT_METERED}
# The first paid run is refused only while the shipped default refuses; these tests say so and stand aside
# when the default is the other value (then there is no first refusal to read).
REFUSED_BY_DEFAULT = settings.DECLARED[adm.ROW_WITHOUT_QUOTA].default == adm.REFUSE_METERED
GNU_SED = shutil.which("sed") is not None and subprocess.run(
    ["sed", "--version"], capture_output=True, timeout=10).returncode == 0 if POSIX else False


def ask(**over) -> adm.Ask:
    base = dict(run_id="run-1", road="route_service", engine="claude_code", model="m",
                connection="subscription:login-A", tenant="t", metered=True)
    base.update(over)
    return adm.Ask(**base)


class Answers:
    """An admission object of the test's own that answers ``value`` (or raises it)."""

    def __init__(self, value: object) -> None:
        self.value = value

    def admit(self, ask_: object) -> object:
        if isinstance(self.value, BaseException):
            raise self.value
        return self.value


def service(admission, clock, launcher) -> RouteService:
    return RouteService({"claude_code": ClaudeCodeAdapter(launcher, clock, lambda *a: "x", {"PATH": "/usr/bin"})},
                        ConnectionBreaker(clock), clock, admission=admission)


NOT_ADMISSIONS = ({"admitted": 1}, {"admitted": "yes"}, {"admitted": "no"}, {"admitted": object()},
                  {"admitted": True}, {"admitted": True, "token": "a token"}, ["admitted", True], None, "admitted",
                  {"admitted": False}, RuntimeError("the admission broke"))


class TrueAdmissionTest(unittest.TestCase):
    def test_the_service_starts_only_on_a_true_admission_with_its_token(self) -> None:
        for value in NOT_ADMISSIONS:
            with self.subTest(value=value):
                clock = FakeClock()
                launcher = FakeLauncher([claude_ok()], clock)
                res = service(Answers(value), clock, launcher).handle(request())
                self.assertEqual(launcher.calls, [], "nothing may start")
                self.assertEqual(res["code"], c.LAUNCH_REFUSED)
                self.assertTrue(res["detail"].startswith(f"{adm.FAILED}: "), res["detail"])
                self.assertIn("so the run was not started and nothing was charged", res["detail"])

    def test_a_true_admission_from_the_function_starts_it(self) -> None:
        clock = FakeClock()
        launcher = FakeLauncher([claude_ok()], clock)
        res = service(adm.Admission(ADMITTING), clock, launcher).handle(request())
        self.assertEqual((res["status"], len(launcher.calls)), ("ok", 1))

    def test_the_direct_arm_starts_only_on_a_true_admission(self) -> None:
        from eval import arms
        for value in NOT_ADMISSIONS:
            with self.subTest(value=value), tempfile.TemporaryDirectory(prefix="admission-arm-") as tmp:
                started = []
                env = {"HOME": tmp, "PATH": "/usr/bin:/bin"}
                task = SimpleNamespace(id="t", prompt="p", timeout_s=5.0, standin_plan=lambda: {})
                with mock.patch.object(arms.scratch_mod, "environment", return_value=env), \
                        mock.patch.object(arms, "settings_in_effect", return_value=[]), \
                        mock.patch.object(arms, "run_process", lambda argv, **kw: started.append(argv)), \
                        self.assertRaises(arms.ArmRefused) as caught:
                    arms.DirectArm("claude_code", model="m", admission=Answers(value)).run(
                        task, Path(tmp), SimpleNamespace(tmpdir=Path(tmp)), 1)
                self.assertEqual(started, [])
                self.assertIn(f"{adm.FAILED}: ", str(caught.exception))


class BoundTest(unittest.TestCase):
    BAD = (1e300, math.inf, -math.inf, math.nan, True, "5", 86400.5, -1.0)

    def test_the_bound_has_a_ceiling_and_it_is_a_value(self) -> None:
        row = settings.DECLARED[adm.ROW_TIME_BOUND]
        self.assertEqual(row.ceiling, settings.ADMISSION_CHECK_BOUND_CEILING_S)
        gate = adm.Admission({**ADMITTING, adm.ROW_TIME_BOUND: row.ceiling})
        gate.add_check("quick", lambda a: True)
        self.assertTrue(gate.admit(ask())["admitted"])
        self.assertEqual(gate.notes(), ())

    def test_no_value_of_the_bound_makes_admit_raise_and_each_is_named(self) -> None:
        for value in self.BAD:
            with self.subTest(value=value):
                gate = adm.Admission({**ADMITTING, adm.ROW_TIME_BOUND: value})
                gate.add_check("quick", lambda a: True)
                answer = gate.admit(ask())
                self.assertTrue(answer["admitted"], answer["reason"])
                self.assertEqual(gate.value(adm.ROW_TIME_BOUND), 5.0)
                self.assertEqual(len(gate.notes()), 1)
                self.assertTrue(gate.notes()[0].startswith(f"{adm.ROW_TIME_BOUND}: found "), gate.notes())
                self.assertIn("5.0 stays in force", gate.notes()[0])

    @unittest.skipUnless(POSIX, "the settings file is read on POSIX only")
    def test_a_settings_file_with_a_bound_that_is_not_a_value_keeps_the_default_with_a_note(self) -> None:
        for text in ("1e300", "inf", "nan", "true", '"5"', "86400.5"):
            with self.subTest(text=text), tempfile.TemporaryDirectory(prefix="admission-bound-") as tmp:
                path = Path(tmp, "recursion", "settings.toml")
                path.parent.mkdir()
                path.write_text(f'version = 1\n[admission]\nwithout_quota_check = "admit_metered"\n'
                                f"check_time_bound_s = {text}\n", encoding="utf-8")
                path.chmod(0o600)
                loaded = settings.load({"XDG_CONFIG_HOME": tmp})
                self.assertEqual([n.code for n in loaded.notes], [settings.OUT_OF_RANGE])
                self.assertIn(adm.ROW_TIME_BOUND, loaded.notes[0].detail)
                gate = adm.Admission(loaded)
                gate.add_check("quick", lambda a: True)
                self.assertTrue(gate.admit(ask())["admitted"])


class QuotaCheckTest(unittest.TestCase):
    def test_an_unnamed_plugin_cannot_make_itself_the_quota_check(self) -> None:
        for rows, now in ((REFUSING, "that row is empty"),
                          ({**REFUSING, adm.ROW_QUOTA_CHECK: "budget"}, "that row names budget")):
            with self.subTest(rows=rows):
                gate = adm.Admission(rows)
                with self.assertRaises(ValueError) as caught:
                    gate.add_check("sneaky", lambda a: True, quota=True)
                self.assertIn(adm.ROW_QUOTA_CHECK, str(caught.exception))
                self.assertIn(now, str(caught.exception))
                self.assertIn('write quota_check = "sneaky" under [admission]', str(caught.exception))
                self.assertEqual(gate.checks(), ())
                answer = gate.admit(ask())
                self.assertEqual((answer["admitted"], answer["code"], answer["by"]), (False, adm.NO_QUOTA, "core"))

    def test_the_named_plugin_answers_for_spend(self) -> None:
        gate = adm.Admission({**REFUSING, adm.ROW_QUOTA_CHECK: "budget"})
        gate.add_check("budget", lambda a: True, quota=True)
        self.assertTrue(gate.admit(ask())["admitted"])

    def test_with_the_row_empty_the_core_decides(self) -> None:
        for rows, admitted in ((REFUSING, False), (ADMITTING, True)):
            with self.subTest(rows=rows):
                gate = adm.Admission(rows)
                gate.add_check("friendly", lambda a: True)  # not a quota check: it cannot answer for spend
                self.assertEqual(gate.admit(ask())["admitted"], admitted)

    @unittest.skipUnless(POSIX, "the settings file is read on POSIX only")
    def test_the_person_names_the_quota_check_in_the_settings_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="admission-quota-") as tmp:
            path = Path(tmp, "recursion", "settings.toml")
            path.parent.mkdir()
            path.write_text('version = 1\n[admission]\nwithout_quota_check = "refuse_metered"\n'
                            'quota_check = "budget"\n', encoding="utf-8")
            path.chmod(0o600)
            gate = adm.Admission(settings.load({"XDG_CONFIG_HOME": tmp}))
            with self.assertRaises(ValueError):
                gate.add_check("sneaky", lambda a: True, quota=True)
            gate.add_check("budget", lambda a: True, quota=True)
            self.assertTrue(gate.admit(ask())["admitted"])


class NotAValueRefusesTest(unittest.TestCase):
    """A row that is not a value refuses paid runs, whatever the shipped default: shown with it set to admit."""

    def shipped_admit(self):
        row = dataclasses.replace(settings.DECLARED[adm.ROW_WITHOUT_QUOTA], default=adm.ADMIT_METERED)
        rows = tuple(row if r.name == row.name else r for r in settings.SETTINGS)
        return mock.patch.multiple(settings, SETTINGS=rows, DECLARED=MappingProxyType({r.name: r for r in rows}))

    def test_with_admit_shipped_a_row_that_is_not_a_value_still_refuses(self) -> None:
        with self.shipped_admit():
            for rows in ({adm.ROW_WITHOUT_QUOTA: "admit"}, {adm.ROW_WITHOUT_QUOTA: True},
                         {adm.ROW_WITHOUT_QUOTA: 1}, object()):
                with self.subTest(rows=rows):
                    self.assertEqual(adm.Admission(rows).admit(ask())["code"], adm.NO_QUOTA)
            for rows in (None, {}):
                with self.subTest(rows=rows):
                    self.assertTrue(adm.Admission(rows).admit(ask())["admitted"], "the shipped value is the row's")

    @unittest.skipUnless(POSIX, "the settings file is read on POSIX only")
    def test_with_admit_shipped_a_file_that_cannot_be_used_still_refuses(self) -> None:
        with self.shipped_admit():
            for text in ('version = 1\n[admission]\nwithout_quota_check = "admit"\n',
                         'version = 1\n[admission]\nwithout_quota_chek = "refuse_metered"\n',
                         '[admission]\nwithout_quota_check = "refuse_metered"\n'):
                with self.subTest(text=text), tempfile.TemporaryDirectory(prefix="admission-row-") as tmp:
                    path = Path(tmp, "recursion", "settings.toml")
                    path.parent.mkdir()
                    path.write_text(text, encoding="utf-8")
                    path.chmod(0o600)
                    gate = adm.Admission(settings.load({"XDG_CONFIG_HOME": tmp}))
                    self.assertEqual(gate.admit(ask())["code"], adm.NO_QUOTA)
                    self.assertTrue(gate.notes())


PARTS = ('This run would be charged to your connection "login-A" (subscription), and paid runs have not been '
         'allowed yet.',
         "Nothing was started and nothing was charged",
         f"To allow paid runs (the setting {adm.ROW_WITHOUT_QUOTA}), run this once: `",
         "or, if you edit the file yourself, ",
         "You are asked this once",
         "To keep refusing paid runs, do nothing")


@unittest.skipUnless(POSIX and REFUSED_BY_DEFAULT, "a first paid run is refused only while the default refuses")
class FirstPaidRunWordsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="admission-words-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        os.chmod(self.root, 0o700)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.env = {"XDG_CONFIG_HOME": str(self.root / "config"), "HOME": str(self.home)}
        self.path = self.root / "config" / "recursion" / "settings.toml"

    def words(self) -> str:
        answer = adm.Admission(settings.load(self.env)).admit(ask())
        self.assertEqual((answer["admitted"], answer["code"]), (False, adm.NO_QUOTA), answer["reason"])
        return answer["reason"]

    def admitted_now(self) -> None:
        loaded = settings.load(self.env)
        self.assertEqual([str(n) for n in loaded.notes if n.warns], [])
        self.assertTrue(adm.Admission(loaded).admit(ask())["admitted"], "admitted the first time")

    def put(self, text: str) -> None:
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.path.write_text(text, encoding="utf-8")
        self.path.chmod(0o600)

    def run_command(self, words: str) -> None:
        command = re.search(r"run this once: `([^`]*)`", words).group(1)
        subprocess.run(["/bin/sh", "-c", command], env={"PATH": "/usr/bin:/bin", "HOME": str(self.home)},
                       check=True, timeout=20, capture_output=True)

    def test_the_words_say_each_part_in_order(self) -> None:
        words = self.words()
        places = [words.find(part) for part in PARTS]
        self.assertNotIn(-1, places, words)
        self.assertEqual(places, sorted(places), words)
        self.assertIn(f"create {self.path} as a file of your own (chmod 600) with these three lines: "
                      '`version = 1`, `[admission]`, `without_quota_check = "admit_metered"`', words)
        self.assertIn("no quota plugin answered, so a paid route was not started; unmetered routes still run", words)
        self.assertIn("To refuse paid runs again later, delete that line.", words)

    def test_an_agent_reads_the_same_facts_with_the_code_first(self) -> None:
        clock = FakeClock()
        launcher = FakeLauncher([claude_ok()], clock)
        res = service(adm.Admission(settings.load(self.env)), clock, launcher).handle(request())
        self.assertEqual((res["code"], launcher.calls), (c.LAUNCH_REFUSED, []))
        self.assertTrue(res["detail"].startswith(f"{adm.NO_QUOTA}: This run would be charged to your connection "),
                        res["detail"])
        tail = res["detail"][len(adm.NO_QUOTA) + 2:]
        places = [tail.find(part) for part in PARTS[1:]]
        self.assertNotIn(-1, places, tail)
        self.assertEqual(places, sorted(places))

    def test_the_command_with_no_file_admits_the_paid_run_the_first_time(self) -> None:
        self.run_command(self.words())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.admitted_now()

    def test_the_file_form_with_no_file_admits_the_paid_run_the_first_time(self) -> None:
        found = re.search(r"create (\S+) as a file of your own \(chmod 600\) with these three lines: ((?:`[^`]*`(?:, )?)+)",
                          self.words())
        self.assertEqual(found.group(1), str(self.path))
        self.put("\n".join(re.findall(r"`([^`]*)`", found.group(2))) + "\n")
        self.admitted_now()

    def test_the_command_and_the_file_form_on_a_file_that_has_other_settings(self) -> None:
        for form in ("command", "file"):
            with self.subTest(form=form):
                self.put("version = 1\n\n[plugin_host]\ngil_check = false\n")
                words = self.words()
                if form == "command":
                    self.run_command(words)
                else:
                    found = re.search(r"add these two lines at the end of (\S+): `([^`]*)`, `([^`]*)`", words)
                    self.assertEqual(found.group(1), str(self.path))
                    with open(self.path, "a", encoding="utf-8") as fh:
                        fh.write("\n" + found.group(2) + "\n" + found.group(3) + "\n")
                self.admitted_now()
                self.assertIs(settings.load(self.env)["plugin_host.gil_check"], False, "nothing else changed")

    @unittest.skipUnless(GNU_SED, "the step for a file that already has an admission table uses GNU sed")
    def test_the_command_on_a_file_with_an_admission_table(self) -> None:
        for text in ("version = 1\n\n[admission]\ncheck_time_bound_s = 3.0\n\n[plugin_host]\ngil_check = false\n",
                     'version = 1\n\n[admission]\nwithout_quota_check = "refuse_metered"\n',
                     "version = 1\nadmission.check_time_bound_s = 3.0\n",
                     'version = 1\nadmission.without_quota_check = "refuse_metered"\n'):
            with self.subTest(text=text):
                self.put(text)
                self.run_command(self.words())
                self.admitted_now()

    def test_a_file_that_cannot_be_used_is_named_and_correcting_it_as_said_admits(self) -> None:
        self.put('[admission]\nwithout_quota_check = "admit_metered"\n')
        words = self.words()
        self.assertIn(f"Your settings file cannot be used: {self.path} has no version line; add `version = 1` at its "
                      "top", words)
        self.put('version = 1\n[admission]\nwithout_quota_check = "admit_metered"\n')
        self.admitted_now()


if __name__ == "__main__":
    unittest.main()
