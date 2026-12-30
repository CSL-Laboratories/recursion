"""Three edges: noncharacters in a systemd unit, env names folded past ASCII, and forged or huge numbers.

* A Linux unit planned on any host refuses a state folder systemd's ``utf8_is_valid`` would refuse: the 66
  Unicode noncharacters, which Python encodes without complaint, and the surrogates, which it does not.
* The Windows name check of the fleet launcher folds A-Z only. ``str.lower`` turns U+212A (the Kelvin sign)
  into ``k``, so an unrelated name was refused as a second spelling of ``RECURSION_CONTROL_SOCKET``.
* ``supervisory_rungs._number`` compares types by identity, and refuses an int no float can hold.

Both hosts' branches run on every system: the path rules and ``os.name`` are replaced in the module under test.
"""

from __future__ import annotations

import ast
import math
import posixpath
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _fleet_launcher as launcher
from recursion_core.daemon_install import unit as daemon_unit
from recursion_core.gui import supervisory_rungs as rungs
from recursion_core.hostos import persistence
from recursion_core.routes import _mcp_inject as inject

NONCHARACTERS = tuple(range(0xFDD0, 0xFDF0)) + tuple(
    plane << 16 | low for plane in range(17) for low in (0xFFFE, 0xFFFF)
)
# The nearest characters on each side of a refused range, and ordinary ones past ASCII.
NEIGHBOURS = (0xFDCF, 0xFDF0, 0xFFFD, 0x10000, 0x1FFFD, 0x20000, 0x10FFFD, 0xD7FF, 0xE000, 0xE9, 0x4E2D, 0x1F600)
INVALID = ("request_invalid", "state_home_invalid")
HUGE = 10**400  # past the largest float
KELVIN = "\u212a"


class _AnyMeta(type):
    __hash__ = type.__hash__

    def __eq__(cls, other):
        return True


class _Forged(metaclass=_AnyMeta):
    """Its class claims to equal every type, and it answers True to every comparison."""

    def _yes(self, other):
        return True

    __eq__ = __lt__ = __le__ = __gt__ = __ge__ = _yes
    __hash__ = None

    def __float__(self):
        return 1.0


class _ForgedInt(int, metaclass=_AnyMeta):
    pass


class _ForgedFloat(float, metaclass=_AnyMeta):
    pass


class SystemdNoncharacterTests(unittest.TestCase):
    # What each host's os.path.isabs says of a POSIX path (ntpath: False from Python 3.13 on).
    HOSTS = (("posix", posixpath.isabs), ("windows", lambda path: False))

    @staticmethod
    def _plan(isabs, state_home):
        fake = SimpleNamespace(path=SimpleNamespace(isabs=isabs))
        with mock.patch.object(persistence, "os", fake), mock.patch.object(daemon_unit, "os", fake):
            return persistence.LinuxPersistence().plan_service("install", state_home=state_home)

    def _reason(self, isabs, state_home):
        try:
            self._plan(isabs, state_home)
        except persistence.PersistenceRefused as refusal:
            return refusal.code, refusal.reason
        return "planned"

    def test_every_noncharacter_is_refused_on_both_hosts(self) -> None:
        self.assertEqual(66, len(set(NONCHARACTERS)))
        for host, isabs in self.HOSTS:
            for shape in ("/srv/{}", "/{}/state", "/srv/a{}b"):
                planned = [f"U+{point:04X}" for point in NONCHARACTERS
                           if self._reason(isabs, shape.format(chr(point))) != INVALID]
                with self.subTest(host=host, shape=shape):
                    self.assertEqual([], planned)

    def test_every_surrogate_is_refused_on_both_hosts(self) -> None:
        for host, isabs in self.HOSTS:
            planned = [hex(point) for point in range(0xD800, 0xE000)
                       if self._reason(isabs, f"/srv/{chr(point)}") != INVALID]
            with self.subTest(host=host):
                self.assertEqual([], planned)

    def test_neighbouring_characters_are_still_planned_as_written(self) -> None:
        for host, isabs in self.HOSTS:
            for point in NEIGHBOURS:
                home = f"/srv/{chr(point)}"
                with self.subTest(host=host, point=hex(point)):
                    plan = self._plan(isabs, home)
                    self.assertIn(f'Environment="XDG_STATE_HOME={home}"\n', plan.artifact_text)
                    self.assertEqual(f"{home}/recursion", plan.state_dir)

    def test_the_default_and_relative_folders_answer_as_before(self) -> None:
        for host, isabs in self.HOSTS:
            with self.subTest(host=host):
                self.assertIn("Environment=XDG_STATE_HOME=%h/.local/state\n", self._plan(isabs, None).artifact_text)
                self.assertEqual(("request_invalid", "state_home_relative"), self._reason(isabs, "srv/\ufdd0"))


class LauncherNameFoldTests(unittest.TestCase):
    NAME = inject.ENV_CONTROL_SOCKET

    @staticmethod
    def _extract(parent, engine="grok"):
        """Run the Windows name check, with a stand-in for the value checks, which are not under test."""
        with mock.patch.object(launcher, "os", SimpleNamespace(name="nt")), \
                mock.patch.object(inject, "validate_guarded_mcp_env", lambda name, raw: raw):
            try:
                return launcher._extract_mcp_env(engine, parent, refused_fn=ValueError)
            except ValueError as refusal:
                return str(refusal)

    def test_a_kelvin_sign_is_not_a_spelling_of_the_control_socket(self) -> None:
        self.assertEqual("RECURSION_CONTROL_SOCKET", self.NAME)
        for lookalike in (self.NAME.replace("K", KELVIN), self.NAME.lower().replace("k", KELVIN)):
            self.assertEqual(self.NAME.lower(), lookalike.lower())  # what str.lower makes of it
            with self.subTest(lookalike=ascii(lookalike)):
                alone = {lookalike: "other"}
                self.assertEqual({}, self._extract(alone))
                self.assertEqual({lookalike: "other"}, alone)  # left for the child's allow-list to judge
                both = {lookalike: "other", self.NAME: "socket"}
                self.assertEqual({self.NAME: "socket"}, self._extract(both))
                self.assertEqual({lookalike: "other"}, both)

    def test_an_ascii_spelling_is_still_refused(self) -> None:
        for spelling in (self.NAME.lower(), self.NAME.title(), self.NAME[:-1] + "t"):
            for parent in ({spelling: "x"}, {spelling: "x", self.NAME: "y"}, {self.NAME: "y", spelling: "x"}):
                with self.subTest(parent=list(parent)):
                    self.assertEqual(f"child_env:{self.NAME}:env_name_ambiguous", self._extract(parent))

    def test_each_engines_own_name_is_still_folded(self) -> None:
        for engine, name in (("opencode", inject.ENV_OPENCODE_CONFIG), ("gemini_cli", inject.ENV_GEMINI_SETTINGS),
                             ("grok", inject.ENV_GROK_HOME), ("grok_build", inject.ENV_GROK_HOME)):
            with self.subTest(engine=engine):
                self.assertEqual(f"child_env:{name}:env_name_ambiguous", self._extract({name.lower(): "x"}, engine))


class RungNumberTests(unittest.TestCase):
    STATE = {"rung": "R1_chat", "n_agents": 1, "visible_nodes": 1, "alarm_rate_per_hr": 1.0, "pinned": False}

    def _refusal(self, fn, *args, **kwargs):
        try:
            fn(*args, **kwargs)
        except rungs.SupervisoryRungError as refusal:
            return refusal.code
        return "accepted"

    def test_a_forged_type_is_not_a_number(self) -> None:
        for forged in (_Forged(), _ForgedInt(1), _ForgedFloat(1.0)):
            with self.subTest(forged=type.__repr__(type(forged))):
                self.assertIs(False, rungs._number(forged))
                state = {**self.STATE, "alarm_rate_per_hr": forged}
                self.assertEqual(rungs.E_UX_ALARM_BUDGET, self._refusal(rungs.validate_rung_state, state))

    def test_a_value_no_finite_float_holds_is_refused(self) -> None:
        for value in (HUGE, -HUGE, 2**1024, math.nan, math.inf, -math.inf, True, "1", None, 1j):
            with self.subTest(value=repr(value)[:24]):
                self.assertIs(False, rungs._number(value))
        for sample, code in (("alarm_rate_per_hr", rungs.E_UX_ALARM_BUDGET), ("ut_ratio", rungs.E_JHM3_UT_CEILING)):
            with self.subTest(sample=sample):
                observe = rungs.SupervisoryRungController().observe
                self.assertEqual(code, self._refusal(observe, 1, 0.0, **{sample: HUGE}))

    def test_ordinary_numbers_are_still_numbers(self) -> None:
        for value in (0, -1, 1, 2**53 + 1, 2**1023, 0.0, -0.0, 5e-324, 1.7976931348623157e308):
            with self.subTest(value=repr(value)[:24]):
                self.assertIs(True, rungs._number(value))

    def test_no_type_is_compared_by_membership(self) -> None:
        for module in (launcher, rungs, persistence):
            tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
            found = [node.lineno for node in ast.walk(tree)
                     if isinstance(node, ast.Compare) and isinstance(node.left, ast.Call)
                     and isinstance(node.left.func, ast.Name) and node.left.func.id == "type"
                     and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops)]
            with self.subTest(module=module.__name__):
                self.assertEqual([], found)


if __name__ == "__main__":
    unittest.main()
