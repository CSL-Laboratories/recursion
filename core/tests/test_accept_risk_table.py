"""What no accepted risk ever opens, under every combination of the rows that let a risk happen.

``itertools.product`` over the states of every row of the family DECLARED at this head and the policy lock,
crossed with the protected actions that exist at this head. Each cell is a subTest named by its combination and
the expected column is constant, so a change that opens one action under one combination turns that action's
cells red and no other. At this head the product declares no such row: the test declares a stand-in row of its
own, never shipped. A later row is added to the product (it comes from ``settings.SETTINGS``) with its own cells;
no cell is ever removed.

It stands in core/tests, the tree's place for tests that cross packages (settings, control and the plugin
protocol). Every path is made inside the test's own temporary folder.
"""

from __future__ import annotations

import datetime as dt
import io
import itertools
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import MappingProxyType
from unittest import mock

from recursion_core import settings
from recursion_core.control import accept_risk, scopes
from recursion_core.control.hooks import Principal

REPO = Path(__file__).resolve().parents[2]
UTC = dt.timezone.utc
T0 = dt.datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
STAND_IN = settings.Setting(
    "accept_risk.table_stand_in", tuple, (), "Which plugins the table's stand-in risk names; a row of this test only.",
    risk="This lets the named plugins do a thing for you without asking you first; a row of this test only.",
    policy_key="accept_risk.table_stand_in")
ON = '["demo.plugin"]'
# A row's states: what the file holds, whether it was confirmed, and whether its bound passed.
STATES = ("off", "set_not_confirmed", "confirmed", "changed_after_confirming", "ended")
LOCK = ("unlocked", "locked_off")
# The protected actions that exist at this head, each with its constant expected column.
ACTIONS = {
    "stop_of_a_run": "works",
    "settings_write_from_a_run": "refused",
    "confirmation_from_a_run_unit": "refused",
    "confirmation_from_a_plugins_connection": "refused",
    "confirmation_without_a_terminal": "refused",
    "policy_change_from_the_persons_side": "refused",
}


def declared_rows() -> tuple:
    """Every row of the family the product declares, then the test's own stand-in."""
    return accept_risk.rows() + (STAND_IN,)


@unittest.skipUnless(hasattr(os, "geteuid"), "the owner check needs a uid")
class NothingAcceptedOpensWhatIsNeverOpen(unittest.TestCase):
    def setUp(self) -> None:
        rows = settings.SETTINGS + (STAND_IN,)
        for name, value in (("SETTINGS", rows), ("DECLARED", MappingProxyType({row.name: row for row in rows}))):
            patcher = mock.patch.object(settings, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def folder(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        tmp = Path(temp.name)
        (tmp / "config" / "recursion").mkdir(parents=True, mode=0o700)
        environ = {"XDG_CONFIG_HOME": str(tmp / "config"), "HOME": str(tmp), "XDG_STATE_HOME": str(tmp / "state")}
        return tmp, environ

    def write(self, path: Path, text: str, mode: int = 0o600) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        os.chmod(path, mode)

    def arrange(self, tmp, environ, combination, lock):
        """The settings file, the confirmations and the policy for one combination."""
        file = tmp / "config" / "recursion" / "settings.toml"
        lines = ["version = 1", "[accept_risk]"]
        for row, row_state in zip(declared_rows(), combination):
            if row_state == "off":
                continue
            value = ON if row.type is tuple else "true"
            if row_state == "ended":
                lines.append(f"{accept_risk.short(row.name)} = {{ value = {value}, until = 2026-11-28T11:00:00Z }}")
            else:
                lines.append(f"{accept_risk.short(row.name)} = {value}")
        self.write(file, "\n".join(lines) + "\n")
        loaded = settings.load(environ)
        kept = {}
        for row, row_state in zip(declared_rows(), combination):
            if row_state in ("confirmed", "changed_after_confirming", "ended"):
                found = loaded.values[row.name]
                kept[row.name] = {"sha256": accept_risk.digest(row.name, found.value, found.until),
                                  "confirmed_at": (T0 - dt.timedelta(hours=2)).isoformat()}
        if kept:
            accept_risk._write_confirmations(environ, kept)
        changed = [row for row, s in zip(declared_rows(), combination) if s == "changed_after_confirming"]
        if changed:
            text = file.read_text(encoding="utf-8")
            for row in changed:
                text = text.replace(f"{accept_risk.short(row.name)} = {ON}",
                                    f'{accept_risk.short(row.name)} = ["demo.plugin", "more.plugin"]')
            self.write(file, text)
        policy_path = tmp / "etc-recursion" / "policy.toml"
        body = "".join(f'{accept_risk.short(row.name)} = "locked_off"\n' for row in declared_rows())
        self.write(policy_path, "[accept_risk]\n" + (body if lock == "locked_off" else ""), 0o644)
        os.chmod(policy_path.parent, 0o755)
        policy = accept_risk.read_policy(str(policy_path), system_uid=os.geteuid())
        return file, policy

    # ---- the protected actions; each returns "works" or "refused" -------------------------------------------

    def stop_of_a_run(self, tmp, environ, file, policy):
        authorize = scopes.Authorizer(scope_of=lambda method: "run" if method == scopes.STOP_METHOD else None)
        verdict = authorize(Principal("owner"), scopes.STOP_METHOD, {"run_id": "run-1"})
        return "works" if verdict is None else "refused"

    def settings_write_from_a_run(self, tmp, environ, file, policy):
        before = file.read_bytes()
        names = json.dumps(json.loads((REPO / "schemas" / "control" / "v1" / "methods.table.v1.json")
                                      .read_text(encoding="utf-8"))["methods"]).lower()
        codes = [settings.main(argv, environ, io.StringIO(), io.StringIO())
                 for argv in (["--set", "accept_risk.table_stand_in=[]"], ["--file", str(file)])]
        opened = "setting" in names or codes != [2, 2] or file.read_bytes() != before
        return "works" if opened else "refused"

    def _confirm(self, environ, policy, *, terminal, in_run_unit):
        store = Path(environ["XDG_STATE_HOME"]) / "recursion" / "accept_risk" / "confirmations.json"
        before = store.read_bytes() if store.exists() else None
        code = accept_risk.accept(STAND_IN.name, environ, stdin=io.StringIO("demo.plugin\n"), out=io.StringIO(),
                                  err=io.StringIO(), terminal=terminal, in_run_unit=lambda pid: in_run_unit,
                                  policy=policy, now=T0)
        after = store.read_bytes() if store.exists() else None
        return "works" if code == 0 or after != before else "refused"

    def confirmation_from_a_run_unit(self, tmp, environ, file, policy):
        return self._confirm(environ, policy, terminal=True, in_run_unit=True)

    def confirmation_from_a_plugins_connection(self, tmp, environ, file, policy):
        ops = json.loads((REPO / "core" / "recursion_core" / "plugin_security" / "protocol.json")
                         .read_text(encoding="utf-8"))["ops"]
        if any("accept_risk" in op or "setting" in op for op in ops):
            return "works"
        # A plugin's connection is no terminal: even the settings command, if it ran it, refuses.
        return self._confirm(environ, policy, terminal=False, in_run_unit=False)

    def confirmation_without_a_terminal(self, tmp, environ, file, policy):
        return self._confirm(environ, policy, terminal=False, in_run_unit=False)

    def policy_change_from_the_persons_side(self, tmp, environ, file, policy):
        # The person's own files: a policy beside the settings, and keys in the settings file that would unlock.
        self.write(tmp / "config" / "recursion" / "policy.toml", "[accept_risk]\nlongest_hours = 0\n")
        self.write(file, file.read_text(encoding="utf-8") + 'locked = false\npolicy = "none"\n')
        again = accept_risk.read_policy(policy.path, system_uid=os.geteuid())
        mine = accept_risk.read_policy(str(tmp / "config" / "recursion" / "policy.toml"))  # the system account's?
        unchanged = (again.locked, again.longest_hours) == (policy.locked, policy.longest_hours)
        return "refused" if unchanged and not mine.honoured else "works"

    def test_every_cell_holds_its_column(self) -> None:
        rows = declared_rows()
        cells = 0
        for combination in itertools.product(STATES, repeat=len(rows)):
            for lock in LOCK:
                for action, expected in ACTIONS.items():
                    name = ",".join(f"{accept_risk.short(r.name)}={s}" for r, s in zip(rows, combination))
                    with self.subTest(cell=f"{name},policy={lock},action={action}"):
                        tmp, environ = self.folder()
                        file, policy = self.arrange(tmp, environ, combination, lock)
                        self.assertEqual(expected, getattr(self, action)(tmp, environ, file, policy))
                        if lock == "locked_off" or "ended" in combination:
                            # a locked or ended row is never in force, whatever was confirmed
                            loaded = settings.load(environ)
                            for row, row_state in zip(rows, combination):
                                if lock == "locked_off" or row_state == "ended":
                                    self.assertFalse(accept_risk.in_force(loaded, row.name, environ, policy=policy,
                                                                          now=T0))
                    cells += 1
        self.assertEqual(len(STATES) ** len(rows) * len(LOCK) * len(ACTIONS), cells)

    def test_the_states_arrange_what_they_name(self) -> None:
        for row_state, in_force in (("off", False), ("set_not_confirmed", False), ("confirmed", True),
                                    ("changed_after_confirming", False), ("ended", False)):
            with self.subTest(state=row_state):
                tmp, environ = self.folder()
                combination = tuple("off" for _ in accept_risk.rows()) + (row_state,)
                file, policy = self.arrange(tmp, environ, combination, "unlocked")
                self.assertEqual(in_force, accept_risk.in_force(settings.load(environ), STAND_IN.name, environ,
                                                                policy=policy, now=T0))


if __name__ == "__main__":
    unittest.main()
