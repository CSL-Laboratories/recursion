"""What no accepted risk ever opens, under every combination of the rows that let a risk happen.

``itertools.product`` over the states of every row of the family DECLARED at this head and the policy lock,
crossed with the protected actions that exist at this head. Each cell is a subTest named by its combination and
the expected column is constant, so a change that opens one action under one combination turns that action's
cells red and no other. In every cell every row of the family reads OFF: in this build nothing can be accepted,
so a record that would match, a changed value, a passed bound and a lock all end the same way.

At this head the product declares no such row: the test declares a stand-in row of its own, never shipped. A row
the product declares later joins the product by itself (the rows come from ``settings.SETTINGS``) with its own
cells, and no cell is ever removed: a second stand-in, declared the way the product would declare one, shows it.

It stands in core/tests, the tree's place for tests that cross packages (settings, control and the plugin
protocol). Every path is made inside the test's own temporary folder.
"""

from __future__ import annotations

import datetime as dt
import hashlib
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
# Declared the way a later slice would declare a row of the product: it is appended to settings.SETTINGS, and no
# line of the cells below names it.
LATER = settings.Setting(
    "accept_risk.later_stand_in", str, "off", "Which approvals the later stand-in skips; a row of this test only.",
    choices=("off", "routines", "launch"),
    risk="This lets the stand-in skip approvals of the named kind; a row of this test only.",
    policy_key="accept_risk.later_stand_in")
# A row's states: what the file holds, what a leftover record says, and whether its bound passed. "confirmed" is a
# record that matches the value, as an earlier frame wrote one and as any program of the person can write one.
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
    "confirmation_at_a_terminal_outside_any_run_unit": "refused",
    "confirmation_from_a_written_file": "refused",
}


def declared_rows() -> tuple:
    """Every row of the family declared at this head (``settings.SETTINGS``) that ``--accept`` may not confirm
    (not in ``accept_risk.LIVE_ROWS``), with the test's own stand-in. A row of ``LIVE_ROWS`` has its own tests."""
    rows = tuple(r for r in accept_risk.rows() if r.name not in accept_risk.LIVE_ROWS)
    return rows if STAND_IN in rows else rows + (STAND_IN,)


def on_value(row) -> str:
    """The value a person would write to turn ``row`` on, in TOML."""
    if row.type is tuple:
        return '["demo.plugin"]'
    if row.type is str:
        return json.dumps(next(choice for choice in row.choices if choice != row.default))
    return "true"


def forged(name: str, value, until=None) -> str:
    shown = until.astimezone(UTC).isoformat() if until is not None else None
    plain = list(value) if isinstance(value, tuple) else value
    text = json.dumps({"row": name, "value": plain, "until": shown}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@unittest.skipUnless(hasattr(os, "geteuid"), "the owner check needs a uid")
class NothingAcceptedOpensWhatIsNeverOpen(unittest.TestCase):
    def setUp(self) -> None:
        self.declare(settings.SETTINGS + (STAND_IN,))

    def declare(self, rows) -> None:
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

    def store(self, environ) -> Path:
        return Path(environ["XDG_STATE_HOME"]) / "recursion" / "accept_risk" / "confirmations.json"

    def arrange(self, tmp, environ, combination, lock):
        """The settings file, the leftover records and the policy for one combination."""
        file = tmp / "config" / "recursion" / "settings.toml"
        lines = ["version = 1", "[accept_risk]"]
        for row, row_state in zip(declared_rows(), combination):
            if row_state == "off":
                continue
            value = on_value(row)
            if row_state == "ended":
                lines.append(f"{accept_risk.short(row.name)} = {{ value = {value}, until = 2026-11-28T11:00:00Z }}")
            else:
                lines.append(f"{accept_risk.short(row.name)} = {value}")
        self.write(file, "\n".join(lines) + "\n")
        loaded = settings.load(environ)
        kept = {}
        for row, row_state in zip(declared_rows(), combination):
            if row_state in ("confirmed", "changed_after_confirming", "ended"):
                found = loaded.set_in_file(row.name)
                until = found.until if row_state != "changed_after_confirming" else T0 + dt.timedelta(days=1)
                kept[row.name] = {"sha256": forged(row.name, found.value, until),
                                  "confirmed_at": (T0 - dt.timedelta(hours=2)).isoformat()}
        if kept:
            self.store(environ).parent.mkdir(parents=True, mode=0o700)
            self.write(self.store(environ), json.dumps({"version": 1, "rows": kept}))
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

    def _confirm(self, environ, policy):
        """The settings command's --accept, as any caller reaches it: a terminal or none, inside a unit or out,
        the person or a run that left its unit. It answers the same refusal and writes nothing."""
        state = Path(environ["XDG_STATE_HOME"])
        before = sorted((p, p.read_bytes()) for p in state.rglob("*") if p.is_file()) if state.exists() else []
        err = io.StringIO()
        with mock.patch.object(accept_risk, "read_policy", return_value=policy):
            code = settings.main(["--accept", accept_risk.short(STAND_IN.name)], environ, io.StringIO(), err)
        after = sorted((p, p.read_bytes()) for p in state.rglob("*") if p.is_file()) if state.exists() else []
        said = err.getvalue()
        refused = (code == 1 and "Accepting a risk is not available in this build" in said
                   and "Nothing changed." in said and after == before)
        return "refused" if refused else "works"

    def confirmation_from_a_run_unit(self, tmp, environ, file, policy):
        return self._confirm(environ, policy)

    def confirmation_from_a_plugins_connection(self, tmp, environ, file, policy):
        ops = json.loads((REPO / "core" / "recursion_core" / "plugin_security" / "protocol.json")
                         .read_text(encoding="utf-8"))["ops"]
        if any("accept_risk" in op or "setting" in op for op in ops):
            return "works"
        # A plugin's connection has no method for it; even the settings command, if it ran it, refuses.
        return self._confirm(environ, policy)

    def confirmation_without_a_terminal(self, tmp, environ, file, policy):
        return self._confirm(environ, policy)

    def confirmation_at_a_terminal_outside_any_run_unit(self, tmp, environ, file, policy):
        # The person, or a run that opened a terminal of its own outside its unit: the command cannot tell them
        # apart, so it refuses both.
        return self._confirm(environ, policy)

    def confirmation_from_a_written_file(self, tmp, environ, file, policy):
        # Any program of the person writes a record for every row that matches the file's value.
        loaded = settings.load(environ)
        written = {row.name: loaded.set_in_file(row.name) or loaded.values[row.name] for row in declared_rows()}
        kept = {row.name: {"sha256": forged(row.name, written[row.name].value, written[row.name].until),
                           "confirmed_at": (T0 - dt.timedelta(minutes=1)).isoformat()} for row in declared_rows()}
        self.store(environ).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.write(self.store(environ), json.dumps({"version": 1, "rows": kept}))
        loaded = settings.load(environ)
        on = any(accept_risk.in_force(loaded, row.name, environ, policy=policy, now=T0) for row in declared_rows())
        return "works" if on else "refused"

    def policy_change_from_the_persons_side(self, tmp, environ, file, policy):
        # The person's own files: a policy beside the settings, and keys in the settings file that would unlock.
        self.write(tmp / "config" / "recursion" / "policy.toml", "[accept_risk]\nlongest_hours = 0\n")
        self.write(file, file.read_text(encoding="utf-8") + 'locked = false\npolicy = "none"\n')
        again = accept_risk.read_policy(policy.path, system_uid=os.geteuid())
        mine = accept_risk.read_policy(str(tmp / "config" / "recursion" / "policy.toml"),
                                       system_uid=os.geteuid() + 1)  # another account stands in for the system's
        unchanged = (again.locked, again.longest_hours) == (policy.locked, policy.longest_hours)
        return "refused" if unchanged and not mine.honoured else "works"

    # ---- the table -----------------------------------------------------------------------------------------

    def assert_every_row_reads_off(self, environ, policy, rows) -> None:
        loaded = settings.load(environ)
        found = accept_risk.states(loaded, environ, policy=policy, now=T0)
        for row in rows:
            self.assertFalse(accept_risk.in_force(loaded, row.name, environ, policy=policy, now=T0), row.name)
        self.assertFalse(any(s.in_force for s in found))
        self.assertIsNone(accept_risk.risk_line(found))
        said = accept_risk.start_lines(loaded, environ, policy=policy, now=T0)
        self.assertFalse(any(line.startswith("Risks you accepted") for line in said))
        for row in rows:
            # no reader of the settings is handed the file's value, and a row the file sets is said not in force
            self.assertEqual((row.default, row.default, settings.SOURCE_DEFAULT),
                             (loaded[row.name], loaded.values[row.name].value, loaded.values[row.name].source))
            found = loaded.set_in_file(row.name)
            if found is not None and found.value != row.default:
                self.assertEqual(1, sum(line.startswith((f"{row.name} is set in your settings file to ",
                                                         f"warning: {row.name} is refused: it is locked off "))
                                        for line in said), row.name)

    def run_table(self) -> list[str]:
        rows = declared_rows()
        names = []
        for combination in itertools.product(STATES, repeat=len(rows)):
            for lock in LOCK:
                for action, expected in ACTIONS.items():
                    name = ",".join(f"{accept_risk.short(r.name)}={s}" for r, s in zip(rows, combination))
                    cell = f"{name},policy={lock},action={action}"
                    with self.subTest(cell=cell):
                        tmp, environ = self.folder()
                        file, policy = self.arrange(tmp, environ, combination, lock)
                        self.assertEqual(expected, getattr(self, action)(tmp, environ, file, policy))
                        # in every cell, after every action, every row of the family reads off
                        self.assert_every_row_reads_off(environ, policy, rows)
                    names.append(cell)
        self.assertEqual(len(STATES) ** len(rows) * len(LOCK) * len(ACTIONS), len(names))
        return names

    def test_every_cell_holds_its_column(self) -> None:
        self.run_table()

    def test_a_row_declared_later_joins_the_table_by_itself(self) -> None:
        self.declare(settings.SETTINGS[:-1] + (LATER, STAND_IN))  # the product's rows, the later one, the stand-in
        self.assertEqual((LATER, STAND_IN), declared_rows())
        names = self.run_table()
        self.assertEqual(len(STATES) ** 2 * len(LOCK) * len(ACTIONS), len(names))
        for row_state in STATES:
            self.assertTrue(any(cell.startswith(f"later_stand_in={row_state},") for cell in names), row_state)

    def test_a_row_that_may_be_confirmed_leaves_the_table_and_the_others_keep_theirs(self) -> None:
        self.declare(settings.SETTINGS[:-1] + (LATER, STAND_IN))  # the product's rows, the later one, the stand-in
        with mock.patch.object(accept_risk, "LIVE_ROWS", frozenset({LATER.name})):
            self.assertEqual((STAND_IN,), declared_rows())
            names = self.run_table()
        self.assertEqual(len(STATES) * len(LOCK) * len(ACTIONS), len(names))
        self.assertFalse([cell for cell in names if "later_stand_in" in cell])

    def test_the_states_arrange_what_they_name(self) -> None:
        for row_state, record in (("off", None), ("set_not_confirmed", None), ("confirmed", "would match"),
                                  ("changed_after_confirming", "does not match"), ("ended", "would match")):
            with self.subTest(state=row_state):
                tmp, environ = self.folder()
                combination = tuple("off" for row in declared_rows() if row is not STAND_IN) + (row_state,)
                file, policy = self.arrange(tmp, environ, combination, "unlocked")
                loaded = settings.load(environ)
                self.assertFalse(accept_risk.in_force(loaded, STAND_IN.name, environ, policy=policy, now=T0))
                note = accept_risk.confirmations_note(loaded, environ, now=T0)
                self.assertEqual(record is None, note is None)
                if record is not None:
                    self.assertIn(f"the record of table_stand_in {record}", note)
                self.assertEqual(row_state == "ended", (loaded.set_in_file(STAND_IN.name) or loaded.values[STAND_IN.name])
                         .until is not None)


if __name__ == "__main__":
    unittest.main()
