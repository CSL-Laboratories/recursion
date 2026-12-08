"""Every name held for the core, in ONE table of data, and each refused the same way wherever it can come.

A held name is held so that no plugin takes it first; nothing behind it is built. Used where it belongs, it
is refused with its code and the words 'reserved; not available in this release' (a held runtime keeps its
own words); declared or offered by a plugin, it is refused at load the same way. ``HELD`` below is the one
table: the schemas, the code and the README's table are each held equal to it, row by row and by count.

Evidence classes: in-process only; no plugin host program, no socket, no process.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from recursion_core.plugin_security import PROTOCOL
from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.manifest import parse_manifest
from recursion_core.plugin_security.tests.test_manifest_v1 import v1

REPO = Path(__file__).resolve().parents[4]
V1 = REPO / "schemas" / "plugin" / "v1"

TO_DAEMON = "call a plugin's host sends the daemon"
TO_HOST = "call the daemon sends a plugin's host"
MESSAGE = "message type"
ORIGIN = "run origin"
EVENT = "event type"
PERMISSION = "permission"
RUNTIME = "runtime"
RECORD = "record kind"
FIELD = "manifest field, listed only"

# THE TABLE: every held name and its kind, each list in its own order.
HELD = (
    ("run.request", TO_DAEMON),
    ("computer.open", TO_DAEMON),
    ("computer.act", TO_DAEMON),
    ("computer.observe", TO_DAEMON),
    ("computer.close", TO_DAEMON),
    ("net.request", TO_DAEMON),
    ("net.connect", TO_DAEMON),
    ("run.input", TO_DAEMON),
    ("unit.stop", TO_DAEMON),
    ("event.append", TO_DAEMON),
    ("engine.register", TO_DAEMON),
    ("routine.propose", TO_DAEMON),
    ("occurrence.report", TO_DAEMON),
    ("process.start", TO_DAEMON),
    ("process.run", TO_DAEMON),
    ("levers.read", TO_DAEMON),
    ("levers.move", TO_DAEMON),
    ("levers.propose", TO_DAEMON),
    ("levers.propose_rule", TO_DAEMON),
    ("prefs.put", TO_DAEMON),
    ("prefs.get", TO_DAEMON),
    ("computer.snapshot", TO_HOST),
    ("computer.perform", TO_HOST),
    ("run.ended", TO_HOST),
    ("admission.check", TO_HOST),
    ("run.brief", TO_HOST),
    ("event", MESSAGE),
    ("guard", MESSAGE),
    ("surface.update", MESSAGE),
    ("trigger", ORIGIN),
    ("agent", ORIGIN),
    ("packet", ORIGIN),
    ("levers.changed", EVENT),
    ("schedule", PERMISSION),
    ("memory", PERMISSION),
    ("computer", PERMISSION),
    ("levers", PERMISSION),
    ("wasm-component/1", RUNTIME),
    ("data/1", RUNTIME),
    ("trigger.v1", RECORD),
    ("agent.v1", RECORD),
    ("memory.lesson.v1", RECORD),
    ("work.packet.v1", RECORD),
    ("node.v1", RECORD),
    ("session.v1", RECORD),
    ("routine.record.v1", RECORD),
    ("node.receipt.v1", RECORD),
    ("tuning_rules", FIELD),
)
# What each list held before this change: the new names come after these, in the table's order.
HELD_BEFORE = {
    TO_DAEMON: ("run.request", "computer.open", "computer.act", "computer.observe", "computer.close",
                "net.request", "net.connect"),
    PERMISSION: ("schedule", "memory", "computer"),
    RECORD: ("trigger.v1", "agent.v1", "memory.lesson.v1", "work.packet.v1", "node.v1"),
}
# The words each record kind held before keeps, word for word.
RECORD_WORDS_BEFORE = {
    "trigger.v1": "What starts a scheduled or event-driven run.",
    "agent.v1": "A persistent agent: its name, its instructions and what it may do.",
    "memory.lesson.v1": "One lesson a persistent agent keeps between runs.",
    "work.packet.v1": "A unit of work handed from one node to another.",
    "node.v1": "A machine that takes part in running work.",
}
WORDS = hc.RESERVED_TEXT


def held(kind: str) -> tuple:
    return tuple(name for name, k in HELD if k == kind)


def host_schema() -> dict:
    return json.loads((V1 / "host.v1.json").read_text(encoding="utf-8"))


def manifest_reserved(group: str) -> dict:
    return json.loads((V1 / "manifest.v1.json").read_text(encoding="utf-8"))["$defs"]["reserved"]["$defs"][group]["$defs"]


def changes_entries(schema_file: str) -> list:
    """Each entry of CHANGES.md for one schema file, newest first: (its draft number, its heading, its words)."""
    text = (V1 / "CHANGES.md").read_text(encoding="utf-8")
    entries = []
    for part in text.split("\n## ")[1:]:
        heading, _, body = part.partition("\n")
        if heading.startswith(f"`{schema_file}` "):
            found = re.search(r"`1\.0-draft\.(\d+)`", heading)
            entries.append((int(found.group(1)) if found else None, "## " + heading, " ".join(body.split())))
    return entries


# Words by which an entry would speak of other changes and their numbers: an entry says what its own step is.
OTHER_CHANGES_WORDS = ("open change", "no change holds", "first number")


def call(name: str, id_: int = 4) -> dict:
    return {"type": "call", "id": id_, "name": name, "args": {}}


class FakeCore:
    def __init__(self):
        self.requests = []

    def client_for(self, caller):
        return lambda request: self.requests.append(request) or b"{}"


class Looked(dict):
    """A handler table that records every lookup: a refused call must not look at it at all."""

    def __init__(self, **handlers):
        super().__init__(**handlers)
        self.looked_up = []

    def get(self, key, default=None):
        self.looked_up.append(key)
        return super().get(key, default)

    def __getitem__(self, key):
        self.looked_up.append(key)
        return super().__getitem__(key)


def listed() -> dict:
    """Each kind's names as the schemas and the code list them: (schema, code)."""
    reserved = host_schema()["x-reserved"]
    return {
        TO_DAEMON: (tuple(r["name"] for r in reserved["call_names"]), hc.RESERVED_CALL_NAMES),
        TO_HOST: (tuple(r["name"] for r in reserved.get("daemon_call_names", ())),
                  getattr(hc, "RESERVED_DAEMON_CALL_NAMES", ())),
        MESSAGE: (tuple(r["name"] for r in reserved["message_types"]), hc.RESERVED_MESSAGE_TYPES),
        ORIGIN: (tuple(r["name"] for r in reserved["run_origin"]), hc.RESERVED_RUN_ORIGINS),
        EVENT: (tuple(r["name"] for r in reserved.get("event_types", ())), getattr(hc, "RESERVED_EVENT_TYPES", ())),
        PERMISSION: (tuple(manifest_reserved("permission")), None),
        RUNTIME: (tuple(manifest_reserved("runtime")), None),
        RECORD: (tuple(manifest_reserved("record_kind")), None),
    }


class OneTable(unittest.TestCase):
    def test_the_table_is_every_held_name_of_the_schemas_and_the_code(self):
        self.assertEqual(len(HELD), len(set(name for name, _ in HELD)), "a name is held twice")
        for kind, (schema, code) in listed().items():
            with self.subTest(kind=kind):
                self.assertEqual(schema, held(kind))
                if code is not None:
                    self.assertEqual(code, held(kind))
        self.assertEqual({k for _, k in HELD} - {FIELD}, set(listed()))

    def test_each_list_keeps_the_names_it_held_and_appends_the_new_ones_in_order(self):
        for kind, before in HELD_BEFORE.items():
            schema, code = listed()[kind]
            for where, names in (("schema", schema), ("code", code)):
                if names is None:
                    continue
                with self.subTest(kind=kind, where=where):
                    self.assertEqual(names[:len(before)], before)
                    self.assertEqual(names[len(before):], held(kind)[len(before):])
                    self.assertGreater(len(names), len(before), "nothing was appended")

    def test_the_readme_table_has_every_row_of_the_table_by_count_and_name(self):
        text = (V1 / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Names held for the core", text)
        section = text.split("## Names held for the core", 1)[1].split("\n## ", 1)[0]
        rows = re.findall(r"^\| `([^`]+)` \| ([^|]+?) \| ([^|]+?) \|$", section, flags=re.M)
        self.assertEqual(len(rows), len(HELD))
        self.assertEqual([(name, kind) for name, kind, _ in rows], list(HELD))
        self.assertIn(WORDS, section)


class RecordKinds(unittest.TestCase):
    def test_the_new_record_kinds_follow_the_five_whose_words_stay(self):
        kinds = manifest_reserved("record_kind")
        self.assertEqual(tuple(kinds)[5:], ("session.v1", "routine.record.v1", "node.receipt.v1"))
        for name, words in RECORD_WORDS_BEFORE.items():
            self.assertEqual(kinds[name], {"description": words})


class UsedWhereItBelongs(unittest.TestCase):
    def test_each_held_name_used_is_refused_with_its_code_and_the_words(self):
        for name, kind in HELD:
            with self.subTest(name=name, kind=kind):
                if kind == TO_DAEMON:
                    core = FakeCore()
                    answer = hc.DaemonEnd("demo.plugin", core).receive(call(name))
                    self.assertEqual((answer["code"], answer["detail"]), ("call_reserved", f"{name}: {WORDS}"))
                    self.assertEqual(core.requests, [])
                elif kind == TO_HOST:
                    handlers = Looked(**{name: lambda *a: self.fail("a held name ran")})
                    answer = hc.HostEnd({}).receive(call(name))
                    self.assertEqual((answer["code"], answer["detail"]), ("call_reserved", f"{name}: {WORDS}"))
                    self.assertEqual(handlers.looked_up, [])
                elif kind == MESSAGE:
                    for receiver in hc.SIDES:
                        with self.assertRaises(hc.ChannelRefusal) as caught:
                            hc.check_message({"type": name}, receiver=receiver)
                        self.assertEqual((caught.exception.code, caught.exception.detail),
                                         ("message_reserved", f"{name}: {WORDS}"))
                elif kind == EVENT:
                    self.assertIn(name, hc.RESERVED_EVENT_TYPES)
                    self.assertIn("no field is made", host_schema()["x-reserved"]["event_types_about"])
                    self.assertNotIn(name, set(hc.MESSAGE_TYPES) | set(hc.RESERVED_MESSAGE_TYPES) | set(hc.CALL_NAMES))
                    self.assertRegex(name, r"^[a-z]+(\.[a-z_]+)?$")  # a subscription's form in api.v1.json
                elif kind == ORIGIN:
                    self.assertIn(name, hc.RESERVED_RUN_ORIGINS)
                    self.assertIn("no field is made", host_schema()["x-reserved"]["run_origin_about"])
                elif kind == RECORD:
                    self.assertTrue(manifest_reserved("record_kind")[name]["description"].strip())
                elif kind == FIELD:
                    manifest = json.loads((V1 / "manifest.v1.json").read_text(encoding="utf-8"))
                    self.assertNotIn(name, manifest["properties"], "a listed field is built now")
                    self.assertNotIn(name, hc.RESERVED_CALL_NAMES + hc.RESERVED_DAEMON_CALL_NAMES)
                else:
                    self.assertIn(kind, (PERMISSION, RUNTIME))  # used only by being declared: below


class TheSideThatSendsEach(unittest.TestCase):
    """The daemon's names are a list of their own: the pinned sentence that each name of call_names is sent by a
    host stays true, and each name is refused at the end that is to receive it, and only there."""

    def test_a_name_the_daemon_sends_is_refused_at_the_host_and_is_unknown_at_the_daemon(self):
        names = held(TO_HOST)
        self.assertTrue(names)
        for name in names:
            with self.subTest(name=name):
                handlers = Looked(**{name: lambda *a: self.fail("a held name ran")})
                host = hc.HostEnd({})
                host._handlers = handlers  # offered after the end was made: the refusal still comes first
                answer = host.receive({"type": "call", "id": 5, "name": name, "args": {"Not A Name": 1}})
                self.assertEqual((answer["code"], answer["id"]), ("call_reserved", 5))
                self.assertEqual(handlers.looked_up, [])
                core = FakeCore()
                at_daemon = hc.DaemonEnd("demo.plugin", core).receive(call(name))
                self.assertEqual((at_daemon["code"], at_daemon["detail"]), ("call_unknown", name))
                self.assertEqual(core.requests, [])

    def test_the_two_lists_share_no_name_and_neither_names_a_core_op_or_a_call_of_the_list(self):
        to_daemon, to_host = set(hc.RESERVED_CALL_NAMES), set(hc.RESERVED_DAEMON_CALL_NAMES)
        self.assertTrue(to_host)
        self.assertEqual(to_daemon & to_host, set())
        self.assertEqual(to_host & set(hc.CALL_NAMES), set())
        self.assertEqual(to_host & set(PROTOCOL["ops"]), set(), "a name the daemon sends is a csl-core/v0 op")
        self.assertEqual(to_host & set(hc.MESSAGE_TYPES), set())

    def test_the_daemons_list_has_its_own_about_and_the_hosts_sentence_stays(self):
        reserved = host_schema()["x-reserved"]
        about = reserved["daemon_call_names_about"]
        self.assertIn("the daemon is to send to a plugin's host", about)
        self.assertIn(WORDS, about)
        self.assertIn("each reserved call name here is sent by a plugin's host to the daemon", reserved["about"])
        for row in reserved["daemon_call_names"]:
            self.assertEqual(sorted(row), ["about", "name"])
            self.assertTrue(row["about"].strip())


class DeclaredOrOfferedByAPlugin(unittest.TestCase):
    def test_each_held_name_a_plugin_declares_or_offers_is_refused_at_load(self):
        for name, kind in HELD:
            with self.subTest(name=name, kind=kind):
                if kind in (TO_DAEMON, TO_HOST):
                    ran = []
                    with self.assertRaises(hc.ChannelRefusal) as caught:
                        hc.HostEnd({"registry": lambda: 1, name: lambda *a: ran.append(a)})
                    self.assertEqual((caught.exception.code, caught.exception.detail), ("call_reserved", f"{name}: {WORDS}"))
                    self.assertEqual(ran, [])
                elif kind == PERMISSION:
                    with self.assertRaises(Refused) as caught:
                        parse_manifest(v1(runtime="python-sandboxed/1", permissions=(name,)))
                    self.assertEqual(caught.exception.code, "permission_reserved")
                    self.assertEqual(caught.exception.detail, f"{name} is {WORDS}")
                elif kind == RUNTIME:
                    with self.assertRaises(Refused) as caught:
                        parse_manifest(v1(runtime=name))
                    self.assertEqual(caught.exception.code, "runtime_reserved")
                    self.assertIn(caught.exception.detail, manifest_reserved("runtime")[name]["description"])
                elif kind == RECORD:
                    manifest = json.loads((V1 / "manifest.v1.json").read_text(encoding="utf-8"))
                    self.assertNotIn("record_kinds", manifest["properties"], "a field declares record kinds now")
                else:
                    self.assertIn(kind, (MESSAGE, ORIGIN, EVENT, FIELD))  # declared nowhere yet
        host = hc.HostEnd({"registry": lambda: {"panels": []}, "surfaces": lambda: []})
        self.assertEqual(host.receive(call("registry"))["type"], "result", "a plugin offering no held name is refused")


class AHeldPermissionIsAnsweredFirst(unittest.TestCase):
    """A held permission beside a name no release knows is answered as held, in either place of the list:
    the held name is checked before the list is checked for an unknown name or for its order."""

    def test_a_held_permission_is_refused_reserved_before_an_unknown_name_beside_it(self):
        for name in held(PERMISSION):
            for permissions in ((name, "no-such-permission"), ("no-such-permission", name), ("run", name)):
                with self.subTest(permission=name, permissions=permissions):
                    with self.assertRaises(Refused) as caught:
                        parse_manifest(v1(runtime="python-sandboxed/1", permissions=permissions))
                    self.assertEqual((caught.exception.code, caught.exception.detail),
                                     ("permission_reserved", f"{name} is {WORDS}"))


class EachStepIsWrittenDown(unittest.TestCase):
    """CHANGES.md's own rule: while a schema is 1.0-draft.N, any change bumps N and is listed with what it
    breaks. The newest entry of a changed schema says the number its file carries, a number above the one
    before, and speaks of its own step only."""

    def assert_newest_entry_is_the_files_number(self, schema_file: str) -> None:
        version = json.loads((V1 / schema_file).read_text(encoding="utf-8"))["x-version"]
        entries = changes_entries(schema_file)
        self.assertGreaterEqual(len(entries), 2)
        (number, heading, words), (before, _, _) = entries[0], entries[1]
        self.assertTrue(heading.startswith(f"## `{schema_file}` is `{version}` ("), heading)
        self.assertEqual(f"1.0-draft.{number}", version)
        self.assertGreater(number, before)
        self.assertIn("What it breaks:", words)
        for other in OTHER_CHANGES_WORDS:
            self.assertNotIn(other, words)

    def test_the_manifests_newest_entry_is_the_number_its_file_carries(self):
        self.assert_newest_entry_is_the_files_number("manifest.v1.json")

    def test_the_host_channels_newest_entry_is_its_number_and_speaks_of_its_own_step_only(self):
        self.assert_newest_entry_is_the_files_number("host.v1.json")


if __name__ == "__main__":
    unittest.main()
