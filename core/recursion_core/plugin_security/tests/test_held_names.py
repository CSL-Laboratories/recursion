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

from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.manifest import parse_manifest
from recursion_core.plugin_security.tests.test_manifest_v1 import v1

REPO = Path(__file__).resolve().parents[4]
V1 = REPO / "schemas" / "plugin" / "v1"

TO_DAEMON = "call a plugin's host sends the daemon"
MESSAGE = "message type"
ORIGIN = "run origin"
PERMISSION = "permission"
RUNTIME = "runtime"
RECORD = "record kind"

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
    ("event", MESSAGE),
    ("guard", MESSAGE),
    ("surface.update", MESSAGE),
    ("trigger", ORIGIN),
    ("agent", ORIGIN),
    ("packet", ORIGIN),
    ("schedule", PERMISSION),
    ("memory", PERMISSION),
    ("computer", PERMISSION),
    ("wasm-component/1", RUNTIME),
    ("data/1", RUNTIME),
    ("trigger.v1", RECORD),
    ("agent.v1", RECORD),
    ("memory.lesson.v1", RECORD),
    ("work.packet.v1", RECORD),
    ("node.v1", RECORD),
)
# What each list held before this change: the new names come after these, in the table's order.
HELD_BEFORE = {
    TO_DAEMON: ("run.request", "computer.open", "computer.act", "computer.observe", "computer.close",
                "net.request", "net.connect"),
}
WORDS = hc.RESERVED_TEXT


def held(kind: str) -> tuple:
    return tuple(name for name, k in HELD if k == kind)


def host_schema() -> dict:
    return json.loads((V1 / "host.v1.json").read_text(encoding="utf-8"))


def manifest_reserved(group: str) -> dict:
    return json.loads((V1 / "manifest.v1.json").read_text(encoding="utf-8"))["$defs"]["reserved"]["$defs"][group]["$defs"]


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
        MESSAGE: (tuple(r["name"] for r in reserved["message_types"]), hc.RESERVED_MESSAGE_TYPES),
        ORIGIN: (tuple(r["name"] for r in reserved["run_origin"]), hc.RESERVED_RUN_ORIGINS),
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
        self.assertEqual({k for _, k in HELD}, set(listed()))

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


class UsedWhereItBelongs(unittest.TestCase):
    def test_each_held_name_used_is_refused_with_its_code_and_the_words(self):
        for name, kind in HELD:
            with self.subTest(name=name, kind=kind):
                if kind == TO_DAEMON:
                    core = FakeCore()
                    answer = hc.DaemonEnd("demo.plugin", core).receive(call(name))
                    self.assertEqual((answer["code"], answer["detail"]), ("call_reserved", f"{name}: {WORDS}"))
                    self.assertEqual(core.requests, [])
                elif kind == MESSAGE:
                    for receiver in hc.SIDES:
                        with self.assertRaises(hc.ChannelRefusal) as caught:
                            hc.check_message({"type": name}, receiver=receiver)
                        self.assertEqual((caught.exception.code, caught.exception.detail),
                                         ("message_reserved", f"{name}: {WORDS}"))
                elif kind == ORIGIN:
                    self.assertIn(name, hc.RESERVED_RUN_ORIGINS)
                    self.assertIn("no field is made", host_schema()["x-reserved"]["run_origin_about"])
                elif kind == RECORD:
                    self.assertTrue(manifest_reserved("record_kind")[name]["description"].strip())
                else:
                    self.assertIn(kind, (PERMISSION, RUNTIME))  # used only by being declared: below


class DeclaredOrOfferedByAPlugin(unittest.TestCase):
    def test_each_held_name_a_plugin_declares_or_offers_is_refused_at_load(self):
        for name, kind in HELD:
            with self.subTest(name=name, kind=kind):
                if kind == TO_DAEMON:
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
                    self.assertIn(kind, (MESSAGE, ORIGIN))  # a plugin declares no message type or origin
        host = hc.HostEnd({"registry": lambda: {"panels": []}, "surfaces": lambda: []})
        self.assertEqual(host.receive(call("registry"))["type"], "result", "a plugin offering no held name is refused")


if __name__ == "__main__":
    unittest.main()
