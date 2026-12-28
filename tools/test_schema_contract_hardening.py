"""Boundary cases for the published v1 schemas and their local readers."""

import json
import re
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "schemas/plugin/v1"
SETTINGS = ROOT / "schemas/settings/v1/settings.v1.json"

# The tools runner does not require an installed product.
sys.path[:0] = [str(ROOT), str(ROOT / "core")]
try:
    from recursion_core import settings
    from recursion_core.plugin_security import host_channel, manifest
    from recursion_core.plugin_security.errors import Refused
    from recursion_core.plugin_security.limits import MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES
finally:
    del sys.path[:2]


def read(path):
    return json.loads(path.read_text(encoding="ascii"))


def fixture(name):
    return read(PLUGIN / "fixtures/good" / name)


def patterns(value):
    if isinstance(value, dict):
        if isinstance(value.get("pattern"), str):
            yield value["pattern"]
        for child in value.values():
            yield from patterns(child)
    elif isinstance(value, list):
        for child in value:
            yield from patterns(child)


class SchemaTests(unittest.TestCase):
    def test_draft_2020_12(self):
        for path in (PLUGIN / "manifest.v1.json", PLUGIN / "install.v1.json",
                     PLUGIN / "host.v1.json", SETTINGS):
            with self.subTest(schema=path.name):
                schema = read(path)
                self.assertEqual(schema["$schema"], Draft202012Validator.META_SCHEMA["$id"])
                Draft202012Validator.check_schema(schema)
                for pattern in patterns(schema):
                    re.compile(pattern)


class ManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.validator = Draft202012Validator(read(PLUGIN / "manifest.v1.json"))

    def setUp(self):
        self.doc = fixture("manifest.v1/h02-network-and-credential.json")

    def check(self, valid):
        raw = json.dumps(self.doc, sort_keys=True, separators=(",", ":")).encode("ascii")
        if valid:
            manifest.parse_manifest(raw)
        else:
            with self.assertRaises(Refused):
                manifest.parse_manifest(raw)
        self.assertEqual(self.validator.is_valid(self.doc), valid)

    def destinations(self, valid, invalid):
        for expected, values in ((True, valid), (False, invalid)):
            for destination in values:
                with self.subTest(destination=destination):
                    self.doc["network_destinations"] = [destination]
                    self.check(expected)

    def test_labels(self):
        label = "a" * 63
        self.destinations(
            ["1.a", label + ".test", "a." + label, "a." + label + ".test"],
            [label + "a.test", "a." + label + "a", "a." + label + "a.test",
             "a.2nd", "127.0.0.1", "a.example\n"],
        )

    def test_hostname_length_excludes_port(self):
        host = ("a" * 63 + ".") * 3 + "b" * 61
        self.destinations([host, host + ":65535"], [host + "c", host + "c:1"])

    def test_ports(self):
        self.destinations(
            ["a.b:" + p for p in ("1", "9999", "10000", "59999", "60000", "64999",
                                  "65000", "65499", "65500", "65529", "65530", "65535")],
            ["a.b:" + p for p in ("0", "01", "00080", "65536", "65540", "66000", "99999", "1\n")],
        )

    def paths(self, valid, invalid):
        original = self.doc["files"]
        for expected, values in ((True, valid), (False, invalid)):
            for path in values:
                with self.subTest(path=path):
                    self.doc["files"] = {**original, path: self.doc["artifact_sha256"]}
                    self.check(expected)

    def test_each_path_segment(self):
        part = "a" * 255
        self.paths([part, part + "/" + part, "a/" + part + "/b"],
                   [part + "x", part + "x/b", "a/" + part + "x/b", "a/" + part + "x"])

    def test_portable_paths(self):
        self.paths(["dir/a.b", "console", "com10.txt", "dir/lpt0", "a/manifest.json"],
                   ["dir./a", "a.", "CoN", "sub/PRN.log", "AUX.txt/a", "nul", "com1.x",
                    "a/Lpt9", "MANIFEST.json", "manifest.SIG/f", "dir/file\n"])


class HostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Use the same local reference resolver as the wire tests, including wall.v1.
        old_path = sys.path[:]
        try:
            sys.path.insert(0, str(ROOT))
            from conformance.wire_client import SchemaSet
            cls.validator = SchemaSet(PLUGIN).validator("host.v1.json")
        finally:
            sys.path[:] = old_path

    def test_hello_options_belong_to_opposite_senders(self):
        wall = fixture("host.v1/h13-host-hello-with-wall.json")
        daemon = fixture("host.v1/h09-daemon-hello-gil-check.json")
        plain = fixture("host.v1/h01-hello.json")
        for message, receiver in ((wall, "daemon"), (daemon, "host"), (plain, "host"), (plain, "daemon")):
            host_channel.check_message(message, receiver=receiver)
            self.assertTrue(self.validator.is_valid(message))
        for policy in ("on", "off"):
            with self.subTest(gil_check=policy):
                mixed = dict(wall, gil_check=policy)
                for receiver in ("daemon", "host"):
                    with self.assertRaises(host_channel.ChannelRefusal):
                        host_channel.check_message(mixed, receiver=receiver)
                self.assertFalse(self.validator.is_valid(mixed))

    def check_size(self, field, limit):
        # The final quartet can represent one, two or three bytes.
        for size in range(limit - 1, limit + 4):
            with self.subTest(field=field, size=size):
                text = "A" * ((4 * size + 2) // 3) + "=" * (-size % 3)
                message = {"type": "load", "plugin_id": "ab", "manifest_b64": "", "files": {"plugin.py": ""}}
                if field == "manifest_b64":
                    message[field] = text
                else:
                    message["files"]["plugin.py"] = text
                if size <= limit:
                    host_channel.check_message(message, receiver="host")
                else:
                    with self.assertRaises(host_channel.ChannelRefusal) as caught:
                        host_channel.check_message(message, receiver="host")
                    self.assertEqual(caught.exception.code, "load_too_large")
                self.assertEqual(self.validator.is_valid(message), size <= limit)

    def test_manifest_byte_limit(self):
        self.check_size("manifest_b64", MAX_MANIFEST_BYTES)

    def test_file_byte_limit(self):
        self.check_size("files", MAX_ARTIFACT_BYTES)


class InstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.validator = Draft202012Validator(read(PLUGIN / "install.v1.json"))

    def check_reserved(self, key, valid, invalid):
        for expected, values in ((True, valid), (False, invalid)):
            for value in values:
                with self.subTest(key=key, value=value):
                    reserved = {key: [value]}
                    if expected:
                        manifest.ReservedEffects(**reserved)
                    else:
                        with self.assertRaises(Refused):
                            manifest.ReservedEffects(**reserved)
                    self.assertEqual(self.validator.is_valid({"reserved": reserved}), expected)

    def test_reserved_host_names(self):
        host = ("a" * 63 + ".") * 3 + "b" * 61
        self.check_reserved("hosts", ["1.a", host, "mail.example"],
                            ["mail.example:80", "Mail.example", "a.1", "a.b\n", "localhost",
                             "a" * 64 + ".b", host + "c"])

    def test_reserved_prefixes(self):
        self.check_reserved("credential_prefixes", ["a", "a./:_-", "a" * 128],
                            ["A", "1abc", "a b", "a\n", "a" * 129])


class SettingsTests(unittest.TestCase):
    def test_plugin_tier_keys(self):
        validator = Draft202012Validator(read(SETTINGS))
        for name in ("ab", "a" * 64, "some.plugin"):
            with self.subTest(valid=name):
                plugins = {name: {"look": "model_sets"}}
                doc = {"version": 1, "tiers": {"first_tier": {"plugins": plugins}}}
                _, caps, notes = settings._take_plugin_tiers(doc)
                self.assertTrue(validator.is_valid(doc))
                self.assertEqual(dict(caps[name]), {"look": "model_sets"})
                self.assertEqual(notes, [])
        for name in ("a", "a" * 65, "A.bad", "ab\n", "a b"):
            with self.subTest(skipped=name):
                plugins = {name: {"look": "model_sets"}}
                doc = {"version": 1, "tiers": {"first_tier": {"plugins": plugins}}}
                _, caps, notes = settings._take_plugin_tiers(doc)
                self.assertTrue(validator.is_valid(doc))
                self.assertNotIn(name, caps)
                self.assertEqual(len(notes), 1)
                self.assertEqual(notes[0].code, settings.UNKNOWN_KEY)
                self.assertTrue(notes[0].warns)


if __name__ == "__main__":
    unittest.main()
