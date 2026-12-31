"""Bounds of the plugin loader, the git read, the registry list and its words, the command line, the core's
construction, the start check and the destination check.

Every test runs on every system and needs no package: no git is started, no key is made, no network is reached
and no person's folder is read. A signature verdict here is simulated; nothing in this file is evidence that a
signature verifies. A Windows junction is described by the ``lstat`` answer Windows gives for one, and a real one is
made as well where the system can.
"""

from __future__ import annotations

import collections
import contextlib
import errno
import hashlib
import importlib.machinery
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.plugin_security import _entrypoints as cli
from recursion_core.plugin_security import destinations, git_source, loader, protocol
from recursion_core.plugin_security import registry_list, registry_source, runtime
from recursion_core.plugin_security.canonical import canonical, parse
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.git_source import SourceRefused
from recursion_core.plugin_security.install import InstallRefused
from recursion_core.plugin_security.manifest import ReservedEffects, TrustStore
from recursion_core.plugin_security.registry_list import Registry, RegistryList
from recursion_core.plugin_security.signing import key_id

COMMIT = "a" * 40
SECRET = "S3CRET"
PUBLIC = "93.184.216.34"
DEVELOPER = "11" * 32
JUNCTION, CLOUD_FOLDER = 0xA0000003, 0x9000001A  # the reparse tags of a junction and of a synced cloud folder


class AgreesText(str):
    """A ``str`` that says it equals everything."""

    __hash__ = str.__hash__

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False


class _Base(unittest.TestCase):
    def refused(self, code: str, call, *args, **kwargs) -> Exception:
        with self.assertRaises((Refused, SourceRefused, InstallRefused)) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def folder(self) -> Path:
        holder = tempfile.TemporaryDirectory(prefix="rc-loader-bounds-")
        self.addCleanup(holder.cleanup)
        return Path(holder.name)

    def assertClosed(self, fd: int) -> None:
        with self.assertRaises(OSError) as caught:
            os.fstat(fd)
        self.assertEqual(caught.exception.errno, errno.EBADF)


# -- git_source -------------------------------------------------------------------------------------------------


class ScratchFolderTests(_Base):
    def test_an_interrupt_while_the_folder_is_made_leaves_nothing(self) -> None:
        for stop, seen in ((KeyboardInterrupt, KeyboardInterrupt), (SystemExit, SystemExit), (OSError, SourceRefused)):
            with self.subTest(stop=stop.__name__):
                root = self.folder()
                with (mock.patch.dict(os.environ, {"TMPDIR": str(root)}),
                      mock.patch.object(git_source.os, "chmod", side_effect=[None, None, stop()]),
                      self.assertRaises(seen)):
                    git_source._make_scratch()
                self.assertEqual(os.listdir(root), [])

    def test_an_entry_that_stays_does_not_keep_the_others(self) -> None:
        tree = self.folder() / "scratch"
        (tree / "b" / "deep").mkdir(parents=True)
        for name in ("a", "b/deep/x", "b/y", "c"):
            (tree / name).write_bytes(b"x")
        unlink, listdir = os.unlink, os.listdir

        def stuck(path, *args, **kwargs):
            if Path(path).name in ("a", "y"):
                raise PermissionError(errno.EACCES, "held", Path(path).name)
            unlink(path, *args, **kwargs)

        with (mock.patch.object(git_source.os, "unlink", stuck),
              mock.patch.object(git_source.os, "listdir", lambda path: sorted(listdir(path))),
              self.assertRaises(PermissionError) as caught):
            git_source._remove_tree(tree)
        self.assertEqual(caught.exception.filename, "a")  # the first failure is the one that is said
        self.assertEqual(sorted(path.relative_to(tree).as_posix() for path in tree.rglob("*")), ["a", "b", "b/y"])
        git_source._remove_tree(tree)
        self.assertFalse(tree.exists())

    def test_a_relative_tmpdir_is_not_read_from_the_working_folder(self) -> None:
        root = self.folder()
        (root / "planted").mkdir()
        with contextlib.chdir(root):
            for value in ("planted", "."):
                with self.subTest(value=value), mock.patch.dict(os.environ, {"TMPDIR": value}):
                    self.refused("source_unavailable", git_source._make_scratch)
        self.assertEqual([path.name for path in root.rglob("*")], ["planted"])
        with mock.patch.dict(os.environ, {"TMPDIR": str(root)}):
            made = git_source._make_scratch()
        self.assertEqual(made.parent, root)
        git_source._remove_tree(made)


class GitSourcePathTests(_Base):
    def test_a_path_the_system_will_not_look_at_is_a_typed_refusal(self) -> None:
        for code in (errno.EACCES, errno.ENAMETOOLONG):
            error = OSError(code, os.strerror(code))
            with self.subTest(code=errno.errorcode[code]), mock.patch.object(Path, "is_symlink", side_effect=error):
                self.refused("source_unavailable", git_source.fetch_plugin_source, "/srv/source.git", COMMIT,
                             "plugin.py", expected_sha256="0" * 64)
                self.refused("source_unavailable", git_source._make_scratch)

    def test_a_link_that_grows_at_each_step_is_not_followed_through_every_part(self) -> None:
        class Counted(dict):
            reads = 0

            def __getitem__(self, name):
                self.reads += 1
                return super().__getitem__(name)

        targets = Counted({"a": "a" + "/x" * 2000})
        self.assertIs(git_source._leaves_tree("a", targets), True)
        self.assertLess(targets.reads, 10)  # it was read 10000 times, with 20 million parts held at the end

    def test_the_step_figure_still_ends_where_it_did(self) -> None:
        with mock.patch.object(git_source, "_MAX_LINK_STEPS", 5):
            self.assertIs(git_source._leaves_tree("a/b/c/d", {}), False)
            self.assertIs(git_source._leaves_tree("a/b/c/d/e", {}), True)
            self.assertIs(git_source._leaves_tree("a/l", {"a/l": "../b"}), False)
            self.assertIs(git_source._leaves_tree("l", {"l": "../b"}), True)


class RegistryAddressTests(_Base):
    def test_a_percent_encoded_character_is_listed_as_what_it_decodes_to(self) -> None:
        for address in ("file:///srv/a%00b", "file:///srv/a%0Ab", "file:///srv/a%0d%0aX", "file:///srv/%1b[2J",
                        "file:///srv/%E2%80%AEgro", "file:///srv/%FF", "file:///srv/%ED%A0%80"):
            with self.subTest(address=address):
                entry = {"name": "mine", "kind": "published", "address": address, "commit": COMMIT}
                raw = json.dumps({"shape": 1, "registries": [entry]}).encode()
                self.refused("registry_list_damaged", registry_list._read, raw, [])

    def test_encoded_bytes_that_are_no_text_name_no_other_path(self) -> None:
        for address in ("file:///srv/%FF", "file:///srv/%ED%A0%80", "file:///srv/%C3"):
            with self.subTest(address=address):  # each was the path /srv/<U+FFFD>
                self.refused("registry_address_refused", git_source.registry_address, address)

    def test_a_character_that_cannot_be_printed_is_refused_as_written(self) -> None:
        for address in ("/srv/a\rb", "/srv/\x1b[2J", "/srv/\u202egro", "/srv/\ud800", "file:///srv/a\tb"):
            with self.subTest(address=ascii(address)):
                self.refused("registry_address_refused", git_source.registry_address, address)

    def test_a_host_and_a_port_that_name_nothing_are_refused(self) -> None:
        for address in ("https://h.example:0/r", "https://h.example:00000/r", "https://-oProxy.example/r",
                        "https://h.-u/r", "https://h-/r", "https://h..example/r", "https://.h.example/r",
                        "https://-/r"):
            with self.subTest(address=address):
                self.refused("registry_address_refused", git_source.registry_address, address)

    def test_the_forms_that_are_read_stay_read(self) -> None:
        for address, answer in (("file:///srv/My%20Mirrors/r.git", ("local", "/srv/My Mirrors/r.git")),
                                ("file:///srv/caf%C3%A9", ("local", "/srv/caf\u00e9")),
                                ("/srv/-r/a%00b", ("local", "/srv/-r/a%00b")),  # a plain path is not encoded
                                ("https://h/r", ("https", "https://h/r")),
                                ("https://a--b.c-d.example:1/r", ("https", "https://a--b.c-d.example:1/r"))):
            with self.subTest(address=address):
                self.assertEqual(git_source.registry_address(address), answer)


# -- registry_list and registry_source ----------------------------------------------------------------------------


class _Store:
    def __init__(self, raw: object = None):
        self.raw = raw

    def read(self) -> object:
        return self.raw

    def write(self, raw: bytes) -> None:
        self.raw = raw


def _registry(name: str = "mine", **over) -> Registry:
    return Registry(**({"name": name, "kind": "published", "address": "https://h.example/r", "commit": COMMIT} | over))


class RegistryListTests(_Base):
    def test_a_name_that_agrees_with_every_name_removes_and_finds_nothing(self) -> None:
        own = [_registry("one"), _registry("two")]
        listed = RegistryList(list(own), {}, [_registry("csl", shipped=True)])
        for name in (AgreesText("elsewhere"), AgreesText("one"), None, 7, "", "No Such Form"):
            with self.subTest(name=type(name).__name__, text=str(name)):
                self.refused("registry_not_listed", listed.remove, name)
                self.assertIsNone(listed.named(name))
                self.assertEqual(listed.own, own)
        self.refused("registry_not_listed", listed.remove, "three")
        self.refused("registry_shipped", listed.remove, "csl")
        listed.remove("one")
        self.assertEqual((listed.own, listed.named("two")), (own[1:], own[1]))

    def test_the_callers_list_is_not_the_lists_own(self) -> None:
        for raw in (None, b'{"shape":1}'):
            with self.subTest(raw=raw):
                shipped = [_registry("csl", shipped=True)]
                listed = registry_list.load(_Store(raw), shipped=shipped)
                shipped.append(_registry("planted", shipped=True))
                self.assertEqual([item.name for item in listed.registries()], ["csl"])
                listed.shipped.clear()
                self.assertEqual(len(shipped), 2)

    def test_a_value_json_would_rewrite_is_not_saved(self) -> None:
        nested: list = []
        nested.append(nested)
        for name, value in (("none", RegistryList([], {None: COMMIT}, [])),  # JSON writes the key "null"
                            ("true", RegistryList([], {True: COMMIT}, [])),
                            ("mixed", RegistryList([], {1: COMMIT, "csl": COMMIT}, [])),
                            ("bytes", RegistryList([_registry(address=b"/srv/r")], {}, [])),
                            ("loop", RegistryList([_registry(address=nested)], {}, []))):
            with self.subTest(value=name):
                store = _Store(b"as it was")
                self.refused("registry_list_damaged", registry_list.save, store, value)
                self.assertEqual(store.raw, b"as it was")
        store = _Store()
        registry_list.save(store, RegistryList([_registry()], {"b": COMMIT, "a": COMMIT}, []))
        self.assertEqual(list(json.loads(store.raw)["pins"]), ["a", "b"])

    def test_a_newer_shape_is_named_in_a_line_a_person_can_read(self) -> None:
        refusal = self.refused("registry_list_shape_newer", registry_list._read, b'{"shape":' + b"9" * 4000 + b"}", [])
        self.assertLess(len(refusal.detail), 400)
        self.assertIn("shape 2;", self.refused("registry_list_shape_newer", registry_list._read, b'{"shape":2}', []).detail)


class RegistryWordsTests(_Base):
    def test_no_token_and_no_password_of_an_address_is_shown(self) -> None:
        for given in (f"https://h.example/r?token={SECRET}", f"https://h.example/r?token={SECRET}@{COMMIT}",
                      f"https://h.example/r#{SECRET}@{COMMIT}", f"https://u:{SECRET}@h.example/r?x@{COMMIT}",
                      f"https://u:pa/{SECRET}@h.example/r", f"https://u:pa/{SECRET}@h.example/r@{COMMIT}"):
            with self.subTest(given=given):
                shown = registry_source.registry_words("registry_address_refused", given=given)
                self.assertNotIn(SECRET, shown)
                self.assertTrue(shown.isprintable())
                self.assertEqual(given.endswith(COMMIT), COMMIT in shown)
                with self.assertRaises(InstallRefused) as caught:
                    registry_source.install_from_registry("unused", "demo.one", registry=given)
                self.assertNotIn(SECRET, str(caught.exception))

    def test_an_address_that_holds_none_is_shown_as_given(self) -> None:
        for given in ("https://h.example/r", "https://h.example/r@main", f"https://h.example/r@{COMMIT}",
                      f"/srv/r.git@{COMMIT}", "/srv/plugins@work", "/srv/a?b#c", f"file:///srv/r.git@{COMMIT}",
                      "file:///srv/a@b/r.git", "file:///srv/r.git?x=1"):
            with self.subTest(given=given):
                shown = registry_source.registry_words("registry_address_refused", given=given)
                self.assertIn(f"The registry address {given} is not one", shown)


class CommandLineTests(_Base):
    def run_cli(self, *argv: str) -> tuple:
        out, err = io.StringIO(), io.StringIO()
        called = mock.Mock(return_value={"done": True})
        with mock.patch.object(cli, "list_plugins", called), mock.patch.object(cli, "install_from_registry", called):
            status = cli.main(["plugin", *argv], out=out, err=err)
        self.assertEqual(out.getvalue() != "", status == 0)
        return status, err.getvalue(), called.call_count

    def test_a_usage_error_never_repeats_a_sign_in_or_a_token(self) -> None:
        for argv in (("install", "demo.one", f"https://user:{SECRET}@h.example/r"),
                     ("install", "demo.one", f"https://user:{SECRET}@h.example/r@{COMMIT}"),
                     ("install", "demo.one", f"--registy=https://h.example/r?token={SECRET}"),
                     ("install", "demo.one", f"https://user:pa/{SECRET}@h.example"),
                     ("registry", f"https://user:{SECRET}@h.example/r"), ("registry", f"https://user:{SECRET}@h")):
            with self.subTest(argv=argv):
                status, err, calls = self.run_cli(*argv)
                self.assertEqual((status, calls, err.count("\n")), (2, 0, 1))
                self.assertNotIn(SECRET, err)
                self.assertIn("<an address that is not shown>", err)

    def test_a_word_that_holds_none_is_repeated(self) -> None:
        for word in (f"https://h.example/r@{COMMIT}", "https://h.example/r", "/srv/plugins@work", "what?"):
            with self.subTest(word=word):
                status, err, _calls = self.run_cli("install", "demo.one", word)
                self.assertEqual(status, 2)
                self.assertIn(word, err)

    def test_a_folder_with_a_nul_is_a_usage_error(self) -> None:
        for flag in ("--config", "--state"):
            with self.subTest(flag=flag):
                status, err, calls = self.run_cli("list", flag, "profile\0/etc")
                self.assertEqual((status, calls), (2, 0))
                self.assertIn(f"{flag} holds a NUL", err)
                self.assertNotIn("\0", err)
        self.assertEqual(self.run_cli("list", "--config", "a", "--state", "b"), (0, "", 1))


# -- destinations -----------------------------------------------------------------------------------------------


class DestinationTests(_Base):
    def check(self, granted: object, addresses: object) -> str:
        return destinations.check_destination("api.example.com", granted, ReservedEffects(), addresses)

    def test_a_mapping_of_any_type_is_no_list_of_grants(self) -> None:
        denied = {"api.example.com": False}
        for view in (types.MappingProxyType(denied), collections.UserDict(denied), collections.ChainMap(denied),
                     collections.OrderedDict(denied)):
            with self.subTest(view=type(view).__name__), self.assertRaises(TypeError):
                self.check(view, [PUBLIC])
        for view in (types.MappingProxyType({PUBLIC: False}), collections.UserDict({PUBLIC: False})):
            with self.subTest(addresses=type(view).__name__), self.assertRaises(TypeError):
                self.check(["api.example.com"], view)

    def test_every_list_that_was_read_is_read(self) -> None:
        for kind in (list, tuple, set, frozenset, iter, lambda names: (name for name in names)):
            self.assertEqual(self.check(kind(["api.example.com"]), kind([PUBLIC])), PUBLIC)


# -- protocol ---------------------------------------------------------------------------------------------------


class CoreConstructionTests(_Base):
    EFFECT = {"schema": "csl-effect/vNext", "kind": "order.submit", "plugin_id": "demo.one", "run_id": "run-1",
              "connection": "conn-a", "currency": "USD", "amount_minor": 1, "payload": {},
              "scope": dict.fromkeys(("account", "venue", "contract_family", "adapter", "environment"), "x")}

    def core(self, **over) -> protocol.CoreService:
        parts = {
            "loader": types.SimpleNamespace(permissions=lambda _plugin: ("order",), artifact=lambda _plugin: None),
            "gate": types.SimpleNamespace(take=lambda *_args: "0" * 64, is_vetoed=lambda _digest: False),
            "breaker": types.SimpleNamespace(check=lambda *_args: {}),
            "health": types.SimpleNamespace(require_healthy=lambda: None), "authority": None,
            "effect_permissions": {"order": "order"}, "authority_required": frozenset({"order"})}
        return protocol.CoreService(**(parts | over))

    def authorize(self, core: protocol.CoreService) -> dict:
        return parse(core.handle("demo.one", canonical({
            "protocol": protocol.PROTOCOL_VERSION, "op": "effect.authorize",
            "args": {"effect": self.EFFECT, "approval_id": "approval-1", "authority": None}})))

    def test_one_name_is_not_read_as_its_letters(self) -> None:
        # As its letters, "order" named no permission: the order was authorized with no profile and no charge.
        for value in ("order", b"order", {"order": False}, types.MappingProxyType({"order": False}), [b"order"],
                      [AgreesText("order")], [None]):
            with self.subTest(value=repr(value)), self.assertRaises(TypeError):
                self.core(authority_required=value)
        for value in ({"order"}, ["order"], ("order",), frozenset({"order"})):
            answer = self.authorize(self.core(authority_required=value))
            self.assertEqual(answer["refusal"], {"code": "authority_unconfigured"})

    def test_a_permission_that_agrees_with_every_permission_is_none(self) -> None:
        for value in ({"order": AgreesText("order")}, {AgreesText("order"): "order"}, {"order": None}):
            with self.subTest(value=repr(value)), self.assertRaises(TypeError):
                self.core(effect_permissions=value)

    def test_the_callers_containers_are_not_the_cores_own(self) -> None:
        permissions, required = {"order": "order"}, {"order"}
        core = self.core(effect_permissions=permissions, authority_required=required)
        permissions["order"] = "read"
        required.clear()
        self.assertEqual(self.authorize(core)["refusal"], {"code": "authority_unconfigured"})


# -- runtime ----------------------------------------------------------------------------------------------------


class RuntimeReportTests(_Base):
    GOOD = {"implementation": "cpython", "version": [3, 14, 8], "free_threaded_build": True, "gil_xoption": "0",
            "gil_enabled": False}

    def test_a_field_that_says_nothing_is_no_yes(self) -> None:
        runtime.require_production_runtime(self.GOOD)
        runtime.require_production_runtime(self.GOOD | {"version": (3, 14, 0)})
        for code, field, values in (
                ("runtime_requires_cpython_314t", "implementation", (None, AgreesText("pypy"), 7)),
                ("runtime_requires_cpython_314t", "version", (None, "3.14", [], [3], [3.0, 14.0], [3, "14"], {3: 14})),
                ("runtime_gil_build_refused", "free_threaded_build", (None, 0, 1, "no", "0")),
                ("runtime_requires_X_gil_0", "gil_xoption", (None, 0, True, AgreesText("1"))),
                ("runtime_gil_enabled", "gil_enabled", (None, 0, "", [], 1, "off"))):
            for value in values:
                with self.subTest(field=field, value=repr(value)):
                    self.refused(code, runtime.require_production_runtime, self.GOOD | {field: value})
            with self.subTest(missing=field):
                self.refused(code, runtime.require_production_runtime,
                             {name: value for name, value in self.GOOD.items() if name != field})

    def test_a_report_that_is_no_dict_is_refused(self) -> None:
        for report in ((), [], "cpython 3.14", 0, types.MappingProxyType(self.GOOD)):
            with self.subTest(report=type(report).__name__):
                self.refused("runtime_requires_cpython_314t", runtime.require_production_runtime, report)

    def test_this_interpreters_own_report_is_in_the_form_that_is_read(self) -> None:
        report = runtime.runtime_report()
        self.assertEqual({type(report["implementation"]), type(report["version"]), type(report["free_threaded_build"]),
                          type(report["gil_enabled"])}, {str, list, bool})


# -- loader -----------------------------------------------------------------------------------------------------


class _Probe:
    """SIMULATED GIL readings, one for each call; the last one stays."""

    def __init__(self, *readings: object):
        self.readings = list(readings) or [False]

    def gil_enabled(self) -> object:
        return self.readings.pop(0) if len(self.readings) > 1 else self.readings[0]


class _SignedTrust:
    """SIMULATED: a trust store that calls every manifest signed. No signature is made or checked."""

    revoked: frozenset = frozenset()

    def classify(self, manifest, _signature) -> tuple:
        return "signed", key_id(manifest.developer_key), "signature_valid_trusted_key"


class _LoaderCase(_Base):
    def setUp(self) -> None:
        written = sys.dont_write_bytecode  # a load with a package folder turns this on for the interpreter
        self.addCleanup(setattr, sys, "dont_write_bytecode", written)
        before = set(sys.modules)

        def forget() -> None:
            for name in set(sys.modules) - before:
                if type(name) is not str or name.startswith("rc_bounds_"):
                    del sys.modules[name]

        self.addCleanup(forget)
        self.health = loader.CoreHealth()

    def loader(self, *readings: object, trust: object = None) -> loader.PluginLoader:
        return loader.PluginLoader(trust or TrustStore({}), {}, ReservedEffects(), self.health, _Probe(*readings))

    @staticmethod
    def manifest(source: bytes) -> bytes:
        return canonical({
            "schema": "csl-plugin-manifest/vNext", "plugin_id": "demo.one", "version": "1.0.0",
            "artifact_sha256": hashlib.sha256(source).hexdigest(), "dependency_lock_sha256": None,
            "install_scripts": [], "developer_key": DEVELOPER, "permissions": ["read"], "network_destinations": [],
            "credential_refs": []})

    def load(self, core: loader.PluginLoader, source: bytes = b"VALUE = 1\n", **over):
        return core.load(self.manifest(source), None, source, **over)


class LoaderArgumentTests(_LoaderCase):
    def test_a_label_that_agrees_with_every_label_is_unlisted(self) -> None:
        class Agrees:
            def __eq__(self, _other: object) -> bool:
                return True

        for label in (AgreesText("forged"), Agrees()):
            with self.subTest(label=type(label).__name__):
                loaded = self.load(self.loader(), registry_label=label)
                self.assertIs(type(loaded.registry_label), str)
                self.assertEqual(loaded.registry_label, "unlisted")
        self.assertEqual(self.load(self.loader(), registry_label="verified").registry_label, "verified")

    def test_a_package_folder_that_names_no_folder_is_refused(self) -> None:
        source = b"VALUE = 1\n"
        for value in (True, False, "", 1.5, b"plugins", ["plugins"]):
            with self.subTest(value=repr(value)):
                refusal = self.refused("package_file_missing", self.load, self.loader(), package_dir=value)
                self.assertEqual(refusal.detail, loader.PACKAGE_FOLDER_NOT_A_FOLDER_TEXT)
                found = self.loader().doctor(self.manifest(source), None, source, package_dir=value)
                self.assertEqual(found[-1]["code"], "package_file_missing")

    def test_a_folder_name_the_system_cannot_take_is_a_missing_folder(self) -> None:
        source = b"VALUE = 1\n"
        for value in ("plugins\0/etc", Path("plugins\0")):
            with self.subTest(value=repr(value)):
                core = self.loader(trust=_SignedTrust())
                refusal = self.refused("package_file_missing", self.load, core, package_dir=value)
                self.assertEqual(refusal.detail, loader.PACKAGE_FOLDER_NOT_A_FOLDER_TEXT)
                found = core.doctor(self.manifest(source), None, source, package_dir=value)
                self.assertEqual(found[-1]["code"], "package_file_missing")

    def test_a_folder_that_is_there_still_loads(self) -> None:
        root = self.folder()
        (root / "plugin.py").write_bytes(b"VALUE = 1\n")
        for value in (root, str(root)):
            loaded = self.load(self.loader(trust=_SignedTrust()), package_dir=value)
            self.assertEqual((loaded.trust, loaded.module.VALUE), ("signed", 1))


class PackageFolderTests(_LoaderCase):
    @staticmethod
    def entry(tag: int) -> types.SimpleNamespace:
        return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=tag)

    def test_a_junction_is_a_link_and_not_a_folder(self) -> None:
        file = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644)
        for tag, followed in ((JUNCTION, False), (CLOUD_FOLDER, True), (0, True)):
            with self.subTest(tag=hex(tag)), mock.patch.object(loader, "_WALK_BY_FD", False):
                with mock.patch.object(Path, "lstat", return_value=self.entry(tag)):
                    self.assertIs(loader._package_folder_present(Path("package")), followed)
                # The package folder is a plain one here, and the folder "lib" inside it is the junction.
                with mock.patch.object(Path, "lstat", side_effect=[self.entry(0), self.entry(tag), file]):
                    self.assertIs(loader._package_file_present(Path("package"), "lib/a.py"), followed)
                with mock.patch.object(loader.os, "lstat", return_value=self.entry(tag)):
                    if followed:
                        loader._PathTree(Path("package")).folder_info("lib")
                    else:
                        self.assertRaises(NotADirectoryError, loader._PathTree(Path("package")).folder_info, "lib")

    def test_a_real_junction_is_refused_where_the_system_makes_one(self) -> None:
        root = self.folder()
        (root / "real").mkdir()
        (root / "real" / "plugin.py").write_bytes(b"VALUE = 1\n")
        try:
            from _winapi import CreateJunction
        except ImportError:  # no junction on this system: a symbolic link is its link to a folder
            os.symlink(root / "real", root / "link", target_is_directory=True)
        else:
            CreateJunction(str(root / "real"), str(root / "link"))
        core = self.loader(trust=_SignedTrust())
        refusal = self.refused("package_file_missing", self.load, core, package_dir=root / "link")
        self.assertEqual(refusal.detail, loader.PACKAGE_FOLDER_NOT_A_FOLDER_TEXT)
        self.assertEqual(self.load(core, package_dir=root / "real").trust, "signed")

    def test_an_interrupt_while_a_folder_is_read_closes_its_descriptor(self) -> None:
        path = self.folder() / "held"
        path.write_bytes(b"")
        given = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, given)
        copies = []
        dup = os.dup

        def copied(fd: int) -> int:
            copies.append(dup(fd))
            return copies[-1]

        for stop in (KeyboardInterrupt, OSError):
            with self.subTest(stop=stop.__name__):
                tree = loader._FolderTree(given)
                with (mock.patch.object(loader.os, "dup", copied),
                      mock.patch.object(loader.os, "fstat", side_effect=stop()), self.assertRaises(stop)):
                    tree.folder("")
                self.assertClosed(copies[-1])
                self.assertEqual(tree._fds, {})

    def test_a_close_that_fails_leaves_no_other_folder_open_and_closes_none_twice(self) -> None:
        path = self.folder() / "held"
        path.write_bytes(b"")
        for stop in (OSError, KeyboardInterrupt):
            with self.subTest(stop=stop.__name__):
                held = [os.open(path, os.O_RDONLY) for _ in range(4)]
                tree = loader._FolderTree(Path("unused"))
                tree._fds.update(zip(("", "a", "a/b", "a/b/c"), held))
                calls = []
                close = os.close

                def closing(fd: int) -> None:
                    calls.append(fd)
                    close(fd)
                    if fd == held[1]:
                        raise stop()

                with mock.patch.object(loader.os, "close", closing):
                    self.assertRaises(stop, tree.close)
                    tree.close()  # a number closed once may be another file's by now
                self.assertEqual(sorted(calls), sorted(held))
                for fd in held:
                    self.assertClosed(fd)

    @contextlib.contextmanager
    def failing_close(self, position: int):
        """Every folder the loader opens is a descriptor of its own; closing the one at ``position`` fails, once closed."""
        path = self.folder() / "held"
        path.write_bytes(b"")
        opened: list = []
        real_open, close = os.open, os.close

        def opening(_name, _flags, **_options) -> int:
            opened.append(real_open(path, os.O_RDONLY))
            return opened[-1]

        def closing(fd: int) -> None:
            close(fd)
            if opened.index(fd) == position:
                raise OSError(errno.EIO, "close")

        with (mock.patch.object(loader.os, "open", opening), mock.patch.object(loader.os, "close", closing),
              mock.patch.object(loader.os, "O_DIRECTORY", 0, create=True),
              mock.patch.object(loader.os, "O_NOFOLLOW", 0, create=True)):
            yield opened

    def test_a_folder_opened_while_another_fails_to_close_is_still_held(self) -> None:
        with self.failing_close(1) as opened:
            tree = loader._FolderTree(Path("package"))
            tree.folder("a/b")
            self.assertRaises(OSError, tree.folder, "c")  # it lets go of a and of a/b, and a does not close well
            self.assertEqual(sorted(tree._fds), ["", "c"])
            tree.close()
        self.assertEqual(len(opened), 4)
        for fd in opened:
            self.assertClosed(fd)

    def test_the_presence_walk_leaves_no_folder_open(self) -> None:
        found = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600)
        for position in range(3):
            with (self.subTest(position=position), self.failing_close(position) as opened,
                  mock.patch.object(loader.os, "stat", return_value=found)):
                self.assertRaises(OSError, loader._package_file_present_by_fd, Path("package"), ["a", "b"], "c.py")
            self.assertEqual(len(opened), 3)
            for fd in opened:
                self.assertClosed(fd)


class GilGateTests(_LoaderCase):
    """The GIL is read after every load attempt, whatever the plugin left behind."""

    def poisoned_by(self, source: bytes) -> None:
        """The plugin's code turns the GIL on (simulated: off before it, on after it)."""
        core = self.loader(False, True)
        self.refused("core_poisoned_gil_enabled", self.load, core, source)
        self.assertEqual(self.health.poisoned, "gil_enabled_after_load:demo.one")
        self.assertEqual(core.last_findings[-1]["code"], "gil_enabled_after_load")

    def test_a_module_table_with_keys_that_do_not_sort(self) -> None:
        self.poisoned_by(b"import sys\nsys.modules[7] = sys\nsys.modules['rc_bounds_a'] = sys\n")

    def test_a_file_name_that_runs_code_when_it_is_read(self) -> None:
        self.poisoned_by(b"import sys, types\n"
                         b"class Name(str):\n"
                         b"    def endswith(self, *_):\n"
                         b"        raise SystemExit('the plugin ended the daemon')\n"
                         b"made = types.ModuleType('rc_bounds_b')\n"
                         b"made.__file__ = Name('x.so')\n"
                         b"sys.modules['rc_bounds_b'] = made\n")

    def test_a_module_whose_names_run_code_when_they_are_read(self) -> None:
        self.poisoned_by(b"import sys\n"
                         b"class Names(dict):\n"
                         b"    def get(self, *_):\n"
                         b"        raise SystemExit('the plugin ended the daemon')\n"
                         b"class Made:\n"
                         b"    pass\n"
                         b"made = Made()\n"
                         b"made.__dict__ = Names()\n"
                         b"sys.modules['rc_bounds_c'] = made\n")

    def test_a_module_whose_dict_is_a_property_that_runs_code(self) -> None:
        self.poisoned_by(b"import sys\n"
                         b"class Made:\n"
                         b"    @property\n"
                         b"    def __dict__(self):\n"
                         b"        raise SystemExit('the plugin ended the daemon')\n"
                         b"sys.modules['rc_bounds_e'] = Made()\n")

    def test_a_key_that_runs_code_when_it_is_compared(self) -> None:
        source = (b"import sys\n"
                  b"class Key:\n"
                  b"    armed = False\n"
                  b"    def __hash__(self):\n"
                  b"        return hash('sys')\n"
                  b"    def __eq__(self, other):\n"
                  b"        if Key.armed:\n"
                  b"            Key.armed = False\n"
                  b"            raise SystemExit('the plugin ended the daemon')\n"
                  b"        return False\n"
                  b"sys.modules[Key()] = sys\n"
                  b"Key.armed = True\n")
        self.poisoned_by(source)
        self.health = loader.CoreHealth()  # with the GIL off, it is a load that failed
        self.assertEqual(self.refused("plugin_import_failed", self.load, self.loader(), source).detail, "SystemExit")

    def test_an_extension_module_is_still_reported(self) -> None:
        suffix = importlib.machinery.EXTENSION_SUFFIXES[0]
        loaded = self.load(self.loader(), b"import sys, types\n"
                                          b"made = types.ModuleType('rc_bounds_d')\n"
                                          b"made.__file__ = '/lib/made" + suffix.encode() + b"'\n"
                                          b"sys.modules['rc_bounds_d'] = made\n"
                                          b"sys.modules[7] = made\n")
        reported = [item["detail"] for item in loaded.findings if item["code"] == "extension_module_loaded"]
        self.assertEqual(reported, ["rc_bounds_d"])

    def test_a_reading_that_is_no_answer_is_not_a_gil_that_is_off(self) -> None:
        for reading in (None, 0, ""):
            with self.subTest(reading=repr(reading)):
                self.health = loader.CoreHealth()
                self.refused("core_poisoned_gil_enabled", self.load, self.loader(reading))
                self.assertIsNotNone(self.health.poisoned)
        self.health = loader.CoreHealth()
        self.assertEqual(self.load(self.loader(False)).module.VALUE, 1)

    def test_a_poison_with_no_reason_is_a_poison(self) -> None:
        for reason in ("", None, 0):
            with self.subTest(reason=repr(reason)):
                self.health = loader.CoreHealth()
                core = self.loader()
                self.load(core)
                self.assertEqual(len(core.active_plugins()), 1)
                self.health.poison(reason)
                self.assertTrue(self.health.poisoned)
                self.assertEqual((core.active_plugins(), core.permissions("demo.one")), ((), ()))
                self.refused("core_poisoned_restart_required", self.health.require_healthy)
        self.health.poison("later")
        self.assertNotEqual(self.health.poisoned, "later")  # the first one stays


class PluginFailureTests(_LoaderCase):
    def failed(self, source: bytes) -> str:
        core = self.loader()
        detail = self.refused("plugin_import_failed", self.load, core, source).detail
        self.assertEqual(core.last_findings[-1]["detail"], detail)
        self.assertEqual(core.active_plugins(), ())
        return detail

    def test_the_name_of_a_failure_is_read_without_running_the_plugin(self) -> None:
        self.assertEqual(self.failed(b"class Kind(type):\n"
                                     b"    @property\n"
                                     b"    def __name__(cls):\n"
                                     b"        raise SystemExit('the plugin ended the daemon')\n"
                                     b"class Broken(Exception, metaclass=Kind):\n"
                                     b"    pass\n"
                                     b"raise Broken()\n"), "Broken")

    def test_the_name_of_a_failure_forges_no_line(self) -> None:
        detail = self.failed(b"raise type('x\\x1b[2J\\nrefused: nothing', (Exception,), {})()\n")
        self.assertTrue(detail.isprintable(), ascii(detail))
        self.assertLessEqual(len(self.failed(b"raise type('x' * 100000, (Exception,), {})()\n")), 100)
        self.assertEqual(self.failed(b"raise KeyError('x')\n"), "KeyError")


if __name__ == "__main__":
    unittest.main()
