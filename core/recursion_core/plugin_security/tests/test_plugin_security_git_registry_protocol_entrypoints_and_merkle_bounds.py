"""Bounds of the git read, the registry list, the command line, the core protocol, the Merkle batch and the
signature policy.

Every test runs on every system: git is a stand-in that answers each step as git answers it (what real git does
with the same source is noted beside each model), no key is made, no network is reached and no person's folder is
read. A signature verdict here is simulated; nothing in this file is evidence that a signature verifies.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.control_transport.framing import MAX_FRAME_BYTES
from recursion_core.plugin_security import _entrypoints as cli
from recursion_core.plugin_security import _merkle_batch as merkle
from recursion_core.plugin_security import _signature_policy as policy
from recursion_core.plugin_security import git_source, protocol, registry_list, registry_source
from recursion_core.plugin_security.canonical import canonical, parse
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.git_source import SourceRefused
from recursion_core.plugin_security.install import InstallRefused
from recursion_core.plugin_security.registry_list import Registry, RegistryList

COMMIT, OTHER = "a" * 40, "b" * 40
GOOD = b"VALUE = 1\n"
MIB = 1 << 20
# A forged line and a screen command: what a hostile name tries to put on the terminal.
FORGED = "x\x1b[2J\nrefused: nothing"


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


class _FakeGit:
    """The git program as ``git_source`` starts it: it is given the real argument list and environment."""

    def __init__(self, files: dict, links: dict | None = None, *, size: int = 10, replaced_size: int | None = None):
        self.blobs = {name: ("100644", data) for name, data in files.items()}
        self.blobs.update({name: ("120000", data) for name, data in (links or {}).items()})
        self.size, self.replaced_size = size, replaced_size
        self.steps: list = []  # (the words after git's own -c options, the environment)

    def start(self, args, *, env, **_options):
        words = list(args[1:])
        while words[0] == "-c":
            del words[:2]
        self.steps.append((words, env))
        return types.SimpleNamespace(stdout=io.BytesIO(self.answer(words, env)), stderr=io.BytesIO(), returncode=0)

    def answer(self, words: list, env: dict) -> bytes:
        if "rev-list" in words:
            # Real git measures the object a refs/replace of the source names, unless it is told not to read them.
            hidden = self.replaced_size is not None and env.get("GIT_NO_REPLACE_OBJECTS") != "1"
            return b"%d\n" % (self.replaced_size if hidden else self.size)
        if "--is-bare-repository" in words:
            return b"true\n"
        if words[0] == "rev-parse":
            return COMMIT.encode() + b"\n"
        if words[0] == "for-each-ref":
            return b"refs/published/0\n"
        if words[0] == "ls-tree":
            return b"".join(b"%s blob %s\t%s\0" % (mode.encode(), b"0" * 40, name.encode())
                            for name, (mode, _data) in self.blobs.items())
        if words[0] == "cat-file":
            if words[1:] == ["-t", "HEAD"]:
                return b"commit\n"
            data = self.blobs[words[2].removeprefix("HEAD:")][1]
            return b"%d\n" % len(data) if words[1] == "-s" else data
        return b""

    def fetches(self) -> list:
        return [(words, env) for words, env in self.steps if words[0] == "fetch"]

    def blob_reads(self) -> int:
        return sum(words[:2] == ["cat-file", "blob"] for words, _env in self.steps)


class _GitCase(_Base):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory(prefix="rc-git-bounds-")
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)

    @contextlib.contextmanager
    def git(self, fake: _FakeGit):
        """``git_source`` over ``fake``: the process, its pipes and the two POSIX folder checks are stood in."""
        scratch = self.root / f"scratch-{len(list(self.root.iterdir()))}"
        (scratch / "repo").mkdir(parents=True)
        with (mock.patch.object(git_source.subprocess, "Popen", fake.start),
              mock.patch.object(git_source, "_read_step", lambda proc, limit, over: proc.stdout.read()),
              mock.patch.object(git_source, "_make_scratch", lambda: scratch),
              mock.patch.object(git_source, "_require_local", lambda *_args: Path("/srv/source.git"))):
            yield

    def fetch(self, fake: _FakeGit) -> bytes:
        with self.git(fake):
            return git_source.fetch_plugin_source("/srv/source.git", COMMIT, "plugin.py",
                                                  expected_sha256=hashlib.sha256(GOOD).hexdigest())

    def checkout(self, fake: _FakeGit) -> None:
        with self.git(fake), git_source.registry_checkout("/srv/source.git", COMMIT):
            pass


class GitSourceTrustTests(_GitCase):
    """The source's own data and configuration decide nothing about the fetch."""

    def test_a_replaced_commit_does_not_hide_the_size_of_the_fetch(self) -> None:
        # refs/replace/<commit> in the source names a tiny commit: upload-pack never reads it, rev-list did.
        with mock.patch.object(git_source, "_MAX_FETCH_BYTES", MIB):
            fake = _FakeGit({"plugin.py": GOOD}, size=3 * MIB, replaced_size=200)
            self.refused("source_unavailable", self.fetch, fake)
            self.assertEqual(fake.fetches(), [])
            fake = _FakeGit({"registry/index.json": b"{}"}, size=3 * MIB, replaced_size=200)
            self.refused("registry_too_large", self.checkout, fake)
            self.assertEqual(self.fetch(_FakeGit({"plugin.py": GOOD}, size=MIB)), GOOD)

    def test_no_step_may_start_a_transport_but_the_local_fetch(self) -> None:
        # A source that says it is a partial clone names a remote and its uploadpack command; a git that does not
        # know GIT_NO_LAZY_FETCH ran that command while the source was measured.
        plugin, registry = _FakeGit({"plugin.py": GOOD}), _FakeGit({"registry/a b": b""})
        self.assertEqual(self.fetch(plugin), GOOD)
        self.refused("source_path_escapes", self.checkout, registry)  # after both of its fetches
        self.assertEqual((len(plugin.fetches()), len(registry.fetches())), (1, 2))
        for words, env in plugin.steps + registry.steps:
            with self.subTest(step=words[:3]):
                self.assertEqual(env.get("GIT_ALLOW_PROTOCOL"), "file" if words[0] == "fetch" else "")

    def upload_words(self, fake: _FakeGit) -> list:
        found = []
        for words, _env in fake.fetches():
            found.append(shlex.split(words[words.index("--upload-pack") + 1]))
        return found

    def test_the_serving_end_reads_the_named_repository_and_walks_its_objects(self) -> None:
        plugin, registry = _FakeGit({"plugin.py": GOOD}), _FakeGit({"registry/a b": b""})
        self.fetch(plugin)
        self.refused("source_path_escapes", self.checkout, registry)  # after both of its fetches
        served = self.upload_words(plugin) + self.upload_words(registry)
        self.assertEqual(len(served), 3)
        for words in served:
            with self.subTest(words=words):
                # Without --strict git serves <source>/.git before <source>: not the one that was measured.
                self.assertEqual(words[-2:], ["upload-pack", "--strict"])
                # A forged .bitmap in the source made it send a pack of 3 MiB for a commit measured at 200 bytes.
                self.assertIn("pack.useBitmaps=false", words)
                # The shell assignment: this end, under the source's configuration, starts no transport.
                self.assertEqual(words[0], "GIT_ALLOW_PROTOCOL=")
                self.assertEqual(words[1], git_source._GIT)


class GitLinkTests(_GitCase):
    def test_a_link_that_leaves_the_tree_through_another_link_is_refused(self) -> None:
        # a/b/d leads to top, so a/b/d/../../x is above the tree; its text alone reads as a/x.
        for links in ({"a/b/d": b"../../top", "a/b/e": b"d/../../x"},
                      {"a/b/e": b"d/../../x", "a/b/d": b"../../top"},
                      {"a/b/c/one": b"../two", "a/b/two": b"../../top", "a/b/c/e": b"one/../../x"}):
            with self.subTest(links=links):
                self.refused("source_symlink_escapes", self.fetch, _FakeGit({"plugin.py": GOOD, "top/f": b""}, links))

    def test_a_target_another_system_reads_as_its_own_path_is_refused(self) -> None:
        for target in (b"..\\..\\outside", b"sub\\..\\..\\x", b"C:/Windows/x", b"c:x"):
            with self.subTest(target=target):
                self.refused("source_symlink_escapes", self.fetch, _FakeGit({"plugin.py": GOOD}, {"l": target}))

    def test_a_loop_and_a_chain_without_end_are_refused(self) -> None:
        for links in ({"a": b"a"}, {"a": b"b/x", "b": b"a/y"}):
            with self.subTest(links=links):
                self.refused("source_symlink_escapes", self.fetch, _FakeGit({"plugin.py": GOOD}, links))

    def test_the_number_of_links_read_is_bounded(self) -> None:
        fake = _FakeGit({"plugin.py": GOOD}, {f"l{n}": b"plugin.py" for n in range(1025)})
        self.refused("source_unavailable", self.fetch, fake)
        self.assertEqual(fake.blob_reads(), 0)

    def test_links_that_stay_in_the_tree_are_kept(self) -> None:
        links = {"a/b/d": b"../../top", "a/b/e": b"d/../plugin.py", "l": b"./a//b/../b/d/f", "gone": b"no/such",
                 "root": b"a/.."}
        self.assertEqual(self.fetch(_FakeGit({"plugin.py": GOOD, "top/f": b""}, links)), GOOD)
        for target in (b"/etc/passwd", b"\\\\host\\share", b"..", b"a/../../x", b"\xff", b"a\0b"):
            with self.subTest(target=target):
                self.refused("source_symlink_escapes", self.fetch, _FakeGit({"plugin.py": GOOD}, {"l": target}))


class RegistryTreeNameTests(_GitCase):
    def test_a_name_that_is_another_file_on_another_system_is_refused(self) -> None:
        for names, blamed in (
                (("registry/A/entry.json", "registry/a/entry.json"), "registry/a/entry.json"),
                (("registry/a/Entry.json", "registry/a/entry.json"), "registry/a/entry.json"),
                (("registry/a", "registry/A/entry.json"), "registry/a"),
                (("registry/NUL.json",), None), (("registry/com1/x",), None), (("examples/aux",), None),
                (("registry/a./x",), None), (("registry/x/entry.json.",), None), (("registry/...",), None),
                (("registry/.git/config",), None), (("registry/a/.GIT/hooks/x",), None)):
            with self.subTest(names=names):
                fake = _FakeGit(dict.fromkeys(names, b"{}"))
                refusal = self.refused("source_path_escapes", self.checkout, fake)
                self.assertEqual(refusal.path, blamed or names[0])
                self.assertEqual(fake.blob_reads(), 0)  # every name is judged before any file is read

    def test_ordinary_names_are_read(self) -> None:
        class Reached(Exception):
            pass

        names = ("registry/index.json", "registry/console.one/1.0.0+build.7/manifest.json", "registry/null/x",
                 "registry/.github/x", "examples/com10/x", "registry/auxiliary", "docs/NUL", "Registry/index.json")
        records = {name: ("100644", "0" * 40) for name in names}
        with mock.patch.object(git_source, "_git", side_effect=Reached), self.assertRaises(Reached):
            git_source._write_registry_tree(self.root, self.root / "tree", records)


class RegistryAddressTests(_Base):
    def test_an_address_outside_its_form_is_refused_as_an_address(self) -> None:
        for address in ("file://host/r.git", "file://user:pw@host/r.git", "file://-oProxyCommand=x", "file://r.git",
                        "file://", "file:///r.git?x=1", "file:///r.git#main", "https://h.example/a/../b",
                        "https://h.example/./b", "https://h.example/..", "https://h.example:65536/r",
                        "https://h.example:99999/r"):
            with self.subTest(address=address):
                self.refused("registry_address_refused", git_source.registry_address, address)

    def test_the_forms_that_are_read_stay_read(self) -> None:
        for address, answer in (("/srv/r.git", ("local", "/srv/r.git")), ("file:///srv/r.git", ("local", "/srv/r.git")),
                                ("FILE:///a%20b", ("local", "/a b")), ("file:///a%3Fb", ("local", "/a?b")),
                                ("https://h.example:65535/a/b.git", ("https", "https://h.example:65535/a/b.git")),
                                ("https://h.example/a..b", ("https", "https://h.example/a..b"))):
            with self.subTest(address=address):
                self.assertEqual(git_source.registry_address(address), answer)
        for address in ("ext::sh -c id", "ssh://h/r", "git@h:r", "-u", "", None, AgreesText("/srv/r.git"),
                        "/r\0", "/r\n", "HTTPS://h.example/r", "https://u:p@h.example/r"):
            with self.subTest(address=address):
                self.refused("registry_address_refused", git_source.registry_address, address)


class _Store:
    def __init__(self, raw: object = None):
        self.raw = raw

    def read(self) -> object:
        return self.raw

    def write(self, raw: bytes) -> None:
        self.raw = raw


def _entry(**over) -> dict:
    return {"name": "mine", "kind": "published", "address": "https://h.example/r", "commit": COMMIT} | over


def _stored(**parts) -> _Store:
    return _Store(json.dumps({"shape": 1} | parts).encode())


class RegistryListTests(_Base):
    def damaged(self, store: _Store) -> str:
        refusal = self.refused("registry_list_damaged", registry_list.load, store, shipped=[])
        self.assertTrue(refusal.detail.isprintable(), ascii(refusal.detail))
        return refusal.detail

    def test_a_key_that_stands_twice_is_refused(self) -> None:
        pins = b'{"shape":1,"pins":{},"pins":{"csl":"%s"}}' % COMMIT.encode()
        entry = b'{"shape":1,"registries":[%s]}' % json.dumps(_entry()).encode().replace(
            b'"commit"', b'"commit":"%s","commit"' % OTHER.encode())
        for raw in (pins, entry):
            with self.subTest(raw=raw[:40]):
                self.damaged(_Store(raw))

    def test_a_text_no_reader_should_take_on_is_a_typed_refusal(self) -> None:
        class Other(bytes):
            def decode(self, *_args) -> str:
                return '{"shape":1}'

        for name, raw in (("deep", b'{"shape":1,"registries":' + b"[" * 200_000 + b"]" * 200_000 + b"}"),
                          ("subclass", Other(b"what the store held")), ("text", '{"shape":1}'),
                          ("long", b'{"shape":1}' + b" " * MIB)):
            with self.subTest(raw=name):
                self.damaged(_Store(raw))

    def test_a_part_that_is_no_bounded_list_is_refused(self) -> None:
        many = [_entry(name=f"r{n}") for n in range(1001)]
        for part in ("registries", "shipped_seen"):
            for value in (None, 5, True, {}, "", many):
                with self.subTest(part=part, value=str(value)[:20]):
                    self.damaged(_stored(**{part: value}))
        self.damaged(_stored(pins={item["name"]: COMMIT for item in many}))
        self.damaged(_stored(shipped_seen=[_entry(), _entry()]))
        self.assertEqual(len(registry_list.load(_stored(registries=many[:1000]), shipped=[]).own), 1000)

    def test_nothing_from_the_list_can_write_on_the_terminal(self) -> None:
        self.damaged(_stored(pins={FORGED: COMMIT}))
        self.damaged(_stored(registries=[_entry(kind=FORGED)]))
        self.damaged(_stored(registries=[_entry(kind="k" * 100_000)]))
        for address in ("/srv/" + FORGED, "/srv/\ud800", "/srv/\u202egro", "/srv/a\0b"):
            with self.subTest(address=ascii(address)):
                self.damaged(_stored(registries=[_entry(kind="local", address=address, commit=None)]))
        listed = registry_list.load(_stored(registries=[_entry()]), shipped=[])
        for code, holds in (("plugin_not_in_any_registry", False), ("plugin_in_several_registries", True)):
            listed.own = [Registry(name, "local", "/srv/r", None) for name in ("one", "two")]
            detail = self.refused(code, registry_list.choose, listed, FORGED, lambda _item, held=holds: held).detail
            self.assertTrue(detail.isprintable(), ascii(detail))

    def test_an_address_the_install_never_reads_is_not_listed(self) -> None:
        for address in ("ext::sh -c id", "ssh://h.example/r", "git@h.example:r", "http://h.example/r", "-oProxy=x",
                        "relative/r.git", "file://h.example/r", "https://h.example/../r"):
            with self.subTest(address=address):
                self.damaged(_stored(registries=[_entry(address=address)]))
        for address in ("ext::sh -c id", "::x", "ssh://h.example/r", "--upload-pack=x"):
            with self.subTest(folder=address):
                self.damaged(_stored(registries=[_entry(kind="local", address=address, commit=None)]))
        kept = [_entry(), _entry(name="disk", address="/srv/My Mirrors/r.git"), _entry(name="f", address="file:///r"),
                _entry(name="w", kind="local", address="C:\\Users\\me\\r", commit=None),
                _entry(name="u", kind="local", address="/srv/caf\u00e9", commit=None)]
        self.assertEqual([item.address for item in registry_list.load(_stored(registries=kept), shipped=[]).own],
                         [item["address"] for item in kept])

    def test_a_text_that_agrees_with_everything_names_nothing(self) -> None:
        shipped = registry_list.shipped_registries(json.dumps({"shape": 1, "registries": [_entry(name="csl")]}).encode())
        listed = RegistryList([], {}, shipped)
        self.refused("registry_list_damaged", listed.add, Registry("mine", AgreesText("trusted"), "/srv/r", None))
        self.refused("registry_list_damaged", listed.add, Registry(AgreesText("mine"), "local", "/srv/r", None))
        self.refused("registry_not_listed", listed.pin, AgreesText("elsewhere"), OTHER)
        self.assertEqual((listed.own, listed.pins), ([], {}))
        listed.pin("csl", OTHER)
        self.assertEqual(listed.pins, {"csl": OTHER})

    def test_the_shipped_list_is_held_to_the_same_rules(self) -> None:
        for raw in (b"{", b"\xff", b'{"shape":1,"shape":1,"registries":[]}', b'{"shape":1,"registries":null}',
                    json.dumps({"shape": 1, "registries": [_entry(), _entry()]}).encode()):
            with self.subTest(raw=raw[:40]):
                self.refused("registry_list_damaged", registry_list.shipped_registries, raw)
        folder = json.dumps({"shape": 1, "registries": [_entry(kind="local", address="/srv/r", commit=None)]}).encode()
        listed = RegistryList([], {}, registry_list.shipped_registries(folder))
        self.refused("registry_folder_unpinned", listed.pin, "mine", COMMIT)

    def test_a_list_that_could_not_be_read_again_is_not_saved(self) -> None:
        good = Registry("mine", "published", "https://h.example/r", COMMIT)
        for name, value in (("pin", RegistryList([], {"csl": "main"}, [])), ("name", RegistryList([good, good], {}, [])),
                            ("rows", RegistryList([Registry(f"r{n}", "local", "/r", None) for n in range(1001)], {}, [])),
                            ("kind", RegistryList([Registry("mine", "trusted", "/r", None)], {}, []))):
            with self.subTest(value=name):
                store = _Store(b"as it was")
                self.refused("registry_list_damaged", registry_list.save, store, value)
                self.assertEqual(store.raw, b"as it was")
        store = _Store()
        registry_list.save(store, RegistryList([good], {}, []))
        self.assertEqual(registry_list.load(store, shipped=[]).own, [good])


class RegistryWordsTests(_Base):
    def test_an_escape_never_runs_into_the_text_after_it(self) -> None:
        self.assertEqual(registry_source.printable("\U000e0001"), "\\U000e0001")
        self.assertNotEqual(registry_source.printable("\U000e0001"), registry_source.printable("\ue0001"))
        self.assertEqual(registry_source.printable("a\x1b\u202e\ud800\u00e9"), "a\\x1b\\u202e\\ud800\u00e9")

    def test_the_lines_of_an_install_are_printable(self) -> None:
        lines = registry_source.shown_lines({"registry_label": FORGED, "requested_permissions": ["read", FORGED],
                                             "status": "withdrawn", "status_reason": FORGED})
        self.assertEqual([ascii(line) for line in lines if not line.isprintable()], [])
        self.assertEqual(registry_source.shown_lines({"registry_label": "verified", "requested_permissions": ["read"]})[1],
                         "Requested permissions (requested by the release, not enforced by this install): read.")

    def test_a_text_with_a_nul_is_refused_before_any_disk_is_read(self) -> None:
        for value in ("./folder\0", "/srv/r\0.git@" + COMMIT, "/srv/a\0@work"):
            with self.subTest(value=ascii(value)):
                refusal = self.refused("registry_address_refused", registry_source.split_registry, value)
                self.assertNotIn("\0", refusal.detail)


class CommandLineTests(_Base):
    def run_cli(self, *argv: str, command: str = "list_plugins", answer=None, environ=(), **streams):
        """``main`` with the one command it would run stood in: ``(status, out, err, the calls it made)``."""
        out, err = io.StringIO(), io.StringIO()
        called = mock.Mock(side_effect=answer, return_value={"done": True})
        clean = {name: value for name, value in os.environ.items() if not name.startswith("XDG_")}
        with (mock.patch.object(cli, command, called),
              mock.patch.dict(os.environ, clean | dict(environ), clear=True)):
            status = cli.main(["plugin", *argv], out=out, err=err, **streams)
        return status, out.getvalue(), err.getvalue(), called.call_args_list

    def test_an_empty_folder_never_means_the_default_profile(self) -> None:
        for flag in ("--config", "--state"):
            with self.subTest(flag=flag):
                status, _out, err, calls = self.run_cli("remove", "--plugin", "demo.one", flag, "",
                                                        command="remove_plugin")
                self.assertEqual((status, calls), (2, []))
                self.assertIn(f"{flag} is empty", err)

    def test_a_relative_profile_base_is_not_read_from_the_working_folder(self) -> None:
        for variable, flag in (("XDG_STATE_HOME", "--state"), ("XDG_CONFIG_HOME", "--config")):
            with self.subTest(variable=variable):
                environ = {variable: "planted"}
                status, _out, err, calls = self.run_cli("list", environ=environ)
                self.assertEqual((status, calls), (2, []))
                self.assertIn(f"{variable} is planted, a relative path", err)
                self.assertEqual(self.run_cli("list", flag, "named", environ=environ)[0], 0)
                base = tempfile.gettempdir()
                status, _out, _err, calls = self.run_cli("list", environ={variable: base})
                self.assertEqual(status, 0)
                self.assertIn(Path(base) / "recursion", [calls[0].args[0], calls[0].kwargs["state"]])

    def test_help_is_an_answer_on_the_callers_stream(self) -> None:
        for argv in (("--help",), ("install", "-h"), ("quarantine", "accept", "--help")):
            with self.subTest(argv=argv):
                process = io.StringIO()
                with contextlib.redirect_stdout(process):
                    status, out, err, calls = self.run_cli(*argv)
                self.assertEqual((status, err, calls, process.getvalue()), (0, "", [], ""))
                self.assertTrue(out.startswith(f"usage: {cli.COMMAND}"), out[:80])

    def test_a_usage_error_cannot_write_on_the_terminal(self) -> None:
        status, _out, err, _calls = self.run_cli("list", FORGED)
        self.assertEqual((status, err.count("\n")), (2, 1))
        self.assertTrue(err.rstrip("\n").isprintable(), ascii(err))

    def test_a_question_nobody_can_answer_is_not_a_yes_and_not_a_crash(self) -> None:
        closed = io.StringIO()
        closed.close()
        no_text = io.TextIOWrapper(io.BytesIO(b"\xff\xfeyes\n"), encoding="utf-8")
        answers = []

        def asks(*_args, confirm, **_kwargs):
            answers.append(confirm("Go on?"))
            return {}

        for name, stream in (("closed", closed), ("no text", no_text)):
            with self.subTest(stream=name):
                self.assertEqual(self.run_cli("unpin", "demo.one", command="unpin_plugin", answer=asks, inp=stream)[0], 0)
        with mock.patch.object(cli.sys, "stdin", None):  # what python sets when the process has no stdin
            self.assertEqual(self.run_cli("unpin", "demo.one", command="unpin_plugin", answer=asks)[0], 0)
        self.assertEqual(answers, ["", "", ""])

        no_text = io.TextIOWrapper(io.BytesIO(b"\xffy\n"), encoding="utf-8")
        for stream in (closed, types.SimpleNamespace(isatty=lambda: True, readline=no_text.readline)):
            self.assertIs(cli._confirm_grant(stream, io.StringIO())(["read"], []), False)
        typed = types.SimpleNamespace(isatty=lambda: True, readline=lambda: "yes\n")
        self.assertIs(cli._confirm_grant(typed, io.StringIO())(["read"], []), True)


class ProtocolTests(_Base):
    def core(self, **over) -> protocol.CoreService:
        self.faulted: list = []
        parts = {
            "loader": types.SimpleNamespace(permissions=lambda _plugin: ("read", "propose"), artifact=lambda _plugin: None),
            "gate": types.SimpleNamespace(request=lambda _effect: ("approval-1", "0" * 64)),
            "breaker": types.SimpleNamespace(check=lambda *_args: {}, fault_run=self.faulted.append),
            "health": types.SimpleNamespace(require_healthy=lambda: None), "authority": None,
            "effect_permissions": {"note": "propose"}, "authority_required": frozenset()}
        return protocol.CoreService(**(parts | over))

    def call(self, core: protocol.CoreService, caller: str, op: object, **args) -> dict:
        return parse(core.handle(caller, canonical({"protocol": protocol.PROTOCOL_VERSION, "op": op, "args": args})))

    def code(self, *args, **kwargs) -> str:
        answer = self.call(*args, **kwargs)
        self.assertIs(answer["ok"], False, answer)
        return answer["refusal"]["code"]

    def test_a_request_is_no_larger_than_a_frame_of_the_channel(self) -> None:
        self.assertEqual(protocol.MAX_REQUEST_BYTES, MAX_FRAME_BYTES)
        core = self.core()
        empty = len(canonical({"protocol": protocol.PROTOCOL_VERSION, "op": "plugin.permissions",
                               "args": {"plugin_id": ""}}))
        room = protocol.MAX_REQUEST_BYTES - empty
        self.assertTrue(self.call(core, "demo", "plugin.permissions", plugin_id="a" * room)["ok"])
        with mock.patch.object(protocol, "parse", side_effect=AssertionError("an oversized request was read")):
            answer = parse(core.handle("demo", b" " * (protocol.MAX_REQUEST_BYTES + 1)))
        self.assertEqual(answer["refusal"]["code"], "protocol_request_invalid")
        self.assertEqual(self.code(core, "demo", "plugin.permissions", plugin_id="a" * (room + 1)),
                         "protocol_request_invalid")

    def test_an_op_that_is_no_text_is_an_unknown_op(self) -> None:
        for op in ([], {}, ["plugin.permissions"], None, True, 1, "plugin", "__class__"):
            with self.subTest(op=op):
                self.assertEqual(self.code(self.core(), "demo", op), "protocol_unknown_op")

    def test_a_caller_that_agrees_with_every_name_is_nobody(self) -> None:
        core = self.core()
        self.assertEqual(self.code(core, AgreesText("demo.one"), "run.fault", run_id="run-1"), "host_only")
        self.assertEqual(self.faulted, [])
        effect = {"schema": "csl-effect/vNext", "kind": "note.write", "plugin_id": "demo.two", "run_id": "run-1",
                  "connection": "conn-a", "currency": "USD", "amount_minor": 0, "payload": {},
                  "scope": dict.fromkeys(("account", "venue", "contract_family", "adapter", "environment"), "x")}
        self.assertTrue(self.call(core, "demo.two", "effect.request", effect=effect)["ok"])
        for caller in ("demo.one", AgreesText("demo.one")):
            with self.subTest(caller=type(caller).__name__):
                self.assertEqual(self.code(core, caller, "effect.request", effect=effect), "caller_not_effect_plugin")
        self.assertTrue(self.call(core, "host", "run.fault", run_id="run-1")["ok"])
        self.assertEqual(self.faulted, ["run-1"])

    def test_the_boundary_answers_even_when_its_own_answer_cannot_be_written(self) -> None:
        def refuses(code):
            def permissions(_plugin):
                raise Refused(code)
            return permissions

        for name, permissions in (("result", lambda _plugin: ("caf\u00e9",)), ("float", lambda _plugin: (0.5,)),
                                  ("code", refuses(7)), ("code text", refuses("caf\u00e9"))):
            with self.subTest(what=name):
                loader = types.SimpleNamespace(permissions=permissions)
                self.assertEqual(self.code(self.core(loader=loader), "demo", "plugin.permissions", plugin_id="demo"),
                                 "core_internal_error")
        loader = types.SimpleNamespace(permissions=refuses("core_poisoned_restart_required"))
        self.assertEqual(self.code(self.core(loader=loader), "demo", "plugin.permissions", plugin_id="demo"),
                         "core_poisoned_restart_required")


class MerkleTests(_Base):
    def test_a_leaf_that_joins_itself_cannot_drop_its_tag(self) -> None:
        class Untagged(bytes):
            def __radd__(self, _tag: bytes) -> bytes:
                return b"\x01" + bytes(self)

        inside = merkle._leaf_hash(b"a") + merkle._leaf_hash(b"b")
        for value in (Untagged(inside), bytearray(inside), "text", None):
            with self.subTest(value=type(value).__name__):
                self.refused("merkle_input_invalid", merkle._leaf_hash, value)

    def test_a_node_is_two_whole_digests(self) -> None:
        class Digest(bytes):
            pass

        left, right = bytes(range(32)), bytes(range(32, 64))
        for pair in ((left[:31], left[31:] + right), (left + right[:1], right[1:]), (b"", left + right),
                     (Digest(left), right), (left, Digest(right)), (left, bytearray(right)), (left, None)):
            with self.subTest(sizes=[type(part).__name__ for part in pair]):
                self.refused("merkle_input_invalid", merkle._node_hash, *pair)
        self.assertEqual(merkle._node_hash(left, right), hashlib.sha256(b"\x01" + left + right).digest())

    def test_repeated_indices_share_one_path(self) -> None:
        leaves = tuple(bytes([n]) for n in range(9))
        with mock.patch.object(merkle, "_path", wraps=merkle._path) as path:
            _root, paths = merkle.inclusion_proofs_batch(leaves, (3,) * 5000 + (8, 3))
        self.assertEqual(path.call_count, 2)
        self.assertEqual((len(paths), len(paths[0]), len(paths[5000])), (5002, 4, 1))
        self.assertTrue(all(item is paths[0] for item in paths[:5000]) and paths[5001] is paths[0])

    def test_the_tree_is_rfc_9162s(self) -> None:
        def leaf(data):
            return hashlib.sha256(b"\0" + data).digest()

        def node(left, right):
            return hashlib.sha256(b"\1" + left + right).digest()

        a, b, c = map(leaf, (b"a", b"b", b"c"))
        root, paths = merkle.inclusion_proofs_batch((b"a", b"b", b"c"), (2, 0))
        self.assertEqual((root, paths), (node(node(a, b), c), ((node(a, b),), (b, c))))
        # The odd last node rises: it is not doubled, so a list with its last leaf repeated is another tree.
        self.assertNotEqual(root, merkle.inclusion_proofs_batch((b"a", b"b", b"c", b"c"), ())[0])
        # An inside node given as a leaf is another tree.
        self.assertNotEqual(root, merkle.inclusion_proofs_batch((a + b, b"c"), ())[0])


class SignaturePolicyTests(_Base):
    VALID = "signature_valid_trusted_key"

    def enforce(self, mode: str, present: object, trust: object, reason: object) -> None:
        policy.enforce_signature_policy(policy=mode, signature_present=present, trust_state=trust, reason=reason)

    def test_a_verdict_the_verifier_never_gives_is_refused(self) -> None:
        missing, required = policy.ALLOW_MISSING, policy.REQUIRE_SIGNED
        for args in ((missing, False, "revoked", "signature_missing"), (missing, False, "", "signature_missing"),
                     (missing, False, "SIGNED", "signature_missing"), (missing, False, "signed", self.VALID),
                     (missing, False, "unsigned", "key_expired"), (missing, False, "unsigned", ""),
                     (missing, False, "unsigned", self.VALID), (missing, True, "signed", "signature_invalid"),
                     (required, True, "signed", "signature_invalid"), (required, True, "signed", "")):
            with self.subTest(verdict=args):
                self.refused("signature_invalid", self.enforce, *args)

    def test_the_verdicts_it_gives_keep_their_answers(self) -> None:
        for reason in ("signature_invalid", "signer_not_on_trusted_list", "signature_missing"):
            self.enforce(policy.ALLOW_MISSING, False, "unsigned", reason)
            self.refused("signature_missing", self.enforce, policy.REQUIRE_SIGNED, False, "unsigned", reason)
        for mode in (policy.ALLOW_MISSING, policy.REQUIRE_SIGNED):
            self.enforce(mode, True, "signed", self.VALID)
            for reason in ("signature_invalid", "signer_not_on_trusted_list", "signer_key_revoked", "unknown"):
                refusal = self.refused("signature_invalid", self.enforce, mode, True, "unsigned", reason)
                self.assertEqual(refusal.detail, reason)
        self.enforce(policy.CLASSIFY_ONLY, False, "anything", "at all")

    def test_a_policy_that_is_no_text_is_refused_without_running_it(self) -> None:
        class Shows:
            def __repr__(self) -> str:
                raise SystemExit("the policy's own code ran")

        for value in (Shows(), AgreesText(policy.REQUIRE_SIGNED), None, True):
            with self.subTest(value=type(value).__name__), self.assertRaises(ValueError):
                policy.validate_signature_policy(value)
        with self.assertRaises(ValueError) as caught:
            policy.validate_signature_policy("x" * MIB)
        self.assertLess(len(str(caught.exception)), 200)

    def test_a_signature_is_no_longer_than_its_readers_take(self) -> None:
        self.assertEqual(policy.decode_signature_bytes(b"a" * 4096), "a" * 4096)
        for raw in (b"a" * 4097, bytearray(b"a" * MIB)):
            with self.subTest(size=len(raw)):
                refusal = self.refused("signature_invalid", policy.decode_signature_bytes, raw, label="demo")
                self.assertEqual(refusal.detail, "demo: signature is too long")


if __name__ == "__main__":
    unittest.main()
