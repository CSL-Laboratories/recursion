"""Local contract tests for subscription launches, pins, consent and socket transfer."""

from __future__ import annotations

import array
import dataclasses
import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core import subscription_routes as routes
from recursion_core.child_env import EnvRefused
from recursion_core.child_env import launch as child_launch
from recursion_core.child_env import policy as env_policy
from recursion_core.plugin_security import _merkle_batch as batch
from recursion_core.plugin_security import capability_diff as diff
from recursion_core.plugin_security import confirm, handover
from recursion_core.plugin_security.approval import ApprovalGate
from recursion_core.plugin_security.canonical import parse
from recursion_core.plugin_security.errors import Refused
from recursion_core.subscription_routes import _argv_binding as binding
from recursion_core.subscription_routes import own_loop as own
from recursion_core.subscription_routes import validated_launch as launch
from recursion_core.subscription_routes import wrapper_pin as pins


class Text(str):
    pass


class Number(int):
    pass


class Sequence(list):
    pass


class Pairs(tuple):
    pass


class Mapping(dict):
    pass


class Cancelled(BaseException):
    pass


class Scratch(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.folder / "package"
        self.root.mkdir()
        self.file = self.root / "run"
        self.file.write_bytes(b"engine")
        self.path = str(self.file)


class Arguments(Scratch):
    def test_lazy_exports_require_plain_names(self):
        self.assertIs(routes.__getattr__("OwnLoopDecision"), own.OwnLoopDecision)
        for name in (Text("OwnLoopDecision"), [], None):
            with self.subTest(name=name), self.assertRaises(AttributeError):
                routes.__getattr__(name)

    def test_only_present_files_bind_and_errors_fail_closed(self):
        with patch.object(env_policy, "_unsafe_file", return_value=None):
            self.assertTrue(binding._argv0_is_pinned([self.path], (self.path,)))
            for path in (self.path + ".gone", str(self.root), self.path + "\0", Text(self.path)):
                with self.subTest(path=path):
                    self.assertFalse(binding._argv0_is_pinned([path], (path,)))
            for error in (OSError(), ValueError(), RecursionError()):
                with patch.object(os.path, "realpath", side_effect=error):
                    self.assertFalse(binding._argv0_is_pinned([self.path], (self.path,)))

    def test_pin_vector_shape_and_alias_ownership(self):
        with patch.object(env_policy, "_unsafe_file", return_value=None):
            for args in ([], self.path, Sequence([self.path]), [self.path, "a\0"], [self.path, Text("x")]):
                with self.subTest(args=args):
                    self.assertFalse(binding._argv0_is_pinned(args, (self.path,)))
            for paths in ([self.path], (Text(self.path),), (self.path, "bad"), Pairs([self.path])):
                with self.subTest(paths=paths):
                    self.assertFalse(binding._argv0_is_pinned([self.path], paths))
        with patch.object(env_policy, "_unsafe_file", side_effect=lambda path: "unsafe" if path != self.path else None):
            alias = str(self.root) + os.sep + "." + os.sep + "run"
            self.assertFalse(binding._argv0_is_pinned([self.path], (alias,)))

    def test_model_tokens_must_be_arguments(self):
        binds = binding._argv_binds_model
        for argv in (["e", "--prompt", "m"], ["e", Text("m")], Sequence(["e", "m"]),
                     ["e", "m", "--", "x\0"], ["e", "m", 1], ["", "m"], "em"):
            with self.subTest(argv=argv):
                self.assertFalse(binds(argv, "m"))
        for model in ("", "-m", "--", "--flag", "m\0", Text("m"), "with spaces"):
            with self.subTest(model=model):
                self.assertFalse(binds(["e", "--model", model], model))
        self.assertTrue(binds(["e", "run", "m", "--", "-mother"], "m"))
        self.assertTrue(binds(["e", "-mm", "--model=m"], "m"))
        self.assertFalse(binds(["e", "-mm", "--model=other"], "m"))


COPILOT = dict(engine="copilot", auth="subscription", method="copilot_cli_sign_in")
NOUS = dict(engine="nous", auth="subscription", method="hermes_local_proxy", base_url="http://127.0.0.1")


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.build = self.enterContext(patch.object(launch, "build_child_env"))
        self.build.return_value.to_dict.side_effect = dict
        self.enterContext(patch.object(own, "build_child_env", self.build))
        self.spawn = self.enterContext(patch.object(launch, "spawn"))
        self.enterContext(patch.object(own, "spawn", self.spawn, create=True))
        self.child = self.enterContext(patch.object(launch.subprocess, "Popen")).return_value
        self.posix = self.enterContext(patch.object(child_launch, "_posix_supported", return_value=True))
        self.launchers = (
            lambda a, c: launch.spawn_route_process(a, {}, route_home="home", cwd=c),
            lambda a, c: own.spawn_nous_own_loop(NOUS, {}, a, home="home", cwd=c),
            lambda a, c: own.spawn_copilot_own_loop(COPILOT, {}, a, home="home", cwd=c,
                                                     has_copilot_login=lambda: True),
        )

    def test_env_has_unambiguous_names_and_plain_values(self):
        pair = ("LANG", "C")
        for env in ([pair, pair], Mapping([pair]), Sequence([pair]), [Pairs(pair)], [Sequence(pair)],
                    {Text("LANG"): "C"}, {"LANG": Text("C")}, {"IGNORED": "x\0"},
                    {"X=Y": "v"}, {"": "v"}, {"HOME": 1}):
            with self.subTest(env=env):
                with self.assertRaises(EnvRefused) as caught:
                    launch.launch_env(env, route_home="home")
                self.assertEqual(caught.exception.cause, "value_malformed")
        self.build.assert_not_called()
        launch.launch_env(MappingProxyType(dict([pair])), route_home="home")
        self.assertEqual(self.build.call_args.kwargs["parent"], dict([pair]))

    def test_overlay_requires_plain_encodable_key_and_value(self):
        key = "OPENAI_API_KEY"
        for name, value in ((Text(key), "v"), (key, Text("v")), (key, "\ud800"), (key, "x\u0085y")):
            with self.subTest(name=name, value=value):
                with self.assertRaises(EnvRefused) as caught:
                    launch.launch_env({key: value}, route_home="home", credential_env=name)
                self.assertEqual(caught.exception.cause, "route_key_malformed")
        self.build.assert_not_called()

    def test_each_spawn_refuses_ambiguous_argv_and_cwd(self):
        for spawn in self.launchers:
            for argv in (Sequence(["e"]), Pairs(["e"]), "e", b"e", {"e": "text"}, ["e", Text("x")],
                         ["e", "x\0"], ["e", "\ud800"], [], [""]):
                with self.subTest(argv=argv):
                    with self.assertRaises(EnvRefused) as caught:
                        spawn(argv, None)
                    self.assertEqual(caught.exception.cause, "argv_malformed")
            for cwd in ("x\0", Path("x\0"), Path("\ud800"), Text("home"), "", 1, ".", Mock(spec=os.PathLike)):
                with self.subTest(cwd=cwd), self.assertRaises(EnvRefused) as caught:
                    spawn(["e"], cwd)
                self.assertEqual(caught.exception.cause, "launch_option_denied:cwd")
        self.build.assert_not_called()

    def test_posix_path_cwd_is_checked_and_forwarded_as_text(self):
        cwd = Path.cwd()
        for spawn in self.launchers:
            with patch.object(launch, "_unsafe_dir", return_value=None) as check:
                spawn(["e"], cwd)
                check.assert_called_once_with(str(cwd))
                self.assertEqual(self.spawn.call_args.kwargs["cwd"], str(cwd))
        self.assertEqual(self.spawn.call_count, len(self.launchers))

    def test_unsupported_platform_precedes_cwd_checks(self):
        self.posix.return_value = False
        with patch.object(launch, "_unsafe_dir") as check:
            for spawn in self.launchers:
                for cwd in (Path.cwd(), str(Path.cwd())):
                    with self.assertRaises(EnvRefused) as caught:
                        spawn(["e"], cwd)
                    self.assertEqual(caught.exception.cause, "platform_unsupported")
            check.assert_not_called()
        self.spawn.assert_not_called()

    def test_interrupted_launch_reaps_child_and_closes_every_pipe(self):
        def interrupt(argv, env, *, popen, **kw):
            popen(argv, **kw)
            raise Cancelled

        self.child.stdout.close.side_effect = Cancelled
        with patch.object(launch, "spawn", interrupt), self.assertRaises(Cancelled):
            launch.spawn_route_process(["engine"], {}, route_home="home")
        self.child.kill.assert_called_once_with()
        for pipe in (self.child.stdin, self.child.stdout, self.child.stderr):
            pipe.close.assert_called_once_with()
        self.child.wait.assert_called_once_with(timeout=5)

    def test_the_login_probe_cannot_change_launch_inputs(self):
        route, parent, args = dict(COPILOT, model="one"), {"LANG": "C"}, ["engine", "-mone"]

        def probe():
            route["model"] = "two"
            parent.clear()
            args[:] = ["changed"]
            return True

        decision, _ = own.spawn_copilot_own_loop(route, parent, args, home="home", has_copilot_login=probe)
        self.assertEqual((decision.model, decision.child_env), ("one", {"LANG": "C"}))
        self.assertEqual(tuple(self.spawn.call_args.args[0]), ("engine", "-mone"))
        with self.assertRaises(TypeError):
            decision.child_env["LANG"] = "other"

    def test_default_model_allows_unrelated_options_until_terminator(self):
        argv = ["engine", "-mode", "batch", "-max-turns", "2", "--", "-m", "other"]
        own.spawn_nous_own_loop(NOUS, {}, argv, home="home")
        self.assertEqual(self.spawn.call_args.args[0], tuple(argv))

    def test_nous_launch_checks_explicit_model_and_nul(self):
        for route, argv in ((dict(NOUS, base_url=NOUS["base_url"] + "/\0"), ["engine"]),
                            (NOUS, ["engine", "--model=xai/m"]),
                            (NOUS, ["engine", "--model", "other"]),
                            (NOUS, ["engine", "-m", "other"]),
                            (dict(NOUS, model="m"), ["engine"]),
                            (dict(NOUS, model="m"), ["engine", "--model", "m", "-m", "other"]),
                            (dict(NOUS, model="m"), ["engine", "-m", "m", "--model", "other"]),
                            (dict(NOUS, model="m"), ["engine", "-m", "m", "-mother"])):
            with self.subTest(argv=argv, route=route):
                with self.assertRaises(own.OwnLoopRouteRefused) as caught:
                    own.spawn_nous_own_loop(route, {}, argv, home="home")
                cause = "proxy_address_malformed" if "\0" in route["base_url"] else "model_malformed"
                self.assertEqual(caught.exception.cause, cause)
        self.build.assert_not_called()

    def test_route_fields_and_adapter_collections_are_plain(self):
        for bad in (Mapping(NOUS), {**NOUS, 1: "bad"}, dict(NOUS, model=Text("m")), dict(NOUS, model="-m"),
                    dict(NOUS, adapters=Sequence(["nous"])), dict(NOUS, adapters={"nous": "value"}),
                    dict(NOUS, adapters=[Text("nous")]), dict(NOUS, adapters="nous"),
                    *(dict(NOUS, **{k: Text(v)}) for k, v in NOUS.items())):
            with self.subTest(bad=bad), self.assertRaises(own.OwnLoopRouteRefused):
                own.check_nous_own_loop(bad, {})
        self.assertFalse(own.nous_proxy_doctor(Text(NOUS["base_url"]))["ok"])
        for users in (Sequence([]), Pairs(()), {}):
            self.assertIn(own.HOST_USERS_MALFORMED, own.nous_proxy_doctor(
                NOUS["base_url"], interactive_users=users)["warnings"])

    def test_own_loop_snapshot_failures_are_typed(self):
        class Unreadable(Mapping):
            def items(self):
                raise RecursionError("private")

        for env in (Mapping(), {Text("PATH"): "v"}, {"LANG": Text("v")}, {"LANG": "v\0"}, {"": "v"},
                    {"BAD=NAME": "v"}, Unreadable()):
            with self.subTest(env=env):
                with self.assertRaises(own.OwnLoopRouteRefused) as caught:
                    own.check_nous_own_loop(NOUS, env)
                self.assertEqual(caught.exception.cause, "parent_env_malformed")
                self.assertIsNone(caught.exception.__context__)
        deep = []
        deep.append(deep)
        with self.assertRaises(own.OwnLoopRouteRefused) as caught:
            own.check_nous_own_loop(dict(NOUS, engine=deep), {})
        self.assertEqual(caught.exception.detail, "")


class PinTests(Scratch):
    def measure(self, **kwargs):
        return pins.measure_package_pin(self.path, str(self.root), **kwargs)

    def test_absolute_paths_and_plain_versions(self):
        for path in (Text(self.path), os.path.relpath(self.path), self.path + "\0", self.path + "/../run"):
            with self.subTest(path=path), self.assertRaises(pins.WrapperPinRefused):
                pins.measure_antigravity_pin("v", path, self.path)
        for root in (Text(str(self.root)), str(self.root) + "\0"):
            with self.subTest(root=root), self.assertRaises(pins.WrapperPinRefused):
                pins.measure_package_pin(self.path, root)
        for version in (Text("v"), "v\tv", "v\x7f"):
            with self.subTest(version=version), self.assertRaises(pins.WrapperPinRefused):
                pins.measure_antigravity_pin(version, self.path, self.path)
        pin = pins.measure_antigravity_pin("v", self.path, self.path)
        with patch.object(pins, "_require_owned_path"), self.assertRaises(pins.WrapperPinRefused):
            pins.verify_antigravity_pin("v", self.path, self.path, dataclasses.replace(pin, version=Text("v")))

    def test_ambiguous_paths_and_link_grants(self):
        root = str(self.root)
        for allowed in (Pairs([root]), (Text(root),), frozenset([Text(root)]), (root + "\0",)):
            with self.subTest(allowed=allowed), self.assertRaises(pins.WrapperPinRefused):
                self.measure(allowed_link_targets=allowed)
        self.assertFalse(pins._within(os.path.join(root, "..", "out"), root))
        self.assertFalse(pins._within(root + "\0", root))
        for name in ("a\\b", "a:b", "a\0b", Text("run")):
            with self.subTest(name=name), self.assertRaises(pins.WrapperPinRefused):
                pins._relative_name("", name)

    def test_pin_fields_checked_before_any_measurement(self):
        pin = self.measure()
        digest = pin.launcher_sha256
        self.assertEqual(digest, hashlib.sha256(b"engine").hexdigest())
        row = ("run", digest)
        with patch.object(pins, "_measure_package_pin", return_value=pin) as measure:
            for bad in (pins.PackagePin(Text(digest), (row,)), pins.PackagePin(digest, Pairs([row])),
                        *(pins.PackagePin(digest, rows) for rows in (
                            (Pairs(row),), ((Text("run"), digest),), (("run", Text(digest)),),
                            (row, row), (row, ("a", digest)), (("x\0", digest),),
                            (("./run", digest),), (("a//b", digest),), (("C:/run", digest),)))):
                with self.subTest(pin=bad):
                    with self.assertRaises(pins.WrapperPinRefused) as caught:
                        pins.verify_package_pin("pi", pins.WrapperInstall(self.path, str(self.root), bad))
                    self.assertEqual(caught.exception.cause, "wrapper_pin_malformed")
            for engine in (Text("pi"), []):
                with self.subTest(engine=engine), self.assertRaises(pins.WrapperPinRefused):
                    pins.verify_package_pin(engine, pins.WrapperInstall(self.path, str(self.root), pin))
            measure.assert_not_called()

    def test_link_root_cannot_be_hidden_by_trailing_separator(self):
        link = self.folder / "alias"
        if os.sep == "/":
            link.symlink_to(self.root, target_is_directory=True)
        else:
            link = self.root
        original = os.lstat

        def lstat(path, *args, **kw):
            if path == str(link):
                return SimpleNamespace(st_mode=stat.S_IFLNK, st_file_attributes=0)
            return original(path, *args, **kw)

        for ending in (os.sep, os.sep + "."):
            with patch.object(os, "lstat", lstat), self.assertRaises(pins.WrapperPinRefused) as caught:
                pins.measure_package_pin(self.path, str(link) + ending)
            self.assertEqual(caught.exception.cause, "wrapper_install_missing")

    def test_unresolvable_paths_fail_closed(self):
        with patch.object(os.path, "realpath", side_effect=RecursionError):
            for call in (self.measure, lambda: pins.measure_antigravity_pin("v", self.path, self.path)):
                with self.subTest(call=call), self.assertRaises(pins.WrapperPinRefused):
                    call()
        with patch.object(os, "lstat", side_effect=PermissionError), self.assertRaises(pins.WrapperPinRefused):
            pins._hash_regular(self.path, "binary")

    def test_failed_existence_probe_never_waives_ownership(self):
        pin = pins.measure_antigravity_pin("v", self.path, self.path)
        probe = Mock(side_effect=[False, True, True, True])
        with (patch.object(os.path, "lexists", probe),
              patch.object(env_policy, "_unsafe_file", return_value="value_file_unsafe"),
              self.assertRaises(pins.WrapperPinRefused) as caught):
            pins.verify_antigravity_pin("v", self.path, self.path, pin)
        self.assertEqual(caught.exception.detail, "binary: value_file_unsafe")

    def test_open_descriptor_must_match_the_checked_file(self):
        other = self.folder / "other"
        other.write_bytes(b"engine")
        opened = []

        def different_file(path, flags):
            opened.append(os.open(other, flags))
            return opened[-1]

        with patch.object(pins, "_RAW_OPEN", different_file), self.assertRaises(pins.WrapperPinRefused):
            self.measure()
        with self.assertRaises(OSError):
            os.fstat(opened[0])

    def test_a_changed_or_reparsed_open_file_refuses(self):
        original = os.fstat
        for reparse in (True, False):
            calls = []

            def fstat(fd):
                st = original(fd)
                calls.append(fd)
                if len(calls) == 1:
                    return st
                return SimpleNamespace(st_dev=st.st_dev, st_ino=st.st_ino, st_mode=st.st_mode,
                                       st_size=st.st_size, st_mtime_ns=st.st_mtime_ns,
                                       st_ctime_ns=st.st_ctime_ns + int(not reparse),
                                       st_file_attributes=0x400 if reparse else 0)

            with (self.subTest(reparse=reparse), patch.object(os, "fstat", fstat),
                  patch.object(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400, create=True),
                  self.assertRaises(pins.WrapperPinRefused)):
                pins._hash_regular(self.path, "binary")

    def test_file_size_and_fifo_are_checked_before_open(self):
        with patch.object(pins, "_RAW_OPEN", wraps=os.open) as opened:
            with patch.object(pins, "_MAX_FILE_BYTES", 2), self.assertRaises(pins.WrapperPinRefused) as caught:
                self.measure()
            self.assertEqual(caught.exception.cause, "wrapper_file_too_large")
            if hasattr(os, "mkfifo"):
                fifo = self.folder / "fifo"
                os.mkfifo(fifo)
                with patch.object(os.path, "isfile", return_value=True), self.assertRaises(pins.WrapperPinRefused):
                    pins._hash_regular(str(fifo), "binary")
            opened.assert_not_called()

    def test_directory_limit_stops_enumeration(self):
        visited = []

        def entries():
            for index in range(5):
                visited.append(index)
                yield SimpleNamespace(name=str(index))

        with (patch.object(pins, "_MAX_FILES", 1), patch.object(os, "scandir") as scan,
              self.assertRaises(pins.WrapperPinRefused) as caught):
            scan.return_value.__enter__.return_value = entries()
            self.measure()
        self.assertEqual((caught.exception.cause, visited), ("wrapper_tree_too_large", [0, 1]))

    def test_queued_directory_must_still_be_the_one_listed(self):
        queued = self.root / "a"
        queued.mkdir()
        original = pins._hash_regular

        def change(path, *args, **kw):
            queued.rename(self.folder / "old")
            queued.mkdir()
            return original(path, *args, **kw)

        with patch.object(pins, "_hash_regular", change), self.assertRaises(pins.WrapperPinRefused):
            self.measure()


def record(seq=1, **axes):
    caps = {axis: [] for axis in diff.AXES}
    caps["budgets"] = dict.fromkeys(diff.BUDGET_KEYS, 0)
    return dict(schema=diff.SCHEMA, plugin_id="demo.plugin", release_seq=seq,
                issued_at="2026-01-01T00:00:00Z", capabilities={**caps, **axes})


class CapabilityTests(unittest.TestCase):
    def test_devices_and_oversized_wildcards_do_not_auto_upgrade(self):
        host = ".".join(["x" * 63] * 3 + ["z" * 61])
        for axis, rule in (("exec", "con"), ("exec", "nul.exe"), ("exec", "lpt1.log"),
                           ("network", "*." + host + ":443")):
            with self.subTest(rule=rule):
                result = diff.diff_upgrade(record(**{axis: ["*:*" if axis == "network" else "*"]}),
                                           record(2, **{axis: [rule]}))
                self.assertFalse(result.auto_upgrade)
                self.assertEqual(result.reason, diff.INVALID_RULE)

    def test_only_real_decisions_can_authorize_an_upgrade(self):
        class Pretend:
            def __eq__(self, other):
                return True

        result = diff.diff_upgrade(record(), record(2, env=["HOME"]))
        self.assertFalse(dataclasses.replace(result, decision=Pretend()).auto_upgrade)

    def test_no_comparison_of_untrusted_keys_during_snapshot(self):
        class Key(str):
            __hash__ = str.__hash__
            armed = False

            def __eq__(self, other):
                if self.armed:
                    raise AssertionError("compared a key before validating it")
                return False

        candidate = record(2)
        candidate[Key("schema")] = "x"
        for i in range(128):
            candidate[str(i)] = i
        for i in range(128):
            del candidate[str(i)]
        Key.armed = True
        self.assertEqual(diff.diff_upgrade(record(), candidate).reason, diff.MALFORMED_RECORD)

    def test_canonical_record_boundary_and_encoder_overflow(self):
        for raw in (b'{"a":1,"a":2}', b'{"x":{"a":0,"a":0}}', b"NaN", b"Infinity", b"-Infinity",
                    b"1e999", b"[" * 2000 + b"]" * 2000):
            with self.subTest(raw=raw[:20]), self.assertRaises(Refused):
                parse(raw)
            self.assertFalse(diff.diff_upgrade(record(), raw).auto_upgrade)
        for value in (True, Number(1), -1, float("inf"), float("nan")):
            caps = dict.fromkeys(diff.BUDGET_KEYS, value)
            self.assertEqual(diff.diff_upgrade(record(), record(2, budgets=caps)).reason, diff.MALFORMED_RECORD)
        with patch.object(diff, "canonical", side_effect=RecursionError):
            self.assertEqual(diff.diff_upgrade(record(), record(2)).reason, diff.MALFORMED_RECORD)


class ProofTests(unittest.TestCase):
    def test_index_requires_a_real_tree_size(self):
        for size in (True, Number(1), 1.0, float("inf"), -1, None):
            with self.subTest(size=size):
                with self.assertRaises(Refused) as caught:
                    batch._check_index(0, size)
                self.assertEqual(caught.exception.code, "merkle_input_invalid")

    def test_paths_require_valid_indices_levels_and_whole_siblings(self):
        leaf = batch._leaf_hash(b"x")
        pair = [leaf, leaf]
        for levels, index in (([], 1), ([pair], -1), ([pair], True), ([pair], Number(0)), ([pair], 2),
                              ([pair], 0.5), ([pair, pair], 0), ([pair * 2], 0), ([Sequence(pair)], 0),
                              (Sequence([pair]), 0), ([[leaf, bytearray(leaf)]], 0), ([[leaf, b""]], 0)):
            with self.subTest(levels=levels, index=index), self.assertRaises(Refused):
                batch._path(levels, index)
        root, paths = batch.inclusion_proofs_batch((b"x", b"y", b"z"), (2, 1, 2))
        self.assertIs(paths[0], paths[2])
        self.assertEqual(root, batch._node_hash(paths[0][0], batch._leaf_hash(b"z")))


class ConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.uses = confirm.NetworkFirstUses()
        self.args = dict(handle="network", target="api.example:443", plugin_id="demo.plugin",
                         run_id="run", connection="channel")
        self.gate = ApprovalGate(lambda *args: None, lambda _: "operator_ui", lambda: 100)
        self.wait = lambda i, d: self.gate.decide(i, d, None, True)

    def use(self, **changes):
        return confirm.confirm(self.gate, self.wait, origin="model", first_uses=self.uses,
                               **{**self.args, **changes})

    def test_invalid_names_do_not_bypass_checks_on_fast_paths(self):
        for field in ("run_id", "connection", "plugin_id"):
            for bad in ("", Text("name"), "a\0b", "a\nb", {}, True):
                with self.subTest(field=field, value=bad):
                    with self.assertRaises(Refused) as caught:
                        self.use(lifted=True, **{field: bad})
                    self.assertEqual(caught.exception.code, "effect_fields")
        for target in ("a\0b", "a\nb", " ", "\ud800"):
            with self.subTest(target=target), self.assertRaises(TypeError):
                self.use(lifted=True, target=target)
            with self.assertRaises(TypeError):
                self.uses.record("demo.plugin", target)
        with self.assertRaises(TypeError):
            self.uses.record("", "api.example:443")

    def test_only_validated_effects_can_be_drawn(self):
        for key, value, error in (("handle", Text("network"), ValueError), ("target", Text("api"), TypeError),
                                  ("run_id", Text("run"), Refused), ("plugin_id", "", Refused),
                                  ("connection", "\0", Refused)):
            with self.subTest(key=key), self.assertRaises(error):
                confirm.confirmation_effect(**{**self.args, key: value})

    def test_first_use_cannot_be_asserted_by_a_container(self):
        class Always(Sequence):
            def __contains__(self, key):
                return True

        pair = ("demo.plugin", "api.example:443")
        for entries in (Always(), [Pairs(pair)], [(Text(pair[0]), pair[1])], Mapping()):
            with self.subTest(entries=entries):
                self.assertEqual(confirm.decide("model", "network", pair[1], plugin_id=pair[0],
                                                first_uses=entries), confirm.ASK)
        self.assertEqual(confirm.decide("model", "network", pair[1], plugin_id=pair[0], first_uses={pair}),
                         confirm.GO)
        self.uses = Always()
        with self.assertRaises(TypeError):
            self.use()

    def test_take_must_match_and_veto_answer_must_be_explicit(self):
        for result in ("other", None, Text("digest")):
            with patch.object(self.gate, "take", return_value=result), self.assertRaises(Refused) as caught:
                self.use()
            self.assertEqual(caught.exception.code, "approval_digest_mismatch")
        for veto in (None, 0):
            with patch.object(self.gate, "is_vetoed", return_value=veto), self.assertRaises(Refused) as caught:
                self.use()
            self.assertEqual(caught.exception.code, "approval_vetoed")
        self.assertNotIn(self.args["target"], self.uses)

    def test_bad_request_result_never_reaches_wait(self):
        self.wait = Mock()
        for pair in (("", "digest"), ("id", Text("digest")), (Text("id"), "digest"), ("id", "")):
            with patch.object(self.gate, "request", return_value=pair), self.assertRaises(Refused):
                self.use()
        self.wait.assert_not_called()

    def test_requested_and_taken_effects_have_separate_storage(self):
        request = self.gate.request

        def change(effect):
            result = request(effect)
            effect["payload"].clear()
            return result

        with patch.object(self.gate, "request", change):
            self.assertEqual(self.use(), confirm.APPROVED)
        self.assertEqual(self.use(), confirm.KNOWN_DESTINATION)


class Endpoint:
    """A stream stand-in with real descriptor ownership and no network dependency."""

    family = 1
    type = 1

    def __init__(self, fileno):
        self.fd = fileno

    def fileno(self):
        return self.fd

    def detach(self):
        old, self.fd = self.fd, -1
        return old

    def close(self):
        if self.fd >= 0:
            os.close(self.detach())

    def getpeername(self):
        return "peer"

    def getsockopt(self, *args):
        return 0

    def gettimeout(self):
        return None

    def settimeout(self, value):
        self.timeout = value

    def sendmsg(self, buffers, rights, flags):
        return len(buffers[0])

    def shutdown(self, how):
        pass


class Handovers(unittest.TestCase):
    """Exercise ownership transitions even on hosts without SCM_RIGHTS."""

    def setUp(self):
        self.mod = SimpleNamespace(socket=Endpoint, AF_UNIX=1, SOCK_STREAM=1, SOL_SOCKET=1, SCM_RIGHTS=2,
                                   MSG_CMSG_CLOEXEC=4, MSG_CTRUNC=8, MSG_DONTWAIT=16, SO_ACCEPTCONN=32,
                                   SO_PEERCRED=64, SHUT_RDWR=2, CMSG_SPACE=lambda n: n + 16)
        self.enterContext(patch.object(handover, "socket", self.mod))
        self.enterContext(patch.object(handover, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.object(handover, "_require_process_descriptors"))
        self.check = self.enterContext(patch.object(handover, "_check_host"))
        self.enterContext(patch.object(os, "get_blocking", return_value=True, create=True))
        self.table = handover.HandoverTable()
        self.channel, self.offer, self.pidfd = [Endpoint(os.open(os.devnull, os.O_RDONLY)) for _ in range(3)]
        for item in (self.channel, self.offer, self.pidfd):
            self.addCleanup(item.close)
        self.addCleanup(self.table.cut_host, "host")

    def send(self, **options):
        args = dict(host_id="host", channel=self.channel, sock=self.offer, payload=b"x",
                    host_pidfd=self.pidfd.fileno())
        return self.table.hand_over(**{**args, **options})

    def received(self, count=1, suffix=b""):
        fds = [os.dup(self.offer.fileno()) for _ in range(count)]
        raw = array.array("i", fds).tobytes() + suffix
        self.channel.recvmsg = Mock(return_value=(b"x", [(1, 2, raw)], 0, None))
        return fds

    def assertClosed(self, fd):
        try:
            os.fstat(fd)
        except OSError:
            return
        os.close(fd)
        self.fail("descriptor still open")

    def test_platform_and_process_descriptors_are_exact(self):
        for platform in (Text("linux"), "linux-other", [], "linux\0"):
            with self.subTest(platform=platform):
                self.assertFalse(handover.handover_shown(platform))
        for pid in ("--1", "\u0661", "1" * 5000):
            with patch.object(handover, "_fdinfo", return_value="Pid: " + pid), self.assertRaises(Refused) as caught:
                handover._pid_behind(3)
            self.assertEqual(caught.exception.code, handover.PLATFORM_CODE)

    def test_plain_host_names_only_before_locking(self):
        for name in (Text("host"), "host\0", "", [], " "):
            for call in (self.table.handed, self.table.cut_host, lambda host: self.table.cut(host, 1)):
                with self.subTest(name=name), self.assertRaises(TypeError):
                    call(name)
        self.assertEqual(self.table._host_locks, {})

    def test_invalid_send_arguments_leave_caller_ownership(self):
        for name, val in (("host_id", Text("host")), ("host_id", "host\0"), ("payload", type("Data", (bytes,), {})(b"x")),
                          ("host_pidfd", Number(self.pidfd.fileno())), ("host_pidfd", 2**80),
                          ("send_timeout_s", Number(0)), ("send_timeout_s", type("Seconds", (float,), {})(0)),
                          ("send_timeout_s", True), ("send_timeout_s", -1), ("send_timeout_s", float("nan")),
                          ("send_timeout_s", float("inf"))):
            with self.subTest(name=name, val=val), self.assertRaises(TypeError):
                self.send(**{name: val})
        self.assertGreaterEqual(self.offer.fileno(), 0)
        self.check.assert_not_called()

    def test_receive_limits_are_checked_before_reading(self):
        self.channel.recvmsg = Mock(return_value=(b"", [], 0, None))
        for size, timeout in ((Number(1), None), (2**80, 0), (True, 1), (-1, 0), (1, Number(0)),
                              (1, float("inf")), (1, float("nan")), (1, -1), (1, False)):
            with self.subTest(size=size, timeout=timeout), self.assertRaises(TypeError):
                handover.receive_handover(self.channel, size, timeout=timeout)
        self.channel.recvmsg.assert_not_called()

    def test_only_unix_stream_channels_are_used(self):
        for family, kind in ((2, 1), (1, 2)):
            self.channel.family, self.channel.type = family, kind
            self.channel.recvmsg = Mock(return_value=(b"", [], 0, None))
            with self.assertRaises(ValueError):
                self.send()
            with self.assertRaises(ValueError):
                handover.receive_handover(self.channel, 10, timeout=None)
        with self.assertRaises(ValueError):
            self.send(channel=self.offer)

    def test_pidfd_is_held_across_the_host_check(self):
        def check(fd):
            self.pidfd.close()
            os.fstat(fd)

        self.check.side_effect = check
        result = self.send()
        self.assertClosed(self.check.call_args.args[0])
        self.assertTrue(self.table.cut("host", result.handle))

    def test_retired_hosts_do_not_retain_locks_or_empty_tables(self):
        for i in range(20):
            self.assertEqual(self.table.cut_host(str(i)), 0)
        result = self.send()
        self.assertTrue(self.table.cut("host", result.handle))
        self.assertEqual((self.table._host_locks, self.table._hosts), ({}, {}))
        with self.assertRaises(Cancelled), self.table._host_lock("cancelled"):
            raise Cancelled
        self.assertEqual(self.table._host_locks, {})

    def test_interrupted_peer_check_closes_duplicate(self):
        seen = []

        def stop(held):
            seen.append(held.fileno())
            raise Cancelled

        with patch.object(Endpoint, "getpeername", stop), self.assertRaises(Cancelled):
            handover._hold(self.offer)
        self.assertClosed(seen[0])

    def test_constructor_interrupt_closes_raw_descriptor_on_cut_and_receive(self):
        with patch.object(self.mod, "socket", side_effect=Cancelled):
            fd, = self.received()
            with self.assertRaises(Cancelled):
                handover.receive_handover(self.channel, 10, timeout=0)
            self.assertClosed(fd)
            fd = os.dup(self.offer.fileno())
            with self.assertRaises(Cancelled):
                handover._cut_fd(fd)
            self.assertClosed(fd)

    def test_partial_control_and_nonstream_descriptors_are_closed(self):
        for suffix, kind, detail in ((b"x", 1, handover.CONTROL_TRUNCATED), (b"", 2, handover.NOT_A_SOCKET)):
            fd, = self.received(suffix=suffix)
            self.channel.type = 1
            with patch.object(Endpoint, "type", kind), self.assertRaises(Refused) as caught:
                handover.receive_handover(self.channel, 10, timeout=None)
            self.assertEqual(caught.exception.detail, detail)
            self.assertClosed(fd)

    def test_cleanup_attempts_all_descriptors_after_interrupt(self):
        fds = self.received(2)
        close = os.close

        def interrupted(fd):
            close(fd)
            if fd == fds[0]:
                raise Cancelled

        with patch.object(os, "close", interrupted), self.assertRaises(Cancelled):
            handover.receive_handover(self.channel, 10, timeout=0)
        for fd in fds:
            self.assertClosed(fd)

    def test_interrupted_initial_send_cuts_possible_delivery(self):
        self.channel.sendmsg = Mock(side_effect=Cancelled)
        with patch.object(Endpoint, "shutdown") as cut, self.assertRaises(Cancelled):
            self.send()
        cut.assert_called_once_with(2)
        self.assertEqual(self.table.handed("host"), ())
        self.assertEqual(self.offer.fileno(), -1)

    def test_failed_offer_close_cannot_publish_an_unclaimed_handle(self):
        close = self.offer.close

        def interrupted():
            close()
            raise Cancelled

        self.offer.close = interrupted
        with patch.object(Endpoint, "shutdown") as cut, self.assertRaises(Cancelled):
            self.send()
        self.assertEqual(self.table.handed("host"), ())
        cut.assert_called_once_with(2)

    def test_bad_byte_counts_cannot_complete_a_send(self):
        self.channel.sendmsg = Mock(return_value=True)
        with self.assertRaises(Refused) as caught:
            self.send()
        self.assertEqual(caught.exception.detail, handover.CHANNEL_BROKEN)
        self.assertEqual(self.table.handed("host"), ())


if __name__ == "__main__":
    unittest.main()
