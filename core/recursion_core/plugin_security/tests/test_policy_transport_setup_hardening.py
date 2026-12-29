"""Regression tests for plugin policy, local transport and setup input boundaries."""

from __future__ import annotations

import errno
import io
import os
import posixpath
import stat
import struct
import tempfile
import threading
import unittest
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.mcp import _ext_host_config as config
from recursion_core.control_transport import peercred
from recursion_core.daemon._local_endpoint import is_native_win32
from recursion_core.plugin_security import _entrypoints as cli
from recursion_core.plugin_security import _signature_policy as policy
from recursion_core.plugin_security import registry_source as registry
from recursion_core.plugin_security.errors import Refused
from recursion_core.setup import _observe_paths as paths
from recursion_core.setup import adapter_posture, import_, open_guard, value_rule


class _Text(str):
    def __ne__(self, other):
        return False


class SignatureTests(unittest.TestCase):
    def test_verdict_fields_require_exact_types_even_for_classification(self):
        good = dict(signature_present=True, trust_state="signed", reason="signature_valid_trusted_key")
        for mode in policy.SIGNATURE_POLICIES:
            for field, bad in (
                ("signature_present", "false"), ("signature_present", 1), ("signature_present", None),
                ("trust_state", _Text("unsigned")), ("trust_state", None),
                ("reason", _Text("signer_key_revoked")), ("reason", []),
            ):
                with self.subTest(mode=mode, field=field, bad=bad), self.assertRaises(ValueError):
                    policy.enforce_signature_policy(policy=mode, **{**good, field: bad})

    def test_raw_limit_counts_line_ending_and_precedes_conversion(self):
        class Oversize(bytearray):
            def __bytes__(self):
                raise AssertionError("copied an oversized input")

        self.assertEqual(policy.decode_signature_bytes(bytearray(b"a" * 4094 + b"\r\n")), "a" * 4094)
        for raw in (b"a" * 4096 + b"\n", Oversize(4097), b"a\x00b", bytearray(b"a\x00")):
            with self.subTest(size=len(raw)), self.assertRaises(Refused) as caught:
                policy.decode_signature_bytes(raw, label="entry")
            self.assertEqual(caught.exception.code, "signature_invalid")
            self.assertTrue(caught.exception.detail.startswith("entry: "))


class RegistryTests(unittest.TestCase):
    def test_nul_refused_before_any_lookup(self):
        with mock.patch.object(registry.os.path, "isdir") as lookup:
            for value in ("./broken\x00@work", "a\x00b", "repo@" + "a" * 40 + "\x00"):
                with self.subTest(value=value), self.assertRaises(registry.InstallRefused) as caught:
                    registry.split_registry(value)
                self.assertEqual(caught.exception.code, "registry_address_refused")
                self.assertNotIn("\x00", caught.exception.detail)
            lookup.assert_not_called()

    def test_windows_directory_with_at_sign_and_a_separate_pin(self):
        folder = r"C:\Users\me@corp\registry"
        self.assertEqual(registry.split_registry(folder), ("folder", folder, None))
        commit = "a" * 40
        self.assertEqual(registry.split_registry(folder + "@" + commit), ("pinned", folder, commit))

    def test_label_and_each_permission_are_printable(self):
        lines = registry.shown_lines({
            "registry_label": "mine\n\x1b[31m",
            "requested_permissions": ["read\rwrite", "run\x1b[0m\nnext"],
        })
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(line.isprintable() for line in lines))
        self.assertIn(r"mine\x0a\x1b[31m", lines[0])
        self.assertIn(r"read\x0dwrite, run\x1b[0m\x0anext", lines[1])

    def test_grant_prompt_accepts_a_write_only_stream(self):
        output = []
        err = SimpleNamespace(write=output.append)
        for answer, expected in (("yes\n", True), ("n\n", False)):
            inp = SimpleNamespace(isatty=lambda: True, readline=lambda: answer)
            self.assertIs(cli._confirm_grant(inp, err)(["read"], ["checked"]), expected)
        self.assertIn("[y/N]", output[-1])

    def test_unusable_environment_roots_fall_back_to_home(self):
        home = Path.home()
        for base in ("relative", str(home) + "\x00"):
            env = dict(os.environ, XDG_CONFIG_HOME=base, XDG_STATE_HOME=base)
            with self.subTest(base=base), mock.patch.object(cli.os, "environ", env):
                self.assertEqual(cli._config_dir(None), home / ".config" / "recursion")
                self.assertEqual(cli._state_dir(None), home / ".local" / "state" / "recursion")
                self.assertEqual(cli._config_dir("explicit"), Path("explicit"))

    def test_nul_in_explicit_profile_path_is_a_cli_usage_error(self):
        for option in ("--config", "--state"):
            err = io.StringIO()
            with self.subTest(option=option), mock.patch.object(cli, "list_plugins") as listed:
                code = cli.main(["plugin", "list", option, "broken\0path"], out=io.StringIO(), err=err)
                self.assertEqual(code, 2)
                self.assertEqual(err.getvalue(), f"usage: {cli.COMMAND} plugin list (path contains a NUL byte)\n")
                self.assertNotIn("\x00", err.getvalue())
                listed.assert_not_called()


class CredentialBufferTests(unittest.TestCase):
    """Use a socket stand-in, without assuming the host exposes either socket option."""

    def read(self, platform, raw, family=1):
        api = SimpleNamespace(SOL_SOCKET=1, SO_PEERCRED=17)
        if family is not None:
            api.AF_UNIX = family
        sock = SimpleNamespace(family=family, getsockopt=lambda *_: raw)
        with (mock.patch.object(peercred, "socket", api),
              mock.patch.object(peercred, "sys", SimpleNamespace(platform=platform))):
            return peercred.get_peer_cred(sock)

    def test_missing_unix_family_never_matches_none(self):
        with self.assertRaises(OSError):
            self.read("linux", struct.pack("=iII", 1, 2, 3), None)

    def test_linux_layout_and_sentinels(self):
        valid = struct.pack("=iII", 1, 0, 0)
        self.assertEqual(self.read("linux", bytearray(valid)), peercred.PeerCred(1, 0, 0))
        for raw in (None, 0, memoryview(valid), valid[:-1], valid + b"x",
                    struct.pack("=iII", 0, 0, 0), struct.pack("=iII", -1, 1, 1),
                    struct.pack("=iII", 2, 0xFFFFFFFF, 0), struct.pack("=iII", 2, 0, 0xFFFFFFFF)):
            with self.subTest(raw=raw), self.assertRaises(OSError):
                self.read("linux", raw)

    def test_darwin_layout_uid_and_signed_group_count(self):
        def record(uid=42, groups=0):
            return struct.pack("=IIh2x16I", 0, uid, groups, *([0] * 16))

        for valid in (record(), bytearray(record(groups=16) + b"extra")):
            self.assertEqual(self.read("darwin", valid), peercred.PeerCred(None, 42, None))
        for raw in (None, 1, memoryview(record()), record()[:-1], record(uid=0xFFFFFFFF),
                    record(groups=-1), record(groups=17)):
            with self.subTest(raw=raw), self.assertRaises(OSError):
                self.read("darwin", raw)


class HostConfigTests(unittest.TestCase):
    def test_untrusted_paths_are_refused_before_io(self):
        name = os.path.abspath("settings.json")
        for path in (None, "", 1, b"bad", Path(name), _Text(name), name + "\0"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "^mcp_config_untrusted:"):
                config.read_trusted_config_bytes(path)

    def test_bad_limits_are_config_errors_before_io(self):
        for limit in (-1, True, False, 1.0, "2", None):
            with self.subTest(limit=limit), self.assertRaisesRegex(ValueError, "^mcp_config_invalid:"):
                config.read_trusted_config_bytes(os.path.abspath("absent.json"), max_bytes=limit)

    def test_broad_trustees_never_become_trusted_by_being_owners(self):
        for trustee in ("BG", "S-1-5-32-546", "NU", "S-1-5-2", "AC", "S-1-15-2-1", "S-1-15-2-2"):
            with self.subTest(trustee=trustee):
                sddl = f"D:P(A;;FA;;;SY)(A;ID;FR;;;{trustee})"
                self.assertFalse(config._win32_owner_safe_dacl(sddl, frozenset({trustee})))

    @unittest.skipUnless(is_native_win32(), "requires native Win32")
    def test_native_config_rejects_boolean_budget_even_for_an_empty_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, config.MCP_EXTENSIONS_FILE)
            path.write_bytes(b"")
            self.assertEqual(config.read_trusted_config_bytes(str(path), max_bytes=0), b"")
            with self.assertRaisesRegex(ValueError, "^mcp_config_invalid:"):
                config.read_trusted_config_bytes(str(path), max_bytes=True)

    def test_nested_json_recursion_is_a_config_error(self):
        # The depth at which the JSON decoder stops depends on the runtime and stack size.
        with (mock.patch.object(config, "read_trusted_config_bytes", return_value=b'{"servers":[]}'),
              mock.patch.object(config.json, "loads", side_effect=RecursionError),
              self.assertRaisesRegex(ValueError, "^mcp_config_invalid:")):
            config.load_extensions_doc("config")

    def test_custom_mapping_is_read_once(self):
        class Once(Mapping):
            def __len__(self):
                return 1

            def __iter__(self):
                return iter(("width",))

            def __getitem__(self, key):
                if key != "width":
                    raise KeyError(key)
                if hasattr(self, "read"):
                    raise AssertionError("mapping value was read twice")
                self.read = True
                return 800

        parsed = config.parse_computer_use_config(Once())
        self.assertEqual((parsed.width, parsed.explicit_bounds), (800, True))

    def test_concurrent_change_during_validation_cannot_mix_two_configs(self):
        raw = {"enabled": True, "allow_observe": False, "width": 800}
        started, resume = threading.Event(), threading.Event()
        check = config._check_bool

        def pause(value, field):
            if field == "enabled" and not started.is_set():
                started.set()
                if not resume.wait(10):
                    raise TimeoutError("writer did not finish")
            return check(value, field)

        with mock.patch.object(config, "_check_bool", pause), ThreadPoolExecutor(1) as pool:
            result = pool.submit(config.parse_computer_use_config, raw)
            try:
                self.assertTrue(started.wait(10))
                raw.update(enabled=False, allow_observe=True, width=1200)
            finally:
                resume.set()
            parsed = result.result(timeout=10)
        self.assertEqual((parsed.enabled, parsed.allow_observe, parsed.width), (True, False, 800))

    def test_mapping_that_changes_during_copy_is_invalid(self):
        class Disappearing(Mapping):
            def __len__(self):
                return 1

            def __iter__(self):
                return iter(("enabled",))

            def __getitem__(self, key):
                raise KeyError(key)

        with self.assertRaisesRegex(ValueError, "^mcp_config_invalid:"):
            config.parse_computer_use_config(Disappearing())


@unittest.skipIf(os.name == "nt" or not hasattr(os, "geteuid"), "requires POSIX file ownership")
class DescriptorTests(unittest.TestCase):
    def setUp(self):
        self.root = self.enterContext(tempfile.TemporaryDirectory())
        self.path = os.path.join(self.root, "settings")
        Path(self.path).write_bytes(b"ok")
        os.chmod(self.path, 0o600)

    def read(self, limit=2):
        return open_guard.read_regular_file(self.path, root=self.root, home=self.root, max_bytes=limit)

    def test_config_rejects_hard_links_before_open(self):
        os.link(self.path, self.path + ".other")
        with mock.patch.object(config.os, "open", wraps=os.open) as opened:
            with self.assertRaisesRegex(ValueError, "^mcp_config_untrusted:"):
                config.read_trusted_config_bytes(self.path)
            opened.assert_not_called()

    def test_config_checks_link_count_owner_and_mode_again_before_read(self):
        original = os.open
        for field, value in (("st_nlink", 2), ("st_uid", os.geteuid() + 1),
                             ("st_mode", stat.S_IFREG | 0o640), ("st_mode", stat.S_IFREG | 0o601)):
            info = os.stat(self.path)
            held = SimpleNamespace(**{name: getattr(info, name) for name in
                                      ("st_mode", "st_nlink", "st_uid", "st_dev", "st_ino", "st_size")})
            setattr(held, field, value)
            with (self.subTest(field=field, value=value),
                  mock.patch.object(config.os, "open", wraps=original) as opened,
                  mock.patch.object(config.os, "fstat", return_value=held),
                  mock.patch.object(config.os, "close", wraps=os.close) as closed,
                  mock.patch.object(config.os, "fdopen", wraps=os.fdopen) as stream):
                with self.assertRaisesRegex(ValueError, "^mcp_config_untrusted:"):
                    config.read_trusted_config_bytes(self.path)
                opened.assert_called_once()
                closed.assert_called_once()
                stream.assert_not_called()

    def test_owner_read_bit_removed_after_open(self):
        walk = open_guard._open_walk

        def revoke(*args):
            fd = walk(*args)
            os.chmod(self.path, 0o200)
            return fd

        with (mock.patch.object(open_guard, "_open_walk", revoke),
              mock.patch.object(os, "read", side_effect=AssertionError("read after revocation")) as read):
            with self.assertRaisesRegex(open_guard.GateRefused, "^unreadable$"):
                self.read()
            read.assert_not_called()

    def test_each_read_uses_only_the_remaining_budget_plus_one(self):
        with mock.patch.object(os, "read", wraps=os.read) as read:
            self.assertEqual(self.read(), b"ok")
            self.assertEqual([call.args[1] for call in read.call_args_list], [3, 1])

    def test_growth_after_stat_is_detected_with_one_excess_byte(self):
        original = os.read

        def grow(fd, size):
            with open(self.path, "ab") as handle:
                handle.write(b"more")
            return original(fd, size)

        with mock.patch.object(os, "read", side_effect=grow) as read:
            with self.assertRaisesRegex(open_guard.GateRefused, "^unreadable$"):
                self.read()
            self.assertEqual(read.call_args.args[1], 3)

    def test_double_slash_walk_refuses_before_opening_root(self):
        with mock.patch.object(os, "open", side_effect=AssertionError("opened an ambiguous root")) as opened:
            with self.assertRaises(OSError):
                open_guard._open_walk("//host/file", 1, 2)
            opened.assert_not_called()


class SetupTests(unittest.TestCase):
    def test_gate_refuses_bad_limits_before_any_file_lookup(self):
        for limit in (True, False, -1, 1.5, "1", None):
            with (self.subTest(limit=limit), mock.patch.object(open_guard, "_walk_flags", return_value=(1, 2)),
                  mock.patch.object(os, "lstat") as lookup,
                  self.assertRaisesRegex(open_guard.GateRefused, "^unreadable$")):
                open_guard.read_regular_file("settings", root=os.getcwd(), home=os.getcwd(), max_bytes=limit)
            lookup.assert_not_called()

    def test_gate_refuses_nul_in_every_path_before_lookup(self):
        args = dict(path=os.path.abspath("settings"), root=os.getcwd(), home=os.getcwd())
        for field in args:
            with (self.subTest(field=field), mock.patch.object(open_guard, "_walk_flags", return_value=(1, 2)),
                  mock.patch.object(os, "lstat") as lookup):
                with self.assertRaises(open_guard.GateRefused):
                    open_guard.read_regular_file(**{**args, field: args[field] + "\0"}, max_bytes=10)
                lookup.assert_not_called()

    def test_invalid_homes_stop_inspection_and_import_before_probes(self):
        for home in (os.getcwd() + "\0", os.getcwd() + "x" * 4097):
            with self.subTest(length=len(home)):
                which = mock.Mock(return_value=None)
                rows = adapter_posture.inspect(home, {}, which)
                self.assertEqual([row["status"] for row in rows], ["unparseable"] * len(adapter_posture.ADAPTERS))
                which.assert_not_called()
                with self.assertRaises(import_.ImportRefused) as caught:
                    import_._require_home(home)
                self.assertEqual(caught.exception.code, "home_unknown")

    def test_io_failure_is_local_to_the_adapter_and_hides_the_error(self):
        with tempfile.TemporaryDirectory() as home:
            for folder in (".claude", ".gemini"):
                path = Path(home, folder, "settings.json")
                path.parent.mkdir()
                path.write_bytes(b"{}")
            read = mock.Mock(side_effect=[OSError("private detail"), b"{}"])
            rows = adapter_posture.inspect(home, {}, lambda _: None, read=read)
        by_name = {row["adapter"]: row for row in rows}
        self.assertEqual(by_name["claude"]["status"], "unparseable")
        self.assertEqual(by_name["claude"]["note"], "could not be read")
        self.assertEqual(by_name["gemini"]["status"], "default_enabled")
        self.assertNotIn("private detail", repr(rows))

    def test_import_rejects_shadowed_values_and_non_json_numbers_at_any_depth(self):
        for data in (b'{"model":"first","model":"second"}',
                     b'{"model":"first","env":{"api_key":"first","api_key":"second"}}',
                     b'{"other":[NaN]}', b'{"other":Infinity}', b'{"other":-Infinity}'):
            with self.subTest(data=data):
                self.assertIsNone(import_._parse(data, "json"))
        self.assertEqual(import_._parse(b'{"model":"atlas","other":"NaN"}', "json"), {"model": "atlas"})

    def test_import_omits_folders_with_ascii_controls(self):
        projects = {"/normal name": {}}
        for code in (*range(32), 127):
            projects["/work" + chr(code)] = {}
        self.assertEqual(import_._pick({"projects": projects}), {
            "folders": [{"path": "/normal name", "trust": "user_choice"}],
        })

    @unittest.skipUnless(os.name == "posix", "requires POSIX symlinks")
    def test_denied_identities_include_the_link_and_its_target(self):
        with tempfile.TemporaryDirectory() as home:
            links = (Path(home, ".claude", ".credentials.json"), Path(home, ".claude.json"))
            links[0].parent.mkdir()
            for index, link in enumerate(links):
                target = Path(home, f"target{index}")
                target.touch()
                link.symlink_to(target)
            denied = import_._denied_ids(home)
            for link in links:
                for info in (link.lstat(), link.stat()):
                    self.assertIn((info.st_dev, info.st_ino), denied)


class ValueTests(unittest.TestCase):
    def test_credential_parts_in_quotes_brackets_and_lists(self):
        marker = "sk-" + "a" * 20
        for delim in "\"';()[]{}<>":
            with self.subTest(delim=delim):
                self.assertTrue(value_rule.credential_shaped("key=" + delim + marker + delim))
        self.assertFalse(value_rule.credential_shaped('key="ordinary"'))

    def test_non_text_and_text_subclasses_are_withheld(self):
        for value in (None, 1, b"word", [], {}, _Text("never")):
            with self.subTest(value=value):
                self.assertTrue(value_rule.credential_shaped(value))
                self.assertTrue(value_rule.random_shaped(value))
                self.assertFalse(value_rule.model_allowed(value, []))
                self.assertEqual(value_rule.mode_value(value, value_rule.APPROVAL_WORDS), value_rule.UNKNOWN)
                self.assertEqual(value_rule.name_value(value), value_rule.WITHHELD)

    def test_only_plain_strings_are_compared_to_a_model(self):
        others = [None, 5, b"atlas", _Text("atlas")]
        self.assertTrue(value_rule.model_allowed("atlas", others))
        self.assertFalse(value_rule.model_allowed("atlas", [*others, "tlas"]))


class ObservationPathTests(unittest.TestCase):
    def test_empty_and_nul_paths_never_establish_containment(self):
        self.assertFalse(paths.text_under("", "."))
        self.assertFalse(paths.text_under(os.path.join("base", "a\0b"), "base"))
        self.assertFalse(paths.text_under("base\0", "base\0"))

    def test_dot_detection_handles_non_text_and_unfolded_separators(self):
        fs = SimpleNamespace(path=posixpath, sep="/", altsep="\\")
        for path in (None, 1, [], _Text("ordinary"), r"base\.\child", r"base\../child"):
            with self.subTest(path=path):
                self.assertTrue(paths.has_dot_part(path, fs))
        self.assertFalse(paths.has_dot_part(r"base\.local/child", fs))

    @unittest.skipUnless(os.name == "posix", "requires POSIX symlinks")
    def test_link_before_parent_step_is_checked_before_normalization(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root, "base")
            base.mkdir()
            outside = Path(root, "outside", "sub")
            outside.mkdir(parents=True)
            (base / "door").symlink_to(outside, target_is_directory=True)
            (base / "plain").mkdir()
            for anchor in (None, str(base)):
                with self.subTest(anchor=anchor):
                    paths.refuse_linked_component(str(base / "plain" / ".." / "file"), base=anchor)
                    for tail in (("..", "file"), ("..", "..", "file")):
                        with self.assertRaises(OSError) as caught:
                            paths.refuse_linked_component(str(base.joinpath("door", *tail)), base=anchor)
                        self.assertEqual(caught.exception.errno, errno.ELOOP)
                        self.assertEqual(os.path.basename(caught.exception.filename), "door")
                    with self.assertRaises(OSError) as caught:
                        paths.refuse_linked_component(str(base / "missing" / ".." / "door"), base=anchor)
                    self.assertEqual(caught.exception.errno, errno.ELOOP)
                    self.assertEqual(os.path.basename(caught.exception.filename), "door")

    @unittest.skipUnless(os.name == "posix", "requires POSIX symlinks")
    def test_symlinked_ancestor_above_base_allows_clean_paths_and_refuses_links_below(self):
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(os.path.realpath(raw_root))
            real_tmp = root / "private" / "tmp"
            real_tmp.mkdir(parents=True)
            link_tmp = root / "tmp"
            link_tmp.symlink_to(real_tmp, target_is_directory=True)
            base = link_tmp / "base"
            base.mkdir()
            outside = root / "outside"
            outside.mkdir()
            (base / "door").symlink_to(outside, target_is_directory=True)
            (base / "plain").mkdir()
            real_base = Path(os.path.realpath(base))

            # Under an explicit base beneath a symlinked ancestor, non-linked paths pass
            # while symlinks below base still raise ELOOP on the symlink component itself.
            paths.refuse_linked_component(str(base / "plain" / ".." / "file"), base=str(base))
            paths.refuse_linked_component(str(real_base / "plain" / ".." / "file"), base=str(base))
            for candidate in (
                base / "door" / ".." / "file",
                base / "missing" / ".." / "door",
                real_base / "door" / ".." / "file",
            ):
                with self.subTest(candidate=str(candidate)):
                    with self.assertRaises(OSError) as caught:
                        paths.refuse_linked_component(str(candidate), base=str(base))
                    self.assertEqual(caught.exception.errno, errno.ELOOP)
                    self.assertEqual(os.path.basename(caught.exception.filename), "door")

            # Without a base, a non-system symlinked ancestor is still refused.
            with self.assertRaises(OSError) as caught:
                paths.refuse_linked_component(str(base / "plain" / ".." / "file"), base=None)
            self.assertEqual(caught.exception.errno, errno.ELOOP)
            self.assertEqual(os.path.basename(caught.exception.filename), "tmp")

    def test_darwin_root_system_aliases_require_root_owned_private_target(self):
        def _stat(mode, uid=0):
            return SimpleNamespace(st_mode=mode, st_uid=uid)

        def _make_fs(*, link_uid=0, target="private/tmp", priv_mode=stat.S_IFDIR | 0o755,
                     priv_uid=0, dest_mode=stat.S_IFDIR | 0o755, dest_uid=0,
                     extra_links=()):
            links = {"/tmp", "/var", *extra_links}
            existing = {
                "/", "/tmp", "/var", "/private", "/private/tmp", "/private/var",
                "/private/tmp/work", "/private/tmp/work/plain", "/private/tmp/work/door",
                "/private/var/folders", "/private/var/folders/work",
                *extra_links,
            }

            class _Path:
                sep = "/"
                altsep = None
                @staticmethod
                def splitdrive(p): return posixpath.splitdrive(p)
                @staticmethod
                def abspath(p): return posixpath.normpath(p)
                @staticmethod
                def normcase(p): return p
                @staticmethod
                def normpath(p): return posixpath.normpath(p)
                @staticmethod
                def relpath(p, b): return posixpath.relpath(p, b)
                @staticmethod
                def dirname(p): return posixpath.dirname(p)
                @staticmethod
                def join(a, b): return posixpath.join(a, b)
                @staticmethod
                def realpath(p): return p.replace("/tmp", "/private/tmp", 1) if p.startswith("/tmp") else p
                @staticmethod
                def islink(p): return p in links
                @staticmethod
                def lexists(p): return p in existing

            def fake_lstat(p):
                if p == "/tmp":
                    return _stat(stat.S_IFLNK | 0o777, link_uid)
                if p == "/var":
                    return _stat(stat.S_IFLNK | 0o777, 0)
                if p == "/private":
                    return _stat(priv_mode, priv_uid)
                if p in ("/private/tmp", "/private/var"):
                    return _stat(dest_mode, dest_uid)
                if p in extra_links:
                    return _stat(stat.S_IFLNK | 0o777, 0)
                return _stat(stat.S_IFDIR | 0o755, 0)

            def fake_readlink(p):
                if p == "/tmp":
                    return target
                if p == "/var":
                    return "private/var"
                return "/outside"

            return SimpleNamespace(path=_Path, sep="/", altsep=None, lstat=fake_lstat, readlink=fake_readlink)

        with mock.patch.object(paths, "_is_darwin", return_value=True):
            fs = _make_fs(dest_mode=stat.S_IFDIR | 0o1777, extra_links=("/private/tmp/work/door", "/Users"))
            paths.refuse_linked_component("/tmp/work/plain/../file", base=None, os_mod=fs)
            paths.refuse_linked_component("/var/folders/work/../file", base=None, os_mod=fs)
            with self.assertRaises(OSError) as caught:
                paths.refuse_linked_component("/tmp/work/door/../file", base=None, os_mod=fs)
            self.assertEqual(caught.exception.errno, errno.ELOOP)
            self.assertEqual(caught.exception.filename, "/private/tmp/work/door")

            # Non-system top-level links, non-root links, wrong targets, or linked /private refuse.
            with self.assertRaises(OSError) as caught:
                paths.refuse_linked_component("/Users/alice/file", base=None, os_mod=fs)
            self.assertEqual(caught.exception.filename, "/Users")

            for label, kwargs in (
                ("non_root_link", {"link_uid": 501}),
                ("wrong_target", {"target": "/attacker/tmp"}),
                ("linked_private", {"priv_mode": stat.S_IFLNK | 0o777}),
                ("non_root_private", {"priv_uid": 501}),
                ("writable_private_no_sticky", {"priv_mode": stat.S_IFDIR | 0o777}),
                ("linked_dest", {"dest_mode": stat.S_IFLNK | 0o777}),
                ("non_root_dest", {"dest_uid": 501}),
                ("writable_dest_no_sticky", {"dest_mode": stat.S_IFDIR | 0o777}),
            ):
                with self.subTest(case=label):
                    bad_fs = _make_fs(**kwargs)
                    with self.assertRaises(OSError) as caught:
                        paths.refuse_linked_component("/tmp/work/plain/../file", base=None, os_mod=bad_fs)
                    self.assertEqual(caught.exception.errno, errno.ELOOP)
                    self.assertEqual(caught.exception.filename, "/tmp")

        # On non-Darwin POSIX hosts, even a root-owned /tmp -> private/tmp symlink refuses.
        with mock.patch.object(paths, "_is_darwin", return_value=False):
            linux_fs = _make_fs()
            with self.assertRaises(OSError) as caught:
                paths.refuse_linked_component("/tmp/work/plain/../file", base=None, os_mod=linux_fs)
            self.assertEqual(caught.exception.errno, errno.ELOOP)
            self.assertEqual(caught.exception.filename, "/tmp")


class ConcurrentPolicyTests(unittest.TestCase):
    def test_independent_callers_keep_their_own_policy_and_settings(self):
        start = threading.Barrier(6)

        def worker(index):
            folder = rf"C:\team{index}@work\plugins"
            start.wait(timeout=10)
            for turn in range(32):
                enabled = bool((turn + index) % 2)
                width = 700 + 10 * index + turn
                cfg = config.parse_computer_use_config({"enabled": enabled, "width": width})
                self.assertEqual((cfg.enabled, cfg.width), (enabled, width))
                policy.enforce_signature_policy(policy=policy.ALLOW_MISSING, signature_present=enabled,
                                                trust_state="signed" if enabled else "unsigned", reason="")
                with self.assertRaises(ValueError):
                    policy.enforce_signature_policy(policy=policy.REQUIRE_SIGNED, signature_present=index,
                                                    trust_state="signed", reason="")
                self.assertEqual(registry.split_registry(folder), ("folder", folder, None))
                value = 'key="sk-' + "a" * 20 + '"' if enabled else "ordinary"
                self.assertIs(value_rule.credential_shaped(value), enabled)

        with ThreadPoolExecutor(6) as pool:
            list(pool.map(worker, range(6)))


if __name__ == "__main__":
    unittest.main()
