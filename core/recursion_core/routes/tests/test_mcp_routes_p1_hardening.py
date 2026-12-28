"""Regression coverage for trusted MCP config reads and route protocol boundaries."""

import json
import math
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.mcp import _ext_host_config as config
from recursion_core.daemon import _local_endpoint, _local_endpoint_win32 as win
from recursion_core.routes import claude_code, codex, contract as c, limits
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.engines import local_uds as uds
from recursion_core.win32.paths import Win32Refused


SID = "S-1-5-21-1-2-3-1001"
OWNERS = frozenset({SID})
PRIVATE = f"D:P(A;;FA;;;{SID})"
PROFILE = "D:(A;ID;FA;;;S-1-5-18)(A;ID;FA;;;S-1-5-32-544)(A;ID;FA;;;S-1-3-4)"


class ConfigTests(unittest.TestCase):
    def test_cold_import(self):
        code = (
            "import sys, recursion_core.control.mcp._ext_host_config\n"
            "print(sorted({'socket', 'ctypes', 'cryptography'} & sys.modules.keys()))"
        )
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[3]))
        child = subprocess.run([sys.executable, "-X", "utf8", "-B", "-c", code],
                               env=env, text=True, capture_output=True, timeout=30)
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertEqual(child.stdout.strip(), "[]")

    def test_posix_config_read_does_not_import_local_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / config.MCP_EXTENSIONS_FILE
            path.write_bytes(b"{}")
            if hasattr(os, "geteuid"):
                path.chmod(0o600)
            with (mock.patch.object(sys, "platform", "linux"),
                  mock.patch.dict(sys.modules, {"recursion_core.daemon._local_endpoint": None})):
                self.assertEqual(config.read_trusted_config_bytes(str(path)), b"{}")

    def test_trusted_grants(self):
        for sddl in (
            PRIVATE, PROFILE, "D:PAI(D;;FW;;;WD)(A;OICI;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)",
            PRIVATE + "(A;OICIIO;FA;;;CO)", PRIVATE + "(A;IO;FA;;;S-1-3-0)", "D:(A;;FA;;;LA)",
        ):
            with self.subTest(sddl=sddl):
                self.assertTrue(config._win32_owner_safe_dacl(sddl, OWNERS))

    def test_one_untrusted_grant_invalidates_the_whole_dacl(self):
        for account in ("WD", "S-1-1-0", "BU", "S-1-5-32-545", "AU", "S-1-5-11", "IU",
                        "S-1-5-4", "AN", "S-1-5-7", "S-1-5-21-1-2-3-1002", "CO", "S-1-3-0"):
            with self.subTest(account=account):
                self.assertFalse(config._win32_owner_safe_dacl(PRIVATE + f"(A;ID;FR;;;{account})", OWNERS))
        self.assertFalse(config._win32_owner_safe_dacl("D:(A;;FA;;;S-1-5-32-545)", OWNERS | {"S-1-5-32-545"}))

    def test_malformed_or_ineffective_dacl(self):
        for sddl in (
            None, "", "D:", "D:P", "O:SY", "D:NO_ACCESS_CONTROL", "D:(D;;FA;;;WD)",
            "D:(A;IO;FA;;;OW)", PRIVATE + "junk", PRIVATE + "(A;ZZ;FA;;;OW)",
            PRIVATE + "(A;I;FA;;;OW)", PRIVATE + "(OA;;FA;;;SY)", PRIVATE + "(A;;FA;;SY)",
            PRIVATE + "garbage(A;;FA;;;SY)", PRIVATE + "(A;IO;FR;;;WD)",
        ):
            with self.subTest(sddl=sddl):
                self.assertFalse(config._win32_owner_safe_dacl(sddl, OWNERS))

    def test_live_config_exact_limit_missing_and_oversized(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / config.MCP_EXTENSIONS_FILE
            for missing in (path, path.parent / "absent" / path.name):
                with self.assertRaises(FileNotFoundError):
                    config.read_trusted_config_bytes(str(missing))
            path.write_bytes(b"{}")
            if hasattr(os, "geteuid"):
                path.chmod(0o600)
            self.assertEqual(config.read_trusted_config_bytes(str(path), max_bytes=2), b"{}")
            with self.assertRaisesRegex(ValueError, "mcp_config_invalid: config exceeds 1 bytes"):
                config.read_trusted_config_bytes(str(path), max_bytes=1)
            if _local_endpoint.is_native_win32():
                os.link(path, path.with_suffix(".link"))
                with self.assertRaisesRegex(ValueError, "mcp_config_untrusted: hard_linked"):
                    config.read_trusted_config_bytes(str(path))

    def test_simulated_windows_checks_reparse_attributes_and_open_identity(self):
        leaf = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=1, st_ino=2, st_file_attributes=0)
        parent = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0)
        fake = SimpleNamespace(path=os.path, O_RDONLY=os.O_RDONLY, lstat=mock.Mock(),
                               open=mock.Mock(return_value=7), close=mock.Mock(),
                               fstat=lambda fd: SimpleNamespace(st_dev=1, st_ino=3))
        path = os.path.abspath(config.MCP_EXTENSIONS_FILE)
        with (mock.patch.object(config, "os", fake),
              mock.patch.object(_local_endpoint, "is_native_win32", return_value=False)):
            for item in (leaf, parent):
                fake.lstat.side_effect = [leaf, parent]
                item.st_file_attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT
                with self.assertRaisesRegex(ValueError, "mcp_config_untrusted"):
                    config.read_trusted_config_bytes(path)
                fake.open.assert_not_called()
                item.st_file_attributes = 0
            fake.lstat.side_effect = [leaf, parent]
            with self.assertRaisesRegex(ValueError, "changed during open"):
                config.read_trusted_config_bytes(path)
            fake.close.assert_called_once_with(7)


class PinnedReadTests(unittest.TestCase):
    def setUp(self):
        self.api = mock.MagicMock(_NATIVE_WIN32_DLLS=False)
        self.api._kernel32.CreateFileW.return_value = 11
        self.api._nt_open.return_value = (0, 22)
        self.real = mock.Mock()
        self.real.final_path_dos.return_value = r"\\?\C:\profile"
        self.real.current_user_sid.return_value = SID
        self.real.local_volume.return_value = True
        self.real.read_handle_bounded.return_value = b"{}"
        self.meta = {11: (True, False, 1, 42, 0), 22: (False, False, 1, 42, 2)}
        self.security = {11: ("S-1-5-18", PRIVATE), 22: (SID, PROFILE)}
        self.real.file_meta.side_effect = self.meta.__getitem__
        self.real.read_security_cached.side_effect = self.security.__getitem__
        self.enterContext(mock.patch.object(win, "_get_wapi", return_value=self.api))
        self.enterContext(mock.patch.object(win, "_get_native_api", return_value=self.real))
        self.enterContext(mock.patch.object(win, "cached_native_allowed_owners", return_value=OWNERS))

    def read(self):
        return config._read_win32_trusted_config_bytes("C:/profile/config.json", 2)

    def test_relative_open_and_bounded_read_use_the_verified_handles(self):
        self.assertEqual(self.read(), b"{}")
        self.assertEqual(self.api._nt_open.call_args.args[:2], (11, "config.json"))
        self.real.read_handle_bounded.assert_called_once_with(22, 2, hint_size=2, strict_limit=True, regular_file=True)
        self.assertEqual(self.api._release.call_args_list, [mock.call(22), mock.call(11)])

    def test_refuse_parent_before_opening_leaf(self):
        for reason, owner, dacl, final in (
            ("dacl_refused", SID, "D:(A;;FA;;;BU)", r"\\?\C:\profile"),
            ("owner_mismatch", "S-1-5-99", PRIVATE, r"\\?\C:\profile"),
            ("reparse_point", SID, PRIVATE, r"\\?\C:\elsewhere"),
        ):
            with self.subTest(reason=reason):
                self.security[11] = (owner, dacl)
                self.real.final_path_dos.return_value = final
                self.api._release.reset_mock()
                with self.assertRaisesRegex(ValueError, "mcp_config_untrusted: " + reason):
                    self.read()
                self.api._nt_open.assert_not_called()
                self.api._release.assert_called_once_with(11)

    def test_refuse_leaf_before_reading_and_release_both_handles(self):
        for reason, owner, dacl, reparse, links, vol, size in (
            ("dacl_refused", SID, "D:(A;;FA;;;WD)", False, 1, 42, 2),
            ("owner_mismatch", "S-1-5-18", PRIVATE, False, 1, 42, 2),
            ("reparse_point", SID, PRIVATE, True, 1, 42, 2),
            ("hard_linked", SID, PRIVATE, False, 2, 42, 2),
            ("volume_not_local", SID, PRIVATE, False, 1, 43, 2),
            ("mcp_config_invalid: config exceeds 2 bytes", SID, PRIVATE, False, 1, 42, 3),
        ):
            with self.subTest(reason=reason):
                self.security[22] = (owner, dacl)
                self.meta[22] = (False, reparse, links, vol, size)
                self.real.local_volume.side_effect = lambda handle: handle == 11
                self.api._release.reset_mock()
                with self.assertRaisesRegex(ValueError, reason):
                    self.read()
                self.real.read_handle_bounded.assert_not_called()
                self.assertEqual(self.api._release.call_args_list, [mock.call(22), mock.call(11)])

    def test_file_grew_after_metadata_check(self):
        self.real.read_handle_bounded.side_effect = Win32Refused("file_too_large")
        with self.assertRaisesRegex(ValueError, "mcp_config_invalid: config exceeds 2 bytes"):
            self.read()
        self.assertEqual(self.api._release.call_args_list, [mock.call(22), mock.call(11)])

    def test_failed_leaf_open_releases_parent_and_preserves_error_kind(self):
        self.api.STATUS_OBJECT_NAME_NOT_FOUND = 1
        self.api.STATUS_OBJECT_PATH_NOT_FOUND = 2
        self.api.STATUS_FILE_IS_A_DIRECTORY = 3
        for status in (1, 2, 3):
            with self.subTest(status=status):
                self.api._nt_open.return_value = (status, None)
                self.api._release.reset_mock()
                if status == 3:
                    with self.assertRaisesRegex(ValueError, "mcp_config_untrusted: config must be a regular non-symlink file"):
                        self.read()
                else:
                    with self.assertRaises(FileNotFoundError):
                        self.read()
                self.api._release.assert_called_once_with(11)


class FramingTests(unittest.TestCase):
    def reader(self, fields, *, status=b"HTTP/1.1 200 OK", body=b"{}"):
        sock = mock.Mock()
        sock.recv.side_effect = [status + b"\r\n" + fields + b"\r\n\r\n" + body, b""]
        return uds._BoundedSocketReader(sock, uds.DEFAULT_LIMITS, lambda: 0.0, None, None)

    def test_invalid_status_lines(self):
        for status in (
            b"HTTP/1.1 2\xb200", b"HTTP/1.1 0200", b"HTTP/1.1 99999", b"HTTP/1.1 20",
            b"HTTP/1.1 +200", b"HTTP/1.1", b"HTTP/1.10 200", b"HTTP/1.x 200",
            b"HTTP/1.1 200 OK\rX", b"HTTP/1.1 200 OK\nX",
        ):
            with self.subTest(status=status):
                with self.assertRaisesRegex(uds.StreamProtocolError, "malformed http status line"):
                    self.reader(b"Content-Length: 2", status=status).read_headers()

    def test_invalid_header_lines(self):
        for field in (
            b" Content-Length: 5", b"\tContent-Length: 5",
            b" Transfer-Encoding: chunked", b"\tTransfer-Encoding: chunked",
            b"Content-Length : 5", b"Transfer-Encoding : chunked",
            b"Content-Length\xa0: 5", b"\x85Transfer-Encoding: chunked",
            b"X: a\rContent-Length: 5", b"X: a\nTransfer-Encoding: chunked",
            b": empty name", b"X\x00: value", b"X without colon",
        ):
            with self.subTest(field=field):
                with self.assertRaises(uds.StreamProtocolError):
                    self.reader(b"X: value\r\n" + field).read_headers()

    def test_unsupported_transfer_encodings_at_both_entry_points(self):
        for value in ("xchunkedx", "chunked, gzip", "gzip, chunked", "chunked, chunked",
                      "", ", chunked", "chunked, ", "\xa0chunked", "chunked\xa0"):
            with self.subTest(value=value):
                reader = self.reader(b"Transfer-Encoding: " + value.encode("latin-1"))
                with self.assertRaisesRegex(uds.StreamProtocolError, "unsupported transfer-encoding"):
                    reader.read_headers()
                direct = self.reader(b"X: value")
                with self.assertRaisesRegex(uds.StreamProtocolError, "unsupported transfer-encoding"):
                    list(direct.iter_body_chunks({"transfer-encoding": value}))

    def test_ambiguous_framing_precedes_unsupported_encoding(self):
        for length in ("2", "invalid"):
            with self.subTest(length=length):
                reader = self.reader(f"Content-Length: {length}\r\nTransfer-Encoding: gzip".encode("ascii"))
                with self.assertRaisesRegex(uds.StreamProtocolError, "ambiguous http response framing"):
                    reader.read_headers()
                direct = self.reader(b"X: value")
                headers = {"content-length": length, "transfer-encoding": "gzip"}
                with self.assertRaisesRegex(uds.StreamProtocolError, "ambiguous http response framing"):
                    list(direct.iter_body_chunks(headers))

    def test_invalid_chunk_sizes(self):
        for size in (b"+5", b"0x5", b"0_5", b"-0", b"", b" 5", b"0" * 17, b"\xff",
                     b"5;ext=\r1", b"5;ext=\n1"):
            with self.subTest(size=size):
                reader = self.reader(b"Transfer-Encoding: chunked", body=size + b"\r\nhello\r\n0\r\n\r\n")
                _, headers = reader.read_headers()
                with self.assertRaisesRegex(uds.StreamProtocolError, "invalid chunk size"):
                    list(reader.iter_body_chunks(headers))

    def test_chunked_with_ows_and_extension(self):
        body = b"A \t;ext=1\r\n0123456789\r\n0 \t\r\n\r\n"
        reader = self.reader(b"Transfer-Encoding:  Chunked ", body=body)
        status, headers = reader.read_headers()
        self.assertEqual(status, 200)
        self.assertEqual(b"".join(reader.iter_body_chunks(headers)), b"0123456789")
        self.assertTrue(reader.body_complete)

    def test_ambiguous_headers_stop_the_body(self):
        for fields in (b"Content-Length: 2\r\nContent-Length: 20",
                       b"Transfer-Encoding: chunked\r\nContent-Length: 5"):
            with self.subTest(fields=fields):
                reader = self.reader(fields)
                with self.assertRaisesRegex(uds.StreamProtocolError, "ambiguous http response framing"):
                    reader.read_headers()
                with self.assertRaisesRegex(uds.StreamProtocolError, "ambiguous http response framing"):
                    list(reader.iter_body_chunks({"content-length": "2"}))

    def test_invalid_length_in_any_position(self):
        for value in (b"", b"2, ", b",2", b"2,,2", b"2, +2", b"2, x", b"\xb2", b"\xa02"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(uds.StreamProtocolError, "invalid content-length"):
                    self.reader(b"Content-Length: " + value).read_headers()

    def test_direct_body_calls_validate_all_lengths(self):
        for headers in ({"content-length": "2,20"}, {"content-length": "2,"},
                        {"content-length": "2", "transfer-encoding": "chunked"}):
            with self.subTest(headers=headers):
                reader = self.reader(b"Content-Length: 2")
                reader.read_headers()
                with self.assertRaisesRegex(uds.StreamProtocolError, "ambiguous|invalid content-length"):
                    list(reader.iter_body_chunks(headers))

    def test_identical_duplicates_are_one_length(self):
        reader = self.reader(b"Content-Length: 2\r\nContent-Length: 2")
        status, headers = reader.read_headers()
        self.assertEqual(status, 200)
        self.assertEqual(b"".join(reader.iter_body_chunks(headers)), b"{}")
        self.assertTrue(reader.body_complete)


class RouteTests(unittest.TestCase):
    def test_engine_error_detail_only_contains_known_subtypes(self):
        class Subtype(str):
            pass

        known = ("success", "error", "error_during_execution", "error_max_turns",
                 "error_max_budget_usd", "error_max_structured_output_retries")
        for subtype in known:
            with self.subTest(subtype=subtype):
                msg = {"is_error": True, "subtype": subtype}
                result = claude_code._classify_result("r", msg, None, [], "model", float)
                self.assertEqual((result["code"], result["detail"]), (c.ENGINE_ERROR, subtype))
        for subtype in ("Bearer SECRET-TEST", Subtype("error_max_turns"), 42, {}, None):
            with self.subTest(subtype=subtype):
                msg = {"is_error": True, "subtype": subtype}
                result = claude_code._classify_result("r", msg, None, [], "model", float)
                self.assertEqual((result["code"], result["detail"]), (c.ENGINE_ERROR, "error"))
                self.assertNotIn("SECRET-TEST", json.dumps(result))

    def test_limit_notice_matches_breaker_deadline(self):
        class BadInt(int):
            def __float__(self):
                raise RuntimeError("unexpected conversion")

        route = {"engine": "claude_code", "model": "model", "connection": {"kind": "api_key", "id": "conn"}}
        connection = c.connection_key(route)
        for reset, now, expected in (
            (None, 0.5, 300.5), (float("nan"), 0.5, 300.5), ("soon", 0.5, 300.5),
            (BadInt(100), 0.5, 300.5), (5.0, 1000.0, 1300.0), (1000.0, 1000.0, 1300.0),
            (1e308, 0.5, 600.5), (125, 0.5, 125),
        ):
            with self.subTest(reset=reset, now=now):
                breaker = ConnectionBreaker(lambda: now, max_open_s=600.0)
                limit = {"scope": "connection", "source": "test", "reset_at": reset}
                outcome = c.result("r", c.PLAN_LIMIT, limit=limit)
                self.assertEqual(breaker.record(connection, "model", "tenant", outcome), "opened")
                refused = breaker.admit(connection, "model", "tenant")
                self.assertEqual((refused["code"], refused["retry_at"]), (c.BREAKER_OPEN, expected))
                notice = limits.notice(outcome, route, limits.DEFAULT_LIMITS)
                self.assertEqual(notice["reset_at"], expected)
                self.assertEqual(notice["choices"][0], {"action": "wait", "until": expected})
                if reset == expected:
                    self.assertIsNone(outcome["retry_at"])
                    self.assertIs(notice["reset_at"], reset)
                else:
                    self.assertEqual(outcome["retry_at"], expected)

    def test_auth_detail_only_contains_known_labels(self):
        for msg, expected in (
            ({"error": "Bearer sk-ant-api03-SECRET-TEST", "api_error_status": 401}, "401"),
            ({"error": {"token": "secret"}, "api_error_status": 401}, "401"),
            ({"error": "authentication_failed"}, "authentication_failed"),
            ({"error": "oauth_token_expired"}, "oauth_token_expired"),
        ):
            with self.subTest(msg=msg):
                result = claude_code._classify_result("r", msg, None, [], "model", float)
                self.assertEqual((result["code"], result["detail"]), (c.AUTH_FAILED, expected))
                self.assertNotIn("secret", json.dumps(result).lower())

    def test_bad_reset_uses_the_real_cooldown_for_admission_and_retry(self):
        for reset in ("not-a-number", {"bad": 1}, True, float("nan"), float("inf"), 10**400):
            with self.subTest(reset=reset):
                breaker = ConnectionBreaker(lambda: 0.5, max_open_s=600.0)
                limit = {"scope": "connection", "source": "test", "reset_at": reset}
                outcome = c.result("r", c.PLAN_LIMIT, limit=limit)
                self.assertEqual(breaker.record("conn", "model", "tenant", outcome), "opened")
                refused = breaker.admit("conn", "model", "tenant")
                self.assertEqual(refused["code"], c.BREAKER_OPEN)
                self.assertIs(type(refused["retry_at"]), float)
                self.assertTrue(math.isfinite(refused["retry_at"]))
                self.assertEqual(refused["retry_at"], 300.5)
                self.assertEqual(outcome["retry_at"], refused["retry_at"])

    def test_rpc_ignores_boolean_and_float_ids(self):
        process = mock.Mock()
        process.read_line.side_effect = [
            '{"id":true,"result":{"wrong":1}}',
            '{"id":1.0,"result":{"wrong":2}}',
            '{"id":1,"result":{"ok":true}}',
        ]
        adapter = codex.CodexAdapter(mock.Mock(), lambda: 0.0, mock.Mock(), {})
        rpc = codex._Rpc(adapter, process, 1.0, [], "model", "conn")
        self.assertEqual(rpc.call("initialize", {}), {"ok": True})
        self.assertEqual(json.loads(process.send.call_args.args[0])["id"], 1)


if __name__ == "__main__":
    unittest.main()
