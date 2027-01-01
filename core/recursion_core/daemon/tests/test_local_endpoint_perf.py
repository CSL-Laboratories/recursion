"""Contracts for endpoint validation, bounded I/O and Win32 handle checks."""

import errno
import io
import json
import ntpath
import os
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control_transport.errors import InsecureSocketPath, RemoteBindRefused
from recursion_core.daemon import _local_endpoint as ep
from recursion_core.win32 import paths as wpaths


class DescriptorTests(unittest.TestCase):
    def test_lower_hex_is_exact_text_and_length(self):
        class Token(str):
            pass

        token = "0123456789abcdef" * 4
        self.assertTrue(ep.is_lower_hex(token, 64))
        self.assertTrue(ep.is_lower_hex("", 0))
        for invalid in (Token(token), token.encode(), token[:-1], token + "a", None, 64):
            self.assertFalse(ep.is_lower_hex(invalid, 64))
        for char in ("A", "g", "\n", " ", "\0", "\uff10", "\ud800"):
            for index in (0, 31, 63):
                self.assertFalse(ep.is_lower_hex(token[:index] + char + token[index + 1:], 64))

    def test_first_invalid_field_wins_regardless_of_json_order(self):
        doc = dict(started_ns=False, pid=0, token="x" * 64, port=True, host="::1", transport="tcp", v=True, other=0)
        for field, valid, reason in (
            ("other", None, "has invalid fields"), ("v", 1, "version unsupported"),
            ("transport", "loopback_auth", "transport invalid"),
            ("host", "127.0.0.1", "remote_bind_refused: endpoint host must be 127.0.0.1"),
            ("port", 65535, "port invalid"), ("token", "a" * 64, "token invalid"),
            ("pid", 1, "pid invalid"), ("started_ns", 1, "started_ns invalid"),
        ):
            with self.subTest(field=field):
                error = RemoteBindRefused if field == "host" else InsecureSocketPath
                with self.assertRaises(error) as caught:
                    ep.parse_endpoint_payload(json.dumps(doc).encode())
                self.assertEqual(str(caught.exception), reason if field == "host" else "endpoint descriptor " + reason)
            if valid is None:
                del doc[field]
            else:
                doc[field] = valid
        raw = json.dumps(doc).encode()
        self.assertEqual(ep.parse_endpoint_payload(raw.ljust(4096)), doc)

    def test_size_and_strict_json_precede_schema_checks(self):
        for raw, reason in (
            (b"\xff" * 4097, "exceeds size limit"),
            (b"\xff", "is not strict JSON: UnicodeDecodeError"),
            (b'{"v":true,"nested":{"a":1,"\\u0061":2}}', "is not strict JSON: ValueError"),
            (b'{"extra":1e999}', "is not strict JSON: ValueError"),
            (b'{"v":"\\ud800"}', "is not strict JSON: UnicodeEncodeError"),
        ):
            with self.subTest(reason=reason), self.assertRaises(InsecureSocketPath) as caught:
                ep.parse_endpoint_payload(raw)
            self.assertEqual(str(caught.exception), "endpoint descriptor " + reason)

    def test_windows_prefix_and_network_refusal_order(self):
        host = SimpleNamespace(name="nt", path=ntpath, PathLike=os.PathLike, fspath=os.fspath)
        with mock.patch.object(ep, "os", host), mock.patch.dict(ep._VALIDATED_PATH_CACHE, clear=True):
            for path, kind in (("C://a\0", "URL address"), ("\\/server/a", "UNC network path"),
                               ("//?/uNc/server/\0", "UNC network path"), ("[::1]", "network address"),
                               ("host:80\n", "network address")):
                with self.subTest(path=path), self.assertRaises(RemoteBindRefused) as caught:
                    ep.validate_local_path(path, label="endpoint")
                self.assertEqual(str(caught.exception), f"remote_bind_refused: {kind} refused for local endpoint")
            for path in ("C:/run/a:123", r"\\?\C:\rt", r"C:\a://b"):
                self.assertEqual(ep.validate_local_path(path), path)


class DescriptorIOTests(unittest.TestCase):
    def test_reads_reach_eof_or_one_byte_past_the_limit_even_after_short_reads(self):
        for length in (0, 1, 511, 512, 513, 4095, 4096, 4097, 8192):
            for fragment in (37, 8192):
                data = (bytes(range(256)) * 32)[:length]
                stream = io.BytesIO(data)

                def read(fd, size):
                    self.assertEqual(fd, 42)
                    self.assertGreater(size, 0)
                    self.assertLessEqual(stream.tell() + size, 4097)
                    return stream.read(min(fragment, size))

                with self.subTest(length=length, fragment=fragment), mock.patch.object(ep, "os", SimpleNamespace(read=read)):
                    self.assertEqual(ep._read_bounded_fd(42), data[:4097])
                    self.assertEqual(stream.tell(), min(length, 4097))

    def test_partial_writes_sync_only_after_the_final_byte(self):
        events = []

        def write(fd, chunk):
            events.append((fd, bytes(chunk[:3])))
            return min(3, len(chunk))

        host = SimpleNamespace(write=write, fsync=events.append)
        with mock.patch.object(ep, "os", host):
            ep._write_all_fd(17, b"abcdefg")
            self.assertEqual(events, [(17, b"abc"), (17, b"def"), (17, b"g"), 17])
            events.clear()
            host.write = mock.Mock(side_effect=[2, 0])
            with self.assertRaises(OSError) as caught:
                ep._write_all_fd(17, b"abc")
            self.assertEqual(caught.exception.errno, errno.EIO)
            self.assertEqual(events, [])


class OwnerTests(unittest.TestCase):
    def test_repair_rechecks_reparse_owner_and_dacl_in_order_without_a_second_write(self):
        sid = "S-1-5-21-100-200-300-1001"
        sddl = wpaths.protected_sddl(sid)
        before = SimpleNamespace(is_reparse=False, owner=sid, dacl=None)
        for reparse, owner, reason in ((True, None, "reparse_point"), (False, None, "owner_mismatch"),
                                      (False, sid, "dacl_refused")):
            after = SimpleNamespace(is_reparse=reparse, owner=owner, dacl=None)
            api = mock.Mock()
            api.describe.return_value = after
            with self.subTest(reason=reason), self.assertRaises(wpaths.Win32Refused) as caught:
                ep.win32_check_or_repair_owned(api, "file", sid, frozenset({sid}), sddl, seen=before, repair=True)
            self.assertEqual(caught.exception.reason, reason)
            self.assertEqual(api.mock_calls, [mock.call.apply_handle("file", sddl), mock.call.describe("file")])
