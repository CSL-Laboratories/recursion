"""Deterministic checks for remote frame, lifetime, storage and SSH boundaries."""

from __future__ import annotations

import base64
import io
import math
import os
import queue
import stat
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core.control_transport.errors import FrameError, PeerNotAdmitted, TransportBusy
from recursion_core.remote import codec, device_state, pairing, relay, relay_store as store, rights
from recursion_core.remote import ssh_transport as ssh


class Text(str):
    pass


class Number(float):
    pass


class Object(dict):
    pass


def broken():
    raise OSError("unavailable")


def grant():
    return pairing.PairingGrant("offer", "phone", "Phone", ("read",), 1)


class Frames(unittest.TestCase):
    def test_every_limit_is_checked_even_if_no_id_is_present(self):
        for limit in (math.nan, math.inf, True, -1, 5.0, None):
            with self.subTest(limit=limit):
                with self.assertRaisesRegex(ValueError, "max_bytes"):
                    codec.frame_refusal({}, max_bytes=limit)
                with self.assertRaisesRegex(ValueError, "max_bytes"):
                    codec.fitted({}, max_bytes=limit)
                with self.assertRaisesRegex(ValueError, "max_bytes"):
                    codec.relay_error("bad_frame", delivered=False, max_bytes=limit)

    def test_exact_read_and_text_counts(self):
        for count in (False, -1, 0.5, math.nan):
            with self.subTest(count=count):
                source = io.BytesIO(b"abc")
                with self.assertRaises(ValueError):
                    codec.read_exact(source, count)
                self.assertEqual(source.tell(), 0)
                with self.assertRaises(ValueError):
                    codec.ascii_text("abc", count)
        self.assertEqual(codec.read_exact(io.BytesIO(), 0), b"")

    def test_reads_are_incremental_even_if_the_claim_is_huge(self):
        source = Mock()
        source.read.return_value = b""
        self.assertIsNone(codec.read_exact(source, 2**32 - 1))
        self.assertLessEqual(source.read.call_args.args[0], 65536)

    def test_an_overread_or_text_stream_cannot_supply_a_header(self):
        for chunk in ("abcd", b"12345", False):
            with self.subTest(chunk=chunk):
                with self.assertRaises(FrameError):
                    codec.read_exact(SimpleNamespace(read=lambda size: chunk), 4)

    def test_invalid_write_counts_never_signal_success(self):
        for count in (True, 999, 1.5):
            with self.subTest(count=count):
                with self.assertRaises(OSError):
                    codec.write_message(SimpleNamespace(write=lambda data: count), {})

    def test_only_plain_json_can_be_written(self):
        for value in (Object(), {"nested": {1: 2, "1": 3}}, {"v": (1,)}, {"v": Text("a")},
                      {"v": {1}}, {"v": math.nan}, {"v": math.inf}):
            with self.subTest(value=value):
                sink = io.BytesIO()
                with self.assertRaises(FrameError):
                    codec.write_message(sink, value)
                self.assertEqual(sink.getvalue(), b"")
                self.assertIsNotNone(codec.frame_refusal(value))

    def test_error_ids_are_snapshots(self):
        request = {"id": [{"parts": [1]}]}
        kept, identity = codec.copyable_id(request)
        answer = codec.relay_error("bad_frame", delivered=False, request=request)
        request["id"][0]["parts"].append(2)
        self.assertTrue(kept)
        self.assertEqual(identity, [{"parts": [1]}])
        self.assertEqual(answer["id"], identity)

    def test_invalid_extra_fields_and_detail_are_rejected_before_formatting(self):
        for options in ({"detail": 1}, {"fields": []}, {"fields": {1: "s"}},
                        {"fields": {"x": 1}}, {"fields": {"\ud800": "bad"}}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                codec.relay_error("bad_frame", delivered=False, **options)
        reply = codec.relay_error("bad_frame", delivered=False)
        reply["error"]["detail"] = ["x"]
        self.assertEqual(codec.without_id(reply)["error"]["detail"], codec.ID_LEFT_OUT)

    def test_relay_error_origin_requires_plain_fields(self):
        for code in (False, "", Text("bad_frame"), "\ud800"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                codec.relay_error(code, delivered=False)
        reply = codec.relay_error("bad_frame", delivered=False)
        for field in ("code", "layer"):
            with self.subTest(field=field):
                error = reply["error"]
                self.assertIsNone(codec.relay_error_of({**reply, "error": {**error, field: Text(error[field])}}))
        self.assertIsNone(codec.relay_error_of(Object(reply)))
        self.assertIsNone(codec.relay_error_of({**reply, "error": Object(reply["error"])}))


class Rights(unittest.TestCase):
    def test_needs_bounds_input_before_building_a_set(self):
        for words in ("read", b"read", 1, None):
            with self.subTest(words=words), self.assertRaises(rights.RightsRefused):
                rights.needs(words, {"op": "ping"})
        count = len(rights.RIGHTS) + len(rights.METHOD_RIGHTS)
        source = iter(["read"] * (count + 1) + ["end"])
        with self.assertRaises(rights.RightsRefused):
            rights.needs(source, {"op": "ping"})
        self.assertEqual(next(source), "end")

    def test_broken_iterators_are_typed_refusals(self):
        def words():
            yield "read"
            raise ValueError("iterator closed")

        with self.assertRaises(rights.RightsRefused):
            rights.key_rights(words())
        with self.assertRaises(pairing.PairingRefused) as caught:
            pairing.device_scopes(words())
        self.assertEqual(caught.exception.code, "scope_invalid")

    def test_only_plain_field_names_cover_an_operation(self):
        for frame in ({Text("op"): "ping"}, {"op": "control", Text("method"): "run.list"}, []):
            with self.subTest(frame=frame):
                self.assertEqual(rights.needs(["read"], frame)[1], rights.NEEDS_ALL)

    def test_escaped_words_and_type_names_stay_short_and_ascii(self):
        for value in ("\U0001f600" * 64, type("\u00e9" * 200, (), {})()):
            with self.subTest(kind=type(value)), self.assertRaises(rights.RightsRefused) as caught:
                rights.key_rights([value])
            self.assertLess(len(str(caught.exception)), 200)
            self.assertTrue(str(caught.exception).isascii())


class Lifetimes(unittest.TestCase):
    def refuses(self, code, call, *args, **kwargs):
        with self.assertRaises(pairing.PairingRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_limiter_validates_sources_before_changing_either_window(self):
        for source in ([], Text("peer"), None, "s" * 257):
            limiter = pairing.AttemptLimiter(overall=1)
            for check in (limiter.allow, limiter.record_failure):
                with self.subTest(source=source, check=check.__name__):
                    self.refuses("source_invalid", check, source, 1)
                    self.assertTrue(limiter.allow("peer", 1))

    def test_short_positive_window_counts_simultaneous_failures(self):
        limiter = pairing.AttemptLimiter(per_source=1, window_s=1e-20)
        limiter.record_failure("peer", 10.0)
        self.assertFalse(limiter.allow("peer", 10.0))
        self.assertTrue(limiter.allow("peer", 11.0))

    def test_unrepresentable_deadlines_publish_nothing(self):
        for ttl in (1e308, 120.0):
            with self.subTest(ttl=ttl):
                book = pairing.OfferBook(clock=lambda: 1e308, random_bytes=bytes, ttl_s=ttl)
                self.refuses("bad_clock", book.issue, scopes=["read"], label="Phone")
                self.assertEqual(book._offers, {})
        gate = pairing.AssertionBook(clock=lambda: 1e308, random_bytes=bytes)
        self.refuses("bad_clock", gate.issue, "run")
        self.assertEqual(gate._by_id, {})

    def test_unavailable_clock_and_random_source_are_typed(self):
        for options, code in (({"clock": broken}, "bad_clock"),
                              ({"clock": lambda: 1, "random_bytes": Mock(side_effect=OSError)}, "pairing_busy")):
            with self.subTest(code=code):
                book = pairing.OfferBook(**options)
                self.refuses(code, book.issue, scopes=["read"], label="Phone")
                self.assertFalse(book._offers)
                gate = pairing.AssertionBook(**options)
                self.refuses("assertion_busy" if code == "pairing_busy" else code, gate.issue, "run")

    def test_raising_clock_expires_devices_without_renewing(self):
        book = device_state.DeviceBook(clock=lambda: 1)
        book.add(grant(), expires_at=20)
        self.assertTrue(book.connect("phone", 1).ok)
        book.clock = broken
        for check in (lambda: book.admit("phone", "read"), lambda: book.check_connection(1, "read"),
                      lambda: book.peek("phone", "read"), lambda: book.connect("phone", 2)):
            with self.subTest(check=check):
                self.assertEqual(check().code, "device_expired")
        self.assertEqual(book.list()[0]["state"], "expired")
        self.assertEqual(book.revoke("phone"), (1,))

    def test_released_connection_stays_held_when_clock_raises(self):
        book = device_state.DeviceBook(clock=lambda: 1, revoked_connection_keep_s=5)
        book.add(grant(), expires_at=20)
        book.connect("phone", 1)
        book.revoke("phone")
        book.clock = broken
        self.refuses("bad_clock", book.disconnect, 1)
        book.clock = lambda: 2
        book.disconnect(1)
        book.clock = broken
        self.assertEqual(book.check_connection(1, "read").code, "device_revoked")
        book.clock = lambda: 7
        self.assertEqual(book.check_connection(1, "read").code, "connection_unknown")

    def test_positive_retention_never_releases_at_the_disconnect_instant(self):
        book = device_state.DeviceBook(clock=lambda: 1.0, revoked_connection_keep_s=1e-20)
        book.add(grant(), expires_at=20)
        book.connect("phone", 1)
        book.revoke("phone")
        book.disconnect(1)
        self.assertEqual(book.check_connection(1, "read").code, "device_revoked")
        book.clock = lambda: 2
        self.assertEqual(book.check_connection(1, "read").code, "connection_unknown")

    def test_a_frozen_result_is_detached_from_the_book_and_future_decisions(self):
        book = device_state.DeviceBook(clock=lambda: 1)
        row = book.add(grant(), expires_at=20)
        object.__setattr__(row, "scopes", ("run",))
        self.assertEqual(book.admit("phone", "run").code, "scope_refused")
        answer = book.admit("phone", "read")
        try:
            object.__setattr__(answer, "ok", False)
            self.assertTrue(book.admit("phone", "read").ok)
        finally:
            object.__setattr__(answer, "ok", True)

    def test_add_uses_the_id_checked_before_the_clock_ran(self):
        source = grant()

        def clock():
            object.__setattr__(source, "device_id", "../other")
            return 1

        book = device_state.DeviceBook(clock=clock)
        self.assertEqual(book.add(source, expires_at=20).device_id, "phone")
        self.assertEqual(book.list()[0]["device_id"], "phone")

    def test_large_integer_expiry_is_not_rounded_to_now(self):
        now = 2**54
        book = device_state.DeviceBook(clock=lambda: now)
        self.assertEqual(book.add(grant(), expires_at=now + 1).expires_at, now + 1)
        self.assertTrue(book.peek("phone", "read").ok)
        self.refuses("expiry_invalid", device_state.DeviceBook(clock=lambda: 1e100).add, grant(), expires_at=1e101)


class RelayTests(unittest.TestCase):
    def setUp(self):
        for name in ("require_unix_transport", "check_socket_directory"):
            self.enterContext(patch.object(relay, name))
        self.enterContext(patch.object(relay, "refuse_remote_bind", side_effect=lambda path: path))
        self.client = Mock()
        self.client.request.return_value = {"ok": True}

    def door(self, **kwargs):
        return relay.Relay("/relay/control.sock", uid=kwargs.pop("uid", 1), cap_scope="session", record_max=0,
                           connect=kwargs.pop("connect", lambda *a, **kw: self.client), **kwargs)

    def test_uid_is_checked_before_use(self):
        for uid in (False, 1.0, -1):
            with self.subTest(uid=uid), self.assertRaises(ValueError):
                self.door(uid=uid)

    def test_malformed_environment_and_cli_arguments_are_refused_cleanly(self):
        for argv, env in ((["relay", 1], {}), (["relay"], {"SSH_ORIGINAL_COMMAND": 5})):
            with self.subTest(argv=argv):
                status = relay.main(argv, environ=env, stderr=io.StringIO(), stdin=io.BytesIO(), stdout=io.BytesIO())
                self.assertEqual(status, relay.EXIT_REFUSED)
        self.assertIsNone(self.door(environ={"SSH_CONNECTION": 1}).client_address)

    def test_checked_request_including_nested_params_is_forwarded(self):
        request = {"op": "control", "method": "run.list", "params": {"items": [1]}}

        def connect(*args, **kwargs):
            request["method"] = "run.start"
            request["params"]["items"].clear()
            return self.client

        self.assertTrue(self.door(connect=connect).handle(request)["ok"])
        self.client.request.assert_called_once_with({"op": "control", "method": "run.list", "params": {"items": [1]}})

    def test_malformed_object_shapes_never_reach_a_client(self):
        door = self.door()
        for value in (Object(op="ping"), {Text("op"): "ping"}, {"op": "ping", "x": {1: 2, "1": 3}}):
            with self.subTest(value=value):
                self.assertEqual(door.handle(value)["error"]["code"], "bad_frame")
        self.client.request.assert_not_called()
        self.client.request.return_value = Object(ok=True)
        self.assertEqual(door.handle({"op": "ping"})["error"]["delivered"], "unknown")

    def test_busy_and_not_admitted_replies_do_not_share_error_dicts(self):
        door = self.door()
        for failure, template in ((TransportBusy, codec.BUSY_MESSAGE), (PeerNotAdmitted, codec.NOT_ADMITTED_MESSAGE)):
            with self.subTest(failure=failure):
                self.client.request.side_effect = failure
                reply = door.handle({"op": "ping"})
                self.assertIsNot(reply["error"], template["error"])
                reply["error"].clear()
                self.assertEqual(door.handle({"op": "ping"}), template)

    def test_clock_failure_refuses_unsent_and_tiny_windows_still_count(self):
        for clock in (Mock(side_effect=ValueError), lambda: 10.0):
            with self.subTest(clock=clock):
                door = self.door(clock=clock, max_frames=1, window_s=1e-20)
                if not isinstance(clock, Mock):
                    self.assertTrue(door.handle({"op": "ping"})["ok"])
                error = door.handle({"op": "ping"})["error"]
                self.assertEqual((error["code"], error["delivered"]), ("rate_limited", False))

    def test_output_failure_never_retries_after_bytes_have_been_written(self):
        sink = Mock()
        sink.write.side_effect = lambda data: len(data)
        sink.flush.side_effect = ValueError("closed")
        result = self.door().serve(io.BytesIO(codec.encode_frame({"op": "ping"})), sink)
        self.assertEqual(result, relay.EXIT_STREAM)
        sink.write.assert_called_once()

    def test_unencodable_daemon_response_preserves_delivery(self):
        for value in ({1}, {"a": (1,)}, {1: 2, "1": 3}):
            with self.subTest(value=value):
                self.client.request.return_value = {"result": value}
                out = io.BytesIO()
                self.assertEqual(self.door().serve(io.BytesIO(codec.encode_frame({"op": "ping"})), out), relay.EXIT_OK)
                out.seek(0)
                error = codec.read_message(out)["error"]
                self.assertEqual((error["code"], error["delivered"]), ("response_not_encodable", True))


class StateFiles(unittest.TestCase):
    def setUp(self):
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.log = Path(self.folder) / store.RECORD_FILE
        self.enterContext(patch.object(store, "fcntl", Mock()))

    def test_invalid_paths_and_uids_are_refused_before_mkdir(self):
        for folder in (self.folder + "\0", None, b"relative"):
            with self.subTest(folder=folder), self.assertRaises(store.RelayStateRefused):
                store.relay_folder(folder, uid=1)
        with self.assertRaises(store.RelayStateRefused):
            store.relay_folder(self.folder, uid=False)
        self.assertEqual(os.listdir(self.folder), [])

    def test_window_names_and_stop_flags_are_checked_before_formatting(self):
        for key in ("", "../x", "d\\x", "a\0b", Text("phone"), None, 1, "a" * 72):
            with self.subTest(key=key), self.assertRaises(store.RelayStateRefused):
                store.KeyWindow(self.folder, key)
        with self.assertRaises(store.RelayStateRefused):
            store.KeyWindow(self.folder, "phone", stop=1)

    def test_record_settings_are_checked_before_open(self):
        for limit in (False, 2.0, -1, math.nan, math.inf, "2"):
            with self.subTest(limit=limit), self.assertRaises(store.RelayStateRefused):
                store.RefusalRecord(self.folder, limit)
        with self.assertRaises(store.RelayStateRefused):
            store.RefusalRecord(self.folder, 2, key=Text("x"))
        self.assertFalse(self.log.exists())

    def test_record_rejects_non_objects_and_inconsistent_key(self):
        record = store.RefusalRecord(self.folder, 2, key="x")
        for value in ([], Object(key="x"), {"key": "other"}, {"key": "x", "a": math.nan},
                      {"key": "x", "a": set()}, {1: "x"}, {"key": "x", "v": "\ud800"}):
            with self.subTest(value=value), self.assertRaises(store.RelayStateRefused):
                record.add(value)
        self.assertFalse(self.log.exists())

    def test_non_regular_and_link_files_are_not_opened_even_without_nofollow(self):
        self.log.write_bytes(b"{}\n")
        for mode in (stat.S_IFIFO, stat.S_IFLNK, stat.S_IFCHR):
            with (self.subTest(mode=mode), patch.object(os, "lstat", return_value=SimpleNamespace(st_mode=mode)),
                  patch.object(os, "open", side_effect=AssertionError("unexpected open")), self.assertRaises(OSError)):
                store.read_refusals(self.folder)

    def test_changed_descriptor_is_closed_before_locking(self):
        self.log.write_bytes(b"{}\n")
        real = os.fstat
        seen = []

        def check(fd):
            seen.append(fd)
            return SimpleNamespace(st_mode=stat.S_IFIFO)

        with patch.object(os, "fstat", check), self.assertRaises(OSError):
            store.read_refusals(self.folder)
        store.fcntl.flock.assert_not_called()
        with self.assertRaises(OSError):
            real(seen[0])

    def test_refusals_are_strict_json_objects_with_bounded_lines(self):
        deep = b'{"x":' + b"[" * 200000 + b"]" * 200000 + b"}"
        for raw in (b'{"key":"x","key":"y"}', b'{"a":1e999}', b'{"a":NaN}', b'["x"]', deep,
                    b'{"x":"' + b"a" * (1 << 20) + b'"}'):
            with self.subTest(size=len(raw)):
                self.log.write_bytes(raw + b"\n")
                with self.assertRaises(store.RelayStateRefused):
                    store.read_refusals(self.folder)
                with self.assertRaises(store.RelayStateRefused):
                    store.RefusalRecord(self.folder, 1, key="x").add({"key": "x"})
                self.assertEqual(self.log.read_bytes(), raw + b"\n")

    def test_window_depth_and_size_are_typed_and_do_not_erase_state(self):
        window = store.KeyWindow(self.folder, "key")
        with patch.object(store, "_MAX_WINDOW_BYTES", 524288, create=True):
            for raw in (b"[" * 200000 + b"]" * 200000, b" " * 524288 + b"[]"):
                with self.subTest(size=len(raw)):
                    Path(window.path).write_bytes(raw)
                    with self.assertRaises(store.RelayStateRefused) as caught:
                        window.take(lambda: 1, 2, 10)
                    self.assertEqual(caught.exception.code, store.WINDOW_INVALID)
                    self.assertEqual(Path(window.path).read_bytes(), raw)

    def test_windows_count_simultaneous_frames_and_drop_invalid_stamps(self):
        window = store.KeyWindow(self.folder, "key")
        Path(window.path).write_bytes(b"[true, 1e999, 10.0]")
        with patch.object(store, "_replace") as replace:
            self.assertEqual(window.take(lambda: 10.0, 1, 1e-20), 1)
            replace.assert_called_once_with(window.path, b"[10.0]")

    def test_raising_window_clock_is_typed(self):
        with self.assertRaises(store.RelayStateRefused) as caught:
            store.window_time(broken)
        self.assertEqual(caught.exception.code, store.CLOCK_INVALID)

    def test_a_missing_final_newline_does_not_join_two_events(self):
        for limit in (None, 2):
            with self.subTest(limit=limit):
                self.log.write_bytes(b'{"n":1}')
                store.RefusalRecord(self.folder, limit).add({"n": 2})
                self.assertEqual(store.read_refusals(self.folder), [{"n": 1}, {"n": 2}])

    def test_interrupted_append_rolls_back_the_partial_line_and_closes(self):
        original = b'{"n":1}\n'
        self.log.write_bytes(original)
        write = os.write
        seen = []

        def interrupted(fd, data):
            seen.append(fd)
            write(fd, data[:2])
            raise KeyboardInterrupt

        for limit in (2, None):
            with self.subTest(limit=limit):
                with patch.object(os, "write", interrupted), self.assertRaises(KeyboardInterrupt):
                    store.RefusalRecord(self.folder, limit).add({"n": 2})
                self.assertEqual(self.log.read_bytes(), original)
                with self.assertRaises(OSError):
                    os.fstat(seen[-1])
                self.assertEqual(os.listdir(self.folder), [store.RECORD_FILE])

    def test_impossible_write_counts_abort_replacement_and_remove_temporary(self):
        self.log.write_bytes(b"{}\n")
        with patch.object(os, "write", return_value=999), self.assertRaises(OSError):
            store.RefusalRecord(self.folder, 1).add({"n": 2})
        self.assertEqual(self.log.read_bytes(), b"{}\n")
        self.assertEqual(os.listdir(self.folder), [store.RECORD_FILE])


class Transport(unittest.TestCase):
    def setUp(self):
        self.folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(self.folder) / "known_hosts"
        self.target = ssh.SshTarget("host", "/keys/known_hosts", "SHA256:" + "A" * 43)

    def test_target_fields_require_exact_strings(self):
        for field, value in (("host", "host"), ("user", "login"), ("known_hosts", "/file"),
                             ("identity_file", "/key"), ("host_key_fingerprint", self.target.host_key_fingerprint)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                ssh.SshTarget(**{**vars(self.target), field: Text(value)})

    def test_argv_takes_a_sequence_of_plain_arguments(self):
        for prefix in ("ssh", b"ssh", {"ssh"}, ("ssh", None), ("ssh", "\0"), ("",), (Text("ssh"),)):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                ssh.ssh_argv(self.target, ssh=prefix)
        self.assertEqual(ssh.ssh_argv(self.target, ssh=())[:2], ["-T", "-e"])
        with self.assertRaises(ValueError) as caught:
            ssh.SshRelayClient(self.target, ssh=(), spawn=Mock())
        self.assertIn("executable", str(caught.exception))

    def test_malformed_key_header_or_missing_payload_never_pins(self):
        for length, data in ((100, b"key"), (3, b"key")):
            blob = base64.b64encode(struct.pack(">I", length) + data).decode("ascii")
            with self.subTest(length=length):
                self.assertIsNone(ssh.key_fingerprint("key", blob))
        self.assertIsNone(ssh.key_fingerprint("key", None))

    def test_host_lookup_rejects_invalid_names_and_ports(self):
        for host, port in ((Text("host"), 22), ("host", True), ("host", 22.0), ("host", -1), ("h\0", None)):
            with self.subTest(host=host, port=port), self.assertRaises(ssh.HostKeyNotPinned):
                ssh.known_host_name(host, port)

    def test_missing_file_non_regular_and_nul_paths_are_typed(self):
        for path in (str(self.path), self.folder, "file\0"):
            with self.subTest(path=path), self.assertRaises(ssh.HostKeyNotPinned):
                ssh.pinned_fingerprints(path, "host")
        self.path.write_bytes(b"")
        with patch.object(os, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK)):
            with self.assertRaises(ssh.HostKeyNotPinned):
                ssh.pinned_fingerprints(str(self.path), "host")

    def test_pin_input_is_read_with_a_line_limit_and_no_embedded_nul(self):
        for line in (b"#" * (1 << 20) + b"\n", b"host\0 key junk\n"):
            with self.subTest(size=len(line)):
                self.path.write_bytes(line)
                with self.assertRaises(ssh.HostKeyNotPinned):
                    ssh.pinned_fingerprints(str(self.path), "host")

    def test_changed_file_during_open_is_refused_and_closed(self):
        self.path.write_bytes(b"")
        with patch.object(os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFIFO)) as checked:
            with self.assertRaises(ssh.HostKeyNotPinned):
                ssh.pinned_fingerprints(str(self.path), "host")
        with self.assertRaises(OSError):
            os.fstat(checked.call_args.args[0])

    def test_invalid_process_inputs_are_refused_before_spawn(self):
        spawn = Mock(side_effect=AssertionError("unexpected spawn"))
        with patch.object(ssh, "pinned_fingerprints", return_value={self.target.host_key_fingerprint}):
            for env in ([], {1: "x"}, {"key": None}, {"a\0": "b"}, {"a": "b\0"}):
                with self.subTest(env=env), self.assertRaises(ValueError):
                    ssh.SshRelayClient(self.target, spawn=spawn, env=env)
            with self.assertRaises(ValueError):
                ssh.SshRelayClient(self.target, spawn=None)
        spawn.assert_not_called()

    def test_api_snapshots_options_before_opening_a_session(self):
        env, command = {"A": "1"}, ["ssh"]
        api = ssh.RelayAPI(self.target, env=env, ssh=command)
        env.clear()
        command.clear()
        with patch.object(ssh, "SshRelayClient", side_effect=OSError) as start:
            api.call("run.list")
        start.assert_called_once_with(self.target, env={"A": "1"}, ssh=["ssh"])

    def test_timeout_subclasses_never_reach_spawn(self):
        spawn = Mock(side_effect=AssertionError("unexpected spawn"))
        with patch.object(ssh, "pinned_fingerprints", return_value={self.target.host_key_fingerprint}):
            for name in ("hello_timeout_s", "timeout_s", "close_grace_s"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    ssh.SshRelayClient(self.target, spawn=spawn, **{name: Number(1)})
        spawn.assert_not_called()

    def client(self):
        # The exchange tests explicitly publish replies in _send, so no background readers race them.
        proc = Mock(stdin=io.BytesIO(), stdout=io.BytesIO(), stderr=io.BytesIO())
        proc.wait.return_value = 0
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.stdin.close)
        with (patch.object(ssh, "pinned_fingerprints", return_value={self.target.host_key_fingerprint}),
              patch.object(ssh.SshRelayClient, "_handshake", return_value=({}, None)),
              patch.object(threading.Thread, "start")):
            client = ssh.SshRelayClient(self.target, spawn=lambda *args, **kwargs: proc)
        self.addCleanup(client.close)
        return client, proc

    def test_reply_compares_with_the_id_on_the_wire(self):
        message = {"id": {"parts": [1]}}
        client, _ = self.client()

        def send(frame, deadline):
            self.assertEqual(frame, codec.encode_frame({"id": {"parts": [1]}}))
            message["id"]["parts"].append(2)
            client._put(("frame", {"id": {"parts": [1]}, "ok": True}))
            return True

        with patch.object(client, "_send", send):
            self.assertTrue(client.request(message)["ok"])
        self.assertFalse(client.closed)

    def test_non_text_refusal_detail_falls_back_to_the_code(self):
        client, _ = self.client()
        error = {"detail": [1], "code": "rate_limited", "delivered": False}
        with self.assertRaises(ssh.RelayNotDelivered) as caught:
            client._relay_refusal(error, {})
        self.assertEqual(caught.exception.detail, "relay:rate_limited")

    def test_invalid_write_count_has_unknown_outcome(self):
        client, proc = self.client()
        proc.stdin = Mock()
        proc.stdin.write.side_effect = lambda data: len(data) + 1
        with patch.object(client._replies, "get", side_effect=queue.Empty):
            with self.assertRaises(ssh.RelayDeliveryUnknown) as caught:
                client.request({"op": "ping"})
        self.assertEqual(caught.exception.detail, "request:write_unknown")
        self.assertTrue(client.closed)

    def test_wait_failure_reaps_and_closes_both_outputs(self):
        client, proc = self.client()
        proc.wait.side_effect = [OSError("wait failed"), 1]
        client.close()
        client.close()
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_count, 2)
        self.assertTrue(proc.stdin.closed and proc.stdout.closed and proc.stderr.closed)

    def test_interrupted_cleanup_still_reaps_and_closes_the_remaining_streams(self):
        for interrupt in ("stdin", "wait", "stdout"):
            with self.subTest(interrupt=interrupt):
                client, proc = self.client()
                if interrupt == "wait":
                    proc.wait.side_effect = [KeyboardInterrupt, 1]
                else:
                    setattr(proc, interrupt, Mock(close=Mock(side_effect=KeyboardInterrupt)))
                with self.assertRaises(KeyboardInterrupt):
                    client.close()
                if interrupt != "stdout":
                    proc.kill.assert_called_once()
                    self.assertTrue(proc.stdout.closed)
                self.assertTrue(proc.stderr.closed)
                self.assertTrue(proc.wait.called)
                self.assertTrue(client.closed)


class Api(unittest.TestCase):
    def setUp(self):
        self.client = Mock(label={"relay": {"version": 1}}, grant={"rights": ["read"]}, closed=False)
        self.client.request.return_value = {"ok": True, "result": {"code": "ok"}}
        self.connect = Mock(return_value=self.client)
        self.api = ssh.RelayAPI(connect=self.connect)

    def test_persistence_flag_is_exact(self):
        for value in (0, 1, "false", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ssh.RelayAPI(connect=self.connect, persistent=value)

    def test_bad_method_or_params_never_open_a_session(self):
        for method, params in ((Text("run.stop"), {}), ("", {}), ("run.list", []), ("run.list", Object()),
                               ("run.list", False), ("run.list", "text")):
            with self.subTest(method=method, params=params):
                self.assertIs(self.api.call(method, params)["delivered"], False)
        self.connect.assert_not_called()

    def test_invalid_transport_values_report_the_stage_of_failure(self):
        for persistent in (True, False):
            for exc in (TypeError, ValueError):
                with self.subTest(persistent=persistent, exc=exc):
                    api = ssh.RelayAPI(connect=self.connect, persistent=persistent)
                    self.connect.side_effect = exc
                    self.assertIs(api.call("run.list")["delivered"], False)
                    self.connect.side_effect = None
                    self.client.request.side_effect = exc
                    self.assertEqual(api.call("run.list")["delivered"], "unknown")
                    api.close()

    def test_results_require_plain_dicts_and_codes(self):
        for result in (Object(code="ok"), {"code": Text("ok")}):
            with self.subTest(result=result):
                self.client.request.return_value = {"ok": True, "result": result}
                self.assertEqual(self.api.call("run.list")["code"], codec.UNAVAILABLE)

    def test_session_metadata_is_detached(self):
        self.api.call("run.list")
        self.client.label["relay"].clear()
        self.api.grant["rights"].clear()
        self.assertEqual(self.api.label, {"relay": {"version": 1}})
        self.assertEqual(self.client.grant, {"rights": ["read"]})

    def test_metadata_interrupt_closes_client(self):
        class Session:
            close = Mock()

            @property
            def grant(self):
                raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            ssh.RelayAPI(connect=Session).call("run.list")
        Session.close.assert_called_once()

    def test_close_error_does_not_change_a_result_or_mask_an_interrupt(self):
        self.client.close.side_effect = OSError("close")
        self.assertEqual(self.api.call("run.list"), {"code": "ok"})
        self.client.request.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.api.call("run.list")
        self.assertEqual(self.client.close.call_count, 2)

    def test_interrupted_persistent_call_discards_session(self):
        api = ssh.RelayAPI(connect=self.connect, persistent=True)
        self.client.request.side_effect = SystemExit
        with self.assertRaises(SystemExit):
            api.call("run.list")
        self.client.close.assert_called_once()
        api.close()
        self.client.close.assert_called_once()

    def test_invalid_replies_and_returned_relay_errors_preserve_uncertainty(self):
        for value in (None, [], Object(ok=True, result={"code": "ok"})):
            with self.subTest(value=value):
                self.client.request.return_value = value
                self.assertEqual(self.api.call("run.list")["delivered"], "unknown")
        for delivered in (False, "unknown"):
            self.client.request.return_value = codec.relay_error("bad_frame", delivered=delivered)
            self.assertEqual(self.api.call("run.list")["delivered"], delivered)


if __name__ == "__main__":
    unittest.main()
