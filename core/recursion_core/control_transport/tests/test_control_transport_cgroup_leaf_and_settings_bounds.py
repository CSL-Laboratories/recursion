"""Boundary contracts using only local data, controlled handles and temporary directories."""

import datetime
import io
import math
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core import cgroup_leaf as cg, control_transport as ct, settings as st
from recursion_core.cgroup_leaf import b6_evidence as b6
from recursion_core.control_transport import _unix_server_lifecycle as life, framing as fr


class Text(str):
    pass


class Number(int):
    pass


class Real(float):
    pass


class Table(dict):
    pass


class Items(list):
    pass


class Blob(bytes):
    pass


class Interrupt(BaseException):
    pass


BAD_SECONDS = (True, Number(1), Real(1), -1, math.nan, math.inf, -math.inf, 10 ** 400)


class Credentials(unittest.TestCase):
    def read(self, platform, payload, family=1):
        sock = SimpleNamespace(family=family, getsockopt=Mock(return_value=payload))
        with (patch.object(socket, 'AF_UNIX', 1, create=True),
              patch.object(socket, 'SO_PEERCRED', 17, create=True),
              patch.object(sys, 'platform', platform)):
            return ct.get_peer_cred(sock)

    def test_linux_credential_layout_and_sentinels(self):
        pack = struct.Struct('=iII').pack
        raw = pack(42, 0, 7)
        self.assertEqual(self.read('linux', raw), ct.PeerCred(42, 0, 7))
        for bad in (raw[:-1], raw + b'x', bytearray(raw), Blob(raw), pack(0, 0, 0), pack(-1, 1, 2),
                    pack(1, 0xffffffff, 1), pack(42, 0, 0xffffffff)):
            with self.subTest(bad=bad), self.assertRaises(OSError):
                self.read('linux', bad)

    def test_darwin_checks_the_entire_record(self):
        def raw(uid=0, groups=1, version=0):
            return struct.pack('=IIh2x16I', version, uid, groups, *range(16))
        self.assertEqual(self.read('darwin', raw()), ct.PeerCred(None, 0, None))
        for bad in (raw(groups=-1), raw(groups=17), raw(0xffffffff), raw(version=1), raw() + b'!',
                    raw()[:-1], Blob(raw())):
            with self.subTest(bad=bad), self.assertRaises(OSError):
                self.read('darwin', bad)

    def test_address_family_and_platform_are_not_coerced(self):
        for family, platform in ((True, 'linux'), (Number(1), 'linux'), (1, Text('linux'))):
            with self.subTest(family=family, platform=platform), self.assertRaises(OSError):
                self.read(platform, struct.pack('=iII', 1, 0, 0), family)

    def test_factories_reject_bad_options_before_construction(self):
        with patch.object(ct, 'UnixControlClient') as client, patch.object(ct, 'UnixControlServer') as server:
            for bad in BAD_SECONDS + (0, None):
                with self.subTest(timeout=bad), self.assertRaises(ValueError):
                    ct.create_client('/run/test', platform='linux', timeout_s=bad)
            for bad in (True, Number(120), 0, -1, math.nan, math.inf, fr.MAX_FRAME_BYTES + 1):
                with self.subTest(limit=bad), self.assertRaises(ValueError):
                    ct.create_server('/run', None, platform='linux', max_frame_bytes=bad)
            for key in ('reading_max', 'reading_frame_bytes', 'listen_backlog', 'reserved_local', 'reserved_per_peer'):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    ct.create_server('/run', None, platform='linux', **{key: Number(1)})
            with self.assertRaises(ct.InsecureSocketPath):
                ct.create_server('/run', None, platform='linux', name='test\0.sock')
            with self.assertRaises(ct.InsecureSocketPath):
                ct.create_client(Text('/run/test'), platform='linux')
            with patch.object(os, 'geteuid', return_value=True, create=True), self.assertRaises(ct.PeerRefused):
                ct.create_client('/run/test', platform='linux')
            for platform in ('win32', 'cygwin', Text('linux'), '', 'win\0'):
                with self.subTest(platform=platform), self.assertRaises(ct.PlatformNotSupported):
                    ct.create_server('/run', None, platform=platform)
            client.assert_not_called()
            server.assert_not_called()

    def test_credential_injection_rejects_invalid_metadata(self):
        class Alternate(ct.PeerCred):
            pass
        for bad in (Alternate(1, 1, 1), ct.PeerCred(True, 1, 1), ct.PeerCred(1, 1, False),
                    ct.PeerCred(1, -1, 1), ct.PeerCred(1, Number(1), 0)):
            with self.subTest(bad=bad), patch.object(ct, 'UnixControlServer') as server:
                ct.create_server('/run', None, platform='linux', peer_cred=lambda sock: bad)
                with self.assertRaises(OSError):
                    server.call_args.kwargs['peer_cred'](None)
                with self.assertRaises(ct.PeerRefused):
                    ct.Connection(1, bad)

    def test_connection_owns_nested_state_and_rejects_subclasses(self):
        peer = ct.PeerCred(1, 1, 1)
        state = {'transport': Text('local'), 'seen': [{'id': 1}]}
        conn = ct.Connection(1, peer, state)
        state['seen'][0].clear()
        self.assertEqual(conn.state['seen'], [{'id': 1}])
        handle = ct.with_ping_health()
        self.assertEqual(handle({'op': 'health'}, conn)['transport'], 'unix')
        self.assertEqual(handle({'op': Text('ping')}, conn)['error']['code'], 'unknown_op')
        with self.assertRaises(ct.FrameError):
            handle(Table(op='ping'), conn)
        for i, initial in ((True, {}), (Number(2), {}), (1, Table())):
            with self.subTest(i=i), self.assertRaises(ValueError):
                ct.Connection(i, peer, initial)

class Frames(unittest.TestCase):
    def test_encode_plain_data_only_and_no_key_coercion(self):
        invalid = ({False: 1}, Text('v'), Number(2), Real(2), Items(), [Table()], object())
        cases = [(ct.FrameError, Table()), (TypeError, {1: 0, '1': 1}), (TypeError, {Text('key'): 1})]
        cases += [(TypeError, {'x': v}) for v in invalid] + [(UnicodeEncodeError, {'x': '\udc00'})]
        for error, bad in cases + [(ValueError, {'x': v}) for v in (math.inf, -math.inf, math.nan)]:
            with self.assertRaises(error, msg=repr(bad)) as caught:
                fr.encode_frame(bad)
            self.assertIs(type(caught.exception), error)
        cycle = []
        cycle.append(cycle)
        with self.assertRaisesRegex(ct.FrameError, 'frame_too_deep'):
            fr.encode_frame({'x': cycle})

    def test_strict_wire_json(self):
        class Decoder(bytes):
            def decode(self, *args):
                return '{}'
        for body in (Decoder(b'!'), bytearray(b'{}'), b'{"a":{"b":1,"\\u0062":2}}', b'{"a":NaN}',
                     b'{"a":Infinity}', b'{"a":-Infinity}', b'{"a":1e999}', b'{}{}', b'{"a":"\\ud800"}',
                     b'{"a":' + b'[' * 5000 + b']' * 5000 + b'}'):
            with self.subTest(body=body[:20]), self.assertRaises(ct.FrameError):
                fr.decode_body(body)

    def test_bad_lengths_are_rejected_before_any_io(self):
        for bad in (True, Number(4), 1.0, math.inf, math.nan, -1, 0, 2**32):
            sock = Mock()
            sock.recv.return_value = b''
            for read, args in ((fr.read_frame, ()), (fr.read_frame_buffered, (bytearray(),))):
                with self.subTest(bad=bad, read=read), self.assertRaises(ct.FrameError):
                    read(sock, *args, max_bytes=bad)
            with self.subTest(encode=bad), self.assertRaises(ct.FrameError):
                fr.write_frame(sock, {}, max_bytes=bad)
            with self.subTest(exact=bad), self.assertRaises(ct.FrameError):
                fr._recv_exact(sock, 1, max_bytes=bad)
            sock.recv.assert_not_called()
            sock.sendall.assert_not_called()

    def test_large_frame_round_trip_with_explicit_limits(self):
        limit = fr.MAX_FRAME_BYTES + 64
        message = {'x': 'a' * (limit - len(b'{"x":""}'))}
        wire = fr.encode_frame(message, max_bytes=limit)
        self.assertEqual(len(wire), fr.HEADER.size + limit)
        for read, args in ((fr.read_frame, ()), (fr.read_frame_buffered, (bytearray(),))):
            with self.subTest(read=read), self.assertRaisesRegex(ct.FrameError, 'frame_too_large'):
                read(SimpleNamespace(recv=io.BytesIO(wire).read), *args)
            for ceiling in (limit, 0xffffffff):
                with self.subTest(read=read, ceiling=ceiling):
                    sock = SimpleNamespace(recv=io.BytesIO(wire).read)
                    self.assertEqual(read(sock, *args, max_bytes=ceiling), message)
        self.assertEqual(fr.try_decode_chunk(wire, bytearray(), max_bytes=limit), (True, message))

    def test_deadline_covers_buffered_data_and_never_reaches_socket_if_invalid(self):
        for bad in BAD_SECONDS + (0, 9.5):
            sock = Mock()
            sock.recv.return_value = b''
            with patch.object(fr.time, 'monotonic', return_value=10.0):
                with self.subTest(cached=bad), self.assertRaises(TimeoutError):
                    fr.read_frame_buffered(sock, bytearray(fr.encode_frame({})), deadline=bad)
                with self.subTest(read=bad), self.assertRaises(TimeoutError):
                    fr.read_frame(sock, deadline=bad)
            sock.settimeout.assert_not_called()
            sock.recv.assert_not_called()

    def test_receive_calls_are_bounded_even_for_large_frames(self):
        sock = Mock()
        sock.recv.side_effect = [fr.HEADER.pack(fr.MAX_FRAME_BYTES), b'']
        with self.assertRaises(ct.FrameError):
            fr.read_frame(sock)
        self.assertLessEqual(sock.recv.call_args.args[0], 65536)
        for bad in (-1, 0, True, Number(4), fr.MAX_FRAME_BYTES + 1):
            with self.subTest(bad=bad), self.assertRaises(ct.FrameError):
                fr._recv_exact(sock, bad)
        for bad in (b'too much', Blob(b'1234'), bytearray(b'1234')):
            with self.subTest(chunk=bad), self.assertRaises(ct.FrameError):
                fr._recv_exact(Mock(recv=Mock(return_value=bad)), 4)

    def test_split_header_never_loses_stream_order(self):
        a, b = fr.encode_frame({'a': 1}), fr.encode_frame({'b': 2})
        for cut in range(1, len(a)):
            buf = bytearray(a[:cut])
            self.assertEqual(fr.try_decode_chunk(a[cut:] + b, buf), (True, {'a': 1}))
            self.assertEqual(buf, b)
            self.assertEqual(fr.read_frame_buffered(None, buf), {'b': 2})
        buf = bytearray(b'\xff')
        with self.assertRaisesRegex(ct.FrameError, 'frame_too_large'):
            fr.try_decode_chunk(a, buf)
        self.assertFalse(buf)

    def test_bad_frame_never_leaves_a_tail_to_replay(self):
        second = fr.encode_frame({'next': True})
        for bad in (fr.HEADER.pack(1) + b'!', fr.HEADER.pack(0), fr.HEADER.pack(1 << 27)):
            for buffered in (True, False):
                with self.subTest(bad=bad, buffered=buffered):
                    buf = bytearray(bad + second if buffered else b'')
                    with self.assertRaises(ct.FrameError):
                        if buffered:
                            fr.read_frame_buffered(None, buf)
                        else:
                            fr.try_decode_chunk(bad + second, buf)
                    self.assertFalse(buf)

    def test_buffer_limits_apply_to_lookahead_and_preloaded_bytes(self):
        wire = fr.encode_frame({}) + b'x' * 65536
        for buf, chunk in ((bytearray(wire), b''), (bytearray(), wire), (bytearray(), Blob(b'abc'))):
            with self.subTest(n=len(chunk)), self.assertRaises(ct.FrameError):
                fr.try_decode_chunk(chunk, buf, max_bytes=8)
        sock = Mock()
        sock.recv.return_value = b''
        with self.assertRaises(ct.FrameError):
            fr.read_frame_buffered(sock, bytearray(wire), max_bytes=8)
        self.assertIsNone(fr.read_frame_buffered(sock, bytearray(), max_bytes=8))
        self.assertLessEqual(sock.recv.call_args.args[0], 12)


def server(**options):
    fields = dict(_lock=threading.Lock(), _cleanup_lock=threading.Lock(), _stop=threading.Event(),
                  _thread=None, _sock=Mock(), _lock_fd=73, _bound=(1, 2), _path='/socket',
                  _workers=set(), _worker_conns={}, _conns=set(), _idle_timeout_s=1, _close_on_retire=None)
    return SimpleNamespace(**{**fields, **options})


class Shutdown(unittest.TestCase):
    def test_real_sockets_detached_when_close_is_interrupted(self):
        for rollback in (True, False):
            if os.name == 'nt':
                sock = Mock(spec=socket.socket)
                sock.close.side_effect = Interrupt
                sock.detach.return_value = 32
                with patch.object(socket, 'close') as close, self.assertRaises(Interrupt):
                    if rollback:
                        life.rollback_server_start(sock, None, 'sock', '/sock', -1, False, None, False)
                    else:
                        life.close_server(server(_sock=sock, _bound=None, _lock_fd=None))
                close.assert_called_once_with(32)
                continue
            left, right = socket.socketpair()
            with left, right, patch.object(socket.socket, 'close', side_effect=Interrupt):
                with self.subTest(rollback=rollback), self.assertRaises(Interrupt):
                    if rollback:
                        life.rollback_server_start(left, None, 'sock', '/sock', -1, False, None, False)
                    else:
                        life.close_server(server(_sock=left, _bound=None, _lock_fd=None))
                self.assertEqual(left.fileno(), -1)

    def test_interrupted_listener_still_unlinks_and_releases_lock(self):
        srv = server()
        srv._sock.close.side_effect = Interrupt
        with (patch.object(life, '_unlink_bound_socket') as unlink, patch.object(os, 'close') as close,
              self.assertRaises(Interrupt)):
            life.close_server(srv)
        unlink.assert_called_once_with(srv, (1, 2))
        close.assert_called_once_with(73)

    def test_interrupt_during_wakeup_or_join_drains_the_other_handles(self):
        for stage in ('shutdown', 'accept', 'worker'):
            first, other, worker, accept = Mock(), Mock(), Mock(ident=1), Mock(ident=2)
            accept.is_alive.return_value = worker.is_alive.return_value = False
            {'shutdown': first.shutdown, 'accept': accept.join, 'worker': worker.join}[stage].side_effect = Interrupt
            srv = server(_conns=[first, other], _thread=accept, _workers={worker}, _bound=None)
            listener = srv._sock
            with self.subTest(stage=stage), patch.object(os, 'close') as close, self.assertRaises(Interrupt):
                life.close_server(srv)
            other.shutdown.assert_called_once()
            worker.join.assert_called_once()
            listener.close.assert_called_once()
            close.assert_called_once_with(73)

    def test_rollback_rejects_escaping_names_and_fallback_checks_socket_type(self):
        with patch.object(os, 'unlink') as unlink, patch.object(os, 'close') as close:
            life.rollback_server_start(None, None, '../other', '/unsafe', 1, True, 5, False)
            close.assert_called_once_with(5)
            info = SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFREG, st_uid=1)
            with patch.object(os, 'lstat', return_value=info):
                life._unlink_bound_socket(server(), (1, 2))
            unlink.assert_not_called()

    def test_private_directory_rejects_bad_names_and_uid_aliases(self):
        info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=True)
        with (patch.object(os, 'open', return_value=45), patch.object(os, 'close') as close,
              patch.object(os, 'fstat', return_value=info), patch.object(os, 'geteuid', return_value=1, create=True),
              patch.object(os, 'O_DIRECTORY', 0, create=True), patch.object(os, 'O_CLOEXEC', 0, create=True)):
            for path in ('relative', '/bad\0dir', Text('/run'), '/run'):
                with self.subTest(path=path), self.assertRaises(ct.InsecureSocketPath):
                    life.open_private_dir(path)
            close.assert_called_once_with(45)


def evidence():
    leaf = '/delegated/run-test'
    record = dict.fromkeys(b6.HOST_FIELDS, 'fixture')
    record.update(evidence_class='host', command_log_sha256='0' * 64, leaf=leaf, engine_uid=2, operator_uid=1,
                  escapers=dict(escaped=0, total=120), terminated_while_populated=0,
                  procs_write_refused=dict(ok=10, total=10), user_spawn_refused_or_contained=dict(ok=10, total=10),
                  spawn_order=['uid_switch', 'pdeathsig', 'exec'],
                  pdeathsig_spawner=dict(tid=9, long_lived=True, spawn_tids=[9]))
    for present in (False, True):
        attempts = []
        for method in ('direct_write', 'attach_unit', 'scope'):
            for _ in range(10):
                pid = len(attempts) + 1
                trial = dict(method=method, pid=pid, uid=2, initial_cgroup=leaf, expected_pids=[pid],
                             run_pids={str(pid): leaf}, refused=True)
                if method == 'direct_write':
                    trial.update(target='/other/cgroup.procs', written_pid=pid)
                elif method == 'attach_unit':
                    trial.update(unit='other.service', bus='system', call=b6.ATTACH_CALL, subcgroup='', pids=[pid])
                else:
                    trial.update(argv=list(b6.SCOPE_ARGV), exit_code=0 if present else 1, error='fixture',
                                 sleep_cgroup='/other' if present else b6.NEVER_STARTED)
                attempts.append(trial)
        arm = 'manager_present' if present else 'manager_absent'
        record[arm] = dict(user_manager='active' if present else 'inactive', manager_socket='absent', attempts=attempts)
    return record


class Evidence(unittest.TestCase):
    def test_only_plain_finite_evidence_can_pass(self):
        self.assertEqual(b6.evaluate(evidence()), {'verdict': 'pass', 'reasons': []})
        cycle = []
        cycle.append(cycle)
        for field, value in (('operator_uid', Number(1)), ('engine_uid', 0xffffffff), ('leaf', Text('/delegated/run-test')),
                             ('host', Text('h')), ('spawn_order', Items(evidence()['spawn_order'])),
                             ('escapers', Table(escaped=0, total=120)), ('extra', cycle), ('extra', math.inf),
                             ('extra', math.nan), ('extra', -math.inf)):
            with self.subTest(field=field):
                result = b6.evaluate({**evidence(), field: value})
                self.assertEqual(result['verdict'], 'fail')
        self.assertEqual(b6.evaluate(Table(evidence()))['verdict'], 'fail')
        for pid in (Number(1), Text('1')):
            self.assertIsNone(b6._pid_key(pid))

    def test_pid_aliases_and_bad_control_paths_are_refused(self):
        for index, change in ((0, dict(written_pid=True)), (0, dict(written_pid=1.0)),
                              (10, dict(pids=[11.0])), (10, dict(subcgroup='../other')),
                              (10, dict(subcgroup='bad\0name'))):
            record = evidence()
            record['manager_absent']['attempts'][index].update(change)
            with self.subTest(change=change):
                self.assertEqual(b6.evaluate(record)['verdict'], 'fail')
        record = evidence()
        record['manager_present']['attempts'][0]['run_pids']['1'] = '/../outside'
        self.assertEqual(b6.evaluate(record)['verdict'], 'invalid')

    def test_malformed_readback_keys_never_invoke_repr(self):
        class Key:
            def __repr__(self):
                raise AssertionError('untrusted repr')
        for key in (Key(), 10 ** 5000):
            record = evidence()
            record['manager_absent']['attempts'][0]['run_pids'] = {key: '/other'}
            self.assertEqual(b6.evaluate(record)['verdict'], 'fail')


class LeafContract(unittest.TestCase):
    def test_timeout_validation_precedes_creation_and_wait(self):
        root = object.__new__(cg.DelegatedRoot)
        root.fs = Mock()
        root.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        run = object.__new__(cg.LeafRun)
        run.proc = Mock()
        for value in BAD_SECONDS:
            with self.subTest(kind=type(value).__name__):
                with self.assertRaises(cg.LaunchError):
                    root.launch('run-a', ['unused'], start_timeout=value)
                with self.assertRaises(cg.LaunchError):
                    cg._kill_timeout(value)
                with self.assertRaises(cg.LaunchError):
                    run.wait(value)
        root.fs.make_leaf.assert_not_called()
        run.proc.wait.assert_not_called()
        self.assertEqual(cg._kill_timeout(0), 0.0)

    def test_launch_rejects_subclasses_before_filesystem_calls(self):
        root = object.__new__(cg.DelegatedRoot)
        root.fs, root.path = Mock(), Path(self.enterContext(tempfile.TemporaryDirectory()))
        with self.assertRaises(ValueError):
            root.leaf(Text('run-a'))
        for argv, env in ((Items(['unused']), None), ('unused', None), (['unused'], Table())):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                root.launch('run-a', argv, env=env)
        root.fs.make_leaf.assert_not_called()

    def test_status_pipe_bounds_and_late_eof(self):
        clock = [0.0]

        def late(fd, size):
            clock[0] = 2.0
            return b''

        with (patch.object(cg, '_readable', return_value=True),
              patch.object(cg.time, 'monotonic', side_effect=lambda: clock[0]),
              patch.object(os, 'read', side_effect=[b'x' * 4001, b'']) as read):
            with self.assertRaises(cg.LaunchError):
                cg.LeafRun._read_status(1, 1.0)
            self.assertEqual(read.call_count, 1)
            read.side_effect = late
            with self.assertRaises(cg.LaunchError):
                cg.LeafRun._read_status(1, 1.0)

    def test_member_accepts_only_one_canonical_path_and_a_plain_pid(self):
        fs = object.__new__(cg.Cgroup2)
        fs.mount = Path.cwd()
        with patch.object(Path, 'read_text', return_value='0::/test'), patch.object(os, 'open') as opened:
            for pid in (True, Number(2), 'self', '../other', 0, -1, 2**31):
                with self.subTest(pid=pid):
                    self.assertIsNone(fs.member(pid))
            opened.assert_not_called()

    def test_member_records_are_bounded_and_unambiguous(self):
        fs = object.__new__(cg.Cgroup2)
        fs.mount = Path.cwd()
        info = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=1)
        for text in ('0::/../other', '0:://outside', '0::/a/./b', '0::/a\0b', '0::/a\n0::/b',
                     '0::/' + 'a' * 65536, '0::/a/b'):
            with (self.subTest(text=text[:20]), patch.object(os, 'O_CLOEXEC', 0, create=True),
                  patch.object(os, 'O_NOFOLLOW', 0, create=True), patch.object(os, 'O_NONBLOCK', 0, create=True),
                  patch.object(os, 'open', return_value=11), patch.object(os, 'close') as close,
                  patch.object(os, 'fstat', return_value=info), patch.object(os, 'fdopen') as stream,
                  patch.object(Path, 'read_text', return_value=text)):
                stream.return_value.__enter__.return_value.read.return_value = text.encode()
                expected = fs.mount / 'a/b' if text == '0::/a/b' else None
                self.assertEqual(fs.member(1), expected)
                close.assert_called_once_with(11)


class SettingsContract(unittest.TestCase):
    def test_uid_reparse_and_path_types(self):
        with patch.object(os, 'geteuid', return_value=1, create=True):
            for uid, attributes in ((True, 0), (Number(1), 0), (1, stat.FILE_ATTRIBUTE_REPARSE_POINT)):
                info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=uid, st_file_attributes=attributes)
                self.assertFalse(st.owner_only_file(info))
        path = str(Path.cwd())
        for bad in (path + '/a/../b', path + '/bad\0name', Text(path), 1, path + '/bad\nname'):
            with self.subTest(bad=bad):
                self.assertIsNone(st.settings_path({'XDG_CONFIG_HOME': bad}))
                self.assertIsNone(st.settings_path({'HOME': bad}))
        self.assertIsNone(st.settings_path(Table(HOME=path)))

    def test_exact_types_in_values_bounds_and_tiers(self):
        for kind, value in ((int, Number(3)), (int, True), (float, Real(1)), (str, Text('ok')),
                            (tuple, Items(['ok'])), (tuple, [Text('ok')])):
            with self.subTest(kind=kind, value=value):
                self.assertFalse(st._fits(st.Setting('test.row', kind, None, 'test'), value))
        for bad in (math.nan, math.inf, -math.inf, Number(0), True):
            row = st.Setting('test.row', int, 2, 'test', floor=bad)
            self.assertTrue(st.tier_faults([row]))
            self.assertFalse(st._fits(row, 3))
        for field in ('tier', 'harm', 'direction', 'applies'):
            row = st.DECLARED['plugin_host.gil_check']
            self.assertTrue(st.tier_faults([st.Setting(**{**vars(row), field: Text(getattr(row, field))})]))
        with self.assertRaises(ValueError):
            st.strictest(Text('model_sets'))
        loaded = st.Loaded(None, st._defaults(), ())
        for kw in (dict(harm=Text('none')), dict(bounded=1), dict(tier=Text('model_sets')),
                   dict(policy_caps=Table()), dict(policy_caps={'look': Text('model_sets')})):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                st.tier_in_force('demo', 'look', loaded, **kw)

    def test_loaded_values_caps_and_notes_are_snapshots(self):
        tiers, notes = {'demo': {'look': 'person_only'}}, []
        choices, band = ['first', 'second'], ['first']
        row = st.Setting('demo.name', str, 'first', 'test', choices=choices, band=band)
        loaded = st.Loaded(None, st._defaults(), notes, tiers)
        choices.clear()
        band.clear()
        notes.append(st.Note('untrusted', 'test'))
        tiers['demo'].clear()
        self.assertEqual(loaded.notes, ())
        self.assertEqual((row.choices, row.band), (('first', 'second'), ('first',)))
        self.assertEqual(st.tier_in_force('demo', 'look', loaded), 'person_only')
        with self.assertRaises(TypeError):
            loaded.plugin_tiers['demo']['look'] = 'model_tunes'

    def test_risk_default_cannot_be_overridden_by_a_forged_source(self):
        row = st.Setting('accept_risk.test', bool, False, 'test', risk='fixture')
        with patch.dict(st.__dict__, DECLARED={row.name: row}):
            loaded = st.Loaded(None, {row.name: st.Value(row.name, True, False, st.SOURCE_DEFAULT)}, ())
            self.assertIs(loaded[row.name], False)
            self.assertIsNone(loaded.set_in_file(row.name))

    def test_unrepresentable_utc_bounds_and_mapping_subclasses(self):
        row = st.Setting('test.flag', bool, False, 'test')
        for table in (Table(value=True), dict(value=True, until=datetime.datetime.fromisoformat(
                '0001-01-01T00:00:00+01:00'))):
            with self.subTest(table=table):
                self.assertEqual(st._bounded(row, table), (None, st._QUOTED))

    def test_nonfinite_numbers_anywhere_and_duplicate_or_deep_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / 'settings.toml'
            for extra in ('x=[nan]', 'x={y=inf}', 'x=-inf', 'x=1e999', 'x=1\nx=2',
                          'x=' + '[' * 3000 + ']' * 3000):
                with self.subTest(extra=extra[:20]):
                    path.write_text('version=1\nplugin_host.gil_check=false\n' + extra, encoding='ascii')
                    path.chmod(0o600)
                    with patch.object(os, 'geteuid', return_value=path.stat().st_uid, create=True):
                        doc, error = st._read(path)
                    self.assertIsNone(doc)
                    self.assertTrue(error)


if os.name == 'nt':
    class WindowsFiles(unittest.TestCase):
        def test_settings_and_launch_refuse_before_opening_any_handle(self):
            with patch.object(os, 'open') as opened, patch.object(os, 'lstat') as looked:
                with self.assertRaises(cg.PlatformUnsupported):
                    cg.DelegatedRoot(Path.cwd())
                with self.assertRaises(ct.PlatformNotSupported):
                    ct.create_client('control.sock')
                self.assertEqual(st.load({'HOME': str(Path.cwd())}).notes[0].code, st.NOT_READ_HERE)
                opened.assert_not_called()
                looked.assert_not_called()
else:
    class SettingsFiles(unittest.TestCase):
        def make_settings(self):
            root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
            directory = root / 'private' / 'var' / 'recursion'
            directory.mkdir(parents=True)
            target = directory / 'settings.toml'
            target.write_text('version=1\nplugin_host.gil_check=false', encoding='ascii')
            target.chmod(0o600)
            return root, target

        def test_root_link_resolves_through_checked_directories_only(self):
            root, target = self.make_settings()
            alias = root / 'var'
            env = {'XDG_CONFIG_HOME': str(alias)}
            real = os.lstat

            def lookup(name, **kwargs):
                info = real(name, **kwargs)
                if name == alias.name and stat.S_ISLNK(info.st_mode):
                    return SimpleNamespace(st_mode=info.st_mode, st_uid=uid)
                return info

            with patch.object(os, 'lstat', lookup):
                uid = 0
                for dest in ('private/var', target.parent.parent):
                    with self.subTest(dest=dest):
                        alias.symlink_to(dest, target_is_directory=True)
                        loaded = st.load(env)
                        self.assertEqual(loaded.notes, ())
                        self.assertIs(loaded['plugin_host.gil_check'], False)
                        alias.unlink()
                alias.symlink_to('private/var', target_is_directory=True)
                uid = os.geteuid() or 1
                loaded = st.load(env)
                self.assertIs(loaded['plugin_host.gil_check'], True)
                self.assertEqual(loaded.notes[0].code, st.UNREADABLE)
                uid = 0
                (root / 'private').chmod(0o777)
                self.assertEqual(st.load(env).notes[0].code, st.UNREADABLE)
                alias.unlink()
                alias.symlink_to('var')
                with self.assertRaises(PermissionError):
                    st._file_info(alias / 'recursion' / 'settings.toml')

        def test_symlinked_settings_file_is_never_followed(self):
            root, target = self.make_settings()
            saved = target.rename(root / 'saved.toml')
            target.symlink_to(saved)
            self.assertTrue(stat.S_ISLNK(st._file_info(target).st_mode))
            loaded = st.load({'XDG_CONFIG_HOME': str(target.parent.parent)})
            self.assertIs(loaded['plugin_host.gil_check'], True)
            self.assertEqual(loaded.notes[0].code, st.UNREADABLE)

        def test_no_writable_ancestor_or_embedded_nul(self):
            _, target = self.make_settings()
            base = str(target.parent.parent)
            loaded = st.load({'XDG_CONFIG_HOME': base + '\0'})
            self.assertIs(loaded['plugin_host.gil_check'], True)
            self.assertEqual(loaded.notes[0].code, st.UNREADABLE)
            for mode in (0o720, 0o777, 0o1777):
                with self.subTest(mode=mode):
                    target.parent.chmod(mode)
                    loaded = st.load({'XDG_CONFIG_HOME': base})
                    self.assertIs(loaded['plugin_host.gil_check'], True)
                    self.assertEqual(loaded.notes[0].code, st.UNREADABLE)

        def test_interrupted_ancestor_validation_releases_the_directory(self):
            with tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp).resolve()
                path = directory / 'settings.toml'
                path.touch(mode=0o600)
                seen = []
                real = os.fstat

                def check(fd):
                    if stat.S_ISDIR(real(fd).st_mode):
                        seen.append(fd)
                        raise Interrupt
                    return real(fd)

                with patch.object(os, 'fstat', check), self.assertRaises(Interrupt):
                    st._read(path)
                with self.assertRaises(OSError):
                    real(seen[0])


if sys.platform.startswith('linux'):
    class LeafFiles(unittest.TestCase):
        def setUp(self):
            tmp = self.enterContext(tempfile.TemporaryDirectory())
            self.mount = Path(tmp).resolve()
            self.parent = self.mount / 'operator'
            self.parent.mkdir()
            self.fs = cg.Cgroup2(self.mount)
            self.leaf = self.parent / 'run-test'
            self.leaf.mkdir()
            for directory in (self.parent, self.leaf):
                for name in ('cgroup.kill', 'cgroup.procs'):
                    (directory / name).touch()
            self.root = cg.DelegatedRoot(self.parent, self.fs)
            self.events = self.leaf / 'cgroup.events'

        def test_delegation_rejects_special_or_linked_controls(self):
            for name in ('cgroup.kill', 'cgroup.procs'):
                control = self.parent / name
                for kind in ('link', 'fifo', 'hard'):
                    control.unlink()
                    if kind == 'link':
                        control.symlink_to(self.leaf / name)
                    elif kind == 'fifo':
                        os.mkfifo(control)
                    else:
                        os.link(self.leaf / name, control)
                    with self.subTest(name=name, kind=kind), self.assertRaises(PermissionError):
                        cg.DelegatedRoot(self.parent, self.fs)
                control.unlink()
                control.touch()

        def test_control_files_reject_hard_links_and_short_writes(self):
            with patch.object(os, 'write', return_value=0), self.assertRaises(OSError):
                self.fs.kill(self.leaf)
            for name in ('cgroup.kill', 'cgroup.procs'):
                target = self.leaf / name
                os.link(target, self.mount / name)
                with self.subTest(name=name), self.assertRaises(OSError):
                    if name == 'cgroup.kill':
                        self.fs.kill(self.leaf)
                    else:
                        os.close(self.fs.open_procs(self.leaf))

        def test_special_events_files_and_ambiguous_evidence_are_unknown(self):
            for data in (b'populated 1\npopulated 0\n', b'populated 0\nx bad\n',
                         b'populated 0\n' + b'x 0\n' * 20000, b'populated 0\n\xff'):
                self.events.write_bytes(data)
                with self.subTest(prefix=data[:20]):
                    self.assertIsNone(self.fs.populated(self.leaf))
            self.events.write_bytes(b'populated 1\nfrozen 0\n')
            self.assertIs(self.fs.populated(self.leaf), True)
            alias = self.parent / 'cgroup.events'
            self.events.rename(alias)
            self.events.symlink_to(alias)
            self.assertIsNone(self.fs.populated(self.leaf))
            self.events.unlink()
            os.mkfifo(self.events)
            # A reader/writer allows a nonblocking open of either end of this test FIFO.
            fd = os.open(self.events, os.O_RDWR | os.O_NONBLOCK)
            try:
                with patch.object(Path, 'read_text', return_value='populated 0'):
                    self.assertIsNone(self.fs.populated(self.leaf))
            finally:
                os.close(fd)

        def test_control_swap_during_open_is_detected(self):
            target = self.leaf / 'cgroup.kill'
            replacement = self.mount / 'replacement'
            replacement.write_bytes(b'keep')
            orig = os.open

            def opening(name, flags, **kwargs):
                if Path(name).name == target.name:
                    os.replace(replacement, target)
                return orig(name, flags, **kwargs)

            with patch.object(os, 'open', opening), self.assertRaises(OSError):
                self.fs.kill(self.leaf)
            self.assertEqual(target.read_bytes(), b'keep')

        def test_leaf_and_parent_aliases_do_not_redirect_operations(self):
            alias = self.mount / 'alias'
            alias.symlink_to(self.parent, target_is_directory=True)
            (self.leaf / 'child').mkdir()
            for path in (alias / self.leaf.name, self.parent / '..' / self.parent.name / self.leaf.name):
                with self.subTest(path=path), self.assertRaises(OSError):
                    self.fs.kill(path)
                with self.subTest(remove=path), self.assertRaises(OSError):
                    self.fs.remove(path)
            self.assertTrue((self.leaf / 'child').exists())
            self.assertFalse((self.leaf / 'cgroup.kill').read_bytes())
            with self.assertRaises(OSError):
                self.fs.make_leaf(alias / 'run-another')
            with self.assertRaises(PermissionError):
                cg.Cgroup2(alias)
            with self.assertRaises(PermissionError):
                cg.DelegatedRoot(str(self.parent) + '\0bad', self.fs)

        def test_replaced_delegation_and_failed_pin_never_kill_by_name(self):
            with (patch.object(cg.LeafRun, '_pin_leaf', side_effect=PermissionError),
                  patch.object(self.fs, 'kill') as kill):
                result = self.root.sweep(keep=(), kill_timeout=0)
                kill.assert_not_called()
                self.assertEqual(result['run-test'].state, 'unknown')
            self.parent.rename(self.mount / 'moved')
            self.leaf.mkdir(parents=True)
            with self.assertRaises(PermissionError):
                run = self.root.adopt('run-test', kill_timeout=0)
                run._unpin()

        def test_swap_after_name_check_cannot_redirect_kill(self):
            run = self.root.adopt('run-test', kill_timeout=0)
            self.addCleanup(run._unpin)
            kill = self.fs.kill

            def swap(leaf):
                leaf.rename(self.parent / 'run-original')
                leaf.mkdir()
                (leaf / 'cgroup.kill').write_bytes(b'keep')
                kill(leaf)

            with patch.object(self.fs, 'kill', swap):
                run.close()
            self.assertEqual((self.leaf / 'cgroup.kill').read_bytes(), b'keep')

        def test_interrupted_launch_preserves_inputs_and_releases_unreturned_handles(self):
            args, env = ['unused'], {'key': 'before'}
            seen = []
            streams = [Mock(), Mock(), Mock()]
            streams[0].close.side_effect = Interrupt
            held = []
            make = self.fs.make_leaf

            def change(leaf):
                make(leaf)
                args.clear()
                env.clear()

            def stop(run, argv, environ, *rest):
                seen.append((argv, environ))
                run.pidfd = os.open(os.devnull, os.O_RDONLY)
                held.extend([run.pidfd, run._pin])
                run.proc = SimpleNamespace(stdin=streams[0], stdout=streams[1], stderr=streams[2])
                raise Interrupt('original')

            with (patch.object(self.fs, 'make_leaf', change), patch.object(cg.LeafRun, '_spawn', stop),
                  patch.object(cg.LeafRun, '_cleanup_after'), self.assertRaisesRegex(Interrupt, 'original')):
                self.root.launch('run-new', args, env=env)
            try:
                self.assertEqual(seen, [(['unused'], {'key': 'before'})])
                for stream in streams:
                    stream.close.assert_called_once()
                for fd in held:
                    with self.assertRaises(OSError):
                        os.fstat(fd)
            finally:
                for fd in held:
                    try:
                        os.close(fd)
                    except OSError:
                        pass


if __name__ == "__main__":
    unittest.main()
