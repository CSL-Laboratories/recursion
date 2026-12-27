"""Regression tests for keyed starts, daemon lifecycle, record I/O and scoped MCP."""

from __future__ import annotations

import gc
import json
import os
import stat
import struct
import sys
import tempfile
import unittest
from collections import OrderedDict, namedtuple
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.control_transport.framing import encode_frame
from recursion_core.daemon import (
    _cgroup, _flight_bridge as bridge, _local_endpoint_win32 as win,
    _mcp_endpoint as mcp, _win32_qos as qos, engine_exec, engine_user,
)
from recursion_core.daemon._frame_scalar import _frame_scalar
from recursion_core.daemon.control_adapter import DaemonControl


class WorkspaceBindings(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.registry = InMemoryRunRegistry()
        self.starter = mock.Mock(supports_workspace_dir=True, failures={}, side_effect=OSError)
        self.params = dict(tenant='t', engine='e', prompt='p', client_key='k', workspace_dir='a')
        self.control = self.new_control()

    def new_control(self):
        api = ControlAPI(self.registry, None, self.starter, lambda: 1.0)
        return DaemonControl(api, self.registry, None, self.starter, self.root)

    def test_transient_lookup_failure_never_grants_a_free_key(self):
        self.assertEqual(self.control.call('run.start', self.params)['code'], 'start_failed')
        retry = dict(self.params, workspace_dir='b')
        with mock.patch.object(self.registry, 'find_start', side_effect=OSError) as lookup:
            answer = self.control.call('run.start', retry)
            self.assertEqual(answer['code'], 'registry_unavailable')
            lookup.assert_called_once_with('t', 'k')
        self.assertEqual(self.control.call('run.start', retry)['detail'], 'client_key_reused')
        self.starter.assert_called_once()

    def test_binding_failure_precedes_registry_intent_and_launch(self):
        original_factory = self.control.api._new_run_id
        with mock.patch.object(bridge, '_write_persisted_workspace_binding', return_value=False):
            result = self.control.call('run.start', self.params)
        self.assertEqual(result['code'], 'registry_unavailable')
        self.assertIsNone(self.registry.find_start('t', 'k'))
        self.starter.assert_not_called()
        self.assertIs(self.control.api._new_run_id, original_factory)
        self.assertFalse(self.control._start_key_inflight)
        self.assertFalse(self.control._start_key_workspaces)
        retry = self.new_control().call('run.start', self.params)
        self.assertEqual(retry['code'], 'start_failed')
        unbound = dict(self.params)
        del unbound['workspace_dir']
        self.assertEqual(self.new_control().call('run.start', unbound)['detail'], 'client_key_reused')
        self.starter.assert_called_once()

    def test_scoped_mcp_lookup_failure_never_reaches_control_dispatch(self):
        handler = mcp.EngineMcpHandler(self.control)
        with (mock.patch.object(self.registry, 'find_start', side_effect=OSError),
              mock.patch.object(self.control, '_answer') as dispatch):
            answer = handler._handle_run_scoped('parent', 'run.start', {'tenant': 't', 'client_key': 'k'}, 0)
        self.assertEqual(answer['result']['code'], 'registry_unavailable')
        dispatch.assert_not_called()

    def test_uuid_failures_release_key_restore_context_and_pair_observers(self):
        stages = []
        self.control.add_flight_pre_start_observer(lambda stage, tok, _: stages.append((stage, tok)))
        with mock.patch.object(bridge._START_CTX, 'workspace', 'outer', create=True):
            with mock.patch.object(bridge.uuid, 'uuid4', side_effect=OSError), self.assertRaises(OSError):
                self.control.call('run.start', self.params)
            self.assertFalse(self.control._start_key_inflight)
            self.assertEqual(bridge.current_start_workspace(), 'outer')
            self.assertEqual(stages, [])
            ident = SimpleNamespace(hex='1234')
            # Pre-start token, ControlAPI owner, run id, then the binding temp name.
            with mock.patch.object(bridge.uuid, 'uuid4', side_effect=[ident, ident, ident, OSError]):
                result = self.control.call('run.start', self.params)
            self.assertEqual(result['code'], 'registry_unavailable')
            self.assertEqual(stages, [('before', 'st-1234'), ('after', 'st-1234')])
            self.assertFalse(self.control._start_key_inflight)
            self.assertEqual(self.control._starts_in_flight, 0)
            self.assertEqual(bridge.current_start_workspace(), 'outer')
            self.starter.assert_not_called()

    def test_workspace_cache_is_bounded_even_without_evictable_records(self):
        cache = OrderedDict((str(i), ('a', False)) for i in range(1025))
        with mock.patch.object(self.registry, 'get', return_value={'state': 'start_failed'}):
            bridge._trim_workspace_cache_locked(self.control, cache)
        self.assertEqual(len(cache), 1024)
        self.assertNotIn('0', cache)

    def test_binding_size_is_measured_in_serialized_utf8_bytes(self):
        workspace = '\u754c' * 1365
        self.assertTrue(bridge._write_persisted_workspace_binding(self.root, 'rid', workspace))
        self.assertEqual(bridge._read_persisted_workspace_binding(self.root, 'rid'), (True, workspace))
        self.assertFalse(bridge._write_persisted_workspace_binding(self.root, 'rid', '\t' * 4096))
        self.assertEqual(bridge._read_persisted_workspace_binding(self.root, 'rid'), (True, workspace))

    def test_read_errors_are_typed_and_do_not_leak_descriptors(self):
        self.assertTrue(bridge._write_persisted_workspace_binding(self.root, 'rid', 'ws'))
        for op in ('fstat', 'read'):
            with (self.subTest(op=op), mock.patch.object(os, op, side_effect=OSError),
                  mock.patch.object(os, 'close', wraps=os.close) as close):
                with self.assertRaisesRegex(ValueError, 'workspace_binding_unreadable'):
                    bridge._read_persisted_workspace_binding(self.root, 'rid')
                close.assert_called_once()

    def test_binding_reader_opens_nonblocking_before_stat(self):
        with (mock.patch.object(os, 'O_NONBLOCK', 0x4000000, create=True),
              mock.patch.object(os, 'open', side_effect=FileNotFoundError) as opened):
            self.assertEqual(bridge._read_persisted_workspace_binding(self.root, 'rid'), (False, None))
            opened.assert_called_once()
            self.assertTrue(opened.call_args.args[1] & os.O_NONBLOCK)


class RegistriesAndHandlers(unittest.TestCase):
    class Callback:
        def __init__(self):
            self.calls = 0

        def __eq__(self, other):
            raise AssertionError('callback equality invoked')

        def __call__(self, *args):
            self.calls += 1

    def test_observers_use_identity_and_support_fresh_bound_methods(self):
        for cls, args in ((bridge.ResultObserverRegistry, ('r', {})),
                          (bridge.PreStartObserverRegistry, ('before', 'token', {}))):
            with self.subTest(cls=cls):
                registry = cls()
                a, b = self.Callback(), self.Callback()
                registry.add(a)
                registry.add(b)
                registry.add(b)
                registry.remove(a)
                registry.add(a.__call__)
                registry.add(a.__call__)
                registry.notify(*args)
                registry.remove(a.__call__)
                registry.notify(*args)
                self.assertEqual((a.calls, b.calls), (1, 2))

    def test_handler_identity_and_replacement_release_outside_lock(self):
        registry = bridge.ServiceControlRegistry()
        a, b = self.Callback(), self.Callback()
        registry.register('custom', a)
        registry.unregister('custom', b)
        self.assertEqual(registry.names(), ('custom',))
        registry.register('custom', a.__call__)
        registry.unregister('custom', a.__call__)
        self.assertFalse(registry.names())
        locked = []

        class Finalized(self.Callback):
            def __del__(self):
                locked.append(registry._lock.locked())

        registry.register('custom', Finalized())
        registry.register('custom', Finalized())
        registry.unregister('custom')
        gc.collect()
        self.assertEqual(locked, [False, False])


class ProcessChecks(unittest.TestCase):
    def test_cgroup_overflow_never_proves_absence(self):
        with (mock.patch.object(os, 'O_DIRECTORY', 1, create=True),
              mock.patch.object(os, 'O_NOFOLLOW', 2, create=True),
              mock.patch.object(os, 'open', side_effect=OverflowError),
              mock.patch.object(os, 'stat', side_effect=OverflowError)):
            self.assertIsNone(_cgroup.read_held_cgroup(10 ** 200, 'leaf', (1, 2)))
            self.assertFalse(_cgroup.held_leaf_gone(10 ** 200, 'leaf'))

    def test_close_errors_do_not_abandon_other_cgroup_descriptors(self):
        root = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=1, st_ino=1)
        child = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=1, st_ino=2)
        with (mock.patch.object(os, 'O_DIRECTORY', 1, create=True),
              mock.patch.object(os, 'O_NOFOLLOW', 2, create=True),
              mock.patch.object(os, 'open', side_effect=[7, 8, 9]),
              mock.patch.object(os, 'fstat', side_effect=[root, root, child, OverflowError]),
              mock.patch.object(os, 'stat', return_value=child),
              mock.patch.object(os, 'listdir', side_effect=[['child'], ['grandchild']]),
              mock.patch.object(_cgroup, '_override', return_value=lambda *_: ''),
              mock.patch.object(os, 'close', side_effect=OSError) as close):
            self.assertIsNone(_cgroup.read_held_cgroup(6, 'root', (1, 1)))
        self.assertCountEqual(close.call_args_list, [mock.call(i) for i in (7, 8, 9)])

    def test_failed_diagnostics_still_exit_127(self):
        with mock.patch.object(sys, 'stderr') as stderr, mock.patch.object(os, '_exit') as exit_now:
            stderr.write.side_effect = BrokenPipeError
            engine_exec.main([])
            exit_now.assert_called_once_with(127)

    def test_session_launch_requires_an_argument_vector(self):
        for argv in ('su', b'su', {'x': 1}, iter(['x'])):
            with self.assertRaises(engine_user.SessionLaunchRefused):
                engine_user.refuse_session_launch(argv)
        engine_user.refuse_session_launch(('engine', 'arg'))

    def test_manager_probe_needs_known_status_and_confirmed_socket_absence(self):
        def check(rc):
            results = [SimpleNamespace(returncode=0, stdout='no', stderr=''),
                       SimpleNamespace(returncode=rc, stdout='inactive')]
            return engine_user.check_engine_no_user_manager('engine', 2, operator_uid=1,
                                                             call=mock.Mock(side_effect=results))

        for rc in (-9, 1, 127):
            with self.assertRaises(engine_user.EngineManagerPresent):
                check(rc)
        with mock.patch.object(os, 'lstat', side_effect=PermissionError):
            with self.assertRaises(engine_user.EngineManagerPresent):
                check(3)
        with mock.patch.object(os, 'lstat', side_effect=NotADirectoryError):
            self.assertEqual(check(3)['manager_socket'], 'absent')


class FrameScalars(unittest.TestCase):
    def test_named_and_positional_tuple_rewrites(self):
        point = namedtuple('Point', 'x y')

        class Positional(tuple):
            def __new__(cls, x, y):
                return super().__new__(cls, (x, y))

        result = _frame_scalar([point(1, float('inf')), Positional(2, '\ud800')])
        self.assertIs(type(result[0]), point)
        self.assertIsNone(result[0].y)
        self.assertIs(type(result[1]), tuple)
        self.assertEqual(result[1], (2, '\ufffd'))

    def test_nonfinite_names_preserve_reserved_names_and_distinct_values(self):
        nan = float('nan')
        value = {nan: nan, float('nan'): 2, 'nan': 3, 'nan~2': 4, float('inf'): 5, float('-inf'): 6}
        framed = json.loads(encode_frame(_frame_scalar(value))[4:])
        self.assertEqual(framed, {'nan~3': None, 'nan~4': 2, 'nan': 3, 'nan~2': 4, 'inf': 5, '-inf': 6})


class DirectoryEnumeration(unittest.TestCase):
    @staticmethod
    def record(name, *, nxt=0, length=None):
        raw = bytearray(68)
        struct.pack_into('<I', raw, 0, nxt)
        struct.pack_into('<I', raw, 60, len(name) if length is None else length)
        return bytes(raw) + name

    def listing(self, *pages):
        tls = SimpleNamespace(dir_buf=SimpleNamespace(), iosb=SimpleNamespace())
        pages = iter(pages)

        def query(*args):
            page = next(pages, None)
            if page is None:
                return win._STATUS_NO_MORE_FILES
            if isinstance(page, int):
                return page
            tls.dir_buf.raw = page.ljust(4096, b'\0')
            tls.iosb.Information = len(page)
            return 0

        api = SimpleNamespace(_ntdll=SimpleNamespace(NtQueryDirectoryFile=query),
                              FILE_ATTRIBUTE_DIRECTORY=16, FILE_ATTRIBUTE_REPARSE_POINT=1024)
        extras = SimpleNamespace(byref=lambda obj: obj), tls
        with (mock.patch.object(win, '_get_wapi', return_value=api),
              mock.patch.object(win, '_ensure_nt_extras', return_value=extras)):
            return win.win32_list_verified_dir(1, fallback_path='unused')

    def test_directory_records_must_fit_the_returned_bytes(self):
        for raw in (b'', bytes(67), bytes(4097), self.record(b'x'), self.record(b''),
                    self.record(b'x\0', length=4), self.record(b'\0\xd8'), self.record(b'x\0', nxt=80),
                    self.record(b'x\0', nxt=8) + bytes(80)):
            with self.subTest(size=len(raw)), self.assertRaises(OSError):
                self.listing(raw)

    def test_both_limits_cover_multiple_native_pages_and_scandir(self):
        pages = [self.record(name.encode('utf-16-le')) for name in ('zz', 'aa')]
        expected = [('aa', False, False), ('zz', False, False)]
        self.assertEqual(self.listing(*pages), expected)
        for cap in ({'_MAX_DIR_ENTRIES': 1}, {'_MAX_DIR_NAME_BYTES': 7}):
            with self.subTest(cap=cap), mock.patch.multiple(win, **cap):
                with self.assertRaises(OSError):
                    self.listing(*pages)
                with tempfile.TemporaryDirectory() as tmp:
                    for name, *_ in expected:
                        (Path(tmp) / name).touch()
                    with mock.patch.object(os, 'scandir', return_value=os.scandir(tmp)), self.assertRaises(OSError):
                        self.listing(win._STATUS_ACCESS_DENIED)


class Lineage(unittest.TestCase):
    def test_unrepresentable_pids_are_refused_before_proc_lookup(self):
        with mock.patch.object(os, 'open') as opened:
            for pid in (True, 0, -1, 0x80000000, 10 ** 5000):
                for reader in (mcp._read_proc_cgroup, mcp.peer_run_id):
                    with self.assertRaises(mcp.PeerCgroupUnreadable):
                        reader(pid)
                self.assertFalse(mcp.admit_engine_mcp_peer(SimpleNamespace(pid=pid)))
            opened.assert_not_called()

    def test_route_refusal_does_not_grant_or_remove_lineage(self):
        lineage = mcp.RunLineageStore()
        self.assertTrue(lineage.record_child('parent', 'existing'))
        with mcp._bound_caller_run_id('parent') as launched:
            for child in ('fresh', 'existing'):
                error = mcp.prepare_route_mcp_request(
                    {'route': {'mcp_socket': 'owner'}}, run_id=child, control_socket='owner', lineage=lineage)
                self.assertIsNotNone(error)
            self.assertEqual(launched, [])
            self.assertIsNone(lineage.parent_of('fresh'))
            self.assertEqual(lineage.parent_of('existing'), 'parent')
            self.assertIsNone(mcp.prepare_route_mcp_request(
                {'route': {'inject_mcp': False}}, run_id='fresh', lineage=lineage))
            self.assertEqual(launched, ['fresh'])
            self.assertEqual(lineage.parent_of('fresh'), 'parent')

    def test_preparation_exception_leaves_no_edge(self):
        grants = mock.Mock()
        grants.issue.side_effect = OSError
        lineage = mcp.RunLineageStore(grants=grants)
        with mcp._bound_caller_run_id('parent'), self.assertRaises(OSError):
            mcp.prepare_route_mcp_request({'route': {'mcp_socket': 'mcp'}}, run_id='child', lineage=lineage)
        self.assertIsNone(lineage.parent_of('child'))

    def test_depth_and_cycles_are_checked_in_both_insertion_orders(self):
        chain = [f'r{i}' for i in range(mcp.MAX_LINEAGE_DEPTH + 1)]
        edges = list(zip(chain, chain[1:]))
        for order in (edges, reversed(edges)):
            lineage = mcp.RunLineageStore()
            for edge in order:
                self.assertTrue(lineage.record_child(*edge))
            self.assertTrue(lineage.record_child(*edges[-1]))
            self.assertTrue(lineage.is_descendant(chain[0], chain[-1]))
            self.assertFalse(lineage.record_child(chain[-1], 'deeper'))
            self.assertFalse(lineage.record_child('above', chain[0]))
            self.assertFalse(lineage.record_child(chain[-1], chain[0]))

    def test_incomplete_ancestor_walk_cannot_authorize_a_new_edge(self):
        lineage = mcp.RunLineageStore()
        lineage._parent_by_child.update({f'r{i}': f'r{i+1}' for i in range(mcp.MAX_LINEAGE_DEPTH + 8)})
        self.assertFalse(lineage.record_child('r0', f'r{mcp.MAX_LINEAGE_DEPTH + 8}'))
        self.assertFalse(lineage.is_descendant('r1', 'r0'))


class RuntimeTuning(unittest.TestCase):
    def test_legacy_release_preserves_runtime_token_with_gc_only_owner(self):
        self.addCleanup(gc.set_threshold, *gc.get_threshold())
        self.addCleanup(sys.setswitchinterval, sys.getswitchinterval())
        for gc_first in (True, False):
            for legacy in (True, None):
                with (self.subTest(gc_first=gc_first, legacy=legacy),
                      mock.patch.multiple(qos, _GC_ACTIVE=0, _GC_MODIFIED=False, _GC_SAVED_THRESHOLD=None,
                                          _GIL_ACTIVE=0, _GIL_MODIFIED=False, _GIL_SAVED_INTERVAL=None,
                                          _TUNING_TOKENS=[]),
                      mock.patch.object(qos, '_gil_tuning_eligible', return_value=True)):
                    gc.set_threshold(700, 10, 10)
                    sys.setswitchinterval(0.005)
                    original = gc.get_threshold(), sys.getswitchinterval()
                    if gc_first:
                        qos.enter_daemon_gc_tuning()
                    token = qos.enter_daemon_runtime_tuning()
                    if not gc_first:
                        qos.enter_daemon_gc_tuning()
                    tuned = gc.get_threshold(), sys.getswitchinterval()
                    self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (2, 1))
                    self.assertGreater(tuned[0][0], original[0][0])
                    self.assertLess(tuned[1], original[1])

                    qos.leave_daemon_runtime_tuning(legacy)
                    self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (1, 1))
                    self.assertEqual((gc.get_threshold(), sys.getswitchinterval()), tuned)
                    qos.leave_daemon_runtime_tuning(token)
                    self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (0, 0))
                    self.assertEqual((gc.get_threshold(), sys.getswitchinterval()), original)

    def test_mixed_releases_follow_acquisitions_across_gil_changes(self):
        threshold, interval = gc.get_threshold(), sys.getswitchinterval()
        self.addCleanup(gc.set_threshold, *threshold)
        self.addCleanup(sys.setswitchinterval, interval)
        with (mock.patch.multiple(qos, _GC_ACTIVE=0, _GC_MODIFIED=False, _GC_SAVED_THRESHOLD=None,
                                  _GIL_ACTIVE=0, _GIL_MODIFIED=False, _GIL_SAVED_INTERVAL=None,
                                  _TUNING_TOKENS=[]),
              mock.patch.object(qos, '_gil_tuning_eligible') as eligible):
            for first in (True, False):
                for legacy_first in (True, False):
                    eligible.side_effect = [first, not first]
                    older = qos.enter_daemon_runtime_tuning()
                    newer = qos.enter_daemon_runtime_tuning()
                    self.assertEqual((older, newer), ((True, first), (True, not first)))
                    qos.leave_daemon_runtime_tuning(True if legacy_first else older)
                    self.assertEqual(qos._GIL_ACTIVE, int(first if legacy_first else not first))
                    qos.leave_daemon_runtime_tuning(older if legacy_first else True)
                    self.assertEqual((qos._GC_ACTIVE, qos._GIL_ACTIVE), (0, 0))
                    self.assertEqual((gc.get_threshold(), sys.getswitchinterval()), (threshold, interval))


if __name__ == '__main__':
    unittest.main()
