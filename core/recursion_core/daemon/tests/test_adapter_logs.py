"""Route logs, run.list and the routes file at the control-adapter boundary.

A route failure and a failed result write must not log an untrusted message or a private
path. A persisted result whose detail is a lone surrogate must not make run.list raise,
and that answer must encode as a control frame. A non-finite detail must encode too,
on run.list and on run.status. A routes file with a repeated key is refused. Plugin
install is not covered here.
"""
import json
import os
from pathlib import Path
import queue
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from recursion_core.control_transport.framing import encode_frame
from recursion_core.daemon import control_adapter as adapter
from recursion_core.daemon import launcher
from recursion_core.routes import contract

LINUX = sys.platform.startswith('linux')


def encodes_nest(depth):
    """Whether this interpreter's ``json.dumps`` encodes a dict nest ``depth`` levels deep.

    Before Python 3.12 the C encoder counts each level against the recursion limit (1,000 by
    default), so a nest deeper than that raises RecursionError there.
    """
    node = None
    for _ in range(depth):
        node = {'d': node}
    try:
        json.dumps(node)
    except RecursionError:
        return False
    return True


def result_fits(value):
    """Whether ``value`` matches a branch of the public ``run.view.v1`` result."""
    root = Path(__file__).resolve().parents[4]
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from conformance.rules import fits
    return fits('run.view.v1.json#/$defs/result', value)


# CPython 3.12 counts C recursion against a fixed limit; 3.14 checks the real C stack, so the depth at which
# json.loads raises RecursionError depends on the build and the thread's stack. The depth is found on the interpreter
# that runs the test, with the hook load_routes passes, and no depth up to the cap raising fails the test: it never
# passes without the refusal it names.
DEEP_START, DEEP_CAP = 100_000, 1_600_000


def _too_deep_here() -> str:
    depth = DEEP_START
    while depth <= DEEP_CAP:
        text = '[' * depth + '1' + ']' * depth
        try:
            json.loads(text, object_pairs_hook=adapter._json_object)
        except RecursionError:
            return text
        depth *= 2
    raise AssertionError(f'no JSON array up to {DEEP_CAP} deep makes json.loads raise RecursionError here')


@unittest.skipUnless(LINUX, 'the daemon is Linux only')
class AdapterLogTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='adapter-logs-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_route_exception_log_omits_untrusted_message(self):
        marker = 'SYNTHETIC-PRIVATE-DIAGNOSTIC'
        service = mock.Mock()
        service.handle.side_effect = RuntimeError(marker)
        starter = adapter.RouteStarter(service, {}, SimpleNamespace(closed=False), self.root)
        ctx = launcher.RunContext('run-one')
        with self.assertLogs(adapter.log, 'ERROR') as logs:
            starter._drive(ctx, {})
        self.assertFalse(any(marker in line for line in logs.output))
        self.assertTrue(all(not record.exc_info for record in logs.records))
        self.assertIn('RuntimeError', '\n'.join(record.getMessage() for record in logs.records))
        self.assertEqual(ctx.result['detail'], 'route failure: RuntimeError')
        self.assertNotIn(marker, ctx.result['detail'])

    def test_result_write_log_omits_private_path(self):
        starter = adapter.RouteStarter(mock.Mock(), {}, SimpleNamespace(closed=False), self.root)
        result = {'code': 'engine_error'}
        with self.assertLogs(adapter.log, 'ERROR') as logs:
            starter._record_result('run-one', result)
        self.assertFalse(any(str(self.root) in line for line in logs.output))
        self.assertTrue(all(not record.exc_info for record in logs.records))
        self.assertIn('FileNotFoundError', '\n'.join(record.getMessage() for record in logs.records))
        self.assertEqual(starter.results['run-one'], result)

    def test_settle_log_names_the_exception_type_only(self):
        marker = 'SYNTHETIC-PRIVATE-DIAGNOSTIC'
        path_marker = str(self.root)
        daemon = mock.Mock()
        daemon.closed = False
        daemon.reconcile.side_effect = RuntimeError(f'{marker} {path_marker}')
        starter = adapter.RouteStarter(mock.Mock(), {}, daemon, self.root)
        ctx = launcher.RunContext('run-one')
        ctx.process = mock.Mock()
        with self.assertLogs(adapter.log, 'ERROR') as logs:
            starter._settle(ctx, grace_s=1.0)
        text = '\n'.join(logs.output)
        self.assertNotIn(marker, text)
        self.assertNotIn(path_marker, text)
        self.assertTrue(all(not record.exc_info for record in logs.records))
        self.assertIn('RuntimeError', '\n'.join(record.getMessage() for record in logs.records))
        ctx.process.fence.assert_called_once_with('result_recorded')
        ctx.process.close.assert_called_once()

    def test_registry_read_log_names_the_exception_type_only(self):
        marker = 'SYNTHETIC-PRIVATE-DIAGNOSTIC'
        path_marker = str(self.root)
        daemon = SimpleNamespace(registry=mock.Mock())
        daemon.registry.get.side_effect = RuntimeError(f'{marker} {path_marker}')
        control = adapter.DaemonControl(
            mock.Mock(), None, daemon, SimpleNamespace(results={}), self.root)
        with self.assertLogs(adapter.log, 'ERROR') as logs:
            row = control._row('run-one')
        self.assertIs(row, False)
        text = '\n'.join(logs.output)
        self.assertNotIn(marker, text)
        self.assertNotIn(path_marker, text)
        self.assertTrue(all(not record.exc_info for record in logs.records))
        self.assertIn('RuntimeError', '\n'.join(record.getMessage() for record in logs.records))

    def test_wire_size_of_a_lone_surrogate_matches_surrogatepass_not_backslashreplace(self):
        lone = {'detail': '\ud800'}
        dumped = json.dumps(lone, separators=(',', ':'), ensure_ascii=False, default=str)
        counted = adapter._wire_size(lone)
        self.assertEqual(counted, len(dumped.encode('utf-8', 'surrogatepass')))
        self.assertNotEqual(counted, len(dumped.encode('utf-8', 'backslashreplace')))

    def test_result_with_non_scalar_unicode_does_not_break_list(self):
        run_dir = self.root / 'runs' / 'run-one'
        run_dir.mkdir(parents=True)
        # The result writer uses json.dumps' default (ensure_ascii=True), so the file is legal text
        # and json.loads brings the lone surrogate back.
        (run_dir / 'result.json').write_text(
            json.dumps({'status': 'error', 'code': 'engine_error', 'detail': chr(0xD800)}),
            encoding='utf-8')
        api = mock.Mock()
        api.call.side_effect = lambda *_args, **_kwargs: {
            'code': 'ok', 'runs': [{'run_id': 'run-one', 'state': 'running'}]}
        daemon = SimpleNamespace(registry=mock.Mock())
        daemon.registry.get.side_effect = KeyError('run-one')
        control = adapter.DaemonControl(api, None, daemon, SimpleNamespace(results={}), self.root)
        answer = control.call('run.list')
        self.assertIn('code', answer)
        # The adapter used to return this answer, and the frame encode then raised. The client
        # got no reply. The detail is one lone surrogate in the file, so the frame carries U+FFFD.
        framed = encode_frame({'ok': True, 'result': answer})
        self.assertIsInstance(framed, bytes)
        self.assertEqual(answer['runs'][0]['result']['detail'], '\ufffd')
        ordinary = {'text': 'caf\u00e9' + chr(1)}
        dumped = json.dumps(ordinary, separators=(',', ':'), ensure_ascii=False, default=str)
        self.assertEqual(adapter._wire_size(ordinary), len(dumped.encode('utf-8')))

    def test_routes_boundary_refuses_duplicate_members(self):
        path = self.root / 'routes.json'
        path.write_text('{"routes":{"codex":{"deadline_s":1,"deadline_s":2}}}')
        os.chmod(path, 0o600)
        with self.assertRaises(adapter.RoutesUnreadable) as caught:
            adapter.load_routes(path)
        self.assertNotIn(str(self.root), str(caught.exception))
        plain = self.root / 'plain.json'
        plain.write_text('{"routes":{"codex":{"deadline_s":1}}}')
        os.chmod(plain, 0o600)
        loaded = adapter.load_routes(plain)
        self.assertEqual(loaded['codex']['deadline_s'], 1.0)
        self.assertIsInstance(loaded['codex']['deadline_s'], float)

    def _control(self, payload, *, in_memory=False):
        if in_memory:
            starter = SimpleNamespace(results={'run-one': payload})
        else:
            run_dir = self.root / 'runs' / 'run-one'
            run_dir.mkdir(parents=True, exist_ok=True)
            (run_dir / 'result.json').write_text(json.dumps(payload), encoding='utf-8')
            starter = SimpleNamespace(results={})
        api = mock.Mock()

        def call(method, _params=None, **_kwargs):
            row = {'run_id': 'run-one', 'state': 'running'}
            if method == 'run.list':
                return {'code': 'ok', 'runs': [dict(row)]}
            if method == 'run.status':
                return {'code': 'ok', 'run': dict(row)}
            raise AssertionError(method)

        api.call.side_effect = call
        daemon = SimpleNamespace(registry=mock.Mock())
        daemon.registry.get.side_effect = KeyError('run-one')
        return adapter.DaemonControl(api, None, daemon, starter, self.root)

    def _framed(self, answer):
        framed = encode_frame({'ok': True, 'result': answer})
        self.assertIsInstance(framed, bytes)
        json.loads(framed[4:].decode('utf-8'))
        return framed

    def test_list_and_status_frame_a_surrogate_inside_detail(self):
        payload = {'status': 'error', 'code': 'engine_error', 'detail': 'seen-' + chr(0xD800) + '-tail'}
        control = self._control(payload)
        listed = control.call('run.list')
        self.assertEqual(listed['code'], 'ok')
        self._framed(listed)
        self.assertEqual(listed['runs'][0]['result']['detail'], 'seen-\ufffd-tail')
        status = control.call('run.status')
        self.assertEqual(status['code'], 'ok')
        self._framed(status)
        self.assertEqual(status['run']['result']['detail'], 'seen-\ufffd-tail')
        self.assertEqual(status['run']['result']['code'], 'engine_error')

    def test_list_and_status_frame_a_non_finite_detail(self):
        for name, number in (('nan', float('nan')), ('inf', float('inf')), ('-inf', float('-inf'))):
            with self.subTest(number=name):
                payload = {'status': 'error', 'code': 'engine_error', 'detail': number}
                control = self._control(payload)
                listed = control.call('run.list')
                self.assertEqual(listed['code'], 'ok')
                self._framed(listed)
                self.assertIsNone(listed['runs'][0]['result']['detail'])
                status = control.call('run.status')
                self.assertEqual(status['code'], 'ok')
                self._framed(status)
                self.assertIsNone(status['run']['result']['detail'])

    def test_a_stored_result_is_left_unchanged_and_the_answer_still_frames(self):
        stored = {
            'status': 'error',
            'code': 'engine_error',
            'detail': {'note': 'a' + chr(0xD800), 'n': float('nan'), 'ok': 'caf\u00e9'},
            'events': [float('inf'), 'ok' + chr(0xD800)],
        }
        snapshot = json.dumps(stored)
        control = self._control(stored, in_memory=True)
        listed = control.call('run.list')
        self.assertEqual(listed['code'], 'ok')
        self._framed(listed)
        detail = listed['runs'][0]['result']['detail']
        self.assertEqual(detail['note'], 'a\ufffd')
        self.assertIsNone(detail['n'])
        self.assertEqual(detail['ok'], 'caf\u00e9')
        status = control.call('run.status')
        self._framed(status)
        shown = status['run']['result']
        self.assertEqual(shown['detail']['note'], 'a\ufffd')
        self.assertEqual(shown['events'], [None, 'ok\ufffd'])
        self.assertEqual(json.dumps(stored), snapshot)

    def test_two_callers_frame_one_stored_result(self):
        stored = {'status': 'error', 'code': 'engine_error', 'detail': 'm' + chr(0xD800)}
        snapshot = json.dumps(stored)
        first = self._control(stored, in_memory=True)
        second = self._control(
            {'status': 'error', 'code': 'engine_error', 'detail': 'other'}, in_memory=True)
        second.starter = first.starter
        box = queue.Queue()

        def read(control):
            try:
                answer = control.call('run.list')
                encode_frame({'ok': True, 'result': answer})
                box.put(answer['runs'][0]['result']['detail'])
            except Exception as exc:  # noqa: BLE001 - the caller thread reports the error below
                box.put(exc)

        threads = [threading.Thread(target=read, args=(control,)) for control in (first, second)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        got = [box.get_nowait() for _ in threads]
        self.assertEqual(got, ['m\ufffd', 'm\ufffd'])
        self.assertEqual(json.dumps(stored), snapshot)

    def test_run_list_does_not_walk_the_parts_of_a_result_it_drops(self):
        """run.list keeps status, code and detail: the text and the events it drops are not walked."""
        walked = []

        class WalkedText(str):
            def __iter__(self):
                walked.append('text')
                return super().__iter__()

        class WalkedEvents(list):
            def __iter__(self):
                walked.append('events')
                return super().__iter__()

        stored = {'status': 'error', 'code': 'engine_error', 'detail': 'a\udc80b',
                  'text': WalkedText('x' * 64), 'events': WalkedEvents([{'kind': 'note'}])}
        control = self._control(stored, in_memory=True)
        listed = control.call('run.list')
        self.assertEqual(listed['code'], 'ok')
        self._framed(listed)
        self.assertEqual(listed['runs'][0]['result'],
                         {'status': 'error', 'code': 'engine_error', 'detail': 'a\ufffdb'})
        self.assertEqual(walked, [])
        # run.status still frames the whole result, so the probe sees both parts walked there.
        status = control.call('run.status')
        self.assertEqual(status['code'], 'ok')
        self.assertIn('text', walked)
        self.assertIn('events', walked)

    def test_a_list_row_keeps_the_three_fields_of_the_whole_frame(self):
        """A run.list row holds status, code and detail as framing the whole result gives them."""
        for detail, shown in (('plain detail', 'plain detail'), ('a\udc80b', 'a\ufffdb')):
            with self.subTest(detail=shown):
                stored = {'status': 'error', 'code': 'engine_error', 'detail': detail,
                          'text': 'out' + chr(0xD800), 'events': [{'kind': 'note'}]}
                whole = adapter._frame_scalar(stored)
                expected = {k: whole.get(k) for k in ('status', 'code', 'detail')}
                self.assertEqual(expected, {'status': 'error', 'code': 'engine_error', 'detail': shown})
                control = self._control(stored, in_memory=True)
                listed = control.call('run.list')
                self.assertEqual(listed['code'], 'ok')
                self._framed(listed)
                self.assertEqual(listed['runs'][0]['result'], expected)

    def test_a_repeated_member_names_no_key(self):
        """A repeated key is its own refusal, and the message does not carry the key."""
        marker = 'SYNTHETIC-ROUTE-KEY'
        path = self.root / 'routes.json'
        path.write_text('{"routes":{"codex":{"%s":1,"%s":2}}}' % (marker, marker))
        os.chmod(path, 0o600)
        with self.assertRaises(adapter.RoutesUnreadable) as caught:
            adapter.load_routes(path)
        self.assertEqual(str(caught.exception), 'routes file has a repeated member')
        self.assertNotIn(marker, str(caught.exception))

    def test_a_deeply_nested_routes_file_is_a_typed_refusal(self):
        """json.loads RecursionError on a very deep routes file stays inside RoutesUnreadable."""
        path = self.root / 'routes.json'
        path.write_text(_too_deep_here(), encoding='utf-8')
        os.chmod(path, 0o600)
        with self.assertRaises(adapter.RoutesUnreadable) as caught:
            adapter.load_routes(path)
        self.assertEqual(str(caught.exception), 'routes file unreadable: RecursionError')
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_an_unreadable_routes_file_suppresses_the_parser_cause(self):
        """The routes refusal does not chain the parser error."""
        path = self.root / 'routes.json'
        path.write_text('{', encoding='utf-8')
        os.chmod(path, 0o600)
        with self.assertRaises(adapter.RoutesUnreadable) as caught:
            adapter.load_routes(path)
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertEqual(str(caught.exception), 'routes file unreadable: JSONDecodeError')

    def test_a_deep_surrogate_result_frames_on_list_and_status(self):
        """A nest encode_frame can send must not raise out of run.list or run.status."""
        depth = 1100
        if not encodes_nest(depth):
            self.skipTest(f'json.dumps on Python {sys.version_info[0]}.{sys.version_info[1]} cannot encode '
                          f'a {depth}-deep nest (before 3.12 its C encoder counts each level against the '
                          'recursion limit), and this test builds its input and its snapshot with it')
        leaf = '\ud800'
        node = leaf
        for _ in range(depth):
            node = {'d': node}
        stored = {'status': 'error', 'code': 'engine_error', 'detail': node}
        snapshot = json.dumps(stored)
        control = self._control(stored, in_memory=True)
        listed = control.call('run.list')
        self.assertEqual(listed['code'], 'ok')
        self._framed(listed)
        cur = listed['runs'][0]['result']['detail']
        for _ in range(depth):
            cur = cur['d']
        self.assertEqual(cur, '\ufffd')
        status = control.call('run.status')
        self.assertEqual(status['code'], 'ok')
        self._framed(status)
        cur = status['run']['result']['detail']
        for _ in range(depth):
            cur = cur['d']
        self.assertEqual(cur, '\ufffd')
        self.assertEqual(json.dumps(stored), snapshot)
        cur = stored['detail']
        for _ in range(depth):
            cur = cur['d']
        self.assertEqual(cur, leaf)

    def test_a_surrogate_object_key_is_framed_and_stored_unchanged(self):
        """A lone surrogate in an object key is U+FFFD on the answer, and the stored key stays."""
        key = '\ud800'
        payload = {'status': 'error', 'code': 'engine_error', 'detail': {key: 'x'}}
        snapshot = json.dumps(payload)
        for in_memory in (True, False):
            with self.subTest(in_memory=in_memory):
                stored = json.loads(snapshot)
                control = self._control(stored, in_memory=in_memory)
                listed = control.call('run.list')
                self._framed(listed)
                status = control.call('run.status')
                self._framed(status)
                shown = status['run']['result']['detail']
                self.assertEqual(list(shown), ['\ufffd'])
                self.assertEqual(shown['\ufffd'], 'x')
                if in_memory:
                    self.assertEqual(list(stored['detail']), [key])
                    self.assertEqual(json.dumps(stored), snapshot)
                else:
                    raw = json.loads(
                        (self.root / 'runs' / 'run-one' / 'result.json').read_text(encoding='utf-8'))
                    self.assertEqual(list(raw['detail']), [key])

    def test_list_and_status_leave_the_result_file_bytes_and_mtime(self):
        """Reading a result does not rewrite result.json with the framed value."""
        payload = {'status': 'error', 'code': 'engine_error', 'detail': 'seen-' + '\ud800'}
        control = self._control(payload)
        path = self.root / 'runs' / 'run-one' / 'result.json'
        before = path.read_bytes()
        stamp = path.stat().st_mtime_ns
        listed = control.call('run.list')
        self._framed(listed)
        status = control.call('run.status')
        self._framed(status)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(path.stat().st_mtime_ns, stamp)

    def test_a_long_route_text_stays_whole_in_the_result_file(self):
        """result.json keeps the route text. run.status carries a shorter head that still fits."""
        run_id = 'run-one'
        folder = self.root / 'runs' / run_id
        folder.mkdir(parents=True)
        detail = 'keep-me'
        text = 'y' * (adapter.RESULT_STATUS_BYTES + 64)
        result = contract.result('run-one', None, text=text, detail=detail)
        starter = adapter.RouteStarter(mock.Mock(), {}, SimpleNamespace(closed=False), self.root)
        starter._record_result(run_id, result)
        self.assertNotIn(run_id, starter.results)
        stored = json.loads((folder / 'result.json').read_text(encoding='utf-8'))
        self.assertEqual(len(stored['text']), len(text))
        self.assertEqual(stored['detail'], detail)
        control = self._control_over_disk()
        status = control.call('run.status')
        shown = status['run']['result']
        self.assertLess(len(shown['text']), len(text))
        self.assertEqual(shown['detail'], detail)
        self.assertTrue(result_fits(shown), shown)
        self.assertEqual(len(stored['text']), len(text))

    def _control_over_disk(self):
        starter = SimpleNamespace(results={})
        api = mock.Mock()

        def call(method, _params=None, **_kwargs):
            row = {'run_id': 'run-one', 'state': 'running'}
            if method == 'run.status':
                return {'code': 'ok', 'run': dict(row)}
            raise AssertionError(method)

        api.call.side_effect = call
        daemon = SimpleNamespace(registry=mock.Mock())
        daemon.registry.get.side_effect = KeyError('run-one')
        return adapter.DaemonControl(api, None, daemon, starter, self.root)

    def test_two_keys_that_differ_only_in_lone_surrogates_both_stay_on_the_answer(self):
        """Keys that frame to one text keep every member: a rewritten key that meets a taken name is counted."""
        cases = (
            ({'\ud800': 1, '\udc00': 2}, {'\ufffd': 1, '\ufffd~2': 2}),
            ({'\ufffd': 'clean', '\ud800': 'lone'}, {'\ufffd': 'clean', '\ufffd~2': 'lone'}),
            ({'\ud800': 'lone', '\ufffd': 'clean'}, {'\ufffd~2': 'lone', '\ufffd': 'clean'}),
            ({'\ud800': 1, '\udc00': 2, '\ufffd~2': 3}, {'\ufffd': 1, '\ufffd~3': 2, '\ufffd~2': 3}),
        )
        for detail, expected in cases:
            payload = {'status': 'error', 'code': 'engine_error', 'detail': detail}
            snapshot = json.dumps(payload)
            for in_memory in (True, False):
                with self.subTest(detail=snapshot, in_memory=in_memory):
                    stored = json.loads(snapshot)
                    control = self._control(stored, in_memory=in_memory)
                    listed = control.call('run.list')
                    self._framed(listed)
                    self.assertEqual(listed['runs'][0]['result']['detail'], expected)
                    status = control.call('run.status')
                    self._framed(status)
                    self.assertEqual(status['run']['result']['detail'], expected)
                    self.assertEqual(json.dumps(stored), snapshot)

    def test_a_lone_surrogate_in_text_or_detail_still_answers_status_and_stop(self):
        """The point P1 of the read of #455: a lone surrogate in the route result does not lose an answer."""
        from recursion_core.control.api import ControlAPI
        from recursion_core.control.client import SocketAPI
        from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
        from recursion_core.control_transport import UnixControlServer

        for field in ('text', 'detail'):
            with self.subTest(field=field):
                result = contract.result('run-one', None, text='done', detail='x')
                result[field] = 'a\udc80b'
                registry = InMemoryRunRegistry()
                registry.put({'run_id': 'run-one', 'tenant': 't', 'engine': 'claude_code',
                              'state': 'running', 'cgroup': '/slice/recursion-run-run-one.service',
                              'started_at': 1.0, 'stop': None, 'start_key': None})
                kill = SimpleNamespace(request_stop=lambda group: None, confirm=lambda group, timeout: EMPTY)
                api = ControlAPI(registry, kill, mock.Mock(), time.time)
                unit_registry = mock.Mock()
                unit_registry.get.side_effect = KeyError('no unit row')
                control = adapter.DaemonControl(
                    api, mock.Mock(), SimpleNamespace(registry=unit_registry),
                    SimpleNamespace(results={'run-one': result}, failures={}), self.root)
                folder = self.root / field
                folder.mkdir()
                server = UnixControlServer(folder / 'socket', control.handle)
                server.start()
                self.addCleanup(server.close)
                client = SocketAPI(str(server.path), timeout_s=3)
                status = client.call('run.status', {'run_id': 'run-one'})
                self.assertEqual(status['code'], 'ok', status)
                self.assertEqual(status['run']['result'][field], 'a\ufffdb')
                stopped = client.call('run.stop', {'run_id': 'run-one'})
                self.assertEqual(stopped['code'], 'stopped', stopped)
                self.assertEqual(registry.get('run-one')['state'], 'stopped')
                code, body = control.gui_transport('POST', '/v1/runs/stop', b'{"run_id": "run-one"}')
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)['code'], 'stopped')
                status = client.call('run.status', {'run_id': 'run-one'})
                self.assertEqual(status['code'], 'ok', status)
                self.assertEqual(status['run']['result'][field], 'a\ufffdb')
                self.assertEqual(result[field], 'a\udc80b')

    def test_a_gui_stop_that_comes_first_stops_a_running_run_with_a_lone_surrogate(self):
        """The GUI Stop is the first Stop of a running run; the socket Stop after it is a repeat."""
        from recursion_core.control.api import ControlAPI
        from recursion_core.control.client import SocketAPI
        from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
        from recursion_core.control_transport import UnixControlServer

        for field in ('text', 'detail'):
            with self.subTest(field=field):
                result = contract.result('run-one', None, text='done', detail='x')
                result[field] = 'a\udc80b'
                registry = InMemoryRunRegistry()
                cgroup = '/slice/recursion-run-run-one.service'
                registry.put({'run_id': 'run-one', 'tenant': 't', 'engine': 'claude_code',
                              'state': 'running', 'cgroup': cgroup,
                              'started_at': 1.0, 'stop': None, 'start_key': None})
                requested = []
                kill = SimpleNamespace(request_stop=requested.append, confirm=lambda group, timeout: EMPTY)
                api = ControlAPI(registry, kill, mock.Mock(), time.time)
                unit_registry = mock.Mock()
                unit_registry.get.side_effect = KeyError('no unit row')
                control = adapter.DaemonControl(
                    api, mock.Mock(), SimpleNamespace(registry=unit_registry),
                    SimpleNamespace(results={'run-one': result}, failures={}), self.root)
                folder = self.root / field
                folder.mkdir()
                server = UnixControlServer(folder / 'socket', control.handle)
                server.start()
                self.addCleanup(server.close)
                client = SocketAPI(str(server.path), timeout_s=3)
                status = client.call('run.status', {'run_id': 'run-one'})
                self.assertEqual(status['code'], 'ok', status)
                self.assertEqual(status['run']['result'][field], 'a�b')
                self.assertEqual(registry.get('run-one')['state'], 'running')
                self.assertEqual(requested, [])
                with self.assertNoLogs(adapter.log, 'WARNING'):
                    code, body = control.gui_transport('POST', '/v1/runs/stop', b'{"run_id": "run-one"}')
                self.assertEqual(code, 200)
                answer = json.loads(body)
                self.assertEqual(answer['code'], 'stopped', answer)
                self.assertEqual(answer['run_id'], 'run-one')
                self.assertIs(answer['repeat'], False)
                self.assertEqual(requested, [cgroup])
                self.assertEqual(registry.get('run-one')['state'], 'stopped')
                with self.assertNoLogs(adapter.log, 'WARNING'):
                    stopped = client.call('run.stop', {'run_id': 'run-one'})
                self.assertEqual(stopped['code'], 'stopped', stopped)
                self.assertIs(stopped['repeat'], True)
                self.assertEqual(requested, [cgroup])
                self.assertEqual(registry.get('run-one')['state'], 'stopped')
                status = client.call('run.status', {'run_id': 'run-one'})
                self.assertEqual(status['code'], 'ok', status)
                self.assertEqual(status['run']['state'], 'stopped')
                self.assertEqual(status['run']['result'][field], 'a�b')
                self.assertEqual(result[field], 'a\udc80b')


if __name__ == '__main__':
    unittest.main()
