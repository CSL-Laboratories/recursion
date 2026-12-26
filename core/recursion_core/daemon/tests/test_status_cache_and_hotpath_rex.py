"""Result polling, route isolation, exact status budgets and buffered stdout checks."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import queue
import stat
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from recursion_core.daemon import _crossos_launcher as launcher
from recursion_core.daemon import control_adapter as adapter
from recursion_core.routes.launch import OutputLimit, ReadTimeout


class ResultCacheTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / 'runs' / 'run-one' / 'result.json'
        self.path.parent.mkdir(parents=True)
        self.starter = SimpleNamespace(results={})
        self.control = adapter.DaemonControl(SimpleNamespace(call=self.answer), None,
                                             SimpleNamespace(registry={}), self.starter, self.root)

    @staticmethod
    def answer(method, params):
        run = {'run_id': 'run-one', 'state': 'stopped'}
        if method == 'run.list':
            return {'code': 'ok', 'runs': [run]}
        return {'code': 'ok', 'run': run}

    def write(self, **data):
        self.path.write_bytes(json.dumps(data).encode())

    def status(self):
        return self.control.call('run.status', {'run_id': 'run-one'})['run'].get('result')

    def brief(self):
        return self.control.call('run.list')['runs'][0].get('result')

    def test_either_poll_warms_both_views_and_copies_even_nested_values(self):
        for first in (self.status, self.brief):
            with self.subTest(first=first.__name__), mock.patch.object(self.control, '_output', return_value=None):
                self.write(status='ok', code=None, detail=['a\ud800'], events=[{'value': float('inf')}])
                with (mock.patch.object(adapter, '_open_regular', wraps=adapter._open_regular) as opened,
                      mock.patch.object(json, 'loads', wraps=json.loads) as loads,
                      mock.patch.object(adapter, '_frame_scalar', wraps=adapter._frame_scalar) as frame,
                      mock.patch.object(adapter, '_status_result', wraps=adapter._status_result) as project):
                    first()['detail'].append('changed')
                    for probe in (opened, loads, frame, project):
                        self.assertEqual(probe.call_count, 1)
                        probe.side_effect = AssertionError('cache hit did cold work')
                    for _ in range(3):
                        brief = self.brief()
                        self.assertEqual(brief, {'status': 'ok', 'code': None, 'detail': ['a\ufffd']})
                        full = self.status()
                        self.assertEqual(full, dict(brief, events=[{'value': None}]))
                        full['events'][0]['value'] = 2
                        brief['status'] = 'changed'
                        brief['detail'].clear()
                self.path.unlink()
                self.assertIsNone(self.brief())

    def test_status_tail_stays_live_and_list_keeps_the_untrimmed_detail(self):
        detail = 'x' * (adapter.RESULT_STATUS_BYTES + 10)
        self.write(status='ok', detail=detail)
        tail = self.path.with_name('stdout.jsonl')
        tail.write_bytes(b'one\n')
        first = self.control.call('run.status', {})['run']
        self.assertEqual(first['output']['lines'], ['one'])
        self.assertLess(len(first['result']['detail']), len(detail))
        self.assertEqual(self.brief()['detail'], detail)
        tail.write_bytes(b'one\ntwo\n')
        second = self.control.call('run.status', {})['run']
        self.assertEqual(second['result'], first['result'])
        self.assertEqual(second['output']['lines'], ['one', 'two'])
        self.assertEqual(self.control._result('run-one')['detail'], detail)

    def test_overwrite_replace_truncate_and_delete_invalidate_both_views(self):
        self.write(status='aa')
        self.assertEqual(self.status()['status'], 'aa')
        old = self.path.stat()
        self.write(status='bb')
        stamp = old.st_mtime_ns + 2_000_000_000
        os.utime(self.path, ns=(stamp, stamp))
        self.assertEqual(self.brief()['status'], 'bb')
        self.assertEqual(self.status()['status'], 'bb')
        replacement = self.path.with_suffix('.new')
        replacement.write_bytes(self.path.read_bytes().replace(b'bb', b'cc'))
        os.utime(replacement, ns=(stamp, stamp))
        self.assertNotEqual(replacement.stat().st_ino, self.path.stat().st_ino)
        os.replace(replacement, self.path)
        self.assertEqual(self.status()['status'], 'cc')
        self.assertEqual(self.brief()['status'], 'cc')
        self.path.write_bytes(b'{}')
        os.utime(self.path, ns=(stamp, stamp))
        self.assertEqual(self.status(), {})
        self.assertEqual(self.brief(), dict.fromkeys(adapter._LIST_RESULT_KEYS))
        self.path.unlink()
        self.assertIsNone(self.status())
        self.assertIsNone(self.brief())
        self.assert_empty()
        self.write(status='back')
        self.assertEqual(self.status(), {'status': 'back'})

    def assert_empty(self):
        for cache in (self.control._result_cache, self.control._status_cache):
            self.assertEqual((len(cache.entries), cache.size), (0, 0))

    def test_invalid_reads_are_never_cached(self):
        self.write(status='ok')
        with mock.patch.object(adapter, '_open_regular', side_effect=PermissionError):
            self.assertIsNone(self.brief())
        self.assert_empty()
        self.assertEqual(self.status(), {'status': 'ok'})
        for raw in (b'', b'\xff', b'[1]', b'null', b'{bad'):
            with self.subTest(raw=raw):
                self.path.write_bytes(raw)
                self.assertIsNone(self.brief())
                self.assertIsNone(self.status())
                self.assert_empty()
        self.write(status='ok')
        self.assertEqual(self.brief()['status'], 'ok')

    def test_unsafe_file_types_refused_even_with_matching_cached_signature(self):
        self.write(status='ok')
        for mode, tag in ((stat.S_IFLNK, 0), (stat.S_IFIFO, 0), (stat.S_IFREG, 0xa000000c)):
            self.assertEqual(self.brief()['status'], 'ok')
            st = self.path.stat()
            info = SimpleNamespace(st_mode=mode, st_reparse_tag=tag, st_dev=st.st_dev, st_ino=st.st_ino,
                                   st_mtime_ns=st.st_mtime_ns, st_size=st.st_size)
            with (mock.patch.object(adapter.os, 'lstat', return_value=info),
                  mock.patch.object(adapter, '_open_regular', side_effect=AssertionError('opened unsafe file'))):
                self.assertIsNone(self.brief())
            self.assert_empty()

    def test_real_symlink_cannot_reuse_warm_entry(self):
        self.write(status='ok')
        self.assertEqual(self.status()['status'], 'ok')
        moved = self.path.rename(self.path.with_suffix('.moved'))
        try:
            self.path.symlink_to(moved)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f'file symlinks unavailable: {exc}')
        self.assertIsNone(self.status())
        self.assertIsNone(self.brief())
        self.assert_empty()

    def test_replacement_between_stat_and_open_uses_open_file_identity(self):
        self.write(status='old')
        real_open = adapter._open_regular

        def replace(path):
            other = path.with_suffix('.new')
            other.write_bytes(b'{"status":"new"}')
            os.replace(other, path)
            return real_open(path)

        with mock.patch.object(adapter, '_open_regular', replace):
            self.assertEqual(self.brief()['status'], 'new')
        with mock.patch.object(adapter, '_open_regular', side_effect=AssertionError('wrong signature')):
            self.assertEqual(self.brief()['status'], 'new')

    def test_live_and_overridden_results_take_priority_and_are_never_cached(self):
        self.write(status='disk')
        self.assertEqual(self.status()['status'], 'disk')
        kept = {'status': 'live', 'detail': 'a\ud800', 'events': [{'n': 1}]}
        self.starter.results['run-one'] = kept
        with mock.patch.object(adapter.os, 'lstat', side_effect=AssertionError('unexpected lookup')):
            self.assertIs(self.control._result('run-one'), kept)
            self.status()['events'][0]['n'] = 3
            self.assertEqual(kept['events'], [{'n': 1}])
            self.assertEqual(self.brief()['detail'], 'a\ufffd')
            self.assertEqual(kept['detail'], 'a\ud800')
            kept['status'] = 'updated'
            self.assertEqual(self.status()['status'], 'updated')
            for target in (self.control, adapter.DaemonControl):
                with mock.patch.object(target, '_result', return_value={'status': 'patched'}) as changed:
                    self.assertEqual(self.brief()['status'], 'patched')
                    self.assertEqual(self.status(), {'status': 'patched'})
                    self.assertEqual(changed.call_count, 2)
        self.starter.results.clear()
        self.assertEqual(self.status()['status'], 'disk')

    def test_deep_results_use_no_recursive_copy_or_codec_on_hits(self):
        node = '\ud800'
        for _ in range(1100):
            node = {'d': node}
        try:
            self.write(detail=node)
        except RecursionError:
            self.skipTest('interpreter cannot encode this depth')
        self.brief()
        with mock.patch.object(json, 'loads', side_effect=AssertionError('decoded a cache hit')):
            for poll in (self.brief, self.status):
                cur = poll()['detail']
                for _ in range(1100):
                    cur = cur['d']
                self.assertEqual(cur, '\ufffd')
            self.starter.results['run-one'] = {'detail': node}
            self.assertEqual(self.status()['detail']['d'].keys(), {'d'})

    def test_five_thousand_list_summaries_survive_status_churn(self):
        self.write(status='ok', detail='done')
        info = self.path.stat()
        sig = adapter._result_sig(info)
        names = ['run-%d' % n for n in range(5000)]
        summary = {'status': 'ok', 'code': None, 'detail': 'done'}
        size = adapter._wire_size(summary)
        with self.control._result_cache_lock:
            for name in names:
                self.control._result_cache.put(name, sig, summary, size)
                self.control._status_cache.put(name, sig, summary, size)
        self.assertEqual(len(self.control._status_cache.entries), 512)
        with (mock.patch.object(adapter.os, 'lstat', lambda path: info),
              mock.patch.object(adapter, '_open_regular', side_effect=AssertionError('reopened result'))):
            for name in names:
                result = self.control._observed_result(name, full=False)
                self.assertEqual(result, summary)
                self.assertIsNot(result, summary)

    def test_independent_lru_eviction_and_byte_accounting(self):
        def read(name, full):
            return self.control._observed_result(name, full=full)

        brief, status = self.control._result_cache, self.control._status_cache
        self.assertGreaterEqual(brief.capacity, 5000)
        self.assertLessEqual(status.capacity, 512)
        self.assertLessEqual(status.budget, 8 << 20)
        brief.capacity, status.capacity = 3, 2
        for name in ('run-a', 'run-b', 'run-c', 'run-d'):
            folder = self.root / 'runs' / name
            folder.mkdir()
            (folder / 'result.json').write_text(json.dumps({'status': name, 'text': 'x' * 100}))
        read('run-a', False)
        read('run-b', False)
        read('run-a', True)
        read('run-c', False)
        self.assertEqual(list(status.entries), ['run-a', 'run-c'])
        with mock.patch.object(adapter, '_open_regular', side_effect=AssertionError('brief was evicted')):
            self.assertEqual(read('run-b', False)['status'], 'run-b')
        read('run-d', False)
        self.assertEqual(list(brief.entries), ['run-c', 'run-b', 'run-d'])
        status.budget = status.size // 2
        read('run-b', True)
        self.assertEqual(list(status.entries), ['run-b'])
        self.assertEqual(status.size, status.budget)
        self.write(status='ok', text='x' * 500)
        self.assertEqual(len(self.status()['text']), 500)
        self.assertEqual(list(status.entries), ['run-b'])
        self.assertEqual(self.brief()['status'], 'ok')
        for cache in (brief, status):
            self.assertEqual(cache.size, sum(adapter._wire_size(v[1]) for v in cache.entries.values()))
            self.assertLessEqual(cache.size, cache.budget)

    def test_signature_uses_platform_metadata_and_rejects_untagged_reparse(self):
        self.write(status='old')
        info = os.lstat(self.path)
        with self.path.open('rb') as handle:
            opened = os.fstat(handle.fileno())
        self.assertEqual(adapter._result_sig(info), adapter._result_sig(opened))
        if os.name == 'nt':
            self.assertEqual((info.st_ino, info.st_birthtime_ns), (opened.st_ino, opened.st_birthtime_ns))
        fields = dict(st_mode=stat.S_IFREG, st_ino=8, st_dev=1, st_mtime_ns=2, st_size=10,
                      st_ctime_ns=3, st_birthtime_ns=4)
        for platform, expected in (('nt', 4), ('posix', 3)):
            with mock.patch.object(adapter.os, 'name', platform):
                self.assertEqual(adapter._result_sig(SimpleNamespace(**fields)), (1, 8, 2, expected, 10))
        self.assertEqual(self.status()['status'], 'old')
        fake = SimpleNamespace(**fields, st_reparse_tag=0, st_file_attributes=0x400)
        with (mock.patch.object(adapter.os, 'lstat', return_value=fake),
              mock.patch.object(adapter, '_open_regular', side_effect=AssertionError)):
            self.assertIsNone(self.brief())
        self.assert_empty()

    @unittest.skipUnless(os.name == 'nt', 'requires a Windows junction')
    def test_real_windows_junction_cannot_reuse_warm_entry(self):
        import _winapi

        self.write(status='regular')
        self.assertEqual(self.brief()['status'], 'regular')
        target = self.path.with_name('target')
        target.mkdir()
        self.path.unlink()
        _winapi.CreateJunction(str(target), str(self.path))
        try:
            self.assertTrue(os.lstat(self.path).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
            with mock.patch.object(adapter, '_open_regular', side_effect=AssertionError('opened a junction')):
                self.assertIsNone(self.brief())
            self.assert_empty()
        finally:
            self.path.rmdir()
        self.assertTrue(target.is_dir())

    def test_simulated_posix_ctime_alone_invalidates_both_views(self):
        # Exercise this path on Windows and on filesystems with coarse timestamps.
        meta = SimpleNamespace(st_mode=stat.S_IFREG, st_ino=1, st_dev=2, st_mtime_ns=3,
                               st_ctime_ns=4, st_birthtime_ns=5, st_size=17)
        self.control._output = lambda *args, **kwargs: None
        self.write(status='one')
        with (mock.patch.object(adapter.os, 'name', 'posix'),
              mock.patch.object(adapter.os, 'lstat', return_value=meta),
              mock.patch.object(adapter.os, 'fstat', return_value=meta),
              mock.patch.object(adapter, '_open_regular', wraps=adapter._open_regular) as opened):
            self.assertEqual(self.status()['status'], 'one')
            self.assertEqual(self.brief()['status'], 'one')
            self.write(status='two')
            meta.st_ctime_ns += 1
            self.assertEqual(self.brief()['status'], 'two')
            self.assertEqual(self.status()['status'], 'two')
            self.assertEqual(opened.call_count, 2)

    @unittest.skipUnless(os.name == 'posix', 'POSIX ctime')
    def test_in_place_same_size_restored_mtime_invalidates_on_ctime(self):
        self.write(status='old')
        self.assertEqual(self.status()['status'], 'old')
        before = os.lstat(self.path)
        self.write(status='new')
        os.utime(self.path, ns=(before.st_atime_ns, before.st_mtime_ns))
        after = os.lstat(self.path)
        self.assertEqual((before.st_size, before.st_ino, before.st_mtime_ns),
                         (after.st_size, after.st_ino, after.st_mtime_ns))
        if before.st_ctime_ns == after.st_ctime_ns:
            self.skipTest('filesystem did not advance ctime')
        self.assertEqual(self.brief()['status'], 'new')
        self.assertEqual(self.status()['status'], 'new')

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'requires FIFO support')
    def test_real_fifo_cannot_reuse_entry_or_block_open(self):
        self.control._output = lambda *args, **kwargs: None
        self.write(status='ok')
        self.status()
        self.path.unlink()
        os.mkfifo(self.path)
        with mock.patch.object(adapter, '_open_regular', side_effect=AssertionError('opened FIFO')):
            self.assertIsNone(self.brief())
            self.assertIsNone(self.status())
        self.assert_empty()

    def test_zero_inode_on_either_side_reads_live_and_forgets_both_entries(self):
        self.control._output = lambda *args, **kwargs: None
        real_stat, real_fstat = os.lstat, os.fstat
        anonymous = SimpleNamespace(st_mode=stat.S_IFREG, st_ino=0)
        self.assertIsNone(adapter._result_sig(anonymous))
        for path_zero, fd_zero in ((True, False), (False, True), (True, True)):
            with self.subTest(path=path_zero, fd=fd_zero):
                self.write(status='first')
                self.assertEqual(self.status()['status'], 'first')
                self.write(status='changed')
                with (mock.patch.object(adapter.os, 'lstat', lambda p: anonymous if path_zero else real_stat(p)),
                      mock.patch.object(adapter.os, 'fstat', lambda fd: anonymous if fd_zero else real_fstat(fd)),
                      mock.patch.object(adapter, '_open_regular', wraps=adapter._open_regular) as opened):
                    for poll in (self.brief, self.status, self.brief):
                        self.assertEqual(poll()['status'], 'changed')
                        self.assert_empty()
                    self.assertEqual(opened.call_count, 3)

    def test_errors_after_warm_fill_evict_both_and_allow_recovery(self):
        self.write(status='warm')
        for name, target in (('lstat', adapter.os), ('_open_regular', adapter), ('fstat', adapter.os)):
            self.assertEqual(self.brief()['status'], 'warm')
            self.write(status='longer')
            with mock.patch.object(target, name, side_effect=PermissionError):
                self.assertIsNone(self.brief())
            self.assert_empty()
            self.write(status='warm')
        for raw in (b'false', b'42', b'"ok"', b'[]', b'{}{}', b'\xff', b'{"a":'):
            self.assertIsNotNone(self.status())
            self.path.write_bytes(raw)
            self.assertIsNone(self.brief())
            self.assert_empty()
            self.write(status='warm')

    def test_reparse_between_stat_and_open_and_unstable_descriptor_are_refused(self):
        self.write(status='old')
        info = os.lstat(self.path)
        unsafe = SimpleNamespace(st_mode=stat.S_IFREG, st_reparse_tag=0xa000000c)
        changed = SimpleNamespace(st_mode=stat.S_IFREG, st_ino=info.st_ino + 1, st_dev=info.st_dev,
                                  st_mtime_ns=info.st_mtime_ns, st_size=info.st_size)
        with mock.patch.object(adapter.os, 'lstat', side_effect=[info, unsafe]):
            self.assertIsNone(self.brief())
        with mock.patch.object(adapter.os, 'fstat', side_effect=[info, info, changed]):
            self.assertIsNone(self.brief())
        self.assert_empty()

    def replace(self, version):
        replacement = self.path.with_suffix('.new')
        replacement.write_bytes(json.dumps({'status': str(version), 'detail': [{'n': [version]}],
                                            'events': [{'version': version}]}).encode())
        stamp = 1_600_000_000_000_000_000
        os.utime(replacement, ns=(stamp, stamp))
        os.replace(replacement, self.path)

    def test_slow_old_fill_cannot_displace_newer_summary_or_repopulate_after_delete(self):
        self.control._output = lambda *args, **kwargs: None
        original = adapter._status_result
        for delete in (False, True):
            self.replace(11)
            entered, release = threading.Event(), threading.Event()

            def project(data):
                if data['status'] == '11':
                    entered.set()
                    self.assertTrue(release.wait(10))
                return original(data)

            with mock.patch.object(adapter, '_status_result', project), ThreadPoolExecutor(1) as pool:
                old = pool.submit(self.brief)
                try:
                    self.assertTrue(entered.wait(10))
                    if delete:
                        self.path.unlink()
                        self.assertIsNone(self.status())
                    else:
                        self.replace(22)
                        self.assertEqual(self.status()['status'], '22')
                finally:
                    release.set()
                old.result(timeout=10)
            if delete:
                self.assert_empty()
            else:
                with mock.patch.object(adapter, '_open_regular', side_effect=AssertionError('lost newer fill')):
                    self.assertEqual(self.brief()['status'], '22')
                    self.assertEqual(self.status()['status'], '22')

    def test_concurrent_replace_delete_poll_mutate_and_evict(self):
        caches = self.control._result_cache, self.control._status_cache
        for cache in caches:
            cache.capacity, cache.budget = 3, 200
        workers = 6
        rendezvous = threading.Barrier(workers + 1, timeout=15)
        versions = range(10, 50)
        self.replace(9)
        pause = threading.local()
        real_stat = os.lstat

        def observe_path(path, *args, **kwargs):
            try:
                return real_stat(path, *args, **kwargs)
            finally:
                # Replace after the first lstat, before any Windows handle can deny deletion.
                if getattr(pause, 'armed', False) and path == self.path:
                    pause.armed = False
                    rendezvous.wait()
                    rendezvous.wait()

        def check(result, allowed):
            if result is None:
                self.assertIn(None, allowed)
                return
            n = int(result['status'])
            self.assertIn(n, allowed)
            self.assertEqual(result['detail'], [{'n': [n]}])
            result['detail'][0]['n'].clear()
            if 'events' in result:
                self.assertEqual(result['events'], [{'version': n}])
                result['events'][0].clear()

        def poll(worker):
            previous = 9
            for n in versions:
                expected = n if n % 5 else None
                first, second = (self.status, self.brief) if (worker + n) % 2 else (self.brief, self.status)
                pause.armed = True
                check(first(), (previous, expected))
                rendezvous.wait()
                # The writer holds this version stable until all readers have checked both views.
                for read in (second, first):
                    check(read(), (expected,))
                with self.control._result_cache_lock:
                    for cache in caches:
                        value = {'detail': '\u6f22' * (1 + worker * 4)}
                        cache.put(f'evict-{worker}', (1, 2, 3, 4, n), value, adapter._wire_size(value))
                        sizes = [adapter._wire_size(item) for _, item, _ in cache.entries.values()]
                        self.assertEqual(sizes, [size for _, _, size in cache.entries.values()])
                        self.assertEqual(cache.size, sum(sizes))
                        self.assertLessEqual(cache.size, cache.budget)
                        self.assertLessEqual(len(cache.entries), cache.capacity)
                rendezvous.wait()
                previous = expected

        with mock.patch.object(adapter.os, 'lstat', observe_path), ThreadPoolExecutor(workers) as pool:
            pending = [pool.submit(poll, worker) for worker in range(workers)]
            try:
                for n in versions:
                    rendezvous.wait()
                    if n % 5:
                        self.replace(n)
                    else:
                        self.path.unlink()
                    rendezvous.wait()
                    rendezvous.wait()
                    rendezvous.wait()
            finally:
                for future in pending:
                    future.result(timeout=20)
        check(self.status(), (49,))
        check(self.brief(), (49,))

    def test_concurrent_reads_never_share_mutable_results(self):
        self.write(status='ok', detail=[1], events=[{}])
        start = threading.Barrier(8)

        def poll(index):
            start.wait(timeout=10)
            for turn in range(20):
                result = self.control._observed_result('run-one', full=bool((index + turn) % 2))
                self.assertEqual(result['detail'], [1])
                result['detail'].clear()

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(poll, range(8)))
        for cache in (self.control._result_cache, self.control._status_cache):
            self.assertEqual(len(cache.entries), 1)
            self.assertEqual(cache.size, adapter._wire_size(cache.entries['run-one'][1]))


class RouteCloneTests(unittest.TestCase):
    def test_exact_json_tree_avoids_codec_and_breaks_shared_references(self):
        shared = {'values': [1, None, True, False, 3.5, 'a\udfff']}
        route = {'first': shared, 'second': [shared]}
        expected = json.loads(json.dumps(route))
        with mock.patch.object(json, 'dumps', side_effect=AssertionError('serialized JSON tree')):
            clone = adapter._clone_json_value(route)
        self.assertEqual(clone, expected)
        clone['second'][0]['values'].clear()
        self.assertEqual(route, expected)
        self.assertEqual(clone['first'], shared)

    def test_fallback_matches_codec_for_keys_tuples_subclasses_and_errors(self):
        class Number(int):
            pass

        class Mapping(dict):
            pass

        route = {'tuple': (1, [2]), 'keys': {2: 'two', None: 3}, 'other': Mapping(n=Number(4))}
        clone = adapter._clone_json_value(route)
        self.assertEqual(clone, json.loads(json.dumps(route)))
        self.assertIs(type(clone['other']), dict)
        self.assertIs(type(clone['other']['n']), int)
        clone['tuple'][1].append(3)
        self.assertEqual(route['tuple'][1], [2])
        with self.assertRaises(TypeError):
            adapter._clone_json_value({'bad': object()})
        cycle = []
        cycle.append(cycle)
        with self.assertRaises(ValueError):
            adapter._clone_json_value(cycle)

    def test_subclasses_nonfinite_scalars_keys_and_surrogate_pairs_match_json(self):
        class Text(str): pass
        class Count(int): pass
        class Ratio(float): pass
        class Items(list): pass
        class Record(dict): pass

        # bool is final in Python. Also check its separation from int after the round trip.
        shared = {'flags': [True, False, Count(1), Ratio(1.5), Text('x')]}
        route = {'list': Items([shared]), 'mapping': Record(shared), 'tuple': (shared,),
                 'keys': {True: [2], None: 'null', 1.5: 'n', 'true': 'last'},
                 'v': [float('nan'), float('inf'), -float('inf')]}
        got = adapter._clone_json_value(route)
        self.assertEqual(json.dumps(got), json.dumps(json.loads(json.dumps(route))))
        self.assertEqual(list(map(type, got['list'][0]['flags'])), [bool, bool, int, float, str])
        self.assertIs(type(got['mapping']), dict)
        self.assertIs(type(got['list']), list)
        got['tuple'][0]['flags'].clear()
        self.assertEqual(got['mapping']['flags'], shared['flags'])
        for pair in ({'text': '\ud800\udfff'}, {'\ud800\udfff': 'a', '\U000103ff': 'b'}):
            self.assertEqual(adapter._clone_json_value(pair), json.loads(json.dumps(pair)))
        for bad in ({'nested': [{(1, 2): True}]}, {'nested': [object()]}):
            with self.assertRaises(TypeError):
                adapter._clone_json_value(bad)

    def test_deep_and_cyclic_clone_tracks_interpreter_codec(self):
        cycle = {}
        cycle['child'] = [cycle]
        with self.assertRaises(ValueError):
            adapter._clone_json_value(cycle)
        depth = sys.getrecursionlimit() + 32
        leaf = node = []
        for _ in range(depth):
            node = {'v': [node]}
        try:
            json.loads(json.dumps(node))
        except RecursionError:
            with self.assertRaises(RecursionError):
                adapter._clone_json_value(node)
        else:
            clone = adapter._clone_json_value(node)
            for _ in range(depth):
                clone = clone['v'][0]
            clone.append('private')
            self.assertEqual(leaf, [])
        limit = sys.get_int_max_str_digits()
        if 0 < limit < 100_000:
            with self.assertRaises(ValueError):
                adapter._clone_json_value({'number': 10 ** limit})

    def test_route_starter_passes_fast_clone_to_request_builder(self):
        starter = adapter.RouteStarter(None, {}, None, Path('.'))
        with mock.patch.object(starter, '_route_request', side_effect=LookupError) as build:
            with self.assertRaises(LookupError):
                starter({'run_id': 'run-one'})
        self.assertIs(build.call_args.args[1], adapter._clone_json_value)


def _binary_fit(short, key, kind, empty, *, force=False):
    """Reference algorithm used before the linear prefix pass."""
    value = short.get(key)
    if not isinstance(value, kind) or adapter._wire_size(short) <= adapter.RESULT_STATUS_BYTES:
        return
    if not force:
        short[key] = empty
        if adapter._wire_size(short) > adapter.RESULT_STATUS_BYTES:
            short[key] = value
            return
    lo, hi = 0, len(value)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        short[key] = value[:mid]
        if adapter._wire_size(short) <= adapter.RESULT_STATUS_BYTES:
            lo = mid
        else:
            hi = mid - 1
    short[key] = value[:lo]


class PrefixTests(unittest.TestCase):
    def compare(self, value, avail, force=False):
        kind = str if isinstance(value, str) else list
        empty = kind()
        expected = {'other': ['\u00e9', 2], 'v': empty}
        budget = adapter._wire_size(expected) + avail
        expected['v'] = value
        actual = expected.copy()
        with mock.patch.object(adapter, 'RESULT_STATUS_BYTES', budget):
            _binary_fit(expected, 'v', kind, empty, force=force)
            adapter._fit_prefix(actual, 'v', kind, empty, force=force)
        self.assertEqual(actual, expected, (avail, force))

    def test_every_byte_boundary_matches_oracle_for_text_and_items(self):
        values = ('', 'plain ascii and DEL\x7f', '"\\\b\f\n\r\t' + ''.join(map(chr, range(32))),
                  '\u00e9\u6f22\U0001f40d\ud800x\udfff', 'a\udfff"\\\x02\u3000\U0001f680' * 3,
                  [], [None, True, False, 0, -1, 2.5, [], {}, ['a', 'b'], {'key': '\ud800"\n\u6f22'}])
        for value in values:
            for avail in range(-2, adapter._wire_size(value) + 2):
                for force in (False, True):
                    self.compare(value, avail, force)

    def test_cuts_in_later_blocks_match_oracle(self):
        block = 'ab\u00e9\U0001f680\\\t\ud800\x00' * 512
        boundary = adapter._wire_size(block) - 2
        for delta in (-5, -1, 0, 1, 5, 21):
            self.compare(block * 3, boundary + delta)
        self.compare([{'event': '\u4e2d' * 100}] * 1500, 250000)

    def test_direct_text_prefix_matches_binary_search_even_for_negative_and_huge_avail(self):
        class Text(str): pass

        def check(value, avail):
            lo, hi = 0, len(value)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if adapter._wire_size(value[:mid]) - 2 <= avail:
                    lo = mid
                else:
                    hi = mid - 1
            self.assertEqual(adapter._text_prefix(value, avail), value[:lo], (len(value), avail))

        special = '\x7f"\\\b\f\n\r\te\u0301\u00e9\u4e2d\U0001f4a1\ud800\udfff' + ''.join(map(chr, range(32)))
        for value in ('abc', '', special, Text('ordinary'), Text(special)):
            for avail in (*range(-3, adapter._wire_size(value) + 1), 10 ** 50):
                check(value, avail)
        for cut in (4095, 4096, 4097, 8191, 8192, 8193):
            for mark in ('\u0301', '\u6f22', '\U0001f680', '\udfff', '\x00', '\\', '"'):
                value = 'a' * cut + mark + 'b' + special
                for avail in range(cut - 1, cut + 8):
                    check(value, avail)
                    self.compare(value, avail)

    def test_subclasses_keep_binary_oracle_semantics(self):
        class Text(str): pass
        class Items(list): pass

        for value in (Text('e\u0301\U0001f680\x1f"\\\udfff'), Items([None, '\x00', [1, False], {}])):
            for avail in range(-2, adapter._wire_size(value) + 1):
                for force in (False, True):
                    self.compare(value, avail, force)

    def test_half_mib_text_avoids_repeated_whole_frame_serialization(self):
        # Count bytes processed instead of relying on a shared runner's clock.
        real_size = adapter._wire_size

        def work(fit):
            sizes = []

            def count(value):
                size = real_size(value)
                sizes.append(size)
                return size

            short = {'v': 'x' * (512 << 10)}
            with mock.patch.object(adapter, '_wire_size', count):
                fit(short, 'v', str, '')
            return short, sizes

        expected, before = work(_binary_fit)
        actual, after = work(adapter._fit_prefix)
        self.assertEqual(actual, expected)
        self.assertEqual(real_size(actual), adapter.RESULT_STATUS_BYTES)
        self.assertLessEqual(len(after), 3)
        self.assertLess(sum(after) * 5, sum(before))

    def test_final_measurement_rejects_an_overlong_candidate(self):
        with mock.patch.object(adapter, '_text_prefix', lambda value, avail: value):
            self.compare('x' * 500, 11)


class BufferedStderrTests(unittest.TestCase):
    def process(self):
        proc = object.__new__(launcher.CrossOSEngineProcess)
        proc._lines = queue.Queue()
        proc._eof = threading.Event()
        proc._lock = threading.Lock()
        proc._limit = None
        proc._max_output = 4
        proc._stderr_file = tempfile.TemporaryFile(buffering=0)
        self.addCleanup(proc._stderr_file.close)
        proc.fence = mock.Mock()
        return proc

    def test_one_fstat_per_buffered_line_eof_and_exception(self):
        proc = self.process()
        proc._stderr_file.write(b'1234')
        for i in range(16):
            proc._lines.put(str(i))
        proc._lines.put(ValueError('bad line'))
        proc._lines.put(launcher._EOF)
        proc._eof.set()
        with mock.patch.object(launcher.os, 'fstat', wraps=os.fstat) as check:
            self.assertEqual([proc.read_line(0) for _ in range(16)], list(map(str, range(16))))
            self.assertEqual(check.call_count, 16)
            with self.assertRaisesRegex(ValueError, 'bad line'):
                proc.read_line(0)
            self.assertIsNone(proc.read_line(0))
            self.assertIsNone(proc.read_line(0))
            self.assertEqual(check.call_count, 19)
        proc.fence.assert_not_called()

    def assert_limited(self, proc):
        for _ in range(2):
            with self.assertRaises(OutputLimit) as caught:
                proc.read_line(0)
            exc = caught.exception
            self.assertEqual((exc.stream, exc.limit, exc.size), ('stderr', 4, 5))
        proc.fence.assert_called_once_with('output_limit')

    def test_limit_takes_priority_over_buffered_line_error_eof_and_idle_exit(self):
        for item in ('line', ValueError(), launcher._EOF, None):
            with self.subTest(item=item):
                proc = self.process()
                proc._lines.put('first')
                if item is not None:
                    proc._lines.put(item)
                proc._eof.set()
                self.assertEqual(proc.read_line(0), 'first')
                proc._stderr_file.write(b'12345')
                self.assert_limited(proc)

    def test_wait_checks_before_blocking_and_after_line_error_eof_or_timeout(self):
        for item in ('line', ValueError(), launcher._EOF, None):
            with self.subTest(item=item):
                proc = self.process()
                proc._lines = mock.Mock()
                proc._lines.get_nowait.side_effect = queue.Empty

                def wait(timeout):
                    self.assertEqual(check.call_count, 1)
                    proc._stderr_file.write(b'12345')
                    if item is None:
                        raise queue.Empty
                    return item

                proc._lines.get.side_effect = wait
                with mock.patch.object(launcher.os, 'fstat', wraps=os.fstat) as check:
                    self.assert_limited(proc)
                    self.assertEqual(check.call_count, 2)
                proc._lines.get.assert_called_once()

    def test_raced_timeout_drains_final_item_before_eof(self):
        for final in ('last', ValueError('invalid output'), launcher._EOF):
            with self.subTest(final=final):
                proc = self.process()
                lines = proc._lines
                real_get = lines.get

                def wait(timeout):
                    self.assertEqual(timeout, 0)
                    lines.put(final)
                    proc._eof.set()
                    raise queue.Empty

                with mock.patch.object(lines, 'get', side_effect=lambda block=True, timeout=None:
                                       wait(timeout) if block else real_get(False)):
                    if isinstance(final, Exception):
                        with self.assertRaises(ValueError) as raised:
                            proc.read_line(-1)
                        self.assertIs(raised.exception, final)
                    else:
                        self.assertEqual(proc.read_line(0), None if final is launcher._EOF else final)
                self.assertIsNone(proc.read_line(-1))

    def test_zero_and_negative_timeouts_still_drain_queue_and_prioritize_stderr(self):
        for timeout in (0, -0.1, -100):
            proc = self.process()
            with self.assertRaises(ReadTimeout):
                proc.read_line(timeout)
            proc._lines.put('')
            proc._lines.put('next')
            proc._eof.set()
            self.assertEqual(proc.read_line(timeout), '')
            self.assertEqual(proc.read_line(timeout), 'next')
            proc._stderr_file.write(b'12345')
            with self.assertRaises(OutputLimit):
                proc.read_line(timeout)
            proc.fence.assert_called_once_with('output_limit')

    def test_concurrent_limit_errors_have_private_tracebacks_and_fence_once(self):
        proc = self.process()
        proc._stderr_file.write(b'12345')
        gate = threading.Barrier(6, timeout=10)

        def read(index):
            gate.wait()
            try:
                proc.read_line(0)
            except OutputLimit as exc:
                return exc
            self.fail('missing limit')

        with ThreadPoolExecutor(6) as pool:
            raised = list(pool.map(read, range(6)))
        self.assertEqual(len({id(exc) for exc in raised}), 6)
        self.assertTrue(all((exc.stream, exc.limit, exc.size) == ('stderr', 4, 5) for exc in raised))
        self.assertIsNone(proc.output_limit().__traceback__)
        proc.fence.assert_called_once_with('output_limit')

    def test_timeout_checked_on_both_sides_and_existing_limit_prevents_wait(self):
        proc = self.process()
        with mock.patch.object(launcher.os, 'fstat', wraps=os.fstat) as check:
            with self.assertRaises(ReadTimeout):
                proc.read_line(0)
            self.assertEqual(check.call_count, 2)
        proc._stderr_file.write(b'12345')
        proc._lines = mock.Mock()
        proc._lines.get_nowait.side_effect = queue.Empty
        self.assert_limited(proc)
        proc._lines.get.assert_not_called()


if __name__ == '__main__':
    unittest.main()
