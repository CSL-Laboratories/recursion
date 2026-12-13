"""D47: bounded engine output. A run's stdout.jsonl and stderr.log may each hold runs.max_output_bytes; past it the run
is frozen, recorded in output.limit.json and fenced once, and the route answers engine_error with
``output_limit (<stream>)``. The whole lines below the cap are delivered; the line across it never is.

Run by itself: python3 core/recursion_core/daemon/tests/test_output_limit.py
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock, skipUnless

from recursion_core.daemon import launcher
from recursion_core.routes import contract as c
from recursion_core.routes import profile_route, wrapper_route
from recursion_core.routes.base import RouteAdapter
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.codex import CodexAdapter
from recursion_core.routes.launch import OutputLimit, ReadTimeout
from recursion_core.routes.tests import fakes
from recursion_core.subscription_routes import AntigravityPin, WrapperInstall

LINUX = sys.platform.startswith('linux')
GROUP = '/user.slice/user-1000.slice/user' '@1000.service/app.slice/recursion-run-r1.service'


class _Daemon:
    """What a process asks of the daemon: ``stop`` is the fence, ``reconcile`` says whether the run ended."""

    def __init__(self) -> None:
        self.stops, self.ended = [], False

    def stop(self, run_id, **_):
        self.stops.append(run_id)

    def reconcile(self, run_id, **_):
        return SimpleNamespace(state='terminated' if self.ended else 'running')


@skipUnless(LINUX, 'the launcher runs on Linux only')
class TheCap(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix='rc-output-limit-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.run_dir = self.tmp / 'runs' / 'r1'
        self.run_dir.mkdir(parents=True)
        for name in ('stdout.jsonl', 'stderr.log'):
            (self.run_dir / name).touch()
        self.root = self.tmp / 'cgroup'
        self.freeze = self.root / GROUP.lstrip('/') / 'cgroup.freeze'
        self.freeze.parent.mkdir(parents=True)
        self.freeze.write_text('0\n')
        self.daemon = _Daemon()

    def write(self, name: str, data: bytes) -> None:
        with open(self.run_dir / name, 'ab') as handle:
            handle.write(data)

    def process(self, cap=100, group=GROUP):
        proc = launcher.UnitEngineProcess(self.daemon, 'r1', None, self.run_dir / 'stdout.jsonl', None, poll_s=0.001,
                                          group=group, run_dir=self.run_dir, cap=cap, cgroup_root=self.root)
        self.addCleanup(proc.close)
        return proc

    def record(self) -> dict:
        return json.loads((self.run_dir / launcher.OUTPUT_LIMIT_FILE).read_text())

    def test_the_whole_lines_below_the_cap_arrive_and_the_line_across_it_never_does(self) -> None:
        proc = self.process(cap=100)
        self.write('stdout.jsonl', b'a' * 49 + b'\n' + b'b' * 49 + b'\n' + b'c' * 30 + b'\n')   # 100 + 31 bytes
        self.daemon.ended = True
        self.assertEqual('a' * 49, proc.read_line(5))
        self.assertEqual('b' * 49, proc.read_line(5))
        for _ in range(2):                                   # raised again on every later call, never None
            with self.assertRaises(OutputLimit) as limit:
                proc.read_line(5)
            self.assertEqual(('stdout', 100, 131), (limit.exception.stream, limit.exception.limit, limit.exception.size))
        self.assertEqual(['output_limit:stdout'], proc.fenced)
        self.assertEqual(['r1'], self.daemon.stops)          # fenced once
        self.assertEqual({'stream': 'stdout', 'limit_bytes': 100, 'size_at_detect': 131, 'frozen': True},
                         {key: value for key, value in self.record().items() if key != 'detected_at'})
        self.assertEqual('1', self.freeze.read_text().strip())

    def test_no_byte_past_the_cap_is_read(self) -> None:
        proc = self.process(cap=100)
        self.write('stdout.jsonl', (b'x' * 9 + b'\n') * 50)
        self.daemon.ended = True
        lines = []
        with self.assertRaises(OutputLimit):
            while True:
                lines.append(proc.read_line(5))
        self.assertEqual(['x' * 9] * 10, lines)               # the ten lines that end below byte 100
        self.assertEqual(100, proc._read_total)

    def test_a_line_whose_newline_is_the_byte_at_the_cap_is_not_delivered(self) -> None:
        proc = self.process(cap=50)
        self.write('stdout.jsonl', b'a' * 50 + b'\n')
        self.daemon.ended = True
        with self.assertRaises(OutputLimit):
            proc.read_line(5)

    def test_exactly_the_cap_is_not_past_it(self) -> None:
        proc = self.process(cap=50)
        self.write('stdout.jsonl', b'a' * 49 + b'\n')
        self.daemon.ended = True
        self.assertEqual('a' * 49, proc.read_line(5))
        self.assertIsNone(proc.read_line(5))
        self.assertEqual([], proc.fenced)
        self.assertFalse((self.run_dir / launcher.OUTPUT_LIMIT_FILE).exists())

    def test_stderr_past_the_cap_ends_the_run_and_its_stdout_lines_still_arrive(self) -> None:
        proc = self.process(cap=100)
        self.write('stderr.log', b'e' * 101)
        self.write('stdout.jsonl', b'{"one":1}\n{"two":2}\n')
        self.daemon.ended = True
        self.assertEqual('{"one":1}', proc.read_line(5))
        self.assertEqual('{"two":2}', proc.read_line(5))
        with self.assertRaises(OutputLimit) as limit:
            proc.read_line(5)
        self.assertEqual('stderr', limit.exception.stream)
        self.assertEqual(['output_limit:stderr'], proc.fenced)
        self.assertEqual('stderr', self.record()['stream'])

    def test_a_run_that_cannot_be_frozen_is_still_recorded_and_fenced(self) -> None:
        self.freeze.unlink()
        proc = self.process(cap=10)
        self.write('stdout.jsonl', b'z' * 11)
        self.daemon.ended = True
        with self.assertRaises(OutputLimit):
            proc.read_line(5)
        self.assertIs(False, self.record()['frozen'])
        self.assertEqual(['output_limit:stdout'], proc.fenced)

    def test_only_a_run_units_own_cgroup_is_frozen(self) -> None:
        for group in (None, GROUP.lstrip('/'), '/app.slice/../recursion-run-r1.service', '/app.slice/other.service'):
            with self.subTest(group=group):
                self.assertIs(False, launcher.freeze_cgroup(self.root, group))
        self.assertEqual('0', self.freeze.read_text().strip())
        self.assertIs(True, launcher.freeze_cgroup(self.root, GROUP))
        self.assertEqual('1', self.freeze.read_text().strip())

    def test_the_first_record_of_a_run_is_kept_and_private(self) -> None:
        self.assertTrue(launcher.record_output_limit(self.run_dir, {'stream': 'stderr'}))
        self.assertTrue(launcher.record_output_limit(self.run_dir, {'stream': 'stdout'}))
        self.assertEqual({'stream': 'stderr'}, self.record())
        self.assertEqual([launcher.OUTPUT_LIMIT_FILE], sorted(p.name for p in self.run_dir.iterdir() if 'limit' in p.name))
        self.assertEqual(0o600, (self.run_dir / launcher.OUTPUT_LIMIT_FILE).stat().st_mode & 0o777)

    def test_no_cap_reads_as_before(self) -> None:
        proc = self.process(cap=None)
        self.write('stdout.jsonl', (b'y' * 99 + b'\n') * 5)
        self.write('stderr.log', b'e' * 1000)
        self.daemon.ended = True
        self.assertEqual(['y' * 99] * 5, [proc.read_line(5) for _ in range(5)])
        self.assertIsNone(proc.read_line(5))
        self.assertEqual([], proc.fenced)

    def test_a_line_cut_at_the_cap_and_finished_after_exit_is_never_delivered(self) -> None:
        proc = self.process(cap=50)
        self.write('stdout.jsonl', b'{"partial":"' + b'a' * 38)
        with self.assertRaises(ReadTimeout):
            proc.read_line(0.05)
        self.write('stdout.jsonl', b'rest"}\n')
        self.daemon.ended = True
        proc._liveness_at = 0.0  # the exit and the growth seen in one poll, as the pidfd path sees them
        with self.assertRaises(OutputLimit) as limit:
            proc.read_line(5)
        self.assertEqual(('stdout', 50, 57), (limit.exception.stream, limit.exception.limit, limit.exception.size))
        self.assertEqual(['output_limit:stdout'], proc.fenced)

    def test_a_line_cut_short_by_the_stderr_freeze_is_never_delivered(self) -> None:
        proc = self.process(cap=100)
        self.write('stderr.log', b'e' * 101)
        self.write('stdout.jsonl', b'{"one":1}\n{"cut_short":')
        self.daemon.ended = True
        self.assertEqual('{"one":1}', proc.read_line(5))
        with self.assertRaises(OutputLimit) as limit:
            proc.read_line(5)
        self.assertEqual('stderr', limit.exception.stream)
        self.assertEqual(['output_limit:stderr'], proc.fenced)

    def test_stderr_past_the_cap_while_the_unit_is_alive_and_stdout_is_idle_answers_the_limit_at_once(self) -> None:
        proc = self.process(cap=100)
        self.write('stderr.log', b'e' * 101)
        self.write('stdout.jsonl', b'{"one":1}\n')
        self.assertEqual('{"one":1}', proc.read_line(5))
        with self.assertRaises(OutputLimit) as limit:
            proc.read_line(5)
        self.assertEqual('stderr', limit.exception.stream)
        self.assertEqual(['output_limit:stderr'], proc.fenced)

    def test_a_line_longer_than_the_line_limit_and_past_the_cap_is_fenced_once_as_the_limit(self) -> None:
        cap = launcher.MAX_LINE_BYTES * 2
        proc = self.process(cap=cap)
        with open(self.run_dir / 'stdout.jsonl', 'ab') as handle:
            for _ in range(5):
                handle.write(b'x' * launcher.MAX_LINE_BYTES)
        with self.assertRaises(OutputLimit) as limit:
            proc.read_line(30)
        self.assertEqual('stdout', limit.exception.stream)
        self.assertEqual(['output_limit:stdout'], proc.fenced)

    def test_a_group_the_file_system_cannot_be_given_is_not_frozen_and_raises_nothing(self) -> None:
        for group in ('/app\x00.slice/recursion-run-r1.service', '/app\ud800.slice/recursion-run-r1.service'):
            with self.subTest(group=ascii(group)):
                self.assertIs(False, launcher.freeze_cgroup(self.root, group))
        proc = self.process(cap=10, group='/app\ud800.slice/recursion-run-r1.service')
        self.write('stdout.jsonl', b'z' * 11)
        self.daemon.ended = True
        with self.assertRaises(OutputLimit):
            proc.read_line(5)
        self.assertEqual(['output_limit:stdout'], proc.fenced)
        self.assertIs(False, self.record()['frozen'])

    def test_a_cap_that_is_not_a_whole_number_of_bytes_is_refused(self) -> None:
        for cap in (0, -1, 1.5, True, '100'):
            with self.subTest(cap=cap):
                with self.assertRaises(ValueError):
                    self.process(cap=cap)


    def test_stderr_past_the_cap_just_before_the_exit_is_seen_at_the_exit(self) -> None:
        proc = self.process(cap=100)
        self.write('stdout.jsonl', b'{"one":1}\n')
        with mock.patch.object(launcher, 'STDERR_CHECK_S', 3600.0):      # the next timed look at stderr is not due
            self.assertEqual('{"one":1}', proc.read_line(5))
            self.write('stderr.log', b'e' * 101)
            self.daemon.ended = True
            proc._liveness_at = 0.0
            with self.assertRaises(OutputLimit) as limit:
                proc.read_line(5)
        self.assertEqual(('stderr', 100, 101), (limit.exception.stream, limit.exception.limit, limit.exception.size))
        self.assertEqual(['output_limit:stderr'], proc.fenced)
        self.assertEqual('stderr', self.record()['stream'])

    def test_a_limit_is_still_answered_after_the_last_line_below_the_cap(self) -> None:
        proc = self.process(cap=100)
        self.assertIsNone(proc.output_limit())
        self.write('stdout.jsonl', b'{"one":1}\n')
        with mock.patch.object(launcher, 'STDERR_CHECK_S', 3600.0):
            self.assertEqual('{"one":1}', proc.read_line(5))
            self.write('stderr.log', b'e' * 101)
            for _ in range(2):
                limit = proc.output_limit()
                self.assertEqual(('stderr', 100, 101), (limit.stream, limit.limit, limit.size))
        self.assertEqual(['output_limit:stderr'], proc.fenced)
        self.assertEqual(['r1'], self.daemon.stops)                       # fenced once
        self.assertEqual('stderr', self.record()['stream'])

    def test_a_route_that_takes_its_terminal_line_below_the_cap_answers_the_limit(self) -> None:
        cases = (('claude_code', ClaudeCodeAdapter, fakes.claude_ok(), fakes.request()),
                 ('codex', CodexAdapter, fakes.codex_script(), fakes.request(engine='codex', model='gpt-5')))
        for engine, adapter_class, script, request in cases:
            with self.subTest(engine=engine):
                for name in ('stdout.jsonl', 'stderr.log'):
                    (self.run_dir / name).write_bytes(b'')
                (self.run_dir / launcher.OUTPUT_LIMIT_FILE).unlink(missing_ok=True)
                self.daemon = _Daemon()
                proc = self.process(cap=4096)
                proc._stdin = os.open(self.tmp / f'{engine}.stdin', os.O_WRONLY | os.O_CREAT, 0o600)
                self.write('stderr.log', b'e' * 4097)
                self.write('stdout.jsonl', b''.join(json.dumps(item).encode() + b'\n' for item in script))
                adapter = adapter_class(lambda argv, **_: proc, time.monotonic, lambda *_: '', {})
                result = adapter.run(request, time.monotonic() + 30)
                self.assertEqual((c.ENGINE_ERROR, 'output_limit (stderr)'), (result['code'], result['detail']))
                self.assertEqual(['output_limit:stderr'], proc.fenced)
                self.assertEqual(['r1'], self.daemon.stops)


class _Process:
    def __init__(self, error) -> None:
        self.error, self.fenced = error, []

    def read_line(self, timeout_s):
        raise self.error

    def fence(self, reason) -> None:
        self.fenced.append(reason)

    def send(self, line) -> None:
        pass

    def close_stdin(self) -> None:
        pass


class _Limited(fakes.FakeProcess):
    """A scripted process whose run passed the cap while its terminal line was still below it."""

    def __init__(self, script, limit) -> None:
        super().__init__(script)
        self.limit = limit

    def output_limit(self):
        return self.limit


class _Adapter(RouteAdapter):
    engine = 'claude_code'

    def argv(self, request):
        return ['engine']

    def env(self, request):
        return {}

    def drive(self, process, request, deadline_at, events):
        self.read_message(process, deadline_at)


class TheRouteAnswer(unittest.TestCase):
    def test_the_default_and_the_floor(self) -> None:
        self.assertEqual((1 << 30, 64 << 20), (launcher.MAX_OUTPUT_BYTES, launcher.MIN_OUTPUT_BYTES))
        self.assertEqual(4 * launcher.MAX_LINE_BYTES, launcher.MIN_OUTPUT_BYTES)

    def test_a_route_answers_engine_error_with_the_stream_and_fences_no_second_time(self) -> None:
        for stream in ('stdout', 'stderr'):
            with self.subTest(stream=stream):
                process = _Process(OutputLimit(stream, 100, 131))
                adapter = _Adapter(lambda argv, **_: process, lambda: 0.0, lambda *_: '', {})
                result = adapter.run({'request_id': 'q1'}, 10.0)
                self.assertEqual((c.ENGINE_ERROR, f'output_limit ({stream})'), (result['code'], result['detail']))
                self.assertEqual([], process.fenced)

    def test_any_other_os_error_is_still_engine_io_and_fenced(self) -> None:
        process = _Process(BrokenPipeError())
        result = _Adapter(lambda argv, **_: process, lambda: 0.0, lambda *_: '', {}).run({'request_id': 'q1'}, 10.0)
        self.assertEqual((c.ENGINE_ERROR, 'engine io: BrokenPipeError'), (result['code'], result['detail']))
        self.assertEqual(['io_error'], process.fenced)

    def test_a_profile_route_answers_the_same(self) -> None:
        process = _Process(OutputLimit('stdout', 100, 131))

        def driver(proc, request, deadline_at, events):
            return proc.read_line(1.0)

        adapter = profile_route.ProfileRouteAdapter(c.PROFILE_ENGINES[0], lambda *a, **k: process, lambda: 0.0,
                                                    lambda *_: '', {}, argv=lambda request: ['engine'], driver=driver)
        request = {'request_id': 'q1', 'route': {'home': None, 'connection': {'kind': 'subscription'}, 'profile': {}}}
        with mock.patch.object(profile_route, 'guard_then_spawn', return_value=(None, process)):
            result = adapter.run(request, 10.0)
        self.assertEqual((c.ENGINE_ERROR, 'output_limit (stdout)'), (result['code'], result['detail']))
        self.assertEqual([], process.fenced)


    def test_a_terminal_result_taken_below_the_cap_still_answers_the_limit(self) -> None:
        cases = (('claude_code', ClaudeCodeAdapter, fakes.claude_ok(), fakes.request()),
                 ('codex', CodexAdapter, fakes.codex_script(), fakes.request(engine='codex', model='gpt-5')))
        for engine, adapter_class, script, request in cases:
            for limit in (None, OutputLimit('stderr', 100, 131)):
                with self.subTest(engine=engine, limit=limit):
                    process = _Limited(script, limit)
                    adapter = adapter_class(lambda argv, **_: process, lambda: 0.0, lambda *_: '', {})
                    result = adapter.run(request, 10.0)
                    self.assertEqual([], process.script)                  # the terminal line was taken
                    if limit is None:
                        self.assertEqual((None, 'answer'), (result['code'], result['text']))
                    else:
                        self.assertEqual((c.ENGINE_ERROR, 'output_limit (stderr)'), (result['code'], result['detail']))
                    self.assertEqual([], process.fenced)

    def test_a_profile_route_answers_a_limit_seen_with_its_terminal_line(self) -> None:
        process = _Limited([], OutputLimit('stderr', 100, 131))

        def driver(proc, request, deadline_at, events):
            return c.result(request['request_id'], None, text='answer', events=events)

        adapter = profile_route.ProfileRouteAdapter(c.PROFILE_ENGINES[0], lambda *a, **k: process, lambda: 0.0,
                                                    lambda *_: '', {}, argv=lambda request: ['engine'], driver=driver)
        request = {'request_id': 'q1', 'route': {'home': None, 'connection': {'kind': 'subscription'}, 'profile': {}}}
        with mock.patch.object(profile_route, 'guard_then_spawn', return_value=(None, process)):
            result = adapter.run(request, 10.0)
        self.assertEqual((c.ENGINE_ERROR, 'output_limit (stderr)'), (result['code'], result['detail']))
        self.assertEqual([], process.fenced)


class TheUsageUnderTheLimit(unittest.TestCase):
    """A run that took its terminal result below the cap and is answered with the limit keeps the events its
    drive reported: for Claude Code the run's one usage event, span session_total, with the figures it read."""

    LIMIT = OutputLimit('stderr', 100, 131)

    def usage(self, result) -> list:
        return [event for event in result['events']
                if event['kind'] == 'usage' and 'session_total' in event['data'].get('spans', {})]

    def test_claude_code_keeps_its_one_session_total_usage_event(self) -> None:
        from recursion_core.routes.claude_code import result_usage_event

        billed = dict(fakes.claude_ok()[-1], usage={'input_tokens': 120, 'output_tokens': 45}, total_cost_usd=0.012)
        request = fakes.request()
        conn, model = c.connection_key(request['route']), request['route']['model']
        for name, script in (('figures', [*fakes.claude_ok()[:-1], billed]), ('no figures', fakes.claude_ok())):
            expected = result_usage_event(script[-1], conn, model)
            self.assertEqual(['session_total'], list(expected['data']['spans']))
            for limit in (None, self.LIMIT):
                with self.subTest(script=name, limit=limit):
                    process = _Limited(list(script), limit)
                    result = ClaudeCodeAdapter(lambda argv, **_: process, lambda: 0.0, lambda *_: '', {}).run(
                        request, 10.0)
                    self.assertEqual([], process.script)
                    self.assertEqual(c.ENGINE_ERROR if limit else None, result['code'])
                    self.assertEqual([expected], self.usage(result))
                    self.assertEqual([], process.fenced)
        figures = result_usage_event(billed, conn, model)
        self.assertEqual(120, figures['data']['spans']['session_total']['input_tokens']['value'])

    def test_codex_keeps_the_same_events_and_its_one_session_total_usage_event(self) -> None:
        request = fakes.request(engine='codex', model='gpt-5')
        answers = {}
        for limit in (None, self.LIMIT):
            with self.subTest(limit=limit):
                process = _Limited(fakes.codex_script(), limit)
                result = CodexAdapter(lambda argv, **_: process, lambda: 0.0, lambda *_: '', {}).run(request, 10.0)
                self.assertEqual(c.ENGINE_ERROR if limit else None, result['code'])
                self.assertEqual(1, len(self.usage(result)))
                answers[limit is None] = result['events']
        self.assertEqual(answers[True], answers[False])

    def test_a_profile_route_keeps_the_events_its_driver_returned(self) -> None:
        note = c.event('note', 'driver', {'n': 1})
        for limit in (None, self.LIMIT):
            with self.subTest(limit=limit):
                process = _Limited([], limit)

                def driver(proc, request, deadline_at, events):
                    return c.result(request['request_id'], None, text='answer', events=[*events, note])

                adapter = profile_route.ProfileRouteAdapter(
                    c.PROFILE_ENGINES[0], lambda *a, **k: process, lambda: 0.0, lambda *_: '', {},
                    argv=lambda request: ['engine'], driver=driver)
                request = {'request_id': 'q1',
                           'route': {'home': None, 'connection': {'kind': 'subscription'}, 'profile': {}}}
                with mock.patch.object(profile_route, 'guard_then_spawn', return_value=(None, process)):
                    result = adapter.run(request, 10.0)
                self.assertEqual(c.ENGINE_ERROR if limit else None, result['code'])
                self.assertEqual([note], result['events'])
                self.assertEqual([], process.fenced)

    def test_a_drive_that_returns_no_event_list_still_answers_the_limit(self) -> None:
        for returned in (None, {'events': 'not a list'}, {}):
            with self.subTest(returned=returned):
                process = _Limited([], self.LIMIT)

                class Quiet(RouteAdapter):
                    engine = 'claude_code'

                    def argv(self, request):
                        return ['engine']

                    def env(self, request):
                        return {}

                    def drive(self, process, request, deadline_at, events):
                        events.append(c.event('note', 'drive', {}))
                        return returned

                adapter = Quiet(lambda argv, **_: process, lambda: 0.0, lambda *_: '', {})
                result = adapter.run({'request_id': 'q1'}, 10.0)
                self.assertEqual((c.ENGINE_ERROR, 'output_limit (stderr)'), (result['code'], result['detail']))
                self.assertEqual([c.event('note', 'drive', {})], result['events'])


class TheWrapperRouteAnswer(unittest.TestCase):
    """Cursor and Antigravity (R7 wrapper route) answer a limit as every other route does: engine_error with
    ``output_limit (<stream>)``, the events the driver returned, and no second fence."""

    LIMIT = OutputLimit('stderr', 100, 131)
    GUARDS = {'cursor': 'guard_cursor_then_spawn', 'antigravity': 'guard_antigravity_then_spawn'}

    def answer(self, engine, process, driver):
        if engine == 'cursor':
            pin = mock.create_autospec(WrapperInstall, instance=True)
        else:
            pin = ('1.2.3', 'agy', 'agy-launch', AntigravityPin('1.2.3', '0' * 64, '1' * 64))
        adapter = wrapper_route.WrapperRouteAdapter(engine, lambda *a, **k: process, lambda: 0.0, lambda *_: '', {},
                                                    argv=lambda request: ['engine'], driver=driver, pin=pin)
        request = {'request_id': 'q1', 'route': {'home': 'route-home', 'connection': {'kind': 'subscription'}}}
        with mock.patch.object(wrapper_route, self.GUARDS[engine], return_value=(None, process)) as guard:
            result = adapter.run(request, 10.0)
        guard.assert_called_once()
        return result

    def test_a_limit_raised_by_a_read_is_answered_and_fenced_no_second_time(self) -> None:
        for engine in wrapper_route.WRAPPER_ENGINES:
            for stream in ('stdout', 'stderr'):
                with self.subTest(engine=engine, stream=stream):
                    process = _Process(OutputLimit(stream, 100, 131))

                    def driver(proc, request, deadline_at, events):
                        return proc.read_line(1.0)

                    result = self.answer(engine, process, driver)
                    self.assertEqual((c.ENGINE_ERROR, f'output_limit ({stream})'), (result['code'], result['detail']))
                    self.assertEqual([], process.fenced)

    def test_any_other_os_error_is_still_engine_io_and_fenced(self) -> None:
        for engine in wrapper_route.WRAPPER_ENGINES:
            with self.subTest(engine=engine):
                process = _Process(BrokenPipeError())

                def driver(proc, request, deadline_at, events):
                    return proc.read_line(1.0)

                result = self.answer(engine, process, driver)
                self.assertEqual((c.ENGINE_ERROR, 'engine io: BrokenPipeError'), (result['code'], result['detail']))
                self.assertEqual(['io_error'], process.fenced)

    def test_a_terminal_result_taken_below_the_cap_still_answers_the_limit_with_its_events(self) -> None:
        note = c.event('note', 'driver', {'n': 1})
        for engine in wrapper_route.WRAPPER_ENGINES:
            for limit in (None, self.LIMIT):
                with self.subTest(engine=engine, limit=limit):
                    process = _Limited([], limit)

                    def driver(proc, request, deadline_at, events):
                        return c.result(request['request_id'], None, text='answer', events=[*events, note])

                    result = self.answer(engine, process, driver)
                    if limit is None:
                        self.assertEqual((None, 'answer'), (result['code'], result['text']))
                    else:
                        self.assertEqual((c.ENGINE_ERROR, 'output_limit (stderr)'), (result['code'], result['detail']))
                    self.assertEqual([note], result['events'])
                    self.assertEqual([], process.fenced)


if __name__ == '__main__':
    unittest.main()
