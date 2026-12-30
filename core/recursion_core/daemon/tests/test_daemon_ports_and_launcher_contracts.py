"""Exact bounds, typed refusals and teardown order of the daemon ports, the plugin loader and the fleet composition.

Every case is in memory: no socket, process, thread or file. Native Windows calls are replaced at the module
seams, so the same assertions run on Windows, Linux and macOS.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import os
from types import SimpleNamespace
import unittest
from unittest import mock

from recursion_core import plugin_security
from recursion_core.control import hooks as control_hooks
from recursion_core.daemon import _crossos_plugins as xplug
from recursion_core.daemon import _fleet_compose as fleet
from recursion_core.daemon import _local_endpoint_win32 as endpoint
from recursion_core.daemon import _runtime_wave3b as wave
from recursion_core.daemon import _win32_qos
from recursion_core.daemon import plugins as daemon_plugins
from recursion_core.daemon import ports as P
from recursion_core.fleet import blackboard, quota_broker
from recursion_core.plugin_security import signing
from recursion_core.win32.paths import Win32Refused

NAME_TEXT = 'effect_id must be a non-empty str of at most 256 characters'
COUNT_TEXT = 'stop_epoch must be a non-negative int'
FIELDS_TEXT = 'a data frame must hold exactly effect_id, stop_epoch and payload'
SLOT_TEXT = 'E_ZDR_LORA_COLOCATION: dedicated tenant slot required'
KEY_ID = 'ed25519:' + '0a' * 16
SHA = 'ab' * 32


def outcome(call, *args, **kwargs):
    """('ok', value) or (exception type, text), so a lost or changed refusal is an assertion failure."""
    try:
        return 'ok', call(*args, **kwargs)
    except Exception as exc:
        return type(exc).__name__, str(exc)


def frame(effect='"e"', epoch='0', payload='{}', extra=''):
    return f'{{"effect_id":{effect},"payload":{payload},"stop_epoch":{epoch}{extra}}}'.encode('ascii')


def nested(count):
    value = []
    for _ in range(count - 1):
        value = [value]
    return value


class PortBoundTests(unittest.TestCase):
    def test_json_nesting_bound_is_exact_and_precedes_the_decoder(self):
        def deep(total, lead=''):
            inner = total - 2  # the frame and its payload are the two outer containers
            return frame(payload='{"a":"%s","v":%s}' % (lead, '[' * inner + ']' * inner))

        self.assertEqual(outcome(P.decode_effect_frame, deep(100))[0], 'ok')
        refused = ('PortError', 'JSON nesting exceeds 100 containers')
        with mock.patch.object(P, 'json', SimpleNamespace(loads=mock.Mock(return_value=None))) as decoder:
            for lead in ('', ']' * 60, '\\"' + ']' * 60):  # a quoted closer never lowers the depth
                self.assertEqual(outcome(P.decode_effect_frame, deep(101, lead)), refused, lead)
            decoder.loads.assert_not_called()
        for payload in ({'v': [[]] * 300}, {'v': '"' + '[' * 300}, {'v': '\\' * 3 + '{' * 300}):
            self.assertEqual(outcome(lambda: P.decode_effect_frame(P.encode_effect_frame('e', 0, payload))),
                             ('ok', {'effect_id': 'e', 'stop_epoch': 0, 'payload': payload}))  # not nesting

    def test_malformed_frames_are_refused_with_one_repeatable_reason(self):
        cases = (
            (b'', 'not JSON (JSONDecodeError)'),
            (frame()[:-1], 'not JSON (JSONDecodeError)'),
            (P.make_stop_frame(0), 'not JSON (JSONDecodeError)'),
            (b'\xff' + frame(), 'a data frame is not ASCII JSON'),
            (b'[]', FIELDS_TEXT),
            (b'{"effect_id":"e","payload":{}}', FIELDS_TEXT),
            (frame(extra=',"admin":true'), FIELDS_TEXT),
            (frame(effect='""'), NAME_TEXT),
            (frame(effect='7'), NAME_TEXT),
            (frame(effect='"%s"' % ('e' * 257)), NAME_TEXT),
            (frame(epoch='-1'), COUNT_TEXT),
            (frame(epoch='true'), COUNT_TEXT),
            (frame(epoch='1.0'), COUNT_TEXT),
            (frame(payload='[]'), 'payload must be a dict'),
            (frame(payload='{"n":NaN}'), 'not canonical JSON (ValueError)'),
            (frame(payload='{"n":1e999}'), 'not canonical JSON (ValueError)'),
        )
        for raw, reason in cases:
            for _ in range(2):
                self.assertEqual(outcome(P.decode_effect_frame, raw), ('PortError', reason), raw)
        longest = 'e' * 256
        self.assertEqual(outcome(P.decode_effect_frame, frame(effect=f'"{longest}"')),
                         ('ok', {'effect_id': longest, 'stop_epoch': 0, 'payload': {}}))

    def test_frame_encoders_emit_exact_canonical_bytes_or_refuse(self):
        self.assertEqual(outcome(P.encode_effect_frame, 'e', 2, {'z': [1, None], 'a': '\xe9'}),
                         ('ok', b'{"effect_id":"e","payload":{"a":"\\u00e9","z":[1,null]},"stop_epoch":2}'))
        self.assertEqual(P.make_stop_frame(7), b'\x00recursion-stop\x00{"stop_epoch":7}')
        changed = 'not canonical JSON (a key or a value would change on the way back)'
        for payload, reason in (({'t': (1, 2)}, changed), ({1: 'x'}, changed),
                                ({'n': float('inf')}, 'not canonical JSON (ValueError)'),
                                ({'s': {1}}, 'not canonical JSON (TypeError)'), (None, 'payload must be a dict')):
            self.assertEqual(outcome(P.encode_effect_frame, 'e', 0, payload), ('PortError', reason))
        self.assertEqual(outcome(P.encode_effect_frame, 'e' * 257, 0, {}), ('PortError', NAME_TEXT))
        for epoch in (True, -1, 1.0):
            self.assertEqual(outcome(P.make_stop_frame, epoch), ('PortError', COUNT_TEXT))

    def test_wire_bounds_each_lane_and_drains_after_close(self):
        wire = P.LoopbackQueueWirePort(2, stop_capacity=1, max_frame=64)
        stop, first, second = P.make_stop_frame(1), b'a' * 64, b'b'
        too_large = ('FrameTooLarge', 'a frame of 65 bytes is over the bound of 64')
        self.assertEqual(outcome(wire.send, b'x' * 65), too_large)
        self.assertEqual([outcome(wire.send, item) for item in (first, second, b'c', stop, stop)],
                         [('ok', True), ('ok', True), ('ok', False), ('ok', True), ('ok', False)])
        self.assertEqual(wire.pending(), (1, 2))
        self.assertEqual((wire.recv(), wire.recv()), (stop, first))
        self.assertEqual((wire.send(b'd'), wire.send(b'e')), (True, False))  # one slot was freed, not two
        wire.close()
        self.assertEqual((wire.send(stop), wire.pending()), (False, (0, 2)))
        self.assertEqual(outcome(wire.send, b'x' * 65), too_large)
        self.assertEqual([wire.recv() for _ in range(3)], [second, b'd', None])

    def test_pump_limit_and_stop_lane_routing(self):
        ran = []
        durable = P.InMemoryDurablePort()
        sink = P.GuardedEffectSinkPort(durable, lambda effect, payload: ran.append(effect))
        wire = P.LoopbackQueueWirePort()
        control = P.DaemonPortController(P.DaemonPorts(P.SimClockPort(5), durable, wire, sink))
        self.assertEqual([control.approve('one'), control.approve('two')], [1, 2])
        self.assertTrue(control.request('one', {}))
        self.assertTrue(wire.send(b'{"secret"'))
        self.assertTrue(control.request('two', {}))
        for limit in (0, -1, True, None):
            self.assertEqual(outcome(control.pump, limit)[0], 'PortError')
        self.assertEqual(wire.pending(), (0, 3))
        self.assertEqual([row['status'] for row in control.pump(1)], ['executed'])
        self.assertEqual(wire.pending(), (0, 2))
        self.assertTrue(wire.send(P.STOP_FRAME_PREFIX + b'\xff not json'))  # a damaged Stop still stops
        self.assertEqual(control.pump(), [
            {'status': 'stopped', 'stop_epoch': 1}, {'status': 'refused', 'reason': 'bad_frame'},
            {'status': 'refused', 'reason': 'stopped', 'effect_id': 'two', 'stop_epoch': 1}])
        self.assertEqual((ran, wire.pending()), (['one'], (0, 0)))
        tag = hashlib.sha256(b'{"secret"').hexdigest()[:16]
        self.assertEqual([row for row in control.events() if row['event'] == 'bad_frame'],
                         [{'t': 5, 'event': 'bad_frame', 'frame': tag}])  # the log names the bytes, never holds them

    def test_port_bundle_names_the_first_misrouted_port(self):
        good = P.default_ports()
        routes = (('clock', 'ClockPort'), ('durable', 'DurablePort'), ('wire', 'WirePort'), ('sink', 'EffectSinkPort'))
        members = [getattr(good, field) for field, _ in routes]
        for order in itertools.permutations(range(4)):
            wrong = next((index for index, source in enumerate(order) if index != source), None)
            if wrong is None:
                continue
            field, protocol = routes[wrong]
            self.assertEqual(
                outcome(P.validate_ports, P.DaemonPorts(*(members[index] for index in order))),
                ('PortError', f'ports.{field} ({type(members[order[wrong]]).__name__}) is not a {protocol}'), order)
        for epoch in (-1, True, 0.0):
            sink = SimpleNamespace(stop_epoch=epoch, dispatch=print, stop=print)
            self.assertEqual(outcome(P.validate_ports, P.DaemonPorts(*members[:3], sink)),
                             ('PortError', 'ports.sink.stop_epoch must be a non-negative int'))

    def test_sink_bounds_handler_results_and_never_reruns_them(self):
        kept = {'t': (1, [2.5, None]), 'deep': nested(90)}
        refused = {'error': 'PortError'}
        for value, status, result in ((nested(100), 'executed', nested(100)), (kept, 'executed', kept),
                                      (nested(102), 'failed', refused), ({1: 'x'}, 'failed', refused),
                                      (b'raw', 'failed', refused)):
            durable, handler = P.InMemoryDurablePort(), mock.Mock(return_value=value)
            durable.record_approval('e', 0, True)
            sink = P.GuardedEffectSinkPort(durable, handler)
            row = {'effect_id': 'e', 'stop_epoch': 0, 'result': result}
            self.assertEqual(outcome(sink.dispatch, 'e', 0, {}), ('ok', dict(row, status=status)))
            self.assertEqual(outcome(sink.dispatch, 'e', 0, {}), ('ok', dict(row, status='deduped')))
            self.assertEqual((handler.call_count, sink.executions()), (1, 1))


def install(**fields):
    return json.dumps(fields).encode('utf-8')


def grant(**fields):
    return dict({'plugin_id': 'demo', 'artifact_sha256': SHA, 'permissions': ['read']}, **fields)


class InstallDescriptorTests(unittest.TestCase):
    def setUp(self):
        self.cache = {}
        self.enterContext(mock.patch.object(xplug, '_INSTALL_CACHE', self.cache))

    def test_invalid_install_descriptors_are_refused_and_never_cached(self):
        cases = (
            (b'{', 'not JSON'), (b'\xff', 'not JSON'), (b'[' * 200_000, 'not JSON'), (b'[]', 'unknown field'),
            (install(extra=1), 'unknown field'),
            (install(trusted_keys=[]), 'trusted_keys'), (install(trusted_keys={'dev': 1}), 'trusted_keys'),
            (install(grants={}), 'grants'), (install(grants=['demo']), 'grant fields'),
            (install(grants=[grant(admin=True)]), 'grant fields'),
            (install(grants=[{'plugin_id': 'demo', 'permissions': []}]), 'grant fields'),
            (install(grants=[grant(plugin_id=1)]), 'grant value'),
            (install(grants=[grant(artifact_sha256=None)]), 'grant value'),
            (install(grants=[grant(permissions='read')]), 'grant value'),
            (install(grants=[grant(permissions=['root'])]), 'grant value'),
            (install(grants=[grant(unsigned_order_acknowledged=1)]), 'grant value'),
            (install(grants=[grant(order_after_revocation_generation=True)]), 'grant value'),
            (install(grants=[grant(), grant()]), 'grant value'),
            (install(grants=[grant(developer_key_id='ed25519:zz')]), 'grant value'),
            (install(grants=[grant(signer_key_id=KEY_ID.upper())]),
             daemon_plugins.SIGNER_KEY_ID_INVALID_TEXT % ("'demo'", 'cfg')),
            (install(reserved=[]), 'reserved'), (install(reserved={'ports': []}), 'reserved'),
            (install(reserved={'hosts': ['']}), 'reserved'), (install(reserved={'credential_prefixes': 'A'}), 'reserved'),
            (install(authority_anchor=1), 'authority_anchor'), (install(pins=[]), 'pins'),
            (install(registry_labels={SHA: 'trusted'}), 'registry_label'),
            (install(registry_labels={SHA.upper(): 'verified'}), 'registry_label'),
        )
        for raw, detail in cases:
            self.assertEqual(outcome(xplug._parse_install_bytes, raw, 'cfg'),
                             ('Refused', f'plugin_install_config_invalid: {detail}'), raw[:80])
        self.assertEqual(self.cache, {})

    def test_install_cache_is_isolated_keyed_by_path_and_bounded(self):
        raw = install(trusted_keys={'dev': 'k'}, grants=[grant(signer_key_id=KEY_ID)], registry_labels={SHA: 'verified'},
                      reserved={'hosts': ['api.example.com'], 'credential_prefixes': ['p_']}, authority_anchor='anchor')
        expected = {'trusted_keys': {'dev': 'k'}, 'registry_labels': {SHA: 'verified'}, 'authority_anchor': 'anchor',
                    'grants': {'demo': plugin_security.Grant('demo', SHA, KEY_ID, ('read',))},
                    'reserved': plugin_security.ReservedEffects(frozenset({'api.example.com'}), ('p_',))}
        for _ in range(3):  # the parsed result, then two cached ones: no caller can change the next one's trust
            parsed = xplug._parse_install_bytes(raw, 'cfg')
            self.assertEqual(parsed, expected)
            for name in ('trusted_keys', 'grants', 'registry_labels'):
                parsed[name].clear()
        for index in range(7):
            xplug._parse_install_bytes(raw, f'other-{index}')
        self.assertEqual(len(self.cache), 8)
        self.assertIn((raw, 'cfg'), self.cache)
        xplug._parse_install_bytes(raw, 'newest')
        self.assertEqual([label for _, label in self.cache], [f'other-{index}' for index in range(7)] + ['newest'])
        absent = xplug._parse_install_bytes(None, 'cfg')
        self.assertEqual((absent['trusted_keys'], absent['grants'], len(self.cache)), ({}, {}, 8))


class PluginTeardownTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.real = SimpleNamespace(release_handle=lambda handle: self.events.append(('release', handle)))

    def note(self, name, result=None):
        def call(*args, **kwargs):
            self.events.append(name)
            if isinstance(result, BaseException):
                raise result
            return result
        return call

    def read_package(self, fail_at=None, error=None):
        opened = []

        def step(kind, path, value):
            if fail_at == (kind, path):
                raise error
            return value

        def open_subdir(real, parent, name, *args, **kwargs):
            path = f'{parent}/{name}'
            step('open', path, None)
            opened.append(path)
            return path

        manifest = SimpleNamespace(files=[(name, SHA) for name in ('a/b/x.py', 'a/b/y.py', 'c/z.py', 'plugin.py')])
        with (mock.patch.object(endpoint, 'win32_open_verified_subdir', open_subdir),
              mock.patch.object(endpoint, 'win32_read_verified_file_in_dir',
                                lambda real, parent, leaf, *a, **k: step('read', f'{parent}/{leaf}', leaf.encode())),
              mock.patch.object(endpoint, 'win32_list_verified_dir',
                                lambda handle, **k: step('list', handle, [(f'in {handle}', False, False)]))):
            result = outcome(xplug._win32_verify_and_read_package_files,
                             self.real, 'pkg', 'pkg', 'demo', manifest, 'sid', frozenset())
        released, self.events[:] = [handle for _, handle in self.events], []
        return result, opened, released

    def test_package_read_releases_folders_in_reverse_on_every_exit(self):
        folders = ['pkg/a', 'pkg/a/b', 'pkg/c']
        (status, value), opened, released = self.read_package()
        self.assertEqual((status, opened, released), ('ok', folders, folders[::-1]))
        artifact, snapshot = value
        self.assertEqual((artifact, len(snapshot.files_bytes)), (b'plugin.py', 4))
        self.assertEqual(snapshot.dir_entries, {name: [(f'in {path}', False)] for name, path in
                                                (('', 'pkg'), ('a', 'pkg/a'), ('a/b', 'pkg/a/b'), ('c', 'pkg/c'))})
        for fail_at, error, count, text in (
            (('open', 'pkg/a/b'), OSError('gone'), 1, 'plugin_directory_untrusted: demo/a/b: gone'),
            (('read', 'pkg/a/b/y.py'), FileNotFoundError(), 2, 'plugin_file_missing: demo/a/b/y.py'),
            (('read', 'pkg/c/z.py'), PermissionError(), 3, 'plugin_file_unreadable: demo/c/z.py: PermissionError'),
            (('read', 'pkg/plugin.py'), Win32Refused('file_too_large'), 3,
             f'plugin_file_too_large: demo/plugin.py: exceeds {plugin_security.limits.MAX_ARTIFACT_BYTES} bytes'),
            (('read', 'pkg/plugin.py'), Win32Refused('hard_linked'), 3,
             'plugin_file_untrusted: demo/plugin.py: hard_linked'),
            (('list', 'pkg/c'), OSError(), 3, 'plugin_dir_unreadable: demo: OSError'),
        ):
            self.assertEqual(self.read_package(fail_at, error),
                             (('Refused', text), folders[:count], folders[:count][::-1]), fail_at)

    def load_folder(self, errors=(), gil=False):
        """Run the Windows folder load over three plugins, a plain file and a link; the pool runs work inline."""
        errors = dict(errors)

        def prepare(real, root, name, *args):
            self.events.append(name)
            if name in errors:
                raise errors[name]
            return name.encode(), 'sig', b'code', None, name

        def submit(fn, args, results, failures, index, done, *, accepted):
            accepted[index] = True
            try:
                results[index] = fn(*args)
            except BaseException as exc:
                failures[index] = exc
            done.release()

        loader = SimpleNamespace(load=lambda manifest, *a, **k: SimpleNamespace(plugin_id=manifest.decode()))
        trust = SimpleNamespace(close=self.note('trust.close'))
        listing = [('one', True, False), ('notes.txt', False, False), ('link', False, True), ('two', True, False)]
        pool = mock.Mock(submit=mock.Mock(side_effect=submit))
        with (mock.patch.object(endpoint, 'win32_open_verified_directory',
                                return_value=(self.real, 'root', 'sid', frozenset(), 1)),
              mock.patch.object(endpoint, 'win32_list_verified_dir', return_value=listing),
              mock.patch.object(xplug, '_win32_read_plugin_file', return_value=None),
              mock.patch.object(xplug, 'harden_crossos_revocation_sidecars'),
              mock.patch.object(xplug, '_get_win32_pool', return_value=pool),
              mock.patch.object(xplug, '_win32_prepare_one_plugin', prepare),
              mock.patch.object(plugin_security, 'TrustStore', return_value=trust),
              mock.patch.object(plugin_security, 'PluginLoader', return_value=loader)):
            result = outcome(xplug._load_plugins_win32, 'root', None, SimpleNamespace(gil_enabled=lambda: gil))
        seen, self.events[:] = list(self.events), []
        return result, seen, pool.submit.call_count

    def test_folder_load_reports_first_error_and_closes_trust_before_root(self):
        done = ('release', 'root')
        for gil, order, submitted in ((True, ['one', 'link', 'two'], 0), (False, ['link', 'two', 'one'], 2)):
            (status, value), seen, count = self.load_folder(gil=gil)
            self.assertEqual((status, seen, count), ('ok', order + [done], submitted))
            self.assertEqual(list(value[1]), ['one', 'link', 'two'])
        late, early, head = ValueError('two'), ValueError('link'), ValueError('one')
        for errors, first in (({'two': late}, 'two'), ({'two': late, 'link': early}, 'link'),
                              ({'two': late, 'one': head}, 'one')):
            # folder order decides, whichever worker failed first
            result, seen, _ = self.load_folder(errors)
            self.assertEqual((result, seen), (('ValueError', first), ['link', 'two', 'one', 'trust.close', done]))

    def test_signed_load_refuses_before_opening_and_unwinds_each_step(self):
        def load(gil=False, backend=True, host_error=None, bind_error=None, gate_error=None,
                 native=True, name='nt', platform='win32'):
            # the host is an input here: a simulated-Windows run is neither native Windows nor POSIX
            trust = SimpleNamespace(close=self.note('trust.close'))
            host = SimpleNamespace(close=self.note('host.close'))
            loaded = (None, {}, trust)
            registry = SimpleNamespace(bind_plugin_host=self.note('bind', bind_error or 3),
                                       set_security=self.note('gate', gate_error))
            with (mock.patch.object(_win32_qos, 'opt_out_win32_ecoqos'),
                  mock.patch.object(xplug, 'is_native_win32', return_value=native),
                  mock.patch.object(xplug, 'os', SimpleNamespace(name=name, path=os.path, fspath=os.fspath)),
                  mock.patch.object(xplug, 'sys', SimpleNamespace(platform=platform, executable='python')),
                  mock.patch.object(signing, 'backend_available', self.note('backend', backend)),
                  mock.patch.object(signing, 'unavailable_reason', return_value='no backend'),
                  mock.patch.object(xplug, 'open_crossos_revocation_store', self.note('store', 'revoked')),
                  mock.patch.object(xplug, '_load_plugins_win32', self.note('load', loaded)),
                  mock.patch.object(xplug, '_load_plugins_posix', self.note('load posix', loaded)),
                  mock.patch.object(xplug, 'CrossOSPluginLoaderHost', self.note('host', host_error or host))):
                status, value = outcome(xplug.load_crossos_signed_plugins, 'cfg', state_dir='state', registry=registry,
                                        gil_probe=SimpleNamespace(gil_enabled=lambda: gil))
            seen, self.events[:] = list(self.events), []
            return status, value[2] if status == 'ok' else value, seen

        steps = ['backend', 'store', 'load', 'host', 'bind', 'gate']
        self.assertEqual(load(), ('ok', 3, steps))
        self.assertEqual(load(native=False, name='posix', platform='linux'),
                         ('ok', 3, ['backend', 'store', 'load posix', 'host', 'bind', 'gate']))
        for name, platform in (('nt', 'win32'), ('nt', 'linux'), ('posix', 'win32')):  # no kernel ownership check
            self.assertEqual(load(native=False, name=name, platform=platform), (
                'Refused', 'platform_unsupported: kernel ownership verification unavailable on simulated platform',
                ['backend', 'store']), (name, platform))
        status, text, seen = load(gil=True)
        self.assertEqual((status, str(text).partition(':')[0], seen), ('Refused', 'core_poisoned_gil_enabled', []))
        self.assertEqual(load(backend=False), ('Refused', 'plugin_verification_unavailable: no backend', ['backend']))
        error = ValueError('step')
        self.assertEqual(load(host_error=error), ('ValueError', 'step', steps[:4] + ['trust.close']))
        self.assertEqual(load(bind_error=error), ('ValueError', 'step', steps[:5] + ['host.close']))
        self.assertEqual(load(gate_error=error), ('ValueError', 'step', steps + ['host.close']))

    def test_ring_phase_failure_closes_the_host_and_reraises(self):
        host = SimpleNamespace(close=self.note('host.close'))
        options = {'ring_options': {'plugin_id': 'demo'}, 'gate': 'gate'}
        for error in (ValueError('ring'), KeyboardInterrupt('ring')):
            self.events.clear()
            with (mock.patch.object(xplug, '_build_crossos_plugin_host', return_value=host) as build,
                  mock.patch.object(wave, 'plugin_phase', side_effect=self.note('phase', error)) as phase,
                  self.assertRaises(type(error)) as caught):
                xplug.build_crossos_plugin_host('state', plugin_options=options)
            self.assertIs(caught.exception, error)
            self.assertEqual(self.events, ['phase', 'host.close'])
            phase.assert_called_once_with(None, plugin_host=host, plugin_id='demo')
            self.assertEqual(build.call_args.kwargs['plugin_options'], {'gate': 'gate'})
        self.assertEqual(options, {'ring_options': {'plugin_id': 'demo'}, 'gate': 'gate'})
        with (mock.patch.object(xplug, '_build_crossos_plugin_host', return_value=None),
              mock.patch.object(wave, 'plugin_phase') as phase):
            self.assertIsNone(xplug.build_crossos_plugin_host('state', plugin_options=options))
            phase.assert_not_called()

    def test_hook_composition_order_overrides_and_refusal(self):
        def compose(*loaders):
            with (mock.patch.object(_win32_qos, 'opt_out_win32_ecoqos'),
                  mock.patch.object(control_hooks, '_LOADERS', loaders)):
                return xplug.compose_crossos_hooks(workspace_roots=('root',))

        def module(name):
            return SimpleNamespace(register=lambda hooks, **options: self.events.append((name, options)),
                                   WorkspaceFlightService=lambda workspace_roots: workspace_roots,
                                   install=lambda hooks, service: self.events.append((name, service)))

        names = ['x.first', 'recursion_core.events.hooks', 'recursion_core.workspace.hooks',
                 'recursion_core.routes.driver_hooks', 'x.last']
        hooks = compose(('x.absent', lambda: None), *((name, lambda name=name: module(name)) for name in names))
        self.assertEqual(self.events, [('x.first', {}), (names[2], ('root',)),
                                       (names[3], {'include_direct_loop': True}), ('x.last', {})])
        self.assertEqual(hooks._single['event_store'].__name__, 'open_crossos_event_store')
        self.assertEqual(outcome(hooks.set, 'observer', print), (
            'HookError', 'observer: the hooks are frozen; register from register(hooks), at composition'))
        self.events.clear()
        broken = SimpleNamespace(register=self.note('broken', ValueError('bad')))
        self.assertEqual(outcome(compose, ('x.bad', lambda: broken), ('x.last', lambda: module('x.last'))),
                         ('HookError', 'registrant x.bad: ValueError: bad'))
        self.assertEqual(self.events, ['broken'])
        typed = SimpleNamespace(register=self.note('typed', control_hooks.HookError('own text')))
        self.assertEqual(outcome(compose, ('x.typed', lambda: typed)), ('HookError', 'own text'))


class FleetCompositionTests(unittest.TestCase):
    def test_route_descriptors_are_bounded_and_scoped_to_wired_engines(self):
        bare = ('claude_code', 'codex')

        def parse(entry, engine='codex', wired=None):
            return outcome(fleet.parse_routes_data, {'routes': {engine: entry}}, wired_engines=wired,
                           default_wired=bare, error_cls=LookupError)

        for deadline in (None, True, '5', 0, -1, float('nan'), float('inf'), 10 ** 400):
            self.assertEqual(parse({'deadline_s': deadline}), ('LookupError', 'route codex: deadline_s'))
        for binary in ('', 'codex', os.path.join('bin', 'codex'), 7):
            self.assertEqual(parse({'deadline_s': 1, 'binary': binary}),
                             ('LookupError', 'route codex: binary must be an absolute path'))
        for data in (None, [], {}, {'routes': []}):
            self.assertEqual(outcome(fleet.parse_routes_data, data, wired_engines=None, default_wired=bare,
                                     error_cls=LookupError), ('LookupError', 'routes file has no "routes" object'))
        binary = os.path.abspath('codex')
        self.assertEqual(parse({'deadline_s': 2, 'binary': binary, 'model': 'm', 'engine': 'forged'}), ('ok', {
            'codex': {'route': {'model': 'm', 'engine': 'codex'}, 'deadline_s': 2.0, 'binary': binary}}))
        for wired in (None, bare):  # a bare daemon never gains the in-process engine from a routes file
            self.assertEqual(parse({'deadline_s': 1}, 'recursion_loop', wired),
                             ('LookupError', "route 'recursion_loop': only claude_code and codex are wired"))
            self.assertEqual(fleet.wired_engines_for(wired, {'recursion_loop': {}}, default_wired=bare), bare)
        composed = bare + ('pi',)
        self.assertEqual(parse({'deadline_s': 1}, 'recursion_loop', composed)[0], 'ok')
        self.assertEqual(parse({'deadline_s': 1}, 'grok', composed), ('LookupError', "route 'grok': engine is not wired"))
        self.assertEqual(fleet.wired_engines_for(composed, {'recursion_loop': {}}, default_wired=bare),
                         composed + ('recursion_loop',))
        self.assertEqual(fleet.wired_engines_for(composed, {}, default_wired=bare), composed)

    def test_adapters_keep_registration_order_and_get_only_their_own_pins(self):
        pins = {'wrapper': 'W', 'pin': 'P', 'antigravity_pin': 'A', 'endpoint': 'E', 'max_turns': None}
        names = ('pi', 'codex', 'cursor', 'antigravity', 'hermes', 'recursion_loop')
        table = {name: (lambda launcher, *deps, name=name, **options: (launcher, deps, options)) for name in names}
        hooks = SimpleNamespace(engines=mock.MagicMock(**{'items.return_value': table.items(),
                                                          'names.return_value': names}))
        for routes in ({name: dict(pins, binary='B') for name in names},
                       {name: {'binary': 'B', 'pin': None, 'route': pins} for name in names}):
            built = fleet.build_engine_adapters(hooks, routes, 'launch {}'.format, 'clock', 'creds', 'env')
            self.assertEqual(tuple(built), names)
            for name, own in (('pi', {'wrapper': 'W'}), ('codex', {}), ('cursor', {'pin': 'W'}),
                              ('antigravity', {'pin': 'A'}), ('hermes', {'wrapper': 'W'}),
                              ('recursion_loop', {'endpoint': 'E'})):
                self.assertEqual(built[name], (f'launch {name}', ('clock', 'creds', 'env'), dict(own, binary='B')), name)

    def test_fleet_refusal_precedence_opens_no_blackboard(self):
        opened = []
        board = SimpleNamespace(close=lambda: opened.append('closed'))
        personal, enterprise = quota_broker.PolicyLock.PERSONAL_BYO, quota_broker.PolicyLock.ENTERPRISE_COMMERCIAL
        lock, rotate, bad_runtime = 'E_FLEET_QUOTA_LOCK', 'E_QUOTA_ROTATION', {'runtime': 'unknown'}
        with mock.patch.object(blackboard, 'Blackboard', lambda path, airlock: opened.append(path) or board):
            for config, text in (
                ({'zdr': True, 'serving_cfg': bad_runtime, 'policy_lock': 'x'}, SLOT_TEXT),
                ({'serving_cfg': dict(bad_runtime, zdr=True)}, SLOT_TEXT),
                ({'serving_cfg': bad_runtime, 'policy_lock': 'x'},
                 'E_LSG_RUNTIME: Use SGLang, vLLM V1 or vLLM Metal >= 0.28.0'),
                ({'policy_lock': 'x', 'rotation': True}, f'{lock}: invalid quota policy or credential'),
                ({'policy_lock': personal, 'license_classes': [enterprise], 'k_max': 2}, f'{lock}: mixed license classes'),
                ({'policy_lock': personal, 'k_max': True}, f'{lock}: personal K_max must be one'),
                ({'policy_lock': personal, 'rotate_account': True, 'extract_oauth': True}, rotate),
                ({'policy_lock': personal, 'extract_oauth': True, 'credentials': {'c': 'x'}}, 'E_QUOTA_OAUTH_EXTRACTION'),
                ({'policy_lock': personal, 'credentials': [('c', 'bedrock')]}, f'{lock}: credential outside policy'),
                ({'policy_lock': enterprise, 'credentials': {'c': 'x'}}, f'{lock}: invalid quota policy or credential'),
            ):
                for form in (config, SimpleNamespace(**config)):
                    self.assertEqual(outcome(fleet.compose_fleet, form), ('FleetComposeError', text), form)
            self.assertEqual(opened, [])
            bus = fleet.compose_fleet({'policy_lock': enterprise, 'blackboard_path': 'board'})
            for call in (bus.quota_broker.rotate_account, bus.quota_broker.failover_credential):
                self.assertEqual(outcome(call, 'a', 'b'), ('FleetComposeError', rotate))
            bus.close()
        self.assertEqual(opened, ['board', 'closed'])

    def test_regulated_tenant_needs_an_exclusively_dedicated_slot(self):
        refused = ('FleetComposeError', SLOT_TEXT)
        for flag in ('zdr', 'zdr_tenant', 'regulated_zdr', 'zdr_required'):
            for slot, expected in (({}, refused), ({'dedicated_lora_slot': 1}, refused), ({'lora_slot': 'shared'}, refused),
                                   ({'dedicated_lora_slot': True, 'lora_slot': 'colocated'}, refused),
                                   ({'dedicated_lora_slot': True, 'shared_lora_slot': True}, refused),
                                   ({'lora_slot': 'dedicated', 'lora_slot_shared': True}, refused),
                                   ({'lora_slot': 'dedicated', 'colocated': True}, refused),
                                   ({'lora_slot': 'dedicated'}, ('ok', None)), ({'dedicated_lora_slot': True}, ('ok', None))):
                config = dict(slot, **{flag: True})
                for form in (config, SimpleNamespace(**config)):
                    self.assertEqual(outcome(fleet.check_zdr_lora_slot, form), expected, form)
        self.assertEqual(outcome(fleet.check_zdr_lora_slot, {'lora_slot': 'shared'}), ('ok', None))


if __name__ == '__main__':
    unittest.main()
