"""Deterministic regression tests for approval transitions and child process boundaries."""

import copy
import os
import stat
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core.approvals import effects, model, queue, record, soundgate as sg
from recursion_core.child_env import _egress_pool as pool, _egress_url as url, egress_broker as broker
from recursion_core.child_env import launch, policy
from recursion_core.events.db import FakeStore
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401


class Word(str):
    pass


class Number(float):
    pass


START = "1970-01-01T00:00:00.000Z"
END = "1970-01-01T00:01:00.000Z"
OWNER = {"kind": "owner", "id": "operator"}
EFFECT = dict(kind="engine_tool", engine="local", tool="read", input={}, run_id="r", cwd=None, session_id=None)
PLUGIN = dict(schema="csl-effect/vNext", kind="note.post", plugin_id="notes", run_id="r",
              connection="c", currency="USD", amount_minor=0, payload={},
              scope=dict.fromkeys(("account", "venue", "contract_family", "adapter", "environment"), "x"))
OPEN = {"approval_id": "apr-test", "surface": "cli"}
LOOP = "http://127.0.0.1:8080"
HTTPS = "https://api.openai.com"
PUBLIC = "93.184.216.34"


def pending(source="engine_tool", effect=EFFECT, **kwargs):
    return model.new_request(approval_id="apr-test", source=source, effect=effect, run_id="r", session_id=None,
                             turn_id=None, requested_at=START, expires_at=END, **kwargs)


class RecordTests(unittest.TestCase):
    def test_full_timestamp_range_keeps_four_digit_years_and_milliseconds(self):
        for stamp in ("0001-01-01T00:00:00.000Z", "0999-01-01T00:00:00.000Z", "9999-12-31T23:59:59.999Z"):
            with self.subTest(stamp=stamp):
                self.assertEqual(record.timestamp_of(record.milliseconds(stamp) / 1000), stamp)

    def test_clock_readings_are_plain_numbers(self):
        for value in (True, Number(3), "1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                record.timestamp_of(value)

    def test_engine_effect_text_must_survive_storage_and_path_encoding(self):
        for field, value in (("tool", "\ud800"), ("cwd", "\ud800"), ("cwd", "a\0b")):
            with self.subTest(field=field, value=value):
                self.assertEqual(record.effect_problem("engine_tool", {**EFFECT, field: value}), "effect." + field)

    def test_plugin_text_must_survive_storage(self):
        for name in ("run_id", "connection"):
            with self.subTest(name=name):
                self.assertEqual(record.effect_problem("plugin_effect", {**PLUGIN, name: "\udfff"}), "effect." + name)
        scope = dict(PLUGIN["scope"], venue="\ud800")
        self.assertEqual(record.effect_problem("plugin_effect", dict(PLUGIN, scope=scope)), "effect.scope.venue")

    def test_changed_deadline_must_still_follow_request(self):
        for stamp in (START, "1969-12-31T23:59:59.999Z"):
            with self.subTest(stamp=stamp), self.assertRaisesRegex(model.ApprovalRefused, "^timestamp$"):
                model.change(pending(), expires_at=stamp)

    def test_malformed_state_cannot_pass_as_resolved(self):
        with self.assertRaisesRegex(model.ApprovalRefused, "^record_invalid$"):
            model.change(dict(pending(), state=Word("denied")), expires_at=END)

    def test_excessive_display_is_refused_before_copying_or_binding(self):
        display = [{"label": "why", "value": "first", "trust": "untrusted"}] * 33
        with patch.object(effects, "bind", wraps=effects.bind) as bind:
            with self.assertRaisesRegex(model.ApprovalRefused, "^record_invalid$"):
                pending(display=display)
        bind.assert_not_called()

    def test_change_rejects_recursive_payloads_in_old_and_new_effects(self):
        held = pending("plugin_effect", PLUGIN)
        payload = {}
        payload["cycle"] = payload
        bad = dict(PLUGIN, payload=payload)
        with self.subTest("replacement"), self.assertRaisesRegex(model.ApprovalRefused, "^effect$"):
            model.change(held, effect=bad)
        with self.subTest("existing"), self.assertRaisesRegex(model.ApprovalRefused, "^record_invalid$"):
            model.change(dict(held, effect=bad), expires_at=END)

    def test_display_is_copied_before_binding_calls_out(self):
        display = [{"label": "why", "value": "first", "trust": "untrusted"}]
        original = effects.bind

        def bind(*args):
            display[0]["value"] = "later"
            display.append(None)
            return original(*args)

        with patch.object(effects, "bind", bind):
            self.assertEqual(pending(display=display)["display"], [{"label": "why", "value": "first", "trust": "untrusted"}])

    def test_restore_rejects_recursive_engine_input(self):
        held = pending()
        data = held["effect"]["input"]
        data["loop"] = data
        with self.assertRaisesRegex(model.ApprovalRefused, "^record_invalid$"):
            model.open_prompt(held, OWNER, OPEN, START)

    def test_consume_rejects_recursive_plugin_payload(self):
        held = pending("plugin_effect", PLUGIN)
        held.update(state="approved", answer="approve", answered_by=OWNER, answered_at=START)
        payload = held["effect"]["payload"]
        payload["loop"] = payload
        with self.assertRaisesRegex(model.ApprovalRefused, "^record_invalid$"):
            model.consume(held, None, 1, held["digest"], None)


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.store = FakeStore()
        self.addCleanup(self.store.close)
        self.q = queue.ApprovalQueue(clock=lambda: 0, mint=lambda: "apr-test")
        self.q.attach(self.store)
        self.addCleanup(self.q.stop)

    def test_bad_deadlines_are_configuration_errors(self):
        for value in (True, Number(1), 0, -1, float("nan"), float("inf"), 10**400, "1"):
            with self.subTest(value=value), self.assertRaisesRegex(model.ApprovalRefused, "^timestamp$"):
                queue.ApprovalQueue(deadlines={"engine_tool": value})
        with self.assertRaisesRegex(model.ApprovalRefused, "^source$"):
            queue.ApprovalQueue(deadlines={Word("engine_tool"): 1})

    def test_deadlines_require_a_mapping_even_when_empty(self):
        for value in ("", b"", "engine_tool", [], True):
            with self.subTest(value=value), self.assertRaisesRegex(model.ApprovalRefused, "^source$"):
                queue.ApprovalQueue(deadlines=value)

    def test_nonplain_clock_readings_write_no_request(self):
        for value in (True, Number(3)):
            self.q._clock = lambda: value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "^timestamp$"):
                self.q.ask(EFFECT, {"engine_request_id": "one"})
        self.assertEqual(self.q.list_page({})["approvals"], [])

    def test_deadline_cannot_overflow_the_record_calendar(self):
        self.q._clock = lambda: 253402300799
        with self.assertRaisesRegex(model.ApprovalRefused, "^timestamp$"):
            self.q.ask(EFFECT, {"engine_request_id": "one"})

    def test_driver_keys_are_plain_strings(self):
        for effect, binding in ((EFFECT, {Word("engine_request_id"): "one"}),
                                ({Word(key): value for key, value in EFFECT.items()}, {"engine_request_id": "one"})):
            with self.subTest(binding=binding), self.assertRaisesRegex(model.ApprovalRefused, "^binding_mismatch$"):
                self.q.ask(effect, binding)

    def test_invalid_ids_never_reach_sql_or_register_waiters(self):
        for key in ("apr-\0", "apr-\udfff", "", "apr-" + "x" * 61):
            for call, args in ((self.q.wait, (0,)), (self.q.consume, (1, "0" * 64, None))):
                with self.subTest(key=key, call=call.__name__), self.assertRaisesRegex(model.ApprovalRefused, "^record_invalid$"):
                    call(key, *args)
        self.assertEqual((self.q._done, self.q._done_waiters), ({}, {}))

    def test_invalid_fields_precede_unknown_approval(self):
        answer = dict(OPEN, digest="0" * 64, answer="approve", expected_revision=1)
        with self.store.transaction() as tx:
            for field, value in (("approval_id", "apr-\0"), ("surface", Word("cli")), ("command_id", "bad")):
                with self.subTest(field=field):
                    want = {"code": "request_invalid", "detail": field}
                    self.assertEqual(self.q.open_in(tx, OWNER, {**OPEN, field: value}), want)
                    self.assertEqual(self.q.answer_in(tx, OWNER, {**answer, field: value}, self.fail), want)
            self.assertEqual(self.q.answer_in(tx, OWNER, dict(answer, expected_revision=True), self.fail),
                             {"code": "request_invalid", "detail": "expected_revision"})

    def test_open_keeps_the_principal_and_surface_validated_before_lookup(self):
        self.q.ask(EFFECT, {"engine_request_id": "one"})
        principal, params = OWNER.copy(), OPEN.copy()
        load = queue.rows.load

        def changing(*args):
            principal.update(id="changed")
            params.update(surface="phone")
            return load(*args)

        with self.store.transaction() as tx, patch.object(queue.rows, "load", changing):
            opened, = self.q.open_in(tx, principal, params)["approval"]["opened_by"]
        self.assertEqual((opened["principal"], opened["surface"]), (OWNER, "cli"))

    def test_list_limit_cannot_change_while_entering_transaction(self):
        params = {"limit": 2}
        transaction = self.store.transaction

        def changing():
            params["limit"] = -1
            return transaction()

        with patch.object(self.store, "transaction", changing), patch.object(queue.rows, "list_summaries", return_value=([], None)) as read:
            self.q.list_page(params)
        self.assertEqual(read.call_args.kwargs["limit"], 2)

    def test_interrupted_backlog_does_not_leave_unreachable_subscription(self):
        self.q._running = True
        with patch.object(self.q, "_offer_unshown", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.q.subscribe_requested(self.fail)
        self.assertEqual(self.q._requested, [])

    def test_dead_worker_withdraws_readiness_without_declaring_drivers_dead(self):
        self.q.start(SimpleNamespace(store=self.store))
        worker = self.q._worker
        with patch.object(self.q, "sweep", side_effect=SystemExit):
            self.q._wake.set()
            worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertFalse(self.q.ready)
        self.assertTrue(self.q._running)


class AuditTests(unittest.TestCase):
    def barrier(self, sink):
        barrier = sg.SoundgateBarrier(sg.PrincipalKind.PLUGIN, sink)
        self.addCleanup(barrier.retire, 10)
        return barrier

    def test_interrupted_start_does_not_orphan_a_worker(self):
        workers = []
        start = threading.Thread.start

        def interrupted(worker):
            workers.append(worker)
            self.addCleanup(worker._target.__self__.retire, 10)
            start(worker)
            raise KeyboardInterrupt

        with patch.object(threading.Thread, "start", interrupted), self.assertRaises(KeyboardInterrupt):
            self.barrier(self.fail)
        worker, = workers
        self.assertFalse(worker.is_alive())

    def test_interruption_leaving_enqueue_lock_supersedes_allow(self):
        audit = []
        barrier = self.barrier(audit.append)
        lock = barrier._lock
        caller = threading.get_ident()

        class InterruptOnce:
            def __enter__(self):
                return lock.__enter__()

            def __exit__(self, *args):
                lock.__exit__(*args)
                if threading.get_ident() == caller:
                    barrier._lock = lock
                    raise KeyboardInterrupt

        with patch.object(barrier, "_lock", InterruptOnce()), self.assertRaises(KeyboardInterrupt):
            barrier.evaluate(sg.EffectClass.PROCESS_EXEC, approved=True)
        self.assertFalse(barrier._waiting)
        barrier.retire(10)
        self.assertEqual([(item.kind, item.refers_to) for item in audit], [("decision", None), ("override", 1)])

    def test_retirement_finishes_even_if_publishing_an_override_is_interrupted(self):
        audit = []
        barrier = self.barrier(audit.append)
        inbox = barrier._queue
        ticket = barrier._new_ticket("decision", sg.Verdict.ALLOW, sg.Reason.APPROVED, sg.EffectClass.PROCESS_EXEC)
        with barrier._lock:
            barrier._waiting.add(ticket)
            barrier._enqueue(ticket)

        def interrupted(item):
            barrier._queue = inbox
            inbox.put(item)
            raise KeyboardInterrupt

        barrier._queue = Mock(wraps=inbox, put=interrupted)
        with self.assertRaises(KeyboardInterrupt):
            barrier.retire()
        self.assertTrue(barrier.snapshot().retired)
        self.assertTrue(ticket.done.is_set())
        barrier.retire(10)
        self.assertFalse(barrier._worker.is_alive())
        self.assertEqual([item.kind for item in audit], ["decision", "override"])

    def test_stop_from_stop_sink_cannot_feed_itself_forever(self):
        audit, called = [], threading.Event()

        def sink(item):
            audit.append(item)
            if len(audit) < 4:
                barrier.request_emergency_stop()
            called.set()

        barrier = self.barrier(sink)
        barrier.request_emergency_stop()
        self.assertTrue(called.wait(10))
        barrier.retire(10)
        self.assertEqual([item.kind for item in audit], ["stop"])
        self.assertEqual(barrier.snapshot().dropped, 1)


class SocketTests(unittest.TestCase):
    def setUp(self):
        self.pool = self.enterContext(pool.EgressConnectionPool(max_total=1))
        self.target = broker.validate_egress(LOOP)
        self.key = self.pool.make_key(self.target)
        self.sock = Mock()
        self.sock.fileno.return_value = 10

    def test_descriptor_overflow_is_an_unhealthy_socket(self):
        self.sock.pending.return_value = 0
        with (patch.object(pool.select, "select", side_effect=OverflowError),
              patch.object(pool.select, "poll", side_effect=OverflowError, create=True)):
            self.assertFalse(pool.is_idle_socket_healthy(self.sock))

    def test_interrupted_nonblocking_switch_restores_socket_timeout(self):
        self.sock.gettimeout.return_value = 2
        self.sock.setblocking.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            broker._send_all_cancellable(self.sock, b"x", cancel_event=threading.Event(), timeout_s=1, clock=lambda: 0)
        self.sock.settimeout.assert_called_once_with(2)

    def test_large_absolute_write_deadline_does_not_overflow_socket_timeout(self):
        self.sock.send.return_value = 1
        pool.send_all_track_zero(self.sock, b"x", deadline_at=1e100, clock=lambda: 0)
        self.sock.settimeout.assert_called_once_with(broker._MAX_TIMEOUT_S)

    def test_pool_miss_does_not_reset_connect_budget(self):
        client = broker.EgressBroker(pool=self.pool)
        now = [0]
        with (patch.object(self.pool, "checkout", side_effect=lambda *a, **kw: now.append(2)),
              patch.object(broker, "_dial_pinned_ips", return_value=self.sock) as dial,
              self.assertRaises(broker.EgressTimeout)):
            client.open_socket(LOOP, timeout_s=1, allow_pooled=True, clock=lambda: now[-1])
        dial.assert_not_called()

    def test_invalid_tls_pending_is_not_idle(self):
        with patch.object(pool.select, "select", return_value=([], [], [])), patch.object(
            pool.select, "poll", create=True
        ) as poll:
            poll.return_value.poll.return_value = []
            for value in (-1, False, 0.0, ValueError()):
                with self.subTest(value=value):
                    self.sock.pending.side_effect = [value]
                    self.assertFalse(pool.is_idle_socket_healthy(self.sock))

    def test_pool_bounds_require_exact_numbers(self):
        with self.assertRaises(ValueError):
            pool.EgressConnectionPool(idle_ttl_s=Number(1))
        with patch.object(pool, "is_idle_socket_healthy", return_value=True):
            self.assertFalse(self.pool.checkin(self.key, self.sock, now=Number(1)))
        self.sock.close.assert_called_once_with()

    def test_malformed_port_cannot_alias_a_pool_key(self):
        for port in (True, 1.9, "80", 65536, -1, 0):
            with self.subTest(port=port):
                self.assertIsNone(self.pool.make_key(self.target._replace(port=port)))

    def test_invalid_socket_path_is_unpoolable(self):
        target = self.target._replace(transport="uds", port=0, uds_path="/run/invalid\0name")
        self.assertIsNone(self.pool.make_key(target))

    def test_failed_duplicate_checkin_cannot_leave_closed_idle_socket(self):
        with patch.object(pool, "is_idle_socket_healthy", return_value=True):
            self.assertTrue(self.pool.checkin(self.key, self.sock))
            self.assertFalse(self.pool.checkin(None, self.sock))
        self.assertEqual((self.pool.idle_count(), self.pool._buckets, self.pool._weak_socks), (0, {}, {}))
        self.sock.close.assert_called_once_with()

    def test_interrupted_registration_of_a_fresh_socket_rolls_back(self):
        class Interrupt(dict):
            def __setitem__(self, key, value):
                super().__setitem__(key, value)
                raise KeyboardInterrupt

        self.pool._checked_out = Interrupt()
        client = broker.EgressBroker(pool=self.pool)
        with patch.object(broker, "_dial_pinned_ips", return_value=self.sock), self.assertRaises(KeyboardInterrupt):
            client.open_socket(LOOP)
        self.assertEqual(self.pool._checked_out, {})
        self.sock.close.assert_called_once_with()

    def test_interrupted_registration_forgets_socket_before_close(self):
        track = self.pool._track_checked_out_locked

        def interrupt(*args, **kwargs):
            track(*args, **kwargs)
            raise KeyboardInterrupt

        with patch.object(pool, "is_idle_socket_healthy", return_value=True):
            self.assertTrue(self.pool.checkin(self.key, self.sock))
            with patch.object(self.pool, "_track_checked_out_locked", interrupt), self.assertRaises(KeyboardInterrupt):
                self.pool.checkout(self.key)
        self.assertEqual((self.pool.stats()["hits"], self.pool._checked_out), (0, {}))
        self.sock.close.assert_called_once_with()

    def test_failed_entry_creation_does_not_leak_empty_buckets(self):
        with (patch.object(pool, "is_idle_socket_healthy", return_value=True),
              patch.object(pool, "_PoolEntry", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt)):
            self.pool.checkin(self.key, self.sock)
        self.assertEqual(self.pool._buckets, {})
        self.sock.close.assert_called_once_with()

    def test_interrupted_append_cannot_publish_closed_socket(self):
        class Interrupted(list):
            def append(self, item):
                super().append(item)
                raise KeyboardInterrupt

        self.pool._buckets[self.key] = Interrupted()
        with patch.object(pool, "is_idle_socket_healthy", return_value=True), self.assertRaises(KeyboardInterrupt):
            self.pool.checkin(self.key, self.sock)
        self.assertEqual(self.pool._buckets, {})
        self.assertEqual(self.pool.idle_count(), 0)
        self.sock.close.assert_called_once_with()

    def test_eviction_interrupt_does_not_close_a_socket_already_lent_again(self):
        client = broker.EgressBroker(pool=self.pool)
        old = Mock()
        borrowed = []

        def interrupted():
            borrowed.append(self.pool.checkout(self.key))
            raise KeyboardInterrupt

        old.close.side_effect = interrupted
        with patch.object(pool, "is_idle_socket_healthy", return_value=True):
            self.assertTrue(self.pool.checkin(self.key, old))
            self.pool.track_open(self.sock, self.key)
            with self.assertRaises(KeyboardInterrupt):
                client.release_socket(self.sock, self.target, reusable=True)
        self.assertEqual(borrowed, [self.sock])
        self.sock.close.assert_not_called()

    def test_reusable_requires_a_positive_boolean_decision(self):
        client = broker.EgressBroker(pool=self.pool)
        self.pool.track_open(self.sock, self.key)
        with patch.object(pool, "is_idle_socket_healthy", return_value=True):
            self.assertFalse(client.release_socket(self.sock, self.target, reusable="no"))
        self.sock.close.assert_called_once_with()

    def test_bad_write_counts_cannot_report_success(self):
        for value in (True, 2, -1, 1.0):
            for cancel in (None, threading.Event()):
                with self.subTest(value=value, cancellable=cancel is not None), self.assertRaises(OSError):
                    self.sock.send.side_effect = [value, 1]
                    self.sock.gettimeout.return_value = None
                    if cancel is None:
                        pool.send_all_track_zero(self.sock, b"x")
                    else:
                        broker._send_all_cancellable(self.sock, b"x", cancel_event=cancel, timeout_s=None, clock=lambda: 0)

    def test_clock_type_is_checked_before_and_after_sending(self):
        self.sock.send.return_value = 1
        for readings in ((True, 1), (0, True), (0, Number(1))):
            with self.subTest(readings=readings), self.assertRaises(TimeoutError):
                pool.send_all_track_zero(self.sock, b"x", deadline_at=2, clock=iter(readings).__next__)

    def test_cancellation_during_pool_health_check_closes_checkout(self):
        stop = threading.Event()
        client = broker.EgressBroker(pool=self.pool)
        with patch.object(pool, "is_idle_socket_healthy", return_value=True):
            self.assertTrue(self.pool.checkin(self.key, self.sock))
        with (patch.object(pool, "is_idle_socket_healthy", side_effect=lambda sock: stop.set() or True),
              patch.object(broker, "_dial_pinned_ips", side_effect=AssertionError), self.assertRaises(broker.EgressCancelled)):
            client.open_socket(LOOP, cancel_event=stop, allow_pooled=True)
        self.assertEqual(self.pool._checked_out, {})
        self.sock.close.assert_called_once_with()

    def test_late_dial_is_closed_before_publication(self):
        now = [1]
        client = broker.EgressBroker(pool=self.pool)

        def dial(*args, **kwargs):
            now[0] += 2
            return self.sock

        with patch.object(broker, "_dial_pinned_ips", dial), self.assertRaises(broker.EgressTimeout):
            client.open_socket(LOOP, timeout_s=1, clock=lambda: now[0])
        self.assertEqual(self.pool._checked_out, {})
        self.sock.close.assert_called_once_with()

    def test_late_unix_connect_is_closed_before_publication(self):
        client = broker.EgressBroker(pool=self.pool)
        target = self.target._replace(transport="uds", port=0, uds_path="/example")
        stop = threading.Event()
        with (patch.object(broker, "validate_egress", return_value=target),
              patch.object(broker.socket, "AF_UNIX", 1, create=True), patch.object(broker.socket, "socket", return_value=self.sock),
              patch.object(client, "_pool_key", return_value=self.key), patch.object(broker, "_connect_socket"),
              patch.object(broker, "verify_uds_peer", side_effect=lambda sock: stop.set()),
              self.assertRaises(broker.EgressCancelled)):
            client.open_socket("unix:///example", cancel_event=stop)
        self.sock.close.assert_called_once_with()

    def test_final_write_checks_elapsed_time(self):
        client = broker.EgressBroker(pool=self.pool)
        now = [0]
        self.sock.sendall.side_effect = lambda raw: now.append(2)
        with self.assertRaises(broker.EgressTimeout):
            client.write_http_request(self.sock, self.target, "GET", "/", {}, b"", timeout_s=1, clock=lambda: now[-1])
        self.sock.sendall.assert_called_once()


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.target = broker.validate_egress(LOOP)

    def refused(self, reason, call, *args, **kwargs):
        with self.assertRaises(broker.EgressRefused) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.cause, reason)

    def test_loopback_and_literal_parsers_accept_only_text(self):
        self.assertIsNone(url._parse_ip(1))
        self.assertFalse(url._is_canonical_loopback(Word("localhost")))

    def test_invalid_host_labels_never_reach_resolver(self):
        resolver = Mock(return_value=(PUBLIC,))
        for host in ("api.openai.com..", ".a", "a..b", "a" * 64, ".".join(["b" * 63] * 4)):
            with self.subTest(host=host):
                rules = broker.EgressPolicy(allowed_https_hosts=[host])
                self.refused("base_url_malformed", broker.validate_egress, "https://" + host, policy=rules, resolver=resolver)
        resolver.assert_not_called()
        self.assertEqual(broker.validate_egress(HTTPS + ".", resolver=resolver).host, "api.openai.com")

    def test_allowlist_requires_a_collection_of_plain_names(self):
        for hosts in ("api.openai.com", b"xyz", [Word("example.org")], [1], [""]):
            with self.subTest(hosts=hosts), self.assertRaises(TypeError):
                broker.EgressPolicy(allowed_https_hosts=hosts)

    def test_transport_switches_are_booleans(self):
        for field in ("allow_loopback_http", "allow_uds", "allow_https", "require_same_uid_uds", "resolve_dns"):
            with self.subTest(field=field), self.assertRaises(TypeError):
                broker.EgressPolicy(**{field: 0})

    def test_proxy_policy_and_replacements_are_isolated(self):
        env = {"HTTP_PROXY": "http://127.0.0.1:8081"}
        policy = broker.EgressPolicy(proxy_env=env)
        env.clear()
        for rules in (policy, policy._replace(resolve_dns=False), copy.deepcopy(policy)):
            self.assertTrue(broker.validate_egress(LOOP, policy=rules).proxy_required)
            with self.assertRaises(TypeError):
                rules.proxy_env["HTTP_PROXY"] = ""
        with self.assertRaises(TypeError):
            broker.EgressPolicy(proxy_env="HTTP_PROXY")

    def test_falsey_or_nonplain_proxy_values_do_not_mean_absent(self):
        for value in (None, 0, False, Word("http://127.0.0.1:8081")):
            with self.subTest(value=value):
                self.refused("proxy_malformed", broker.validate_egress, LOOP, env={"HTTP_PROXY": value})
        self.refused("no_proxy_unparseable", broker.validate_egress, LOOP, env={"NO_PROXY": Word("localhost")})

    def test_target_copies_pins(self):
        pins = [PUBLIC]
        held = self.target._replace(resolved_ips=pins)
        pins.clear()
        self.assertEqual(held.resolved_ips, (PUBLIC,))
        with self.assertRaises(TypeError):
            self.target._replace(resolved_ips=PUBLIC)

    def test_invalid_dns_results_are_typed_before_iterating_text(self):
        for result in (PUBLIC, "", None, 7, {PUBLIC: True}):
            for timeout in (None, 10):
                with self.subTest(result=result, timeout=timeout):
                    self.refused("dns_lookup_invalid", broker.validate_egress, HTTPS,
                                 resolver=lambda *_: result, timeout_s=timeout)

    def test_validation_time_is_charged_before_dns(self):
        now = [0]
        resolver = Mock(return_value=[PUBLIC])
        with (patch.object(broker, "_check_proxy_env", side_effect=lambda *a, **kw: now.append(2)),
              self.assertRaises(broker.EgressTimeout)):
            broker.validate_egress(HTTPS, resolver=resolver, timeout_s=1, clock=lambda: now[-1])
        resolver.assert_not_called()

    def test_default_resolution_does_not_strip_an_ipv6_zone(self):
        info = (0, 0, 0, "", ("2606:4700::1111%zone", 443))
        with patch.object(broker.socket, "getaddrinfo", return_value=[info]):
            self.refused("ip_malformed", broker.validate_egress, HTTPS)

    def test_loopback_validation_honors_timeouts_and_cancellation_without_dns(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(broker.EgressCancelled):
            broker.validate_egress(LOOP, cancel_event=stop)
        for timeout in (True, 0, -1, float("inf"), float("nan"), Number(1)):
            with self.subTest(timeout=timeout), self.assertRaises(broker.EgressTimeout):
                broker.validate_egress(LOOP, timeout_s=timeout)

    def test_invalid_clocks_and_deadlines_never_become_socket_timeouts(self):
        for value in (True, Number(1), float("-inf"), 10**400):
            with self.subTest(value=value), self.assertRaises(broker.EgressTimeout):
                broker._check_egress_control(None, 3, lambda: value, "connect")
        with self.assertRaises(broker.EgressTimeout):
            broker._deadline(1, lambda: False, "write")
        with self.assertRaises(broker.EgressTimeout):
            broker._check_egress_control(None, float("inf"), lambda: 0, "write")
        with patch.object(broker.socket, "socket") as create, self.assertRaises(broker.EgressTimeout):
            broker._dial_pinned_ips((PUBLIC,), 443, -1, clock=lambda: 0)
        create.assert_not_called()

    def test_unix_socket_directory_spellings_are_not_rewritten(self):
        fake = SimpleNamespace(name="posix", path=os.path, geteuid=lambda: 5,
                               lstat=Mock(return_value=SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=5)))
        with (patch.object(broker, "os", fake), patch.object(broker.socket, "AF_UNIX", 1, create=True),
              patch.object(policy, "_resolve", return_value=("/run", False, None)),
              patch.object(policy, "_owned_chain", return_value=True)):
            for suffix in ("/", "/."):
                with self.subTest(suffix=suffix):
                    self.refused("uds_path_malformed", broker.validate_egress, "unix:///run/service" + suffix)
        fake.lstat.assert_not_called()

    def test_peer_ids_are_nonnegative_plain_integers(self):
        for expected, actual, cause in ((True, 1, "uds_peercred_unsupported"), (-1, -1, "uds_peercred_unsupported"),
                                        (1, True, "uds_peer_uid_mismatch"), (1, 1.0, "uds_peer_uid_mismatch")):
            with self.subTest(expected=expected, actual=actual), patch.object(
                broker, "get_peer_cred", return_value=SimpleNamespace(uid=actual)
            ):
                self.refused(cause, broker.verify_uds_peer, Mock(), expected_uid=expected)

    def test_generated_host_header_is_validated_before_authentication(self):
        provider = Mock(return_value=None)
        for change in (dict(host="a\r\nb: c"), dict(host="a\x7f"), dict(host="\u2603"), dict(host="a:2"),
                       dict(host=Word("name")), dict(port=True), dict(port=65536)):
            with self.subTest(change=change):
                self.refused("target_malformed", broker._format_http_request, self.target._replace(**change),
                             "GET", "/", {}, b"", auth_provider=provider)
        provider.assert_not_called()

    def test_empty_text_is_not_an_empty_header_collection(self):
        for headers in ("", b"", bytearray()):
            with self.subTest(headers=headers):
                self.refused("header_malformed", broker._format_http_request, self.target, "GET", "/", headers, b"")

    def test_provider_arguments_and_results_are_plain_text(self):
        for kwargs in (dict(header_name=Word("authorization")), dict(scheme=Word("Bearer"))):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                broker.bearer_auth_provider(lambda: None, **kwargs)
        provider = broker.bearer_auth_provider(lambda: Word("value"))
        self.refused("credential_missing", provider, self.target)


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.env = policy.ValidatedEnv({}, "local", (), _seal=policy.ValidatedEnv._seal)
        self.popen = Mock()
        self.enterContext(patch.object(launch, "_posix_supported", return_value=True))
        self.enterContext(patch.object(launch, "_resolve_executable", return_value="/bin/tool"))

    def spawn(self, **options):
        return launch.spawn(["tool"], self.env, popen=self.popen, **options)

    def test_path_protocol_is_evaluated_exactly_once(self):
        class Folder:
            def __fspath__(self):
                return next(paths)

        paths = iter(("/first", "/other\0"))
        self.spawn(cwd=Folder())
        self.assertEqual(self.popen.call_args.kwargs["cwd"], "/first")
        self.assertEqual(next(paths), "/other\0")

    def test_invalid_working_directories_are_launch_refusals(self):
        for value in ("", 1, object()):
            with self.subTest(value=value), self.assertRaises(policy.EnvRefused) as caught:
                self.spawn(cwd=value)
            self.assertEqual(caught.exception.cause, "launch_option_denied:cwd")
        self.popen.assert_not_called()

    def test_empty_executable_never_reaches_resolution(self):
        with self.assertRaises(policy.EnvRefused) as caught:
            launch.spawn([""], self.env, popen=self.popen)
        self.assertEqual(caught.exception.cause, "argv_malformed")
        launch._resolve_executable.assert_not_called()

    def test_keyword_names_are_checked_before_set_membership(self):
        with self.assertRaises(TypeError):
            self.spawn(**{Word("stdout"): None})
        self.popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
