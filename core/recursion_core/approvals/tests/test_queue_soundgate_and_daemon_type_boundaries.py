"""Type and number boundaries of ten modules: the approval queue, the soundgate, plugin capabilities, the payload
digest, three daemon caches, the remote broker, ``recursiond up`` and the flight recorder's JSON clone.

``type(x) in (int, float)`` compares with ``==``, and a metaclass decides what ``==`` on its classes answers. Every
spoof here is a real subclass whose metaclass says it equals every type, so it passes such a check and behaves well
enough afterwards to be accepted. Only an identity check (``type(x) is int``) refuses it.
"""

import ast
import json
import sqlite3
import threading
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from recursion_core.approvals import queue, soundgate, store
from recursion_core.approvals.model import ApprovalRefused
from recursion_core.control import methods
from recursion_core.control.mcp import _ext_plugins
from recursion_core.daemon import _crossos_registry, _local_endpoint_win32, _summary_cache
from recursion_core.remote import broker
from recursion_core.setup import up
from recursion_core.workspace import _types

MODULES = (queue, soundgate, _ext_plugins, methods, _crossos_registry, _local_endpoint_win32, _summary_cache,
           broker, up, _types)
MAX_LOC = 800
HUGE = 10 ** 400  # ``float(HUGE)`` and ``math.isfinite(HUGE)`` raise OverflowError
NAN, INF = float("nan"), float("inf")


class EqualToEveryType(type):
    """Its classes answer ``==`` with every type, so ``type(x) in (int, float)`` is True for their instances."""

    def __eq__(cls, other):
        return True

    def __ne__(cls, other):
        return False

    __hash__ = type.__hash__


class SpoofFloat(float, metaclass=EqualToEveryType):
    pass


class SpoofInt(int, metaclass=EqualToEveryType):
    pass


class SpoofList(list, metaclass=EqualToEveryType):
    pass


class SpoofTuple(tuple, metaclass=EqualToEveryType):
    pass


class SpoofSet(set, metaclass=EqualToEveryType):
    pass


class SpoofDict(dict, metaclass=EqualToEveryType):
    pass


class SpoofObject(metaclass=EqualToEveryType):
    pass


class LyingFloat(float):
    """Out of range, but ``float()`` of it answers a number in range."""

    def __float__(self):
        return 0.5


def bad_numbers(good):
    """What no numeric guard takes, whatever its range: ``good`` is a number in range, spoofed here."""
    return (("bool", True), ("nan", NAN), ("inf", INF), ("minus_inf", -INF), ("huge", HUGE),
            ("spoof_float", SpoofFloat(good)), ("spoof_int", SpoofInt(max(1, int(good)))), ("text", "1"))


class SpoofControl(unittest.TestCase):
    """The spoofs do pass the check the modules used to make; without this the refusals below prove nothing."""

    def test_the_spoofs_defeat_membership_but_not_identity(self):
        for value in (SpoofFloat(1.0), SpoofInt(1), SpoofList(), SpoofTuple(), SpoofSet(), SpoofDict(), SpoofObject()):
            with self.subTest(kind=type(value).__name__):
                self.assertTrue(type(value) in (int, float))
                self.assertFalse(type(value) not in (str, bool, type(None)))
                self.assertFalse(type(value) is int or type(value) is float)

    def test_the_huge_int_overflows_a_conversion(self):
        with self.assertRaises(OverflowError):
            float(HUGE)


class _Ledger(list):
    """An approval store in memory; the list is its events."""

    def __init__(self, db):
        super().__init__()
        self.db = db
        db.executescript(store.DDL)

    @contextmanager
    def transaction(self):
        with self.db:
            yield self

    def execute(self, *args):
        return self.db.execute(*args).fetchall()

    def written(self):
        return self.db.execute("SELECT COUNT(*) FROM approvals_records").fetchone()[0], len(self)


class QueueBoundaries(unittest.TestCase):
    EFFECT = {"kind": "engine_tool", "engine": "local", "session_id": None, "run_id": "r", "tool": "read",
              "cwd": None, "input": {}}

    def setUp(self):
        db = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(db.close)
        self.ledger = _Ledger(db)
        self.now = 0
        self.queue = queue.ApprovalQueue(clock=lambda: self.now, mint=lambda: "apr-a")
        self.queue.attach(self.ledger, declare_tables=False)

    def request(self, **kwargs):
        return self.queue.request("engine_tool", dict(self.EFFECT), run_id="r", engine_request_id="one", **kwargs)

    def test_a_display_that_only_looks_like_a_list_is_refused_and_nothing_is_written(self):
        for display in (SpoofList(), SpoofTuple(), SpoofSet(), SpoofDict(), [SpoofDict()], (SpoofDict(),)):
            with self.subTest(kind=type(display).__name__):
                with self.assertRaises(ApprovalRefused) as caught:
                    self.request(display=display)
                self.assertEqual(caught.exception.code, "display")
                self.assertEqual(self.ledger.written(), (0, 0))

    def test_a_list_and_a_tuple_are_taken(self):
        self.assertEqual(self.request(display=[]), "apr-a")
        self.queue._mint = lambda: "apr-b"
        self.assertEqual(self.request(display=()), "apr-b")
        self.assertEqual(self.ledger.written(), (2, 2))

    def test_a_wait_bound_that_is_not_a_plain_finite_number_is_refused(self):
        self.request()
        for name, timeout in (*bad_numbers(0.0), ("false", False), ("list", []),
                              ("past_the_platform", int(threading.TIMEOUT_MAX) + 2)):
            with self.subTest(name):
                with self.assertRaises(ApprovalRefused) as caught:
                    self.queue.wait("apr-a", timeout)
                self.assertEqual(caught.exception.code, "timeout")
        self.assertEqual(self.queue._done, {})  # refused before a waiter was registered

    def test_a_plain_wait_bound_is_taken(self):
        self.request()
        for timeout in (0, 0.0, 0.001, -1, -HUGE):
            with self.subTest(sign=(timeout > 0) - (timeout < 0), kind=type(timeout).__name__):
                self.assertIsNone(self.queue.wait("apr-a", timeout))

    def test_a_clock_with_no_finite_time_writes_no_request(self):
        for name, now in (("nan", NAN), ("inf", INF), ("huge", HUGE)):
            with self.subTest(name):
                self.now = now
                with self.assertRaises((ValueError, OverflowError)):
                    self.request()
                self.assertEqual(self.ledger.written(), (0, 0))


class SoundgateBoundaries(unittest.TestCase):
    PAIR = (soundgate.PrincipalKind.LOCAL_INTERACTIVE, soundgate.EffectClass.READ_ONLY)

    def test_an_allow_list_that_only_looks_like_a_set_is_refused(self):
        for spoof in (SpoofSet({self.PAIR}), SpoofList([self.PAIR]), SpoofTuple((self.PAIR,)),
                      SpoofDict({self.PAIR: 1})):
            with self.subTest(kind=type(spoof).__name__):
                with self.assertRaisesRegex(soundgate.SoundgateConfigError, "auto_allow"):
                    soundgate.SoundgatePolicy(auto_allow=spoof)

    def test_each_plain_collection_is_taken(self):
        for plain in (frozenset({self.PAIR}), {self.PAIR}, (self.PAIR,), [self.PAIR]):
            with self.subTest(kind=type(plain).__name__):
                self.assertEqual(soundgate.SoundgatePolicy(auto_allow=plain).auto_allow, frozenset({self.PAIR}))

    def test_an_audit_timeout_that_is_not_a_plain_number_in_range_is_refused(self):
        for name, value in (*bad_numbers(1.0), ("zero", 0), ("negative", -1.0), ("over", 60.001)):
            with self.subTest(name):
                with self.assertRaisesRegex(soundgate.SoundgateConfigError, "audit_timeout_s"):
                    soundgate.SoundgatePolicy(audit_timeout_s=value)
        for value in (1, 0.5, 60.0):
            self.assertEqual(soundgate.SoundgatePolicy(audit_timeout_s=value).audit_timeout_s, value)

    def test_a_pending_bound_that_is_not_a_plain_int_in_range_is_refused(self):
        for name, value in (*bad_numbers(8.0), ("float", 8.0), ("zero", 0)):
            with self.subTest(name):
                with self.assertRaisesRegex(soundgate.SoundgateConfigError, "max_pending_audit"):
                    soundgate.SoundgatePolicy(max_pending_audit=value)


class CapabilityBoundaries(unittest.TestCase):
    def test_a_sequence_that_only_looks_like_a_list_grants_nothing(self):
        for spoof in (SpoofList(["read"]), SpoofTuple(("read",)), SpoofSet({"read"}), SpoofDict({"read": 1})):
            with self.subTest(kind=type(spoof).__name__):
                granted, problem = _ext_plugins.parse_capabilities(spoof)
                self.assertIsNone(granted)
                self.assertEqual(problem, "capabilities must be a string or list of capability names")

    def test_numbers_grant_nothing(self):
        for name, value in bad_numbers(1.0)[:-1]:
            with self.subTest(name):
                self.assertIsNone(_ext_plugins.parse_capabilities(value)[0])

    def test_plain_forms_are_taken(self):
        for plain in (["read", "run"], ("read", "run"), "read,run", '["read", "run"]'):
            with self.subTest(kind=type(plain).__name__):
                self.assertEqual(_ext_plugins.parse_capabilities(plain), (frozenset({"read", "run"}), None))


class CanonicalTextBoundaries(unittest.TestCase):
    def test_a_number_that_is_not_exactly_an_int_or_a_float_has_no_text(self):
        for name, value in (("spoof_float", SpoofFloat(5.0)), ("spoof_int", SpoofInt(5)), ("object", SpoofObject())):
            for where, held in (("bare", value), ("list", [value]), ("dict", {"n": value})):
                with self.subTest(name, where=where):
                    with self.assertRaises(methods.NoCanonicalText) as caught:
                        methods.canonical_text(held)
                    self.assertEqual(caught.exception.args, ("type",))

    def test_numbers_past_the_bounds_have_no_text(self):
        for name, value, why in (("nan", NAN, "number"), ("inf", INF, "number"), ("minus_inf", -INF, "number"),
                                 ("huge", HUGE, "integer"), ("minus_huge", -HUGE, "integer"),
                                 ("whole_float", 1e308, "integer")):
            with self.subTest(name):
                with self.assertRaises(methods.NoCanonicalText) as caught:
                    methods.canonical_text({"n": value})
                self.assertEqual(caught.exception.args, (why,))

    def test_plain_values_keep_their_text(self):
        self.assertEqual(methods.canonical_text([1, 1.0, 0.5, True, False, None, "x"]),
                         '[1,1,0.5,true,false,null,"x"]')


class RegistryCopyBoundaries(unittest.TestCase):
    def test_a_field_that_only_looks_scalar_is_copied_before_it_leaves_the_lock(self):
        registry = object.__new__(_crossos_registry.DurableLocalRunRegistry)  # its read path only, with no store
        registry._state_lock = threading.RLock()
        held = {"spoof": SpoofDict({"pids": [1]}), "plain": {"pids": [1]}, "list": [1], "pid": 7,
                "flag": True, "ratio": NAN, "huge": HUGE, "none": None, "text": "t"}
        registry._meta = {"run-a": held}
        spoof, plain, items = registry.get_meta_fields("run-a", ("spoof", "plain", "list"))
        self.assertIsNot(spoof, held["spoof"])
        spoof["pids"].append(2)
        plain["pids"].append(2)
        items.append(2)
        self.assertEqual(held["spoof"]["pids"], [1])
        self.assertEqual(held["plain"], {"pids": [1]})
        self.assertEqual(held["list"], [1])
        for name in ("pid", "flag", "ratio", "huge", "none", "text"):
            with self.subTest(name):
                self.assertIs(registry.get_meta_field("run-a", name), held[name])


class EndpointCacheBoundaries(unittest.TestCase):
    def setUp(self):
        patched = mock.patch.dict(_local_endpoint_win32._PAYLOAD_CACHE, clear=True)
        patched.start()
        self.addCleanup(patched.stop)

    def read_twice(self, value):
        calls = []

        def parse(raw):
            calls.append(raw)
            return {"field": value}

        first = _local_endpoint_win32._parse_payload_cached(parse, b"payload")
        second = _local_endpoint_win32._parse_payload_cached(parse, b"payload")
        self.assertIsNot(first, second)
        return len(calls)

    def test_a_document_with_a_value_that_only_looks_scalar_is_never_cached(self):
        for value in (SpoofDict(port=1), SpoofList([1]), SpoofObject(), {"port": 1}, [1]):
            with self.subTest(kind=type(value).__name__):
                self.assertEqual(self.read_twice(value), 2)
                self.assertEqual(_local_endpoint_win32._PAYLOAD_CACHE, {})

    def test_a_flat_document_is_parsed_once(self):
        for value in ("t", 1, HUGE, 0.5, NAN, True, None):
            with self.subTest(kind=type(value).__name__):
                self.assertEqual(self.read_twice(value), 1)


class SummaryCacheBoundaries(unittest.TestCase):
    def test_a_value_that_only_looks_scalar_is_detached_from_the_cache(self):
        for spoof in (SpoofDict(rows=[1]), SpoofList([[1]])):
            with self.subTest(kind=type(spoof).__name__):
                copied = _summary_cache.copy_summary({"status": "ok", "detail": spoof})["detail"]
                self.assertIsNot(copied, spoof)
                inner = copied["rows"] if isinstance(copied, dict) else copied[0]
                inner.append(2)
                self.assertIn(json.dumps(spoof), ('{"rows": [1]}', "[[1]]"))

    def test_the_clone_gives_a_spoof_the_codecs_own_answer(self):
        cloned = _summary_cache.clone_json_value({"a": SpoofDict(rows=[1])})
        self.assertIs(type(cloned["a"]), dict)
        self.assertEqual(cloned, {"a": {"rows": [1]}})
        with self.assertRaises(TypeError):
            _summary_cache.clone_json_value({"a": SpoofObject()})

    def test_plain_scalars_pass_through_and_keep_their_types(self):
        summary = {"i": 1, "h": HUGE, "f": 0.5, "n": NAN, "x": INF, "b": True, "z": None, "s": "t"}
        for copy_of in (_summary_cache.copy_summary, _summary_cache.clone_json_value):
            copied = copy_of(summary)
            self.assertIsNot(copied, summary)
            for name, value in summary.items():
                with self.subTest(name, copy_of=copy_of.__name__):
                    self.assertIs(copied[name], value)


class BrokerBoundaries(unittest.TestCase):
    def issue(self, *, now=1000.0, ttl_s=60):
        made = broker.CapabilityBroker(("run",), key=b"k" * broker.KEY_BYTES, clock=lambda: now)
        return made, made.issue_grant("hand-1", "sid-1", "job-1", "run", 1, ttl_s)

    def refused(self, code, **kwargs):
        with self.assertRaises(broker.BrokerRefused) as caught:
            self.issue(**kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_a_lifetime_that_is_not_a_plain_finite_number_in_range_is_refused(self):
        for name, ttl_s in (*bad_numbers(60.0), ("minus_huge", -HUGE), ("zero", 0), ("over", 300.001),
                            ("under_a_millisecond", 1e-9)):
            with self.subTest(name):
                self.refused("bad_ttl", ttl_s=ttl_s)

    def test_a_clock_that_gives_no_plain_finite_time_is_refused(self):
        for name, now in (*bad_numbers(1000.0), ("minus_huge", -HUGE), ("negative", -0.001), ("none", None)):
            with self.subTest(name):
                self.refused("bad_clock", now=now)

    def test_a_finite_time_whose_milliseconds_do_not_fit_is_refused(self):
        # 1e308 is finite and 1e308 * 1000 is not; 10**300 is an int no signed field may hold.
        for name, now in (("overflows_when_scaled", 1e308), ("past_u64", 10 ** 300),
                          ("one_past", broker.U64 // 1000 + 1)):
            with self.subTest(name):
                self.refused("bad_clock", now=now)

    def test_a_clock_that_breaks_later_fails_the_check_closed(self):
        now = [1000.0]
        made = broker.CapabilityBroker(("run",), key=b"k" * broker.KEY_BYTES, clock=lambda: now[0])
        grant = made.issue_grant("hand-1", "sid-1", "job-1", "run", 1)
        call = {"hand": "hand-1", "sid": "sid-1", "job": "job-1", "capability": "run", "chunk": 0}
        self.assertTrue(made.check(grant, call)["ok"])
        for name, value in bad_numbers(1000.0):
            with self.subTest(name):
                now[0] = value
                with self.assertRaises(broker.BrokerRefused) as caught:
                    made.check(grant, call)
                self.assertEqual(caught.exception.code, "bad_clock")

    def test_every_time_that_is_taken_signs_a_grant_that_checks(self):
        call = {"hand": "hand-1", "sid": "sid-1", "job": "job-1", "capability": "run", "chunk": 0}
        for now in (0, 0.0, 1000, 1000.5, broker.U64 // 1000):
            for ttl_s in (1, 0.001, broker.MAX_TTL_S, float(broker.MAX_TTL_S)):
                with self.subTest(now=now, ttl_s=ttl_s):
                    made, grant = self.issue(now=now, ttl_s=ttl_s)
                    self.assertLessEqual(grant.issued_at_ms, broker.U64)
                    self.assertTrue(made.check(grant, call)["ok"])


class SocketBoundBoundaries(unittest.TestCase):
    BAD = (*bad_numbers(5.0), ("minus_huge", -HUGE), ("zero", 0), ("negative", -1.0), ("none", None))

    def test_only_a_plain_finite_positive_number_is_a_bound(self):
        for name, bound_s in self.BAD:
            with self.subTest(name):
                self.assertIs(up._finite_positive_budget(bound_s), False)
        for bound_s in (1, 0.5, up.SOCKET_BOUND_S):
            self.assertIs(up._finite_positive_budget(bound_s), True)

    def test_a_bad_bound_never_reaches_the_socket(self):
        with mock.patch.object(up, "_try_connect", return_value=True) as connect:
            for name, bound_s in self.BAD:
                with self.subTest(name):
                    self.assertIs(up.wait_for_socket("unused", bound_s), False)
            connect.assert_not_called()
            self.assertIs(up.wait_for_socket("unused", 5.0), True)

    def test_a_bad_bound_runs_no_command(self):
        runner = mock.Mock(return_value=0)
        with mock.patch.object(up, "sys", types.SimpleNamespace(platform="linux", stdout=None)), \
                mock.patch.object(up, "_emit") as emit:
            for name, bound_s in self.BAD:
                with self.subTest(name):
                    emit.reset_mock()
                    code = up.command(out=object(), runner=runner, report={"checks": []}, bound_s=bound_s,
                                      socket_wait=lambda path, bound: True, environ={})
                    self.assertEqual(code, up.EXIT_REFUSED)
                    self.assertEqual(emit.call_args.args[1]["code"], "unconfirmed")
        runner.assert_not_called()


class FlightTypesBoundaries(unittest.TestCase):
    WRAPS = (("bare", lambda v: v), ("list", lambda v: [v]), ("tuple", lambda v: (v,)), ("dict", lambda v: {"k": v}))

    @staticmethod
    def inside(where, cloned):
        return cloned if where == "bare" else cloned["k"] if where == "dict" else cloned[0]

    def test_a_container_that_only_looks_scalar_is_cloned(self):
        for where, wrap in self.WRAPS:
            for spoof in (SpoofDict(rows=[1]), SpoofList([[1]])):
                with self.subTest(where=where, kind=type(spoof).__name__):
                    cloned = self.inside(where, _types.clone_json_value(wrap(spoof)))
                    self.assertIsNot(cloned, spoof)
                    self.assertIs(type(cloned), dict if isinstance(spoof, dict) else list)

    def test_what_json_cannot_hold_is_refused_wherever_it_lies(self):
        for where, wrap in self.WRAPS:
            with self.subTest(where=where):
                with self.assertRaises(TypeError):
                    _types.clone_json_value(wrap(SpoofObject()))
                for number in (NAN, INF, -INF):
                    with self.assertRaises(ValueError):
                        _types.clone_json_value(wrap(number))

    def test_plain_scalars_keep_their_types(self):
        for where, wrap in self.WRAPS:
            for value in ("t", 1, HUGE, 0.5, True, None):
                with self.subTest(where=where, kind=type(value).__name__):
                    self.assertIs(self.inside(where, _types.clone_json_value(wrap(value))), value)

    def test_a_sample_rate_that_is_not_a_plain_number_in_range_is_refused(self):
        for name, rate in (*bad_numbers(0.5), ("false", False), ("minus_huge", -HUGE), ("over", 1.001),
                           ("negative", -0.1), ("none", None), ("lying", LyingFloat(7.0))):
            with self.subTest(name):
                with self.assertRaisesRegex(ValueError, "hard_pass_sample_rate"):
                    _types.PromotionPolicy(hard_pass_sample_rate=rate)
        for rate in (0, 1, 0.0, 0.08, 1.0):
            self.assertEqual(_types.PromotionPolicy(hard_pass_sample_rate=rate).hard_pass_sample_rate, rate)


def _is_type_call(node) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "type" \
        and len(node.args) == 1


def equality_checks_on_types(source: str) -> list:
    """The lines that compare a type by ``==`` (``in``, ``not in``, ``==``, ``!=``): ``type(x)`` itself, or a name
    the same function bound to it."""
    found = set()
    tree = ast.parse(source)
    for scope in ast.walk(tree):
        if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
            continue
        names = set()
        if not isinstance(scope, ast.Module):
            for node in ast.walk(scope):
                if isinstance(node, ast.Assign) and _is_type_call(node.value):
                    names.update(target.id for target in node.targets if isinstance(target, ast.Name))
                elif isinstance(node, ast.NamedExpr) and _is_type_call(node.value):
                    names.add(node.target.id)
        for node in ast.walk(scope):
            if not isinstance(node, ast.Compare):
                continue
            sides = [node.left, *node.comparators]
            for op, left, right in zip(node.ops, sides, sides[1:]):
                asked = (left,) if isinstance(op, (ast.In, ast.NotIn)) else (left, right)
                if isinstance(op, (ast.In, ast.NotIn, ast.Eq, ast.NotEq)) and any(
                        _is_type_call(side) or isinstance(side, ast.NamedExpr) and _is_type_call(side.value)
                        or isinstance(side, ast.Name) and side.id in names for side in asked):
                    found.add(node.lineno)
    return sorted(found)


class SourceContract(unittest.TestCase):
    def test_the_scan_sees_each_form(self):
        for line in ("type(x) in (int, float)", "type(x) not in KINDS", "type(x) == int", "int != type(x)",
                     "(t := type(x)) in KINDS"):
            with self.subTest(line):
                self.assertEqual(equality_checks_on_types(f"def f(x):\n    return {line}\n"), [2])
        self.assertEqual(equality_checks_on_types("def f(x):\n    t = type(x)\n    return t in KINDS\n"), [3])
        self.assertEqual(equality_checks_on_types("def f(x):\n    t = type(x)\n    return t is int or x in A\n"), [])

    def test_no_module_compares_a_type_by_equality(self):
        for module in MODULES:
            with self.subTest(module.__name__):
                self.assertEqual(equality_checks_on_types(Path(module.__file__).read_text(encoding="utf-8")), [])

    def test_each_module_keeps_to_its_size_and_to_ascii(self):
        for module in MODULES:
            with self.subTest(module.__name__):
                text = Path(module.__file__).read_bytes().decode("ascii")
                self.assertLessEqual(len(text.splitlines()), MAX_LOC)


if __name__ == "__main__":
    unittest.main()
