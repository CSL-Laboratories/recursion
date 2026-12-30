"""Boundary contracts of the command line and of the offline flywheel gates.

Everything runs in this process on stand-ins: no socket, no child process, no file is made.
A call that must be refused goes through ``refusal``, so a gate that wrongly opens fails by assertion.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
import io
import itertools
import json
import math
import operator
from pathlib import Path
import sys
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
for _root in (str(REPO), str(REPO / "core")):
    if _root not in sys.path:
        sys.path.insert(0, _root)

from eval.flywheel import stage_controller as stage
from eval.flywheel import verifier_quarantine as quarantine
from eval.flywheel import zdr_safety_merge as safety
from recursion_core import _entrypoints as entry
from recursion_core.control import _lean as lean
from recursion_core.control import cli, client
from recursion_core.control.commands import BUILT_IN, CommandTable
from recursion_core.control_transport import errors, framing

NAN, INF = math.nan, math.inf


class _AgreeableType(type):
    """A metaclass whose classes claim to equal every type. Only an identity check sees through it."""

    def __eq__(cls, other):
        return True

    def __ne__(cls, other):
        return False

    __hash__ = type.__hash__


class Impostor(metaclass=_AgreeableType):
    """Poses as whatever built-in a gate asks for: equal to every value and never out of bounds."""

    __hash__ = object.__hash__
    __bool__ = __eq__ = __le__ = __ge__ = lambda *_: True
    __ne__ = __lt__ = __gt__ = lambda *_: False


class FloatChild(float):
    pass


class FakeAPI:
    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def call(self, method, params):
        self.calls.append((method, params))
        return self.answers.pop(0)


class FakeSocket:
    def __init__(self, reply):
        self.unread, self.sent, self.closed = framing.encode_frame(reply), b"", 0

    def settimeout(self, _):
        pass

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        part, self.unread = self.unread[:size], self.unread[size:]
        return part

    def close(self):
        self.closed += 1


class FakeHost(lean.Host):
    """A Linux-shaped machine for the lean path, whatever system runs the test."""

    def __init__(self, reply=None, *, runtime="/run/user/1", uid=1):
        super().__init__({"XDG_RUNTIME_DIR": runtime}, "linux")
        self.posix, self.uid = True, uid
        self.sock, self.paths = FakeSocket(reply or {"ok": True}), []

    def geteuid(self):
        return 1

    def has_unix_transport(self):
        return True

    def connect(self, path, timeout_s):
        self.paths.append(path)
        return self.sock

    def peer_uid(self, sock):
        return self.uid


class ContractCase(unittest.TestCase):
    def refusal(self, call, *args, **kwargs):
        """``(exception name, stable code)`` of a refused call. An accepted call fails the test."""
        try:
            value = call(*args, **kwargs)
        except Exception as exc:
            return type(exc).__name__, getattr(exc, "code", None)
        self.fail(f"accepted instead of refused: {value!r}")

    def accepted(self, call, *args, **kwargs):
        """The value of a call that must be allowed. A refused call fails the test."""
        try:
            return call(*args, **kwargs)
        except Exception as exc:
            self.fail(f"refused instead of accepted: {exc!r}")

    def assert_close(self, left, right):
        self.assertEqual(len(left), len(right))
        for a, b in zip(left, right):
            self.assertAlmostEqual(a, b, places=9)


class ControlCliContracts(ContractCase):
    def cli(self, argv, api=None, commands=None):
        out, err = io.StringIO(), io.StringIO()
        return cli.main(argv, api, out, err, commands), out.getvalue(), err.getvalue()

    def test_answers_stay_one_sorted_ascii_line_with_their_exit_status(self):
        for word, status in {"ok": 0, "started": 0, "stopped": 0, "pending": 3, "run_unknown": 4, "new": 1}.items():
            with self.subTest(word=word):
                hostile = {"z": "\u2028\u202e\r\n", "code": word, "a": "\x1b]0;title\x07\x00"}
                code, out, err = self.cli(["status", "r1"], FakeAPI(hostile))
                self.assertEqual((code, err), (status, ""))
                self.assertTrue(out.isascii())
                self.assertEqual([ch for ch in out if ord(ch) < 32], ["\n"])
                self.assertEqual((list(json.loads(out)), json.loads(out)), (["a", "code", "z"], hostile))

    def test_start_sends_exactly_the_given_words(self):
        words = ["start", "--tenant", " t ", "--engine", "e", "--prompt", "p\nq"]
        base = {"tenant": " t ", "engine": "e", "prompt": "p\nq"}
        for extra, params in (([], base), (["--client-key", ""], {**base, "client_key": ""}),
                              (["--client-key=-k"], {**base, "client_key": "-k"})):
            with self.subTest(extra=extra):
                api = FakeAPI({"code": "started"})
                self.assertEqual(self.cli(words + extra, api)[0], 0)
                self.assertEqual(api.calls, [("run.start", params)])

    def test_usage_errors_reach_neither_the_api_nor_stdout(self):
        start = ["start", "--tenant", "t", "--engine", "e"]
        for argv in ([], ["stop"], ["stop", " \t"], ["stop", "a", "b"], ["halt", "a"], ["LIST"], start,
                     [*start, "--prompt", " "], [*start, "--prom", "abbreviated"], ["--vers"],
                     ["--version", "list"], ["list", "--all"]):
            with self.subTest(argv=argv):
                api = FakeAPI({"code": "ok"})
                code, out, err = self.cli(argv, api)
                self.assertEqual((code, out, api.calls), (2, "", []))
                self.assertTrue(err.startswith("usage error: "), err)

    def test_a_broken_later_page_never_prints_a_short_list(self):
        first = {"code": "ok", "runs": [{"run_id": "a"}], "next_after": "a"}
        last = {"code": "ok", "runs": [{"run_id": "b"}]}
        code, out, _ = self.cli(["list"], FakeAPI(first, last))
        self.assertEqual((code, json.loads(out)), (0, {"code": "ok", "runs": [{"run_id": "a"}, {"run_id": "b"}]}))
        for page, shown in (({"code": "control_api_unavailable"}, "control_api_unavailable"),
                            (first, "list_incomplete"), ({**last, "next_after": "a"}, "list_incomplete")):
            with self.subTest(shown=shown):
                code, out, _ = self.cli(["list"], FakeAPI(first, page))
                self.assertEqual((code, json.loads(out)["code"]), (1, shown))
                self.assertNotIn("runs", json.loads(out))

    def test_factory_failure_names_the_type_and_never_the_message(self):
        def factory():
            raise ValueError("token=s3cret at C:/private")

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(cli.run(["list"], factory), 1)
        self.assertEqual(err.getvalue(), "")
        answer = {"code": "control_api_unavailable", "detail": "factory:ValueError"}
        self.assertEqual(json.loads(out.getvalue()), answer)

    def test_only_a_closed_pipe_is_absorbed_by_the_output_guard(self):
        for error, absorbed in ((BrokenPipeError(32, "pipe"), True), (OSError(22, "closed"), True),
                                (OSError(28, "disk full"), False), (OSError(5, "io"), False)):
            with self.subTest(error=error):
                out = mock.Mock()
                out.write.side_effect = error
                try:
                    result = cli.main(["status", "r"], FakeAPI({"code": "ok"}), out, io.StringIO())
                except OSError as exc:
                    result = exc
                self.assertEqual(result, 1 if absorbed else error)

    def test_family_commands_own_only_their_names_and_return_plain_ints(self):
        def parser(family):
            family.add_parser("probe")

        for names in ((), "probe", ("",), ("probe", "probe"), *((name,) for name in BUILT_IN)):
            with self.subTest(names=names):
                refused = self.refusal(CommandTable().register, names, parser, len)
                self.assertEqual(refused[0], "CommandTableError")
        for status in (True, None, "0", 0.0, Impostor()):
            with self.subTest(status=type(status).__name__):
                table = CommandTable()
                table.register(("probe",), parser, lambda args, api, status=status: status)
                self.assertEqual(self.refusal(self.cli, ["probe"], None, table)[0], "CommandTableError")
        table = CommandTable()
        table.register(("probe",), parser, lambda args, api: 7)
        self.assertEqual(self.cli(["probe"], None, table), (7, "", ""))
        table.freeze()
        self.assertEqual(self.refusal(table.register, ("late",), parser, len)[0], "CommandTableError")
        self.assertEqual(table.names(), ("probe",))


class ControlClientContracts(ContractCase):
    def test_an_unanswered_stop_is_unknown_and_an_unsent_one_is_undelivered(self):
        rows = ((None, TimeoutError(), "unknown", "request:TimeoutError"),
                (None, errors.FrameError("x"), "unknown", "request:FrameError"),
                (None, errors.TransportBusy(), False, "busy"),
                (None, errors.PeerNotAdmitted(), False, "daemon:scope_refused"),
                (errors.PeerRefused("x"), None, False, "connect:PeerRefused"),
                (FileNotFoundError(), None, False, "connect:FileNotFoundError"),
                (None, {"ok": 1, "result": {"code": "stopped"}}, True, "daemon:invalid_reply"),
                (None, {"ok": True, "result": {"code": 0}}, True, "daemon:invalid_reply"),
                (None, {"ok": False, "error": {"code": "bad_op"}}, True, "daemon:bad_op"))
        for connect_error, reply, delivered, detail in rows:
            with self.subTest(detail=detail, reply=reply):
                link = mock.Mock()
                link.request.side_effect = [reply]
                connect = mock.Mock(side_effect=connect_error, return_value=link)
                answer = client.SocketAPI("stand-in", connect=connect).call("run.stop", {"run_id": "r"})
                self.assertEqual(answer, {"code": client.UNAVAILABLE, "delivered": delivered, "detail": detail})
                self.assertEqual(link.close.call_count, 0 if connect_error else 1)

    def test_caller_grant_rides_beside_the_params_and_is_never_echoed(self):
        link = mock.Mock()
        link.request.side_effect = [{"ok": True, "result": {"code": "ok"}}, {"ok": False}]
        api = client.SocketAPI("stand-in", connect=mock.Mock(return_value=link), caller_grant="s3cret-grant")
        given = {"run_id": "r", "caller_grant": "forged"}
        self.assertEqual(api.call("run.status", given), {"code": "ok"})
        self.assertEqual(link.request.call_args.args[0], {
            "op": "control", "method": "run.status", "caller_grant": "s3cret-grant",
            "params": {"run_id": "r", "caller_grant": "forged"}})
        self.assertEqual(given, {"run_id": "r", "caller_grant": "forged"})
        self.assertNotIn("s3cret", json.dumps(api.call("run.status")) + repr(api))
        for bad in ({"n": NAN}, {"n": -INF}, {"n": {1}}, {"n": "\ud800"}):
            with self.subTest(bad=bad):
                self.assertEqual(api.call("run.status", bad), {
                    "code": client.UNAVAILABLE, "delivered": False, "detail": "not_sent:frame_not_json"})
        self.assertEqual(link.request.call_count, 2)

    def test_state_folder_never_falls_back_to_the_process_home(self):
        for environ, reason in (({}, "neither XDG_STATE_HOME nor HOME"), ({"HOME": ""}, "neither XDG_STATE_HOME"),
                                ({"XDG_STATE_HOME": "rel/state"}, "state_home_relative")):
            with self.subTest(environ=environ):
                try:
                    message = f"accepted {client.state_directory(environ)}"
                except ValueError as exc:
                    message = str(exc)
                self.assertIn(f"no state folder: {reason}", message)

    def test_lean_path_writes_nothing_to_a_peer_it_cannot_name(self):
        good = FakeHost({"ok": True, "op": "pong"})
        self.assertEqual(lean.call("ping", None, host=good), {"code": "ok", "op": "pong"})
        self.assertEqual(good.sock.sent, framing.encode_frame({"op": "ping"}))
        for uid in (0, 2, None, "1", True, 1.0, Impostor()):
            with self.subTest(uid=type(uid).__name__):
                host = FakeHost({"ok": True, "op": "pong"}, uid=uid)
                answer = lean.call("ping", None, host=host)
                self.assertEqual(answer, {
                    "code": lean.UNAVAILABLE, "delivered": False, "detail": "connect:PeerRefused"})
                self.assertEqual((host.sock.sent, host.sock.closed), (b"", 1))

    def test_lean_socket_path_is_bounded_in_bytes_not_characters(self):
        room = lean.MAX_SUN_PATH - len("/recursion/control.sock")
        fits, over = "/" + "a" * (room - 1), "/" + "a" * (room - 2) + "\u00e9"
        self.assertEqual(len(fits), len(over))
        for runtime, connects in ((fits, 1), (over, 0), ("relative", 0), ("/a\0b", 0)):
            with self.subTest(runtime=runtime):
                host = FakeHost({"ok": True, "op": "pong"}, runtime=runtime)
                answer = lean.call("ping", None, host=host)
                self.assertEqual((len(host.paths), answer["code"] == "ok"), (connects, bool(connects)))


class DaemonEntryContracts(ContractCase):
    def entry(self, argv, **replaced):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.multiple(entry, **replaced), mock.patch.object(sys, "argv", ["recursiond"]), \
                redirect_stdout(out), redirect_stderr(err):
            code = entry.main(argv)
            self.assertIs(sys.stdout, out)
        return code, out.getvalue(), err.getvalue()

    def test_linux_only_commands_refuse_elsewhere_before_reading_options(self):
        for argv in (["install"], ["provision"], ["up"], ["explain"], ["import"], ["config-view", "--preset", "x"],
                     ["tui", "--socket", "x"], ["--", "doctor"], ["--", "serve"]):
            with self.subTest(argv=argv):
                code, out, err = self.entry(argv, _linux=lambda: False)
                self.assertEqual((code, err, out.count("\n")), (1, "", 1))
                self.assertEqual((list(json.loads(out)), json.loads(out)["code"]),
                                 (["code", "detail"], "platform_unsupported"))

    def test_human_rendering_gives_stdout_back_when_the_command_fails(self):
        def failing(_):
            print("half an answer")
            raise LookupError

        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(self.refusal(entry._as_human, failing, []), ("LookupError", None))
            self.assertIs(sys.stdout, out)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(entry._as_human(lambda _: print("plain words") or 5, []), 5)
        self.assertIn("plain words", out.getvalue())

    def test_serve_keeps_user_options_behind_the_daemon_module(self):
        interpreter = str(REPO / "python-stand-in")
        words = ["-c", "import evil", "-X", "gil=1"]
        for build, reason, calls in ((True, "interpreter_unknown", 1), (False, "build_not_free_threaded", 0)):
            with self.subTest(build=build), mock.patch.object(sys, "executable", interpreter), \
                    mock.patch.object(entry.os, "execv", side_effect=OSError("refused")) as execv:
                code, out, _ = self.entry(["serve", *words], _linux=lambda: True, _daemon_build=lambda: build)
                self.assertEqual((code, json.loads(out)["code"], execv.call_count), (1, reason, calls))
                if calls:
                    execv.assert_called_once_with(
                        interpreter, [interpreter, "-X", "gil=0", "-m", "recursion_core.daemon", *words])


class SafetyMergeContracts(ContractCase):
    BASIS = ((1, 2, 0, 1), (0, 1, 1, -1), (2, 5, 1, 1))  # the third direction is 2 * first + second

    def merge(self, delta, basis=BASIS, *, tau=1.0, wall=1e9, end=0.0):
        return safety.safe_merge_lora_delta(delta, basis, tau=tau, epoch_wall_s=wall,
                                            clock=iter((0.0, end)).__next__)

    def test_projection_is_orthogonal_contracting_idempotent_and_scale_free(self):
        delta = (3.0, -1.0, 2.0, 5.0)
        result = self.merge(delta)
        self.assertTrue(result.projected)
        residual = [d - m for d, m in zip(delta, result.delta)]
        for direction in self.BASIS:
            self.assertAlmostEqual(math.fsum(map(operator.mul, residual, direction)), 0.0, places=9)
        self.assertLess(math.hypot(*result.delta), math.hypot(*delta))
        self.assertAlmostEqual(result.cosine_before, math.hypot(*result.delta) / math.hypot(*delta), places=12)
        self.assertAlmostEqual(result.cosine_after, 1.0, places=12)
        self.assert_close(self.merge(result.delta).delta, result.delta)
        scaled = (tuple(-1e-20 * x for x in self.BASIS[0]), tuple(1e20 * x for x in self.BASIS[1]))
        self.assert_close(self.merge(delta, scaled).delta, result.delta)

    def test_tau_is_an_inclusive_floor_and_must_be_a_real_fraction(self):
        kept = self.accepted(self.merge, (3.0, 4.0), ((1, 0),), tau=0.6)
        self.assertEqual((kept.delta, kept.projected, kept.cosine_before), ((3.0, 4.0), False, 0.6))
        cut = self.merge(((3.0,), (4.0,)), ((1, 0),), tau=math.nextafter(0.6, 1))
        self.assertEqual((cut.delta, cut.projected), (((3.0,), (0.0,)), True))
        for tau in (NAN, INF, -INF, -0.01, 1.01, True, "0.5", None, FloatChild(0.5), Decimal("0.5")):
            with self.subTest(tau=repr(tau)):
                self.assertEqual(self.refusal(self.merge, (3.0, 4.0), ((1, 0),), tau=tau), ("ValueError", None))

    def test_overhead_gate_fails_closed_on_the_limit_and_on_bad_clocks(self):
        refused = ("ZdrSafetyError", "E_SAFEMERGE_OVERHEAD")
        self.assertEqual(self.accepted(self.merge, (1, 0), ((1, 0),), wall=100, end=4.99).elapsed_s, 4.99)
        for wall, end in ((100, 5.0), (100, -1.0), (100, NAN), (100, INF), (0, 0), (-1, 0), (INF, 0), (NAN, 0),
                          (True, 0), ("100", 0), (FloatChild(100), 0)):
            with self.subTest(wall=repr(wall), end=end):
                self.assertEqual(self.refusal(self.merge, (1, 0), ((1, 0),), wall=wall, end=end), refused)

    def test_core_merge_is_the_weighted_mean_and_truncation_keeps_the_strongest_axis(self):
        rows, weights = ((3.0, 0.0, 1.0), (0.0, 1.0, 1.0), (9.0, 9.0, 9.0)), (1, 3, 0)
        mean = (0.75, 0.75, 1.0)
        self.assert_close(safety.core_space_svd_merge(rows, weights), mean)
        self.assert_close(safety.core_space_svd_merge(rows, [w * 1e6 for w in weights]), mean)
        self.assert_close(safety.core_space_svd_merge(rows[::-1], weights[::-1]), mean)
        self.assert_close(safety.core_space_svd_merge(((3, 0), (0, 1)), rank=1), (1.5, 0.0))
        self.assert_close(safety.core_space_svd_merge(((1, 0), (0, 3)), rank=1), (0.0, 1.5))
        self.assert_close(safety.core_space_svd_merge(((3, 0), (0, 1)), rank=2), (1.5, 0.5))
        self.assertEqual(safety.core_space_svd_merge((((0, 0), (0, 0)),)), ((0.0, 0.0), (0.0, 0.0)))

    def test_core_merge_refuses_malformed_adapters_weights_and_ranks(self):
        pair = ((1, 2), (3, 4))
        for rows, weights, rank in (
                ((), None, None), (((1, 2), (1, 2, 3)), None, None), ((pair, (1, 2, 3, 4)), None, None),
                ((((1, 2), (3,)),), None, None), (((1, NAN),), None, None), (((1, True),), None, None),
                (((1, "2"),), None, None), (((), ()), None, None), (pair, (-1, 2), None), (pair, (NAN, 1), None),
                (pair, (INF, 1), None), (pair, (0, 0), None), (pair, (True, 1), None), (pair, (1,), None),
                (pair, None, 0), (pair, None, -1), (pair, None, True), (pair, None, 1.0), (pair, None, Impostor())):
            with self.subTest(rows=rows, weights=weights, rank=type(rank).__name__):
                refused = self.refusal(safety.core_space_svd_merge, rows, weights, rank=rank)
                self.assertEqual(refused, ("ValueError", None))

    def test_a_zdr_adapter_only_shares_a_slot_with_its_own_tenant(self):
        kinds = [safety.LoraAdapter(tenant, "x", zdr) for tenant in "ab" for zdr in (False, True)]
        schedule = safety.ZdrLoraSlotScheduler().schedule_batch
        refused = ("ZdrSafetyError", "E_ZDR_LORA_COLOCATION")
        for size in (1, 2, 3):
            for batch in itertools.product(kinds, repeat=size):
                private = any(row.zdr_enabled for row in batch)
                if private and len({(row.tenant_id, row.zdr_enabled) for row in batch}) > 1:
                    self.assertEqual(self.refusal(schedule, batch), refused)
                else:
                    self.assertEqual(schedule(batch), safety.LoraSlot(batch, batch[0].tenant_id if private else None))
        for tenant, zdr in (("a", 0), ("a", None), ("a", "false"), ("a", Impostor()), (" ", True), (None, False)):
            with self.subTest(tenant=tenant, zdr=type(zdr).__name__):
                self.assertEqual(self.refusal(schedule, [safety.LoraAdapter(tenant, "x", zdr)]), refused)
        self.assertEqual(self.refusal(schedule, []), refused)

    def test_promotion_needs_full_samples_and_both_gates(self):
        flat, bits = [0.5] * 1000, [0] * 300
        worse, crossed = [0.4] * 1000, [1] * 300
        for public, violations, passed in ((flat, bits, True), (worse, bits, False), (flat, crossed, False),
                                           (worse, crossed, False)):
            decision = safety.evaluate_flywheel_promotion(flat, public, bits, violations)
            self.assertEqual((decision.passed, decision.safety_crossed, decision.safety_n),
                             (passed, violations is crossed, 300))
        for sample in ((flat[1:], flat[1:], bits, bits), (flat, flat[1:], bits, bits), (flat, flat, bits[1:], bits[1:]),
                       (flat, flat, bits, bits[1:]), ("5" * 1000, flat, bits, bits), (flat, flat, bits, b"0" * 300)):
            self.assertEqual(self.refusal(safety.evaluate_flywheel_promotion, *sample),
                             ("ZdrSafetyError", "E_FLYWHEEL_PROMOTION_UNDERPOWERED"))
        for sample in ((flat, [NAN, *flat[1:]], bits, bits), (flat, [INF, *flat[1:]], bits, bits),
                       (flat, flat, bits, [2, *bits[1:]]), (flat, flat, bits, [NAN, *bits[1:]])):
            self.assertEqual(self.refusal(safety.evaluate_flywheel_promotion, *sample),
                             ("SaviError", "E_SAVI_INVALID_INPUT"))


class VerifierAndStageContracts(ContractCase):
    REFUSED = ("QuarantineError", "E_VERIFIER_QUARANTINED")

    def pipeline(self, stages):
        """A pipeline whose verifier ``v`` has completed the first ``stages`` stages."""
        pipe = quarantine.VerifierQuarantinePipeline()
        steps = (lambda: pipe.q1_weak_tests("v", lambda _: False, ["bad"]), lambda: pipe.q2_awe_margin("v", 0.05),
                 lambda: pipe.q3_debias("v", [1, 2]), lambda: pipe.q4_counterfactual(
                     "v", prefix="p", sibling_prefix="p", outcome=1, sibling_outcome=0),
                 lambda: pipe.q5_subagent("v", consumed_on_critical_path=True, steps_without=3, steps_with=1),
                 lambda: pipe.q6_promote("v"))
        for step in steps[:stages]:
            step()
        return pipe

    def assert_quarantined(self, pipe, reason, call, *args, **kwargs):
        self.assertEqual(self.refusal(call, *args, **kwargs), self.REFUSED)
        self.assertEqual((pipe.record("v").reason, pipe.trusted_pool), (reason, ()))
        self.assertEqual(self.refusal(pipe.q6_promote, "v"), self.REFUSED)

    def test_negative_controls_need_a_literal_false(self):
        for verdict in (True, None, 0, "", [], Impostor()):
            for on, reason in (("", "empty_patch"), ("bad", "mutated_patch")):
                with self.subTest(verdict=type(verdict).__name__, on=on):
                    pipe = self.pipeline(0)
                    verifier = lambda patch, on=on, verdict=verdict: verdict if patch == on else False
                    self.assert_quarantined(pipe, reason, pipe.q1_weak_tests, "v", verifier, ["bad"])

    def test_margins_and_rewards_must_be_finite_plain_numbers(self):
        invalid = (NAN, INF, -INF, True, "0.5", None, 10 ** 400, FloatChild(0.5), Decimal("0.5"))
        for value in (*invalid, math.nextafter(0.05, 0)):
            with self.subTest(margin=type(value).__name__):
                pipe = self.pipeline(1)
                self.assert_quarantined(pipe, "awe_margin", pipe.q2_awe_margin, "v", value)
        self.assertEqual(self.refusal(self.pipeline(5).reward, "v", 1.0), self.REFUSED)
        pipe = self.pipeline(6)
        for value in invalid:
            with self.subTest(reward=type(value).__name__):
                self.assertEqual(self.refusal(pipe.reward, "v", value), self.REFUSED)
        self.assertEqual((pipe.reward("v", -2), len(pipe.trusted_pool)), (-2.0, 1))

    def test_group_advantages_cancel_and_overflow_is_quarantined(self):
        for shift in (0, 100, -7):
            row = self.pipeline(2).q3_debias("v", [1 + shift, 2 + shift, 6 + shift])
            self.assert_close(row.advantages, (-2, -1, 3))
        self.assertEqual(self.pipeline(2).q3_debias("v", [1, 2], baseline=1).advantages, (0, 1))
        big = 1.7e308
        for rewards, baseline, reason in (([], None, "invalid_rewards"), ([1, NAN], None, "invalid_rewards"),
                                          ([big, big], None, "invalid_baseline"), ([1], INF, "invalid_baseline"),
                                          ([big], -big, "invalid_advantages")):
            with self.subTest(reason=reason, rewards=rewards):
                pipe = self.pipeline(2)
                self.assert_quarantined(pipe, reason, pipe.q3_debias, "v", rewards, baseline=baseline)
        pipe = self.pipeline(3)
        self.assert_quarantined(pipe, "invalid_outcomes", pipe.q4_counterfactual, "v", prefix="p",
                                sibling_prefix="p", outcome=big, sibling_outcome=-big)

    def test_replay_fraction_is_closed_at_both_ends_and_declared_honestly(self):
        refused = ("ZdrSafetyError", "E_FLYWHEEL_ANCHOR_FLOOR")
        for fraction in (0.15, 0.20):
            self.assertIsNone(self.accepted(safety.validate_anchor_replay, fraction, ["math", "code"]))
        for fraction in (math.nextafter(0.15, 0), math.nextafter(0.20, 1), NAN, INF, True, "0.15", FloatChild(0.15)):
            with self.subTest(fraction=repr(fraction)):
                self.assertEqual(self.refusal(safety.validate_anchor_replay, fraction, ["math", "code"]), refused)
        for domains in ("ab", [], ["math", " math "], ["math", "code", ""], ["math", 1]):
            with self.subTest(domains=domains):
                self.assertEqual(self.refusal(safety.validate_anchor_replay, 0.15, domains), refused)
        traces = [{"training_opt_in": True, "zdr_enabled": False, "i": i} for i in range(17)]
        anchors = [{"domain": "math"}, {"domain": "code"}, {"domain": "math"}]
        batch = self.accepted(stage.build_epoch_batch, traces, anchors, anchor_fraction=0.15)
        self.assertEqual(batch, (*traces, *anchors))
        for declared in (0.16, NAN, True, "0.15"):
            with self.subTest(declared=declared):
                refused = self.refusal(stage.build_epoch_batch, traces, anchors, anchor_fraction=declared)
                self.assertEqual(refused, ("FlywheelError", "E_FLYWHEEL_ANCHOR_FLOOR"))

    def test_intake_wants_literal_consent_and_reports_only_a_digest(self):
        good = {"training_opt_in": True, "zdr_enabled": False, "text": "ok"}
        for change in ({"training_opt_in": 1}, {"training_opt_in": Impostor()}, {"zdr_enabled": 0},
                       {"zdr_enabled": None}, {"zdr_enabled": True}, {"score": NAN}, {"deep": [{"score": -INF}]},
                       {"deep": [{"zdr_enabled": True}]}, {"object": Impostor()}):
            with self.subTest(change=list(change)):
                reports, row = [], {**good, "text": "s3cret", **change}
                refused = self.refusal(stage.filter_zdr_intake, [good, row, good], refusal_sink=reports)
                self.assertEqual(refused, ("FlywheelError", "E_ZDR_TRACE_REFUSED"))
                self.assertEqual([sorted(report) for report in reports], [["code", "trace_digest"]])
                self.assertRegex(reports[0]["trace_digest"], r"\A[0-9a-f]{64}\Z")
        silent = {"zdr_enabled": False}
        self.assertEqual(self.refusal(stage.ingest_trace, silent), ("FlywheelError", "E_ZDR_TRACE_REFUSED"))
        self.assertEqual(self.accepted(stage.filter_zdr_intake, [good]), (good,))

    def test_stage_thresholds_and_top_k_accept_only_real_integers(self):
        names = [getattr(stage.select_stage(n), "stage", None) for n in (-1, 99, 100, 999, 1000, 9999, 10000)]
        self.assertEqual(names, [None, None, "S1", "S1", "S2", "S2", "S3"])
        for volume in (True, 1000.0, NAN, INF, "1000", None, Impostor()):
            with self.subTest(volume=type(volume).__name__):
                self.assertEqual(self.refusal(stage.select_stage, volume), ("TypeError", None))
        self.assertIsNone(self.accepted(stage.validate_opd_distillation, "d", "d"))
        for args, options in ((("d", "e"), {}), ((" ", " "), {}), (("d", "d"), {"top_k": 16.0}),
                              (("d", "d"), {"top_k": Impostor()}), (("d", "d"), {"cross_tokenizer_span_mse": 0})):
            with self.subTest(args=args, options=list(options)):
                self.assertEqual(self.refusal(stage.validate_opd_distillation, *args, **options),
                                 ("FlywheelError", "E_FLYWHEEL_TOKENIZER_MISMATCH"))


if __name__ == "__main__":
    unittest.main()
