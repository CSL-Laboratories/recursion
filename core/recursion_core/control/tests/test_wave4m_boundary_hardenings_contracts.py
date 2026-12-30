"""Wave-4M boundary contracts: five gaps where a hostile or malformed value got past an exact check.

1. ``plugin_security.hybrid_trust``: a verifier backend is admitted by the identity of its type.
2. ``control.mcp._ext_dispatch``: a server's ``max_deadline_s`` is an exact, finite number in range.
3. ``setup.observe``: git config text is cut into lines where git cuts it, and nowhere else.
4. ``daemon_install.layout``: a NUL byte in the home path is an ``InstallRefused``.
5. ``win32._lpac_pool_guards``: a worker reply holding a non-finite number is refused.

Every test fails on the code before the fixes. Each class ends in a fault injection: the module is built again
from its own source with the old check put back, and the same probe must then show the gap open. A probe that
could not see the gap would fail there. Nothing is skipped: every case is in-process on every platform.
"""

from __future__ import annotations

import json
import math
import os
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.control.mcp import _ext_dispatch
from recursion_core.control.mcp.client import CALL_DEADLINE_S
from recursion_core.daemon_install import layout
from recursion_core.daemon_install.errors import InstallRefused
from recursion_core.plugin_security import hybrid_trust
from recursion_core.setup import observe
from recursion_core.win32 import _lpac_pool_guards, lpac_pool


def _with_old_code(case, module, *swaps):
    """``module`` built again from its source with each ``(new, old)`` swapped back. The real one is untouched."""

    source = Path(module.__file__).read_text(encoding="utf-8")
    for new, old in swaps:
        case.assertEqual(source.count(new), 1, "the hardened code is not in %s: %r" % (module.__name__, new))
        source = source.replace(new, old)
    built = types.ModuleType(module.__name__)
    built.__file__, built.__package__ = module.__file__, module.__package__
    exec(compile(source, module.__file__, "exec"), built.__dict__)  # noqa: S102 - this repository's own source
    return built


# ---------------------------------------------------------------------------------------------------------
# 1. The hybrid trust backend.


def _impostor():
    """A backend whose metaclass says it equals every type, and whose verifiers say yes to everything."""

    class EqualsEverything(type):
        asked = 0

        def __eq__(cls, other):
            EqualsEverything.asked += 1
            return True

        __hash__ = type.__hash__

    class Impostor(metaclass=EqualsEverything):
        def ed25519(self, public, message, signature):
            return True

        def mldsa65(self, public, message, signature):
            return True

    return Impostor(), EqualsEverything


def _forged_verdict(module):
    """What ``module`` answers for an envelope of zero signatures checked by the impostor."""

    base_point = b"\x58" + b"\x66" * 31  # RFC 8032's B: a well-formed Ed25519 key
    key = module.HybridKey(ed25519=base_point, mldsa65=bytes(module.MLDSA65_PUBLIC_BYTES))
    envelope = module.hybrid_envelope(key, bytes(64), bytes(module.MLDSA65_SIGNATURE_BYTES))
    try:
        return module.verify_hybrid(key, module.PURPOSES[0], b"payload", envelope, backend=_impostor()[0])
    except module.Refused as refused:
        return refused.args[0]


class HybridBackendIdentityTests(unittest.TestCase):
    def test_an_impostor_type_is_refused_and_its_metaclass_is_never_asked(self):
        backend, meta = _impostor()
        with self.assertRaises(hybrid_trust.Refused) as caught:
            hybrid_trust._check_backend(backend)
        self.assertEqual(caught.exception.args[0], "hybrid_backend_refused")
        self.assertEqual(meta.asked, 0)
        # The two real backends stay admitted; a subclass of one does not.
        hybrid_trust._check_backend(hybrid_trust.REFERENCE)
        hybrid_trust._check_backend(hybrid_trust.CRYPTOGRAPHY)
        with self.assertRaises(hybrid_trust.Refused):
            hybrid_trust._check_backend(type("Sub", (hybrid_trust.ReferenceBackend,), {})())

    def test_a_forged_envelope_does_not_verify_through_an_impostor(self):
        self.assertEqual(_forged_verdict(hybrid_trust), "hybrid_backend_refused")

    def test_fault_injection_a_containment_check_lets_the_forgery_through(self):
        old = _with_old_code(self, hybrid_trust, (
            "if kind is not ReferenceBackend and kind is not CryptographyBackend:",
            "if kind not in (ReferenceBackend, CryptographyBackend):"))
        self.assertIs(_forged_verdict(old), True)


# ---------------------------------------------------------------------------------------------------------
# 2. The external MCP server's deadline cap.


class _FloatSub(float):
    pass


class _IntSub(int):
    pass


NAN, INF = float("nan"), float("inf")
BAD_DEADLINES = (NAN, -NAN, INF, -INF, True, False, _FloatSub(1.0), _IntSub(1), "1", None, 0, 0.0, -1, -0.5,
                 CALL_DEADLINE_S + 1, 10 ** 400, -10 ** 400)
GOOD_DEADLINES = (1, 1.0, 5e-324, 15.0, CALL_DEADLINE_S, float(CALL_DEADLINE_S))


def _never_opened():
    raise AssertionError("a stream was opened")


def _target(module, deadline):
    return module.AllowlistedMcpServer(
        server_id="srv", transport="pipe", stream_factory=_never_opened, max_deadline_s=deadline)


def _deadline_verdict(module, deadline):
    """``accepted``, ``refused``, or the name of an error that is not the validator's own."""

    try:
        module.validate_server_target(_target(module, deadline))
    except ValueError as refused:
        return "refused" if "max_deadline_s must be in" in str(refused) else str(refused)
    except (ArithmeticError, TypeError) as escaped:
        return type(escaped).__name__
    return "accepted"


class ServerDeadlineTests(unittest.TestCase):
    def test_only_an_exact_finite_number_in_range_is_a_deadline(self):
        verdicts = [(repr(value)[:24], _deadline_verdict(_ext_dispatch, value)) for value in BAD_DEADLINES]
        self.assertEqual(verdicts, [(shown, "refused") for shown, _ in verdicts])
        for value in GOOD_DEADLINES:
            with self.subTest(value=value):
                self.assertEqual(_deadline_verdict(_ext_dispatch, value), "accepted")

    def test_a_nan_deadline_never_reaches_the_bridge_where_min_would_drop_the_cap(self):
        self.assertEqual(min(60.0, NAN), 60.0)  # why it matters: the caller's own deadline wins
        bridge = _ext_dispatch.ExternalMcpBridge()
        with self.assertRaises(ValueError):
            bridge.register_server(_target(_ext_dispatch, NAN))
        with self.assertRaises(ValueError):
            _ext_dispatch.ExternalMcpBridge((_target(_ext_dispatch, NAN),))
        self.assertEqual(bridge.list_servers(), [])
        bridge.register_server(_target(_ext_dispatch, 2.0))
        self.assertEqual([row["server_id"] for row in bridge.list_servers()], ["srv"])

    def test_fault_injection_the_old_range_check_admits_nan_and_bool(self):
        old = _with_old_code(self, _ext_dispatch, (
            "    if (not (type(deadline) is int or type(deadline) is float)\n"
            "            or not 0 < deadline <= CALL_DEADLINE_S or not math.isfinite(deadline)):\n",
            "    if deadline <= 0 or deadline > CALL_DEADLINE_S:\n"))
        for value in (NAN, True, _FloatSub(1.0), _IntSub(1)):
            with self.subTest(value=value):
                self.assertEqual(_deadline_verdict(old, value), "accepted")

    def test_fault_injection_each_part_of_the_check_is_needed(self):
        no_type = _with_old_code(self, _ext_dispatch, (
            "if (not (type(deadline) is int or type(deadline) is float)\n            or not 0 <", "if (not 0 <"))
        self.assertEqual(_deadline_verdict(no_type, True), "accepted")
        self.assertEqual(_deadline_verdict(no_type, NAN), "refused")
        finite_first = _with_old_code(self, _ext_dispatch, (
            "not 0 < deadline <= CALL_DEADLINE_S or not math.isfinite(deadline)",
            "not math.isfinite(deadline) or not 0 < deadline <= CALL_DEADLINE_S"))
        self.assertEqual(_deadline_verdict(finite_first, 10 ** 400), "OverflowError")


# ---------------------------------------------------------------------------------------------------------
# 3. Line endings in a git config.

# Every character ``str.splitlines`` cuts at and git does not. git 2 reads each one, and a CR with no LF after
# it, as part of the value it stands in.
NOT_GIT_LINE_ENDS = ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029", "\r")
NOTHING = {"user_email_present": False, "user_name_present": False}
NAME = {"user_email_present": False, "user_name_present": True}
BOTH = {"user_email_present": True, "user_name_present": True}


def _spoof(mark):
    """One ``core.x`` value (and one comment) that spells a ``[user]`` section after each ``mark``."""

    value = mark.join(("[core]\n\tx = a", "[user]", "name = spoof", "email = spoof\n"))
    comment = mark.join(("# a", "[user]", "name = spoof", "email = spoof\n"))
    return value, comment


def _fooled(module):
    """The marks whose spoof ``module`` takes for a real user section."""

    return [mark for mark in NOT_GIT_LINE_ENDS
            if any(module._allow_git(text.encode("utf-8")) != NOTHING for text in _spoof(mark))]


class GitLineEndingTests(unittest.TestCase):
    def test_a_value_or_comment_cannot_spell_a_user_section(self):
        self.assertEqual(_fooled(observe), [])

    def test_a_value_cannot_add_a_key_to_the_real_user_section(self):
        for mark in NOT_GIT_LINE_ENDS:
            with self.subTest(mark=ascii(mark)):
                for lead in ("\tx = a", "\t; a", "\t# a"):
                    text = "[user]\n%s%sname = spoof\n" % (lead, mark)
                    self.assertEqual(observe._allow_git(text.encode("utf-8")), NOTHING)
                # A header's own comment runs to the end of the line too.
                text = "[user] # a%sname = spoof\n" % mark
                self.assertEqual(observe._allow_git(text.encode("utf-8")), NOTHING)

    def test_the_spoof_is_ignored_while_real_lines_after_it_still_count(self):
        for end in ("\n", "\r\n"):
            for mark in NOT_GIT_LINE_ENDS:
                with self.subTest(end=ascii(end), mark=ascii(mark)):
                    spoofed = "[core]%s\tx = a%s[user]%sname = spoof%s" % (end, mark, mark, end)
                    self.assertEqual(observe._allow_git(spoofed.encode("utf-8")), NOTHING)
                    real = spoofed + end.join(("[user]", "\tname = me", "\temail = me@example.invalid", ""))
                    self.assertEqual(observe._allow_git(real.encode("utf-8")), BOTH)

    def test_a_lone_cr_is_blank_space_before_a_key_and_data_after_it(self):
        # What git reads: a CR after a header is blank space, so the section and its first key still count.
        cases = (("[user]\r\tname = me\n", NAME), ("[core]\r[user]\rname = me\r", NAME),
                 ("[core]\n\tx = a\r[user]\r\tname = spoof\n", NOTHING),
                 ("[user]\n\tname = me\remail = spoof\n", NAME))
        self.assertEqual([observe._allow_git(text.encode("ascii")) for text, _ in cases],
                         [wanted for _, wanted in cases])

    def test_fault_injection_splitlines_is_fooled_by_every_mark(self):
        old = _with_old_code(self, observe, ('in text.split("\\n"):', "in text.splitlines():"))
        self.assertEqual(_fooled(old), list(NOT_GIT_LINE_ENDS))

    def test_fault_injection_a_blind_cut_at_cr_is_fooled_by_cr_alone(self):
        blind = _with_old_code(self, observe, (
            'in text.split("\\n"):', 'in text.replace("\\r\\n", "\\n").replace("\\r", "\\n").split("\\n"):'))
        self.assertEqual(_fooled(blind), ["\r"])


# ---------------------------------------------------------------------------------------------------------
# 4. A NUL byte in the home path.

ROOT = os.path.abspath(os.sep)
NUL_HOMES = tuple(os.path.join(ROOT, *parts) for parts in (("a\0b",), ("\0",), ("missing\0", "b"), ("\0a", "b")))


def _home_verdict(module, home):
    """The refusal's kind and detail, or the name of the error that escaped.

    The walk needs ``os.geteuid``, which Windows lacks, and there ``/`` reads as writable by all. Both are
    stood in for, so the same lines run on every platform; ``os.lstat`` is the real one."""

    with (mock.patch.object(os, "geteuid", create=True, return_value=0),
          mock.patch.object(module, "_trusted_folder")):
        try:
            module.owned_paths(module.Roots(home=home))
        except InstallRefused as refused:
            return refused.kind, refused.detail
        except ValueError as escaped:
            return type(escaped).__name__, ""
    return "accepted", ""


class NulHomeTests(unittest.TestCase):
    def test_a_nul_in_the_home_is_a_refusal_in_printable_words(self):
        for home in NUL_HOMES:
            with self.subTest(home=ascii(home)):
                kind, detail = _home_verdict(layout, home)
                self.assertEqual(kind, "root")
                self.assertIn("NUL byte", detail)
                self.assertTrue(detail.isprintable(), ascii(detail))

    def test_the_refusal_comes_before_any_folder_is_read(self):
        with (mock.patch.object(os, "geteuid", create=True, return_value=0),
              mock.patch.object(os, "lstat", side_effect=AssertionError("a folder was read"))):
            with self.assertRaises(InstallRefused) as caught:
                layout._directory_root(NUL_HOMES[0])
        self.assertEqual(caught.exception.kind, "root")

    def test_fault_injection_without_the_check_the_value_error_escapes(self):
        old = _with_old_code(self, layout, ('if "\\x00" in path:', "if False:"))
        self.assertEqual([_home_verdict(old, home)[0] for home in NUL_HOMES], ["ValueError"] * len(NUL_HOMES))


# ---------------------------------------------------------------------------------------------------------
# 5. Non-finite numbers in a worker's reply.

NON_FINITE = (b"NaN", b"Infinity", b"-Infinity", b"1e999", b"-1e999", b"1.0E+400")
SHAPES = (b"%s", b'{"code": %s}', b'{"a": [1, {"b": %s}]}')


class _PipeBackendMixin:
    """The backend's own ``dispatch`` over real pipes, with a reply already waiting and no native call."""

    def __init__(self, reply):
        self._lock = threading.Lock()
        request_read, request_write = os.pipe()
        reply_read, reply_write = os.pipe()
        os.write(reply_write, reply + b"\n")
        os.close(reply_write)
        self.fds = (request_read, request_write, reply_read)
        self._workers = {1: (0, request_write, reply_read)}
        self.jobs_ended = 0

    def terminate_job(self, slot):
        self.jobs_ended += 1

    def close(self, slots=(), pool_job=0):
        fds, self.fds = self.fds, ()
        for fd in fds:
            os.close(fd)


def _backend(module, reply):
    return type("PipeBackend", (_PipeBackendMixin, module.Win32LpacBackendBase), {})(reply)


def _reply_verdict(module, reply):
    backend = _backend(module, reply)
    try:
        return backend.dispatch(types.SimpleNamespace(worker_handle=1), ("run",))
    except module.LpacRefused as refused:
        return refused.code
    finally:
        backend.close()


def _live(module):
    return [token for token in NON_FINITE if _reply_verdict(module, token) != "E_LPAC_SLOT_QUARANTINED"]


class WorkerReplyTests(unittest.TestCase):
    def test_a_non_finite_number_is_refused_at_any_depth(self):
        for token in NON_FINITE:
            for shape in SHAPES:
                with self.subTest(reply=shape % token):
                    self.assertEqual(_reply_verdict(_lpac_pool_guards, shape % token), "E_LPAC_SLOT_QUARANTINED")
        # Finite numbers, and the same words inside a string, still arrive as they were sent.
        sent = {"f": 1.5, "small": 5e-324, "big": 1.7976931348623157e308, "i": 10 ** 40, "s": "NaN 1e999", "n": None}
        got = _reply_verdict(_lpac_pool_guards, json.dumps(sent).encode("ascii"))
        self.assertEqual(got, sent)
        self.assertEqual([type(value) for value in got.values()], [type(value) for value in sent.values()])

    def test_the_pool_quarantines_the_slot_that_sent_one(self):
        for token in (b"NaN", b"1e999"):
            with self.subTest(token=token):
                backend = _backend(_lpac_pool_guards, b'{"code": %s}' % token)
                pool = lpac_pool.LpacPool(backend, pool_size=1)
                slot = pool.slots[0]
                slot.state, slot.worker_handle = lpac_pool.SlotState.IDLE, 1
                try:
                    with self.assertRaises(lpac_pool.LpacRefused) as caught:
                        pool.run_command(("run",))
                    self.assertEqual(caught.exception.code, "E_LPAC_SLOT_QUARANTINED")
                    self.assertIs(slot.state, lpac_pool.SlotState.QUARANTINED)
                    self.assertEqual(backend.jobs_ended, 1)
                finally:
                    pool.close()

    def test_fault_injection_a_plain_loads_returns_live_non_finite_floats(self):
        old = _with_old_code(self, _lpac_pool_guards, (
            "json.loads(reply, parse_constant=_finite_float, parse_float=_finite_float)", "json.loads(reply)"))
        self.assertEqual(_live(old), list(NON_FINITE))
        self.assertFalse(any(math.isfinite(_reply_verdict(old, token)) for token in NON_FINITE))

    def test_fault_injection_parse_constant_alone_misses_an_overflow(self):
        half = _with_old_code(self, _lpac_pool_guards, (", parse_float=_finite_float)", ")"))
        self.assertEqual(_live(half), [b"1e999", b"-1e999", b"1.0E+400"])


if __name__ == "__main__":
    unittest.main()
