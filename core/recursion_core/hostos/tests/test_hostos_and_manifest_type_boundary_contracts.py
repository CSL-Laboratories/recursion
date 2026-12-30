"""Type and number boundaries of the escrow, desktop, pre-exec, polyglot ABI and manifest modules.

``type(x) in (int, float)`` compares with ``==``, and a metaclass may define ``__eq__``: a class whose
metaclass always answers True is then taken for any exact type. Every boundary here must compare types
by identity. The forged values below also answer True to every comparison of their own, so nothing but
the type check stands between them and the code behind it. Every test runs the same on each system.

A refusal is read through ``_outcome``, which turns any other exception into a value: a guard that is
taken out fails these tests as an assertion, never as an error.
"""

from __future__ import annotations

import ast
import json
import math
import sys
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path
from unittest import mock

from recursion_core.hostos import _cua_escrow_guards as guards
from recursion_core.hostos import computer_use as desktop
from recursion_core.hostos import cua_escrow as escrow
from recursion_core.hostos import preexec_seam as seam
from recursion_core.plugin_host import polyglot_abi as abi
from recursion_core.plugin_security import manifest as manifests
from recursion_core.plugin_security.errors import Refused as ManifestRefused
from recursion_core.plugin_security.signing import key_id

HARDENED = (guards, desktop, escrow, seam, abi, manifests)
HUGE = 10**400  # past the largest float
UNPRINTABLE = 10**5000  # past the default limit on the digits of a printed int
NAN, INF = math.nan, math.inf
CODES = (desktop.ComputerUseError, escrow.EscrowError, seam.PreExecError, abi.Refused, ManifestRefused)


class _AnyMeta(type):
    __hash__ = type.__hash__

    def __eq__(cls, other):
        return True


class _Agrees:
    """Answers True to every comparison, so only a check of the type itself can refuse it."""

    __slots__ = ()

    def _yes(self, other):
        return True

    __eq__ = __lt__ = __le__ = __gt__ = __ge__ = _yes

    def __hash__(self):
        return 1

    def __repr__(self):
        return "FORGED-REPR"


def _forge(base, *args):
    """An instance of a subclass of ``base`` whose class claims to equal every type."""
    return _AnyMeta("Forged", (_Agrees, base), {})(*args)


def _forgeries(number=1, text="shift", items=("shift",)):
    return {
        "int": _forge(int, number), "float": _forge(float, number), "str": _forge(str, text),
        "list": _forge(list, items), "tuple": _forge(tuple, items),
        "frozenset": _forge(frozenset, items), "object": _forge(object),
    }


def _outcome(fn, *args, **kwargs):
    """``fn``'s answer, or the code of its refusal, or the name of an exception that got away raw."""
    try:
        return "answer", fn(*args, **kwargs)
    except CODES as refusal:
        return "refused", refusal.code
    except Exception as error:  # noqa: BLE001 - a raw exception is a finding, compared as a value
        return "raw", type(error).__name__


TARGET = escrow.TargetBinding(
    pid=31, proc_start_time="start-01", image_sha256="ab" * 32, signer_id="publisher",
    hwnd_or_window_id="window1", chromium_frame_token="f0" * 16, dom_backend_node_id="node1",
    ax_role="button", ax_name_digest="d1" * 32, bbox_dev_px={"x": 100, "y": 160, "w": 120, "h": 40},
    dpi_scale_milli=1000, crop_digest={"alg": "sha256", "hex": "c3" * 32}, ssim_mask_ref="mask1",
)
TOKEN = escrow.CapabilityToken(
    cap_id="cap1", action="click", target=TARGET, params_digest="sha256:" + "0" * 64,
    effect_card_digest="ef" * 32, issued_epoch="e1", issued_at_ms=1000,
)


def _verify(**changes):
    live = asdict(TARGET) | {
        "os": "win32", "topmost_window_id": "window1", "win_verify_trust_ok": True,
        "cert_padding_check_enabled": 1,
    } | changes
    return escrow.verify_five_layers(TOKEN, live, clock_ms=lambda: 1000, budget_ms=600_000)


class _Contract(unittest.TestCase):
    maxDiff = None

    def answers(self, expected, fn, *args, **kwargs):
        self.assertEqual(("answer", expected), _outcome(fn, *args, **kwargs))

    def refuses(self, code, fn, *args, **kwargs):
        self.assertEqual(("refused", code), _outcome(fn, *args, **kwargs))

    def each_forgery_refused(self, code, fn, **shape):
        for base, value in _forgeries(**shape).items():
            with self.subTest(forged=base):
                self.refuses(code, fn, value)


class SourceContract(_Contract):
    def test_no_hardened_module_asks_membership_of_a_type(self):
        exact = {"int", "float", "bool", "str", "bytes", "list", "tuple", "dict", "set", "frozenset"}

        def asks_a_type(node):
            sides = [node.left, *node.comparators]
            called = any(isinstance(s, ast.Call) and isinstance(s.func, ast.Name) and s.func.id == "type"
                         and len(s.args) == 1 for s in sides)
            listed = any(isinstance(n, ast.Name) and n.id in exact
                         for s in node.comparators if isinstance(s, (ast.Tuple, ast.List, ast.Set))
                         for n in s.elts)
            return called or listed

        for module in HARDENED:
            tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
            found = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Compare)
                     and any(isinstance(op, (ast.In, ast.NotIn, ast.Eq, ast.NotEq)) for op in node.ops)
                     and asks_a_type(node)]
            with self.subTest(module=module.__name__):
                self.assertEqual([], found)


class EscrowPixelsContract(_Contract):
    """Layer 5: a changed crop passes only on two exact, bounded numbers."""

    def pixels(self, score, change):
        return _verify(crop_digest={"alg": "sha256", "hex": "d4" * 32},
                       masked_ssim=score, global_changed_fraction=change)

    def test_forged_scores_are_refused(self):
        self.each_forgery_refused("E_CUA_L5_PIXELS", lambda v: self.pixels(v, 0.0))

    def test_forged_changes_are_refused(self):
        self.each_forgery_refused("E_CUA_L5_PIXELS", lambda v: self.pixels(0.99, v), number=0)

    def test_bounds_hold_for_exact_numbers(self):
        for score, change in ((0.97, 0.0), (0.99, 0.0003), (1, 0), (1.0, 0)):
            with self.subTest(score=score, change=change):
                self.answers(None, self.pixels, score, change)
        for bad in (NAN, INF, -INF, HUGE, -HUGE, True, None, "1", 0.9699, 1.0001):
            with self.subTest(score=str(bad)[:12]):
                self.refuses("E_CUA_L5_PIXELS", self.pixels, bad, 0.0)
        for bad in (NAN, INF, -INF, HUGE, -HUGE, False, None, "0", 0.0004, -0.1):
            with self.subTest(change=str(bad)[:12]):
                self.refuses("E_CUA_L5_PIXELS", self.pixels, 0.99, bad)


class EscrowPaddingContract(_Contract):
    """Layer 1 on Windows: the certificate padding check is on only for an exact 1 or True."""

    def test_forged_padding_is_refused(self):
        self.each_forgery_refused("E_CUA_L1_IDENTITY", lambda v: _verify(cert_padding_check_enabled=v))

    def test_padding_keeps_its_exact_meaning(self):
        for good in (1, True):
            with self.subTest(good=good):
                self.answers(None, _verify, cert_padding_check_enabled=good)
        for bad in (0, False, 2, -1, 1.0, NAN, INF, -INF, HUGE, -HUGE, "1", None):
            with self.subTest(bad=str(bad)[:12]):
                self.refuses("E_CUA_L1_IDENTITY", _verify, cert_padding_check_enabled=bad)


class EscrowMintContract(_Contract):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="csl-type-boundary-")
        self.addCleanup(folder.cleanup)
        self.journal = Path(folder.name) / "escrow.json"
        self.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
        sys.set_int_max_str_digits(4300)

    def test_a_count_the_journal_cannot_hold_is_refused_and_changes_nothing(self):
        ledger = escrow.EscrowLedger(self.journal)
        self.answers(2, ledger.mint, 2)
        before = self.journal.read_bytes()
        self.refuses("E_CUA_INVALID_TRANSITION", ledger.mint, UNPRINTABLE)
        self.assertEqual((2, 2), (ledger.issued, ledger.avail))
        self.assertEqual(before, self.journal.read_bytes())
        self.answers(HUGE, ledger.mint, HUGE)  # a large count that prints is still kept exactly
        self.assertEqual(HUGE + 2, escrow.EscrowLedger(self.journal).avail)

    def test_only_an_exact_positive_int_mints(self):
        ledger = escrow.EscrowLedger()
        self.each_forgery_refused("E_CUA_INVALID_TRANSITION", ledger.mint)
        for bad in (True, 1.0, NAN, INF, 0, -HUGE):
            with self.subTest(bad=str(bad)[:12]):
                self.refuses("E_CUA_INVALID_TRANSITION", ledger.mint, bad)
        self.assertEqual(0, ledger.issued)


class DesktopModifiersContract(_Contract):
    def press(self, modifiers):
        return desktop.normalize_action_arguments("key_press", {"key": "a", "modifiers": modifiers})["modifiers"]

    def test_forged_modifiers_are_refused(self):
        self.each_forgery_refused("request_invalid", self.press)

    def test_a_value_that_equals_the_empty_forms_is_not_empty(self):
        class Agreeable(_Agrees):  # an ordinary metaclass: only the value's own == lies
            pass

        self.refuses("request_invalid", self.press, Agreeable())

    def test_exact_modifiers_are_read_as_before(self):
        for raw, want in ((None, []), ("", []), ([], []), ((), []), ("Shift, ctrl", ["ctrl", "shift"]),
                          (["ALT"], ["alt"]), (("meta", "alt"), ["alt", "meta"])):
            with self.subTest(raw=raw):
                self.answers(want, self.press, raw)
        for bad in ({}, frozenset({"alt"}), 1, True, ["alt", 1], "hyper"):
            with self.subTest(bad=bad):
                self.refuses("request_invalid", self.press, bad)


class DesktopTreeContract(_Contract):
    """A tree value that is not exactly a plain scalar leaves only as a short exact str, or redacted."""

    SCALARS = ("int", "float", "str", "frozenset", "object")

    def walk(self, value, **node):
        out = desktop.redact_accessibility_tree({"role": "text", **node, "value": value, "row": [value]})
        return out["value"], out["row"][0]

    def test_forged_scalars_never_pass_through(self):
        forged = _forgeries(text="x" * 99)
        for base in self.SCALARS:
            for got in self.walk(forged[base]):
                with self.subTest(forged=base):
                    self.assertIs(str, type(got))
                    self.assertLessEqual(len(got), 64)

    def test_forged_scalars_of_a_secret_node_are_redacted_under_any_key(self):
        forged = _forgeries(text="hunter2")
        for base in self.SCALARS:
            node = {"role": "password", "bounds": forged[base], "items": [{"bounds": [forged[base]]}]}
            out = desktop.redact_accessibility_tree(node)
            with self.subTest(forged=base):
                self.assertIs(str, type(out["bounds"]))
                self.assertEqual("[REDACTED]", out["bounds"])
                self.assertIs(str, type(out["items"][0]["bounds"][0]))
                self.assertEqual("[REDACTED]", out["items"][0]["bounds"][0])

    def test_a_str_subclass_cannot_choose_what_its_clip_returns(self):
        class Sly(str):
            def __str__(self):
                return self

            def __getitem__(self, index):
                return ["the raw object"]

        for got in self.walk(Sly("y" * 99)):
            self.assertIs(str, type(got))
            self.assertEqual("y" * 64, got)

    def test_a_value_that_cannot_be_printed_is_redacted(self):
        class Mute:
            def __str__(self):
                raise OverflowError("no text")

        self.assertEqual(("answer", ("[REDACTED]", "[REDACTED]")), _outcome(self.walk, Mute()))

    def test_exact_scalars_pass_unchanged(self):
        for value in ("a" * 99, 0, 1, True, False, 1.5, INF, -INF, NAN, HUGE, None):
            for got in self.walk(value):
                with self.subTest(value=str(value)[:12]):
                    self.assertIs(value, got)


class DesktopLimitsContract(_Contract):
    """The screen size and the tree limits are clamped only when they are finite exact numbers."""

    def entries(self):
        def width(value):
            return desktop.normalize_action_arguments("move", {"x": 7, "y": 0}, max_width=value)["x"]

        def height(value):
            return desktop.normalize_action_arguments("move", {"x": 0, "y": 7}, max_height=value)["y"]

        def nodes(value):
            return desktop.redact_accessibility_tree({"id": 7}, max_nodes=value)["id"]

        def depth(value):
            return desktop.redact_accessibility_tree({"id": 7}, max_depth=value)["id"]

        return width, height, nodes, depth

    def test_limits_that_are_not_finite_numbers_are_refused(self):
        for entry in self.entries():
            for bad in (NAN, INF, -INF, True, "9", None):
                with self.subTest(entry=entry.__name__, bad=bad):
                    self.refuses("request_invalid", entry, bad)
            for base, value in _forgeries(number=9, text="9").items():
                with self.subTest(entry=entry.__name__, forged=base):
                    self.refuses("request_invalid", entry, value)

    def test_exact_limits_clamp_as_before(self):
        for entry in self.entries():
            for good in (9, 9.9, HUGE):
                with self.subTest(entry=entry.__name__, good=str(good)[:12]):
                    self.answers(7, entry, good)
        self.refuses("request_invalid", self.entries()[0], -HUGE)  # clamped to 1, so x=7 is off screen
        move = desktop.normalize_action_arguments
        self.refuses("request_invalid", move, "move", {"x": desktop.MAX_SCREEN_DIM + 1, "y": 0}, max_width=HUGE)

    def test_coordinates_are_exact_ints(self):
        def move(x):
            return desktop.normalize_action_arguments("move", {"x": x, "y": 0})["x"]

        self.answers(5, move, 5)
        self.each_forgery_refused("request_invalid", move)
        for bad in (NAN, INF, HUGE, -HUGE, True, 1.0):
            with self.subTest(bad=str(bad)[:12]):
                self.refuses("request_invalid", move, bad)


class DesktopClockContract(_Contract):
    """The per-minute cap holds only while the clock is a finite number."""

    def budget(self, now):
        return desktop.ActionBudget(max_steps=9, max_actions_per_minute=1, clock=lambda: now)

    def test_a_clock_that_is_not_finite_never_spends(self):
        for bad in (INF, -INF, NAN, HUGE, -HUGE, True, None, "1"):
            budget = self.budget(bad)
            for step in ("consume", "check", "snapshot"):
                with self.subTest(bad=str(bad)[:12], step=step):
                    self.refuses("engine_error", getattr(budget, step))

    def test_forged_clock_readings_are_refused(self):
        self.each_forgery_refused("engine_error", lambda v: self.budget(v).consume())

    def test_a_finite_clock_keeps_the_cap(self):
        for now in (0, 5000, 12.5, -3.0):
            budget = self.budget(now)
            with self.subTest(now=now):
                self.assertEqual("answer", _outcome(budget.consume)[0])
                self.refuses("scope_refused", budget.consume)
                self.assertEqual(1, budget.snapshot()["steps_used"])


class PreExecSpecContract(_Contract):
    FIELDS = {"target": sys.executable, "argv": ["run"], "env": {}}

    def read(self, wire: bytes):
        with tempfile.TemporaryFile() as stream:
            stream.write(wire)
            stream.seek(0)
            return seam.read_spec_from_fd(stream.fileno()).keep_fds

    def decoded(self, keep_fds):
        # JSON gives exact types only, so a forged container is handed over where the decoder answers.
        with mock.patch.object(seam.json, "loads", return_value=self.FIELDS | {"keep_fds": keep_fds}):
            return self.read(b"{}")

    def test_forged_descriptor_lists_are_refused(self):
        self.each_forgery_refused("E_PREEXEC_SPEC_INVALID", self.decoded, items=(0, 1))

    def test_exact_descriptor_lists_are_read(self):
        for good in ([0, 1], (0, 1)):
            with self.subTest(good=good):
                self.answers((0, 1), self.decoded, good)
        self.answers((0, 2), self.read, json.dumps(self.FIELDS | {"keep_fds": [0, 2]}).encode())
        self.answers((0, 1, 2), self.read, json.dumps(self.FIELDS).encode())

    def test_descriptors_outside_the_range_are_refused(self):
        for text in ("NaN", "Infinity", "-Infinity", "1e999", "1.0", "true", "-1", "2147483648",
                     "1" + "0" * 400, "1" + "0" * 5000):
            wire = json.dumps(self.FIELDS)[:-1] + ', "keep_fds": [%s]}' % text
            with self.subTest(fd=text[:12]):
                self.refuses("E_PREEXEC_SPEC_INVALID", self.read, wire.encode())
        for base, value in _forgeries().items():
            with self.subTest(forged=base):
                self.refuses("E_PREEXEC_SPEC_INVALID", self.decoded, [value])


class PolyglotAbiContract(_Contract):
    def test_forged_layout_containers_are_refused(self):
        self.each_forgery_refused("layout_mismatch", abi.check_layout, items=abi.FLAT_LAYOUT)
        for good in (abi.FLAT_LAYOUT, list(abi.FLAT_LAYOUT)):
            with self.subTest(good=type(good).__name__):
                self.answers(abi.FLAT_LAYOUT, abi.check_layout, good)

    def test_layout_numbers_are_exact_and_always_named(self):
        for bad in (NAN, INF, True, HUGE, UNPRINTABLE, -UNPRINTABLE, *_forgeries().values()):
            with self.subTest(bad=type(bad).__name__):
                self.refuses("layout_mismatch", abi.check_layout, [bad, *abi.FLAT_LAYOUT[1:]])
                self.refuses("layout_mismatch", abi.check_layout_probe, lambda index, bad=bad: bad)

    def test_a_refusal_never_prints_a_forged_value(self):
        for base, value in _forgeries().items():
            with self.assertRaises(abi.Refused) as raised:
                abi.check_layout([value, *abi.FLAT_LAYOUT[1:]])
            with self.subTest(forged=base):
                self.assertEqual("number 0 is a Forged where the contract has 32", raised.exception.detail)
        for value, words in ((33, "33"), ("33", "'33'"), (b"33", "b'33'"), (True, "a bool")):
            with self.assertRaises(abi.Refused) as raised:
                abi.check_layout([value, *abi.FLAT_LAYOUT[1:]])
            with self.subTest(value=value):
                self.assertEqual(f"number 0 is {words} where the contract has 32", raised.exception.detail)

    def test_forged_name_containers_are_refused(self):
        for made in (abi.Declaration, abi.HostGrant, abi.Admission):
            for field in made.__dataclass_fields__:
                for base, value in _forgeries(items=("clock.read",)).items():
                    with self.subTest(made=made.__name__, field=field, forged=base):
                        self.refuses("bad_name", made, **{field: value})
                for good in (("clock.read",), ["clock.read"], frozenset({"clock.read"})):
                    with self.subTest(made=made.__name__, field=field, good=type(good).__name__):
                        self.answers(frozenset({"clock.read"}), lambda: getattr(made(**{field: good}), field))

    def test_sizes_are_exact_bounded_ints(self):
        self.answers(40 + 2 * (24 + 16), abi.queue_bytes, 16, 2)
        for bad in (NAN, INF, -INF, HUGE, UNPRINTABLE, True, 1.0, *_forgeries().values()):
            with self.subTest(bad=type(bad).__name__):
                self.refuses("bad_value", abi.queue_bytes, bad, 2)
                self.refuses("bad_value", abi.read_response, bytearray(8), 0, bad, 8)


class ManifestReservedContract(_Contract):
    HOST, PREFIX = "venue.example", "venue:"

    def test_forged_containers_are_refused_on_either_side(self):
        reserved = manifests.ReservedEffects
        self.each_forgery_refused("plugin_install_config_invalid",
                                  lambda v: reserved(v, (self.PREFIX,)), items=(self.HOST,))
        self.each_forgery_refused("plugin_install_config_invalid",
                                  lambda v: reserved((self.HOST,), v), items=(self.PREFIX,))
        self.refuses("plugin_install_config_invalid", reserved, {self.HOST}, ())
        self.refuses("plugin_install_config_invalid", reserved, (), {self.PREFIX})

    def test_exact_containers_reserve_as_before(self):
        for kind in (frozenset, tuple, list):
            with self.subTest(kind=kind.__name__):
                word, made = _outcome(manifests.ReservedEffects, kind([self.HOST]), kind([self.PREFIX]))
                self.assertEqual("answer", word)
                self.assertEqual((frozenset({self.HOST}), (self.PREFIX,)), (made.hosts, made.credential_prefixes))
                self.assertTrue(made.host_reserved("api.venue.example:443"))
                self.assertTrue(made.credential_reserved("venue:key"))

    def test_entries_that_are_not_names_are_refused_without_printing_them(self):
        for bad in (UNPRINTABLE, HUGE, NAN, INF, True, *_forgeries().values()):
            for word, args in (("host", ((bad,), ())), ("credential prefix", ((), (bad,)))):
                with self.subTest(word=word, bad=type(bad).__name__):
                    self.refuses("plugin_install_config_invalid", manifests.ReservedEffects, *args)
                    try:
                        manifests.ReservedEffects(*args)
                    except ManifestRefused as refusal:
                        self.assertIn(f"reserved {word} {type(bad).__name__} is not", str(refusal))
        for args in ((("Venue.Example",), ()), ((), ("Venue.Example",))):
            with self.assertRaises(ManifestRefused) as raised:
                manifests.ReservedEffects(*args)
            self.assertIn("'Venue.Example' is not in normal form", str(raised.exception))


class ManifestRevocationContract(_Contract):
    """Order comes back on only for the exact generation the grant cites."""

    def permissions(self, cited, generation):
        key, digest = "ab" * 32, "cd" * 32
        kid = key_id(key)
        plugin = manifests.Manifest("demo.plugin", "1", digest, None, (), key, ("order",), (), (), b"")
        grant = manifests.Grant("demo.plugin", digest, kid, ("order",), order_after_revoked_key=kid,
                                order_after_revocation_generation=cited)
        return manifests.effective_permissions(plugin, "signed", kid, grant, kid, generation)[0]

    def test_generations_are_exact_ints(self):
        self.answers(("order",), self.permissions, 2, 2)
        self.answers(("order",), self.permissions, HUGE, HUGE)
        self.answers(("order",), self.permissions, None, 1)
        for bad in (NAN, INF, 2.0, True, HUGE, *_forgeries(number=2).values()):
            with self.subTest(bad=type(bad).__name__):
                self.answers((), self.permissions, bad, 2)
                self.answers((), self.permissions, 2, bad)
        self.answers((), self.permissions, True, 1)
        self.answers((), self.permissions, None, True)


class ForgeryIsReal(_Contract):
    def test_each_forgery_beats_membership_but_not_identity(self):
        for base, value in _forgeries().items():
            with self.subTest(forged=base):
                self.assertTrue(type(value) in (int, float))
                self.assertFalse(type(value) is int or type(value) is float)


if __name__ == "__main__":
    unittest.main()
