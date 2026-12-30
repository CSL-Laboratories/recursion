"""The fast paths of the desktop's sanitize() and of conformance.rules.text_of, and what an effect card refuses.

Each fast path is held to the slow path it stands in for: OutputSanitizer.feed(), which sanitize() calls, to a
step for each character, and text_of and canonical_v0 to the plain walk of each member they replaced, over fixed
edge cases and seeded random values. That walk is written out below (plain_text_of, plain_canonical_v0) and takes
nothing from conformance.rules but its refusal, so a change there cannot move what it is held to. An effect card
is held to approving in the states it knows and in no other, and to drawing its target on one row.

RECURSION_RUN_BENCH=1 also measures each fast path against that slow path and prints the figures; no speed is
asserted.
"""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for entry in (str(ROOT), str(ROOT / "core")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from conformance import rules  # noqa: E402
from recursion_core.gui.workspace_views_core import SANITIZE_JS  # noqa: E402

NODE = shutil.which("node")
BENCH = os.environ.get("RECURSION_RUN_BENCH") == "1"
SEED = 0x57344C
FUZZ_VALUES = 32000

# The answer of a call, or what it threw: a refusal must be the same refusal.
JS_COMMON = r"""
import { OutputSanitizer, field, sanitize } from "./desktop/ui/js/sanitize.js";
// The state machine alone: a step for each character, never feed() and its fast path.
function slow(text) {
  const s = new OutputSanitizer(), out = [];
  for (const ch of "" + text) s.step(ch, out);
  return out.join("") + s.flush();
}
function outcome(run) { try { return ["value", run()]; } catch (e) { return ["threw", e.name, e.message]; } }
function differs(a, b) { return a.length !== b.length || a.some((part, i) => !Object.is(part, b[i])); }
"""

JS_FUZZ = JS_COMMON + r"""
let checked = 0, fast = 0;
const mismatches = [];
function check(text) {
  checked += 1;
  const got = outcome(() => sanitize(text)), want = outcome(() => slow(text));
  if (typeof text === "string" && got[1] === text) fast += 1;
  if (differs(got, want) && mismatches.length < 5) mismatches.push([JSON.stringify(text) ?? String(text), got, want]);
  if (typeof text !== "string") return;
  // A clean piece fed while an escape, a CR or half of a pair is pending must not take the fast path.
  for (const cut of [1, text.length >> 1, text.length - 1]) {
    const s = new OutputSanitizer();
    const split = s.feed(text.slice(0, cut)) + s.feed(text.slice(cut)) + s.flush();
    if (split !== want[1] && mismatches.length < 5) mismatches.push([JSON.stringify(text), "cut " + cut, split, want]);
  }
}
const points = [];
for (let o = 0; o <= 0x2fff; o++) points.push(o);
points.push(0xd800, 0xdbff, 0xdc00, 0xdfff, 0xe000, 0xf8ff, 0xfe00, 0xfe0f, 0xfeff, 0xffa0, 0xfff9, 0xfffd, 0xffff,
  0x10000, 0x1f600, 0x1d173, 0xe0001, 0xe0100, 0xe01ef, 0xf0000, 0x10ffff);
for (const o of points) {
  const ch = String.fromCodePoint(o);
  for (const text of [ch, "a" + ch, ch + "a", "a\n" + ch + "\nb", "\x1b" + ch + "x", "\r" + ch]) check(text);
}
// Halves of a pair on their own, reversed and split by text; a "$" that matched before a last line end would
// let the texts after them through.
for (const text of ["", "\n", "\n\n", "a\n", "a\r", "a\r\n", "a\t\n", "\x7f\n", "\x00\n", "\ud83d", "\ude00", "\ude00\ud83d",
  "\ud83da\ude00", "\ud83d\ude00", "a\ud83d", "\u202e\n", "\u202eabc\u202c", "\u2066x\u2069\n", "\x1b]52;c;QQ==\x07",
  "\x1b[31mred\x1b[0m", "\x1b", "\x9b", "a\u2028", "a\u2029\n"]) check(text);
const hostile = { toString() { throw new RangeError("no text"); } };
for (const value of [undefined, null, true, false, 0, -0, 1.5, NaN, Infinity, 12n, [], ["a", "\x1b"], ["a\n"], {},
  hostile, Symbol("s"), Object.create(null), new String("abc"), new String("a\x1b"), () => 1, /a/,
  { toString: () => "text", length: 4 }, { toString: () => "\u202e" }]) check(value);
// A seeded generator (mulberry32), so a failure is the same failure again.
let state = Number(process.argv.at(-1));
function next(below) {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) % below;
}
const special = [0x1b, 0x0a, 0x0d, 0x09, 0x07, 0x18, 0x5b, 0x5d, 0x5c, 0x9b, 0x9c, 0x7f, 0xd83d, 0xde00, 0x202e, 0x200b];
for (let i = 0; i < 30000; i++) {
  const clean = i % 3 === 0, units = [];
  for (let n = next(24); n > 0; n--) {
    const pick = clean ? 0 : next(4);
    if (pick === 0) units.push(next(12) ? 0x20 + next(0x5f) : 0x0a);
    else if (pick === 1) units.push(special[next(special.length)]);
    else units.push(next(pick === 2 ? 0x3000 : 0x10000));
  }
  check(String.fromCharCode(...units));
}
process.stdout.write(JSON.stringify({ checked, fast, mismatches }));
"""

JS_CARD = JS_COMMON + r"""
import { fakeDocument } from "./desktop/tests/js/support.mjs";
import { renderEffectCard } from "./desktop/ui/js/effect_card.js";
globalThis.document = fakeDocument;
const model = { card_id: "1", card_digest: "sha256:" + "a".repeat(64), params_digest: "sha256:" + "b".repeat(64),
  action: "fs.write", gate: { kind: "filesystem", risk: "low" }, reversible: true, binding: {}, params_rows: [] };
async function draw(change, target = { ref: "a.txt" }) {
  const root = fakeDocument.createElement("aside"), decisions = [];
  renderEffectCard({ ...model, target: { kind: "file", ...target }, ...change }, root,
    { onDecision: ({ decision }) => decisions.push(decision) });
  const [deny, approve] = root.find((el) => el.tagName === "BUTTON");
  const disabled = approve.disabled;
  await approve.click();
  await deny.click();
  const terms = root.find((el) => el.tagName === "DT"), values = root.find((el) => el.tagName === "DD");
  return { disabled, decisions, target: values[terms.findIndex((el) => el.textContent === "Target")].textContent,
    explained: root.textContent.includes("Unrecognized approval state.") };
}
const known = {}, unknown = [];
known.absent = await draw({});
for (const state of ["READY", "ARMED", "COOLDOWN", "REREAD"]) known[state] = await draw({ hem05_state: state });
for (const state of ["LOCKED", "ready", "READY ", "READY\n", "", null, 0, false, true, 1, ["READY"], {}, "constructor",
  "__proto__", "size"]) unknown.push([String(JSON.stringify(state)), await draw({ hem05_state: state })]);
const targets = [];
for (const ref of ["a\nb", "a\rb", "a\r\nb", "\n", "\r", "a\n\nReversible", "plain.txt", "\u202etxt", undefined, 7])
  targets.push([String(ref), (await draw({}, { ref })).target, field(String(ref))]);
process.stdout.write(JSON.stringify({ known, unknown, targets }));
"""

JS_BENCH = JS_COMMON + r"""
const line = "  const total = rows.reduce((sum, row) => sum + row.count, 0); // 42 items\n";
const size = 256 * 1024;
const texts = { clean: line.repeat(Math.ceil(size / line.length)).slice(0, size) };
texts.dirty_tail = texts.clean.slice(0, -1) + "\u202e";
texts.short = "run-0123456789abcdef";
function median(run, rounds, calls) {
  const took = [];
  for (let r = 0; r < rounds; r++) {
    const start = process.hrtime.bigint();
    for (let c = 0; c < calls; c++) run();
    took.push(Number(process.hrtime.bigint() - start) / calls);
  }
  return took.sort((a, b) => a - b)[rounds >> 1];
}
const out = {};
for (const [name, text] of Object.entries(texts)) {
  const calls = name === "short" ? 20000 : 1;
  let sink = 0;
  const before = () => { sink += slow(text).length; }, after = () => { sink += sanitize(text).length; };
  median(before, 10, calls); median(after, 10, calls);
  out[name] = [median(before, 41, calls), median(after, 41, calls)];
}
process.stdout.write(JSON.stringify(out));
"""


def run_node(script: str, *args: str) -> dict:
    done = subprocess.run([NODE, "--input-type=module", "-e", script, "--", *args], cwd=ROOT, capture_output=True,
                          encoding="utf-8", timeout=120)
    if done.returncode != 0:
        raise AssertionError("node failed:\n" + done.stderr[-4000:])
    return json.loads(done.stdout)


class Same(type):
    """A metaclass whose classes say they equal every type, and hash as int does."""

    def __eq__(cls, other):
        return True

    def __hash__(cls):
        return hash(int)


class Spoof(metaclass=Same):
    def __repr__(self):
        return "7"

    def __eq__(self, other):
        return False

    def __lt__(self, other):
        return False

    def __abs__(self):
        return self


class Text(str):
    pass


class Whole(int):
    pass


class Listed(list):
    pass


class Mapped(dict):
    pass


def outcome(call, *args):
    try:
        return "value", call(*args)
    except RecursionError:
        return ("RecursionError",)
    except Exception as exc:  # the same refusal is part of the contract, whatever it is
        return type(exc).__name__, str(exc)


LEAVES = (None, True, False, 0, -1, 1, 2**53, -(2**53), 10**30, 0.0, -0.0, 1.0, 1.5, 1e-7, 1e21, 5e-324, float("nan"),
          float("inf"), float("-inf"), "", "a", "\x00\x1f\x7f", "\"\\/\b\f\n\r\t", "\u00e9", "\u2028", "\ud800",
          "\udc00\ud800", "\ue000", "\U0001f600", Text("sub"), Whole(3), b"x", (1, "a"), (), {1}, 1j)
KEYS = ("", "a", "b", "A", "a b", "\n", "\"", "\x7f", "10", "9", "\u00e9", "\ue000", "\U0001f600", "\ud800", Text("t"), 1, None)


def random_value(rng: random.Random, plain: bool, depth: int = 0):
    """A value; a plain one is of the kinds the fast path takes, any other may hold each kind it must not."""
    kind = rng.randrange(10)
    if depth >= 5 or kind < 4:
        pick = rng.randrange(3)
        if pick == 0:
            return rng.choice(LEAVES[:9] + LEAVES[19:29]) if plain else rng.choice(LEAVES + (Spoof(), Spoof))
        if pick == 1:
            return rng.randrange(-(10**rng.randrange(1, 40)), 10**6)
        return "".join(chr(rng.choice((rng.randrange(0x80), rng.randrange(0x3000), rng.randrange(0x110000))))
                       for _ in range(rng.randrange(6)))
    size = rng.randrange(5)
    if kind < 7:
        items = [random_value(rng, plain, depth + 1) for _ in range(size)]
        return items if plain or rng.randrange(8) else rng.choice((tuple, Listed))(items)
    out = {}
    for _ in range(size):
        key = "".join(chr(rng.randrange(0x80)) for _ in range(rng.randrange(4)))
        out[key if plain or rng.randrange(6) else rng.choice(KEYS)] = random_value(rng, plain, depth + 1)
    return out if plain or rng.randrange(8) else Mapped(out)


class SanitizeContract(unittest.TestCase):
    def test_both_copies_carry_the_guarded_fast_path_and_are_one_text(self) -> None:
        raw = (ROOT / "desktop" / "ui" / "js" / "sanitize.js").read_bytes()
        self.assertEqual(SANITIZE_JS.encode("ascii"), raw)
        self.assertNotIn(b"\r", raw)
        self.assertEqual(raw.count(rb'/^[\n\x20-\x7e]*$/.test(text)) return text;'), 1)
        self.assertEqual(raw.count(b'if (typeof text === "string" && this.state === GROUND && !this.cr && !this.high &&'), 1)

    @unittest.skipUnless(NODE, "node is not installed")
    def test_every_text_reads_as_the_state_machine_writes_it(self) -> None:
        got = run_node(JS_FUZZ, str(SEED))
        self.assertEqual(got["mismatches"], [])
        self.assertGreater(got["checked"], 100000)
        self.assertGreater(got["fast"], 10000, "the fuzz must reach texts that are drawn as they are")


@unittest.skipUnless(NODE, "node is not installed")
class EffectCardContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.got = run_node(JS_CARD)

    def test_known_states_approve_as_before(self) -> None:
        for state, card in self.got["known"].items():
            with self.subTest(state=state):
                approves = state in ("absent", "READY", "ARMED")
                self.assertEqual(card["disabled"], not approves)
                self.assertEqual(card["decisions"], ["approve", "deny"] if approves else ["deny"])
                self.assertFalse(card["explained"])

    def test_an_unknown_state_never_approves_and_can_still_be_denied(self) -> None:
        self.assertEqual(len(self.got["unknown"]), 15)
        for state, card in self.got["unknown"]:
            with self.subTest(state=state):
                self.assertIs(card["disabled"], True)
                self.assertEqual(card["decisions"], ["deny"])
                self.assertTrue(card["explained"])

    def test_the_target_is_drawn_on_one_row(self) -> None:
        for ref, drawn, wanted in self.got["targets"]:
            with self.subTest(ref=ref):
                self.assertEqual(drawn, wanted)
                self.assertNotRegex(drawn, r"[\r\n]")
        shown = {ref: drawn for ref, drawn, _ in self.got["targets"]}
        self.assertEqual(shown["a\nb"], "a\u27e6LF\u27e7b")
        self.assertEqual(shown["a\rb"], "a\u27e6CR\u27e7b")
        self.assertEqual(shown["plain.txt"], "plain.txt")


# The walk that text_of and canonical_v0 replaced, whole: the oracle of both, and what the bench calls "before".
V0_MAX = 2**53 - 1
SHORT = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}
ESCAPED = re.compile(r'[\x00-\x1f"\\]')


def plain_number_text(number) -> str:
    if type(number) is int:
        return str(number)
    if number == 0:
        return "0"                                  # and so is minus zero
    sign = "-" if number < 0 else ""
    mantissa, _, exponent = repr(abs(number)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    digits, point = whole + fraction, len(whole) + int(exponent or 0)
    stripped = digits.lstrip("0")
    point -= len(digits) - len(stripped)
    digits = stripped.rstrip("0") or "0"
    count = len(digits)
    if count <= point <= 21:
        return sign + digits + "0" * (point - count)
    if 0 < point <= 21:
        return sign + digits[:point] + "." + digits[point:]
    if -6 < point <= 0:
        return sign + "0." + "0" * (-point) + digits
    power = point - 1
    tail = ("." + digits[1:]) if count > 1 else ""
    return f"{sign}{digits[0]}{tail}e{'+' if power >= 0 else '-'}{abs(power)}"


def escape_found(found) -> str:
    point = ord(found.group())
    return SHORT.get(point) or "\\u%04x" % point


def plain_string_text(text: str) -> str:
    return '"' + ESCAPED.sub(escape_found, text) + '"'


def plain_text_of(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) in (int, float):
        return plain_number_text(value)
    if isinstance(value, str):
        return plain_string_text(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(plain_text_of(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda key: key.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(plain_string_text(key) + ":" + plain_text_of(value[key]) for key in keys) + "}"
    raise rules.Refused("not_a_json_value")


def plain_canonical_v0(value) -> bytes:
    def check(item, depth):
        if depth > 32:
            raise rules.Refused("noncanonical_value")
        if item is None or type(item) is bool:
            return item
        if type(item) is int:
            if not -V0_MAX <= item <= V0_MAX:
                raise rules.Refused("noncanonical_value")
        elif type(item) is str:
            if not item.isascii():
                raise rules.Refused("noncanonical_value")
        elif type(item) in (list, tuple):
            items = item.copy() if type(item) is list else item
            return [check(inner, depth + 1) for inner in items]
        elif type(item) is dict:
            out = item.copy()
            for key, inner in out.items():
                if type(key) is not str or not key.isascii():
                    raise rules.Refused("noncanonical_value")
                out[key] = check(inner, depth + 1)
            return out
        else:
            raise rules.Refused("noncanonical_value")
        return item

    owned = check(value, 0)
    return json.dumps(owned, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("ascii")


def steps(call, *args) -> int:
    """How many lines and calls of Python a call runs: a count that does not depend on the machine's speed."""
    count = 0

    def trace(frame, event, arg):
        nonlocal count
        count += 1
        return trace

    before = sys.gettrace()
    sys.settrace(trace)
    try:
        call(*args)
    finally:
        sys.settrace(before)
    return count


class TextOfContract(unittest.TestCase):
    def same(self, value) -> bool:
        got, wanted = outcome(rules.text_of, value), outcome(plain_text_of, value)
        if got != wanted:
            self.fail("%s: %s, wanted %s" % (ascii(outcome(ascii, value))[:300], ascii(got)[:300], ascii(wanted)[:300]))
        return got[0] == "value"

    def test_random_values_give_the_walked_text(self) -> None:
        rng = random.Random(SEED)
        written = sum(self.same(random_value(rng, plain=index % 2 == 0)) for index in range(FUZZ_VALUES))
        self.assertTrue(FUZZ_VALUES // 2 <= written < FUZZ_VALUES - 1000, written)

    def test_each_leaf_and_key_alone_and_nested(self) -> None:
        for leaf in LEAVES + (Spoof(), Spoof, object()):
            for value in (leaf, [leaf], {"k": leaf}, [{"k": [leaf, 1]}], {"z": 1, "a": [leaf]}, [None] * 50 + [leaf]):
                self.same(value)
        for key in KEYS:
            for value in ({key: 1}, {"b": 1, key: [2], "a": 3}, [{"x": {key: None}}]):
                self.same(value)
        self.assertTrue(self.same(dict.fromkeys(key for key in KEYS if isinstance(key, str))))
        for point in range(0x110000 >> 4):
            text = chr(point << 4) + chr((point << 4) + 7) if point > 0x20 else "".join(map(chr, range(point * 8, point * 8 + 8)))
            self.assertEqual(rules.text_of([text]), "[" + plain_string_text(text) + "]")

    def test_floats_of_every_size_are_written_in_place(self) -> None:
        rng = random.Random(SEED)
        floats = [sign * digits * 10.0**power for power in range(-30, 30) for digits in (1, 1.5, 9.999999999999998)
                  for sign in (1, -1)]
        for number in floats:
            self.assertTrue(self.same([None, "a", 1, number]))
        floats += [rng.uniform(-1, 1) * 10.0**rng.randrange(-300, 300) for _ in range(5000)]
        self.assertTrue(self.same(floats))
        self.assertTrue(self.same({"k%d" % at: number for at, number in enumerate(floats)}))

    def test_a_late_member_never_starts_the_walk_again(self) -> None:
        for early in (None, "a", 1, {"x": 1}):
            plain = steps(rules.text_of, {"a": [early] * 2000 + [None], "z": None})
            for last in (1.5, 1e-5, 1e17, (1,), Text("a"), {"\u00e9": 1}, {Text("a"): 1}, True):
                with self.subTest(early=early, last=ascii(last)):
                    for value in ({"a": [early] * 2000 + [last], "z": None}, {"a": [early] * 2000 + [None], "z": last}):
                        self.assertLess(steps(rules.text_of, value), plain + 200)
        with mock.patch.object(rules, "number_text", wraps=rules.number_text) as number_text:
            self.assertEqual(rules.text_of({"a": [0.5, {"b": 1.5}], "c": 2.5}), '{"a":[0.5,{"b":1.5}],"c":2.5}')
        self.assertEqual(number_text.call_count, 3)

    def test_display_text_writes_what_no_surface_is_handed_raw(self) -> None:
        value = {"a\u202e": ["\x7f\u202e", "\n\"", 1.5, {"b": "\U000e0001"}]}
        self.assertEqual(rules.text_of(value, display=True),
                         r'{"a\u202e":["\u007f\u202e","\n\"",1.5,{"b":"\udb40\udc01"}]}')
        self.assertEqual(rules.text_of("\u202e", display=True), r'"\u202e"')
        self.assertTrue(self.same(value))

    def test_depth_cycles_and_oversized_integers_keep_their_outcome(self) -> None:
        for depth in (rules.MAX_DEPTH - 1, rules.MAX_DEPTH, rules.MAX_DEPTH + 1, 150):
            value = 1
            for _ in range(depth):
                value = [value]
            with self.subTest(depth=depth):
                self.assertEqual(rules.text_of(value), "[" * depth + "1" + "]" * depth)
        cycle: list = []
        cycle.append({"again": cycle})
        self.assertEqual(outcome(rules.text_of, cycle), ("RecursionError",))
        self.same([10**5000])
        self.same({"a": [1, -(10**5000)], "b": "x"})

    def test_a_change_made_while_a_container_is_written_does_not_reach_its_text(self) -> None:
        def changing(number):
            held.clear()
            return repr(number)

        for value, wanted in (([1.5, "a"], '[1.5,"a"]'), ({"a": 1.5, "z": 1}, '{"a":1.5,"z":1}')):
            held = value
            with self.subTest(wanted=wanted), mock.patch.object(rules, "number_text", changing):
                self.assertEqual(rules.text_of(value), wanted)
                self.assertFalse(value)             # the change did happen, to the caller's value only

    def test_threads_write_their_own_text(self) -> None:
        values = [{"k%d" % n: [n, "\n" * n, {"z": None, "a": True}, n + 0.5]} for n in range(8)]
        wanted = [plain_text_of(value) for value in values]
        wrong: list = []

        def work(at: int) -> None:
            for _ in range(500):
                got = outcome(rules.text_of, values[at])
                if got != ("value", wanted[at]):
                    wrong.append(got)

        threads = [threading.Thread(target=work, args=(at,)) for at in range(len(values))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(wrong, [])


def v0_walk(item, depth: int = 0):
    """What csl-cj/v0 takes, one member at a time, with each kind compared by "is": plain_canonical_v0 asks "in",
    which a metaclass can answer, and then walks a value that is to be refused."""
    kind = type(item)
    if depth > rules.CJ_MAX_DEPTH:
        raise rules.Refused("noncanonical_value")
    if item is None or kind is bool or kind is int and abs(item) <= rules.MAX_INT or kind is str and item.isascii():
        return item
    if kind is list or kind is tuple:
        return [v0_walk(inner, depth + 1) for inner in item]
    if kind is dict and all(type(key) is str and key.isascii() for key in item):
        return {key: v0_walk(inner, depth + 1) for key, inner in item.items()}
    raise rules.Refused("noncanonical_value")


class CanonicalV0Contract(unittest.TestCase):
    def same(self, value) -> bool:
        got = outcome(rules.canonical_v0, value)
        wanted = outcome(lambda: plain_text_of(v0_walk(value)).encode("ascii"))
        if wanted[0] == "value":
            self.assertEqual(outcome(plain_canonical_v0, value), wanted)
        if got != wanted:
            self.fail("%s: %s, wanted %s" % (ascii(outcome(ascii, value))[:300], ascii(got)[:300], ascii(wanted)[:300]))
        return got[0] == "value"

    def test_random_values_leaves_and_keys(self) -> None:
        rng = random.Random(SEED)
        taken = sum(self.same(random_value(rng, plain=index % 2 == 0)) for index in range(FUZZ_VALUES))
        self.assertTrue(1000 < taken < FUZZ_VALUES - 1000, taken)
        edges = tuple(sign * (rules.MAX_INT + step) for sign in (1, -1) for step in (-1, 0, 1))
        for leaf in LEAVES + edges + (Spoof(), Spoof, object()):
            for value in (leaf, [leaf], (leaf,), {"k": leaf}, [{"k": (leaf, 1)}]):
                self.same(value)
        for key in KEYS:
            self.same([{"b": 1, key: [2]}])

    def test_the_depth_limit_counts_an_empty_container_and_a_member_alike(self) -> None:
        for depth in range(rules.CJ_MAX_DEPTH - 1, rules.CJ_MAX_DEPTH + 3):
            for inner in (1, [], (), {}):
                for wrap in (lambda v: [v], lambda v: (v,), lambda v: {"k": v}, lambda v: {"a": 1, "k": v, "z": None}):
                    value = inner
                    for _ in range(depth):
                        value = wrap(value)
                    with self.subTest(depth=depth, inner=inner):
                        self.assertEqual(self.same(value), depth <= rules.CJ_MAX_DEPTH)


def best_ns(before, after, value) -> tuple:
    """The best time of each call on one value, taken in turn so that a busy machine slows both alike."""
    start = time.perf_counter_ns()
    before(value)
    calls = max(1, 2_000_000 // max(1, time.perf_counter_ns() - start))
    took: tuple = ([], [])
    for _ in range(25):
        for call, times in zip((before, after), took):
            start = time.perf_counter_ns()
            for _ in range(calls):
                call(value)
            times.append((time.perf_counter_ns() - start) / calls)
    return min(took[0]), min(took[1])


@unittest.skipUnless(BENCH, "set RECURSION_RUN_BENCH=1 to measure")
class Bench(unittest.TestCase):
    def report(self, name: str, before: float, after: float) -> None:
        print("BENCH %-31s before %12.1f us  after %10.1f us  x%.2f" % (name, before / 1e3, after / 1e3, before / after))

    @unittest.skipUnless(NODE, "node is not installed")
    def test_sanitize(self) -> None:
        for name, (before, after) in run_node(JS_BENCH).items():
            self.report("sanitize " + name, before, after)

    def test_text_of(self) -> None:
        edits = [{"old_string": "def f(x):\n    return x + %d\n" % n, "new_string": "def f(x):\n    return x - %d\n" % n,
                  "line": n, "replace_all": False, "note": None} for n in range(1000)]
        call = {"cwd": "/work", "tool": "Edit", "input": {"path": "a/b.py", "edits": edits}}
        objects = [{"x": n} for n in range(8000)]
        late = {"cwd": "/work", "tool": "compute", "input": {"data": [None] * 20000 + [1.5]}}
        for name, value in (("call of 20 edits", dict(call, input={"edits": edits[:20]})), ("call of 1000 edits", call),
                            ("call of source text", dict(call, input={"content": "\tprint(\"line\")\n" * 4000})),
                            ("escape-heavy strings", {"a": ["\n\"\\\t" * 40] * 200}), ("integers", {"a": list(range(5000))}),
                            ("late float", late), ("late small float", [None] * 20000 + [1e-5]),
                            ("late float, objects", objects + [1.5]), ("late non-ASCII key", [None] * 20000 + [{"\u00e9": 1}]),
                            ("edits and a float", dict(call, last=1.5)), ("floats", [n + 0.5 for n in range(5000)]),
                            ("objects", objects), ("empty objects", [{} for _ in range(10000)])):
            self.report("text_of " + name, *best_ns(plain_text_of, rules.text_of, value))

        def check_before(value) -> None:
            with mock.patch.object(rules, "text_of", plain_text_of):
                rules.check_call(value)

        self.report("check_call late float", *best_ns(check_before, rules.check_call, late))

    def test_canonical_v0(self) -> None:
        for name, value in (("objects", [{"x": n} for n in range(8000)]), ("empty objects", [{} for _ in range(10000)]),
                            ("empty lists", [[] for _ in range(10000)]), ("pairs", [(n, "a") for n in range(8000)]),
                            ("nested", [{"a": {"b": [n, {"c": None}]}} for n in range(3000)]),
                            ("integers", list(range(5000))), ("strings", ["ab"] * 20000), ("nulls", [None] * 20000),
                            ("one wide object", {"k%d" % n: n for n in range(8000)}),
                            ("small object", {"a": 1, "b": "x"}), ("bare string", "abc")):
            self.report("canonical_v0 " + name, *best_ns(plain_canonical_v0, rules.canonical_v0, value))


if __name__ == "__main__":
    unittest.main()
