"""Contracts of the published control rules: canonical text, strict reading, replay and transcripts.

conformance/tests.py walks the published vectors. This file holds the rules to answers that do not come
from them: the RFC 8785 number table and sample document, bytes and digests made with json and hashlib,
the product's own encoder and reader, and replays that must not depend on restarts or on page cuts.
Everything here is in memory, seeded, and needs the standard library only.
"""
from __future__ import annotations

import copy
import enum
import hashlib
import importlib
import json
import math
import random
import re
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _entry in (ROOT / "core", ROOT):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

from conformance import rules
from recursion_core.approvals import effects

product_cj = importlib.import_module("recursion_core.plugin_security.canonical")

MAX = 9007199254740991
SESSION, RUN = "ses-1", "run-1"
OWNER, PHONE = {"kind": "owner", "id": "local"}, {"kind": "device", "id": "phone-1"}

# RFC 8785, Appendix B: the IEEE 754 bits of a number and the text ECMAScript gives it.
APPENDIX_B = (
    ("0000000000000000", "0"), ("8000000000000000", "0"), ("0000000000000001", "5e-324"),
    ("8000000000000001", "-5e-324"), ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("ffefffffffffffff", "-1.7976931348623157e+308"), ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"), ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"), ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"), ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"), ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"), ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"), ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"), ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"), ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
)
CHARACTERS = "aZ09 /\"\\\b\t\n\f\r\x00\x1f\x7f\x80\xad\xe9\u2028\u202e\u20ac\ud7ff\ue000\ufb33\ufeff\uffff\U0001f600\U000e0001"


def outcome(call, *args, **kwargs):
    """("ok", value), ("refused", code), or ("crash", type): a host exception is never a refusal."""
    try:
        return "ok", call(*args, **kwargs)
    except (rules.Refused, effects.EffectRefused, product_cj.Refused) as refusal:
        return "refused", refusal.code
    except Exception as crash:  # noqa: BLE001 - reported by the assertion that reads it
        return "crash", type(crash).__name__


def exact(value) -> str:
    """A text that tells 1 from 1.0 from True and 0.0 from -0.0, whatever the order of the keys."""
    return json.dumps(value, sort_keys=True)


def sample(rng: random.Random, depth: int = 0):
    """One admitted value in its bound form."""
    kind = rng.randrange(8 if depth < 4 else 6)
    if kind == 0:
        return rng.choice((None, True, False))
    if kind == 1:
        return rng.choice((0, 1, -1, MAX, -MAX, rng.randint(-MAX, MAX)))
    if kind == 2:
        number = math.ldexp(rng.random() - 0.5, rng.randrange(-1070, 53))
        return int(number) if number.is_integer() else number
    if kind < 6:
        return "".join(rng.choices(CHARACTERS, k=rng.randrange(6)))
    if kind == 6:
        return [sample(rng, depth + 1) for _ in range(rng.randrange(4))]
    return {"".join(rng.choices(CHARACTERS, k=rng.randrange(4))): sample(rng, depth + 1) for _ in range(rng.randrange(6))}


def samples(seed: int, count: int) -> list:
    rng = random.Random(seed)
    return [sample(rng) for _ in range(count)]


class CanonicalTextTests(unittest.TestCase):
    def test_numbers_are_written_as_rfc_8785_appendix_b_lists_them(self):
        for bits, text in APPENDIX_B:
            number, = struct.unpack(">d", bytes.fromhex(bits))
            with self.subTest(bits=bits):
                self.assertEqual(rules.text_of(number), text)
        self.assertEqual([rules.text_of(value) for value in (True, 1, 1.0, [False, -0.0])], ["true", "1", "1", "[false,0]"])

    def test_any_finite_double_is_written_shortest_and_reads_back_to_the_same_bits(self):
        shape = re.compile(r"-?(0|[1-9][0-9]*)([.][0-9]*[1-9])?(e[+-][1-9][0-9]*)?")
        rng, seen = random.Random(8785), 0
        while seen < 3000:
            number, = struct.unpack(">d", rng.getrandbits(64).to_bytes(8, "big"))
            if seen % 2:                            # half of them near where the layout changes
                number = math.ldexp(1 + rng.random(), rng.randrange(-24, 74))
            if not math.isfinite(number):
                continue
            seen += 1
            text = rules.number_text(number)
            self.assertEqual(struct.pack(">d", float(text)), struct.pack(">d", number), text)
            self.assertIsNotNone(shape.fullmatch(text), text)
            self.assertEqual("e" in text, not 1e-6 <= abs(number) < 1e21, text)

    def test_the_rfc_sample_document_and_the_utf16_key_order(self):
        document = json.loads(
            '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],'
            '"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}')
        self.assertEqual(rules.text_of(document),
                         '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
                         '"string":"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}')
        # Sorted by UTF-16 code unit: a pair (D83D DE00) comes before U+FB33, though its code point is larger.
        keys = ["\r", "1", "\x80", "\xf6", "\u20ac", "\U0001f600", "\ufb33"]
        written = json.loads(rules.text_of(dict.fromkeys(reversed(keys), 0)), object_pairs_hook=lambda pairs: [key for key, _ in pairs])
        self.assertEqual(written, keys)

    def test_only_controls_the_quote_and_the_backslash_are_escaped(self):
        short = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r", 34: '\\"', 92: "\\\\"}
        for point in [*range(0x100), 0x2028, 0x2029, 0xFEFF, 0xFFFF, 0x1F600, 0x10FFFF]:
            wanted = short.get(point) or ("\\u%04x" % point if point < 0x20 else chr(point))
            with self.subTest(point=hex(point)):
                self.assertEqual(rules.text_of({chr(point): [chr(point)]}), '{"' + wanted + '":["' + wanted + '"]}')

    def test_display_text_escapes_what_hides_or_reorders_and_loses_nothing(self):
        escaped = (0x7F, 0x9F, 0xAD, 0x61C, 0x200B, 0x200F, 0x2028, 0x202E, 0x2066, 0x206F, 0xE000, 0xFE0F, 0xFEFF, 0xE0001, 0x10FFFF)
        raw = (0x20, 0x7E, 0xA0, 0xAC, 0xAE, 0x200A, 0x2010, 0x2027, 0x2030, 0xD7FF, 0xF900, 0xFE10, 0x1F600)
        for point in escaped + raw:
            text = rules.text_of(chr(point), display=True)
            units = chr(point).encode("utf-16-be").hex()
            wanted = "".join("\\u" + units[at:at + 4] for at in range(0, len(units), 4)) if point in escaped else chr(point)
            with self.subTest(point=hex(point)):
                self.assertEqual(text, '"' + wanted + '"')
        self.assertNotEqual(rules.text_of("\u202e", display=True), rules.text_of("\\u202e", display=True))
        for value in samples(1, 200):
            self.assertEqual(exact(rules.read_strict(rules.text_of(value, display=True))), exact(value))

    def test_canonical_text_is_a_fixed_point_and_ignores_the_order_of_keys(self):
        def reversed_keys(value):
            if isinstance(value, dict):
                return {key: reversed_keys(value[key]) for key in reversed(value)}
            return [reversed_keys(item) for item in value] if isinstance(value, list) else value

        for value in samples(2, 400):
            text = rules.text_of(value)
            self.assertEqual(exact(rules.read_strict(text)), exact(value), "what is read is what was written")
            self.assertEqual(rules.text_of(rules.read_strict(text)), text)
            self.assertEqual(rules.text_of(reversed_keys(value)), text)

    def test_the_published_writer_and_the_products_writer_give_the_same_bytes(self):
        for value in samples(3, 400):
            for display in (False, True):
                self.assertEqual(rules.text_of(value, display=display), effects.text_of(value, display=display))

    def test_digests_are_sha256_of_the_canonical_bytes(self):
        image = {"b": [1, "\xe9"], "a": None}
        wanted = hashlib.sha256(b'{"a":null,"b":[1,"\xc3\xa9"]}').hexdigest()
        self.assertEqual([rules.post_image_digest(image), rules.input_digest(image), rules.digest_of("engine_tool", image)], [wanted] * 3)
        for digest in (rules.post_image_digest, rules.input_digest):
            self.assertEqual(outcome(digest, {"a": "\ud800"}), ("refused", "lone_surrogate"))
            self.assertEqual(outcome(digest, {"a": MAX + 1}), ("refused", "integer_out_of_range"))
        self.assertEqual(outcome(rules.digest_of, "engine_tool", {"a": 1.0}), ("refused", "not_normalised"))
        self.assertEqual(outcome(rules.digest_of, "plugin_effect", image), ("refused", "noncanonical_value"))
        self.assertEqual(outcome(rules.digest_of, "other", {}), ("refused", "source"))
        self.assertEqual(outcome(rules.effect_bytes, "rfc8785/v2", {}), ("refused", "digest_form"))

    def test_the_restricted_form_takes_ascii_and_whole_numbers_as_the_product_does(self):
        word, deepest = type("Word", (str,), {})("a"), b"[" * 32 + b"0" + b"]" * 32
        taken = (({"b": (1, True), "a": "\x7f\n/"}, b'{"a":"\x7f\\n/","b":[1,true]}'), (-MAX, b"-9007199254740991"),
                 (json.loads(deepest), deepest))
        for value, raw in taken:
            self.assertEqual(outcome(rules.canonical_v0, value), ("ok", raw))
            self.assertEqual(outcome(product_cj.canonical, value), ("ok", raw))
        for value in (1.0, MAX + 1, -MAX - 1, "\xe9", {"\xe9": 1}, {1: 1}, [json.loads(deepest)], word, {1, 2}, b"a", float("nan")):
            with self.subTest(value=repr(value)[:40]):
                self.assertEqual(outcome(rules.canonical_v0, value), ("refused", "noncanonical_value"))
                self.assertEqual(outcome(product_cj.canonical, value), ("refused", "noncanonical_value"))


class StrictReadingTests(unittest.TestCase):
    def test_a_number_is_admitted_by_its_value_and_not_by_its_spelling(self):
        refused = ("refused", "integer_out_of_range")
        cases = {"9007199254740991": MAX, "-9007199254740991.0": -MAX, "900719925474099.1e1": MAX, "9007199254740991.4": MAX,
                 "9007199254740991.5": refused, "9007199254740992": refused, "-9007199254740992e0": refused, "1E30": refused,
                 "9" * 5000: refused, "-" + "9" * 5000: refused, "1e400": refused, "1" + "0" * 309 + ".5": ("refused", "number_out_of_range"),
                 **dict.fromkeys(("NaN", "Infinity", "-Infinity"), ("refused", "not_a_number")), "-0": 0, "-0.0": 0, "-1e-400": 0,
                 "1E+2": 100, "4.50": 4.5, "5e-324": 5e-324}
        for token, wanted in cases.items():
            wanted = wanted if isinstance(wanted, tuple) else ("ok", {"n": [wanted]})
            with self.subTest(token=token[:24]):
                self.assertEqual(exact(outcome(rules.read_strict, '{"n":[' + token + "]}")), exact(wanted))

    def test_half_a_surrogate_pair_is_refused_and_a_whole_one_is_a_character(self):
        self.assertEqual(outcome(rules.read_strict, '{"\\ud83d\\ude00":"\\uD83D\\uDE00"}'), ("ok", {"\U0001f600": "\U0001f600"}))
        for text in ('"\\ud83d"', '"\\ude00"', '"\\ude00\\ud83d"', '["a\\ud83dz"]', '{"\\udfff":1}', '{"a":[{"b":"\\ud800\\ud800"}]}', '"\ud800"'):
            with self.subTest(text=ascii(text)):
                self.assertEqual(outcome(rules.read_strict, text), ("refused", "lone_surrogate"))

    def test_a_key_is_named_once_after_its_escapes_are_read(self):
        for text in ('{"a":1,"a":1}', '{"a":1,"\\u0061":2}', '[{"b":{"":0,"":0}}]', '{"/":1,"\\/":1}'):
            with self.subTest(text=text):
                self.assertEqual(outcome(rules.read_strict, text), ("refused", "duplicate_key"))
        # Nothing is normalised: the two spellings of an accented letter are two keys, and case counts.
        self.assertEqual(outcome(rules.read_strict, '{"\\u00e9":1,"e\\u0301":2,"E":3}'), ("ok", {"\xe9": 1, "e\u0301": 2, "E": 3}))

    def test_nesting_stops_at_sixty_four(self):
        for opened, inside, closed in (("[", "0", "]"), ('{"k":', "0", "}")):
            with self.subTest(opened=opened):
                self.assertEqual(outcome(rules.read_strict, opened * 64 + inside + closed * 64)[0], "ok")
                self.assertEqual(outcome(rules.read_strict, opened * 65 + inside + closed * 65), ("refused", "too_deep"))
        self.assertEqual(outcome(rules.read_strict, "[" * 65 + "]" * 65)[0], "ok")
        self.assertEqual(outcome(rules.read_strict, "[" * 100000 + "]" * 100000), ("refused", "too_deep"))

    def test_text_that_is_not_json_is_refused_with_one_code(self):
        for text in ("", " ", "\ufeff{}", "{'a':1}", "[1,]", '{"a":1,}', "01", "+1", ".5", "1.", "-", "tru", "\xa01", '"\n"', '"\\x41"',
                     '"\\u12"', "[] []", "// a\n1", b"{}", bytearray(b"1"), None, 1):
            with self.subTest(text=ascii(text)):
                self.assertEqual(outcome(rules.read_strict, text), ("refused", "not_json"))

    def test_damaged_text_is_read_or_refused_exactly_as_the_product_does(self):
        rng, codes = random.Random(4), set()
        inserts = ("", "", "{", "}", "[", "]", ",", ":", '"', "\\", "\\ud800", "e9", "E+400", ".", "-", "0", "NaN",
                   "\x00", "\ud800", '"a":1,"a":1,')
        for value in samples(5, 1500):
            text = rules.text_of([{"a": value, "n": 1.5}])
            at = rng.randrange(len(text))
            text = text[:at] + rng.choice(inserts) + text[at + rng.randrange(3):]
            found = outcome(rules.read_strict, text)
            self.assertEqual(exact(found), exact(outcome(effects.read_json_strict, text)), ascii(text))
            self.assertNotEqual(found[0], "crash", ascii(text))
            codes.add(found[1] if found[0] == "refused" else "ok")
        self.assertLessEqual({"ok", "not_json", "duplicate_key", "lone_surrogate", "integer_out_of_range"}, codes, "the damage reaches each rule")

    def test_a_held_value_is_judged_as_the_text_would_be(self):
        for value, code in ((enum.IntEnum("Level", "ONE").ONE, "not_a_json_value"), ((1,), "not_a_json_value"), (b"a", "not_a_json_value"),
                            ({1: 1}, "not_a_json_value"), (float("nan"), "number_out_of_range"), (float("-inf"), "number_out_of_range"),
                            (2.0 ** 53, "integer_out_of_range"), (-MAX - 1, "integer_out_of_range"), ({"\udc00": 1}, "lone_surrogate")):
            with self.subTest(value=repr(value)):
                self.assertEqual(outcome(rules.check_value, value), ("refused", code))
                self.assertEqual(outcome(rules.check_value, {"k": [value]}), ("refused", code))
        self.assertEqual(outcome(rules.check_value, [True, None, MAX, -MAX, 0.5, "\U0001f600", {"": []}]), ("ok", None))
        self.assertEqual(outcome(rules.text_of, {"k": [b"a"]}), ("refused", "not_a_json_value"))

    def test_the_profile_of_a_call_is_held_at_each_boundary(self):
        def call(**changed):
            return {"cwd": None, "input": {}, "tool": "Bash", **changed}

        frame = len('{"cwd":null,"input":{"a":""},"tool":"Bash"}')
        filler = "\xe9" * ((262144 - frame) // 2) + "x" * (frame % 2)       # two bytes a letter: bytes are counted
        for good in (call(), call(tool="t" * 256), call(cwd="/"), call(input={"a": filler})):
            self.assertEqual(outcome(rules.check_call, good), ("ok", None))
        for bad, code in ((call(input={"a": filler + "x"}), "too_large"), (call(tool=""), "tool"), (call(tool="t" * 257), "tool"),
                          (call(tool=None), "tool"), (call(cwd=""), "cwd"), (call(cwd=1), "cwd"), (call(input=[]), "not_a_call"),
                          (call(more=1), "not_a_call"), ({"tool": "Bash", "input": {}}, "not_a_call"), ([], "not_a_call"),
                          (call(input={"n": 1.0}), "not_normalised"), (call(input={"n": [-0.0]}), "not_normalised"),
                          (call(tool="\ud800"), "lone_surrogate"), (call(input={"n": 2.0 ** 60}), "integer_out_of_range")):
            with self.subTest(code=code, call=ascii(bad)[:60]):
                self.assertEqual(outcome(rules.check_call, bad), ("refused", code))
        self.assertEqual(outcome(rules.call_of, "Bash", "[]", None), ("refused", "input_not_an_object"))
        self.assertEqual(exact(rules.call_of("Bash", '{"n":2.0,"m":-0.0}', "/w")), exact(call(cwd="/w", input={"n": 2, "m": 0})))


def approval() -> dict:
    """A pending approval of one call; its digest and lines are made here and not by the rules."""
    effect = {"kind": "engine_tool", "engine": "codex", "session_id": SESSION, "run_id": RUN, "tool": "Bash", "cwd": None,
              "input": {"n": 1, "command": "make"}}
    lines = [("Tool call waiting for an answer", "trusted"), ("engine: codex", "trusted"), ("session: ses-1", "trusted"),
             ("run: run-1", "trusted"), ('tool: "Bash"', "untrusted"), ("directory: null", "untrusted"), ("input fields: 2", "trusted"),
             ('"command": "make"', "untrusted"), ('"n": 1', "untrusted")]
    raw = json.dumps(effect, sort_keys=True, separators=(",", ":")).encode("ascii")
    return {"approval_id": "apr-1", "session_id": SESSION, "run_id": RUN, "turn_id": "turn-1", "source": "engine_tool", "effect": effect,
            "digest_form": "rfc8785/v1", "digest": hashlib.sha256(raw).hexdigest(), "display": [], "rendered_form": "csl-approval-lines/v0",
            "rendered": [{"text": text, "trust": trust} for text, trust in lines], "requested_at": "2026-11-13T07:00:00.000Z",
            "expires_at": "2026-11-13T07:10:00.000Z", "state": "pending", "opened_by": [], "answered_by": None, "answer": None,
            "answered_at": None, "revision": 1}


EARLY, LAST, DEADLINE = "2026-11-13T07:01:00.000Z", "2026-11-13T07:09:59.999Z", "2026-11-13T07:10:00.000Z"


def opening(command: str, surface: str = "tui") -> dict:
    return {"command_id": command, "approval_id": "apr-1", "surface": surface}


def answering(command: str, answer: str = "approve", **changed) -> dict:
    return {**opening(command), "expected_revision": 1, "digest": approval()["digest"], "answer": answer, **changed}


class ApprovalReplayTests(unittest.TestCase):
    def model(self, *calls):
        record = approval()
        self.assertEqual(rules.approval_problems(record), [], "the record made by hand agrees with the rules")
        binding = {"approval_id": "apr-1", "run_id": RUN, "engine": "codex", "engine_request_id": "req-1", "bound_at": EARLY}
        self.assertTrue(rules.fits(rules.BINDING_SHAPE, binding), "the binding made by hand has the published shape")
        model = rules.ApprovalModel(record, binding)
        for method, params in calls:
            self.assertEqual(model.call(OWNER, method, params, EARLY)["code"], "ok")
        return model

    def test_a_replay_is_the_first_answer_and_a_reused_id_is_a_conflict(self):
        model = self.model()
        first = model.call(OWNER, "approval.open", opening("c-1"), EARLY)
        kept = exact(first)
        first["approval"]["effect"]["input"]["command"] = "rm"          # the caller's copy is not the receipt
        first["approval"]["opened_by"].clear()
        self.assertEqual(model.call(OWNER, "approval.answer", answering("c-1"), EARLY)["code"], "ok", "a receipt is kept by method and id")
        settled = exact(model.record)
        shuffled = dict(reversed(opening("c-1").items()))
        again = model.call(OWNER, "approval.open", shuffled, DEADLINE)
        self.assertEqual(exact(again), kept)
        again["approval"]["state"] = "consumed"
        self.assertEqual(exact(model.call(PHONE, "approval.open", opening("c-1"), DEADLINE)), kept)
        reused = {"code": "conflict", "detail": "command_id_reused"}
        self.assertEqual(model.call(OWNER, "approval.open", opening("c-1", "page"), EARLY), reused)
        self.assertEqual(model.call(OWNER, "approval.answer", answering("c-1", "deny"), EARLY), reused)
        self.assertEqual((exact(model.record), len(model.receipts)), (settled, 2), "a replay or a conflict changes nothing")

    def test_the_deadline_is_exclusive_and_its_refusal_replays_under_an_earlier_clock(self):
        in_time, late = self.model(("approval.open", opening("c-1"))), self.model(("approval.open", opening("c-1")))
        self.assertEqual(in_time.call(OWNER, "approval.answer", answering("c-2"), LAST)["code"], "ok")
        refusal = {"code": "conflict", "detail": "already_resolved", "approval_id": "apr-1"}
        self.assertEqual(late.call(OWNER, "approval.answer", answering("c-2"), DEADLINE), refusal)
        self.assertEqual([late.record[key] for key in ("state", "answer", "answered_by", "answered_at")], ["expired", None, None, None])
        self.assertEqual(late.call(OWNER, "approval.answer", answering("c-2"), EARLY), refusal)
        self.assertEqual(late.call(OWNER, "approval.answer", answering("c-3"), EARLY), refusal, "a clock that steps back revives nothing")

    def test_a_restart_after_any_step_changes_no_answer_and_no_record(self):
        steps = (("approval.answer", answering("c-0"), "prompt_not_shown"), ("approval.open", opening("c-1"), "ok"),
                 ("approval.open", opening("c-2"), "ok"), ("approval.open", opening("c-3", "page"), "ok"),
                 ("approval.answer", answering("c-4", expected_revision=2), "stale_revision"),
                 ("approval.answer", answering("c-5", digest="0" * 64), "digest_mismatch"), ("approval.answer", answering("c-6"), "ok"),
                 ("approval.answer", answering("c-6"), "ok"), ("approval.answer", answering("c-7", "deny"), "already_resolved"))

        def walk(restart_after):
            model, answers = self.model(), []
            for at, (method, params, _) in enumerate(steps):
                answers.append(model.call(OWNER, method, copy.deepcopy(params), EARLY))
                if at in restart_after:             # the store that kept the record writes 1 as 1.0
                    kept = json.loads(json.dumps(model.record).replace('"n": 1,', '"n": 1.0,'))
                    self.assertIs(type(kept["effect"]["input"]["n"]), float)
                    model = rules.ApprovalModel(kept, model.binding, model.receipts)
            answers += [outcome(model.consume, 1, model.record["digest"], model.binding) for _ in range(2)]
            return answers, exact([answers, model.record])

        answers, straight = walk(())
        self.assertEqual([answer.get("detail", answer["code"]) for answer in answers[:-2]], [wanted for _, _, wanted in steps])
        self.assertEqual(answers[-2:], [("ok", None), ("refused", "already_consumed")])
        self.assertEqual(len(answers[3]["approval"]["opened_by"]), 2, "the same showing is recorded once")
        for restarts in [(at,) for at in range(len(steps))] + [range(len(steps))]:
            with self.subTest(restarts=tuple(restarts)):
                self.assertEqual(walk(restarts)[1], straight)


def event(seq: int, kind: str, at: str, source: str = "core", **payload) -> dict:
    return {"seq": seq, "session_id": SESSION, "time": "2026-11-13T07:" + at + "Z", "type": kind, "source": source,
            "trust": "trusted" if source == "core" else "untrusted", "payload": payload}


def log() -> list:
    """Positions 1 to 9. Positions 3 to 5 are a gap, and the clock steps back at 6."""
    return [event(1, "turn.started", "00:00.500", text="go"), event(2, "engine.output", "00:01.000", "engine", text="a\tb\n~"),
            event(5, "replay.gap", "00:03.000", **{"from": 3, "to": 5, "reason": "retention"}),
            event(6, "tool.result", "00:02.000", "engine", text="caf\xe9"),
            event(7, "state.changed", "00:03.001", entity="run", post_image={"control_record": None, "daemon_row": {"state": "running"}}),
            event(8, "approval.requested", "00:04.000", rendered=[{"text": "one"}, {"text": "two"}]),
            event(9, "turn.ended", "01:00.000", outcome="done")]


def lines_of_log() -> list:
    rows = ((1, 0, "turn.started", "core", None, "go"), (2, 500, "engine.output", "engine", None, "a\tb\n~"),
            (5, 2500, "replay.gap", "core", None, ...), (6, 2500, "tool.result", "engine", None, ...),
            (7, 2501, "state.changed", "core", "running", ...), (8, 3500, "approval.requested", "core", None, "one\ntwo"),
            (9, 59500, "turn.ended", "core", "done", ...))
    return [{"seq": seq, "time_rel_ms": at, "event_type": kind, "source": source, "trust": "trusted" if source == "core" else "untrusted",
             "state": state, **({} if text is ... else {"text": text})} for seq, at, kind, source, state, text in rows]


def page_of(start: int, end: int, projection: str = "raw", epoch: int = 3) -> tuple:
    """The request and the answer for the items [start:end] of the log."""
    events, lines = log(), lines_of_log()
    seq, last = (events[start - 1]["seq"] if start else 0), (events[end - 1]["seq"] if end else 0)
    items = {"events": events[start:end]} if projection == "raw" else {"lines": lines[start:end]}
    return ({"cursor": {"session_id": SESSION, "epoch": 3, "seq": seq}, "projection": projection},
            {"code": "ok", "projection": projection, **items, "more": end < len(events), "epoch_advanced": epoch > 3,
             "cursor": {"session_id": SESSION, "epoch": epoch, "seq": last}})


class LogReplayTests(unittest.TestCase):
    def test_a_transcript_is_the_exact_projection_of_its_log(self):
        self.assertEqual(rules.transcript_fields(log()), lines_of_log())
        self.assertEqual(rules.transcript_problems(log(), lines_of_log()), [])
        states = (("approval.answered", {"state": "denied"}, "denied"), ("stop.result", {"code": "pending"}, "pending"),
                  ("steer.queued", {"state": "queued"}, "queued"), ("interrupt", {"outcome": "sent"}, "sent"), ("usage", {"state": "x"}, None),
                  ("state.changed", {"entity": "session", "post_image": {"state": "idle"}}, "idle"),
                  ("state.changed", {"entity": "run", "post_image": {"control_record": {"state": "ended"}, "daemon_row": {"state": "x"}}}, "ended"))
        for kind, payload, wanted in states:
            with self.subTest(kind=kind):
                self.assertEqual(rules.transcript_fields([event(1, kind, "00:00.000", **payload)])[0]["state"], wanted)

    def test_only_plain_text_is_held_to_the_event(self):
        for text, plain in (("", True), (" ~\t\n", True), (None, True), ("\r", False), ("\x1b[0m", False), ("\x7f", False), ("\xa0", False)):
            with self.subTest(text=ascii(text)):
                line, = rules.transcript_fields([event(1, "result", "00:00.000", detail=text)])
                self.assertEqual(line.get("text", "not given"), text if plain else "not given")

    def test_a_changed_line_is_named_by_its_number_and_field(self):
        for number, line in enumerate(lines_of_log(), 1):
            for field in line:
                changed = lines_of_log()
                changed[number - 1][field] = "changed"
                self.assertEqual(rules.transcript_problems(log(), changed), [f"{number}:{field}"])
                del changed[number - 1][field]
                missing = [] if line[field] is None else [f"{number}:{field}"]
                self.assertEqual(rules.transcript_problems(log(), changed), missing)
        self.assertEqual(rules.transcript_problems(log(), lines_of_log()[:-1]), ["count"])
        damaged = log()
        damaged[3]["time"] = "2026-02-30T07:00:00.000Z"
        self.assertEqual(rules.transcript_problems(damaged, lines_of_log()), ["refused:timestamp"])

    def test_a_log_reads_the_same_wherever_its_pages_are_cut(self):
        size = len(log())
        for start in range(size + 1):
            for end in range(start, size + 1):
                with self.subTest(start=start, end=end):
                    asked, page = page_of(start, end, "transcript")
                    raw_asked, raw = page_of(start, end)
                    self.assertEqual(rules.page_problems(raw_asked, raw), [])
                    self.assertEqual(rules.transcript_page_problems(asked, raw, page), [])
                    raw["cursor"]["seq"] += 1
                    self.assertEqual(rules.page_problems(raw_asked, raw), ["cursor"])

    def test_each_wrong_page_has_its_own_problem(self):
        def judged(change, epoch=3):
            params, page = page_of(1, 5, epoch=epoch)               # positions 2 to 7, the gap at index 1
            change(page)
            return rules.page_problems(params, page)

        def gap(start, end):
            return lambda page: page["events"][1]["payload"].update({"from": start, "to": end})

        def cursor(**changed):
            return lambda page: page["cursor"].update(changed)

        cases = ((lambda page: page["events"][0].update(session_id="ses-2"), ["log"]), (gap(4, 5), ["order"]), (gap(2, 5), ["order"]),
                 (gap(3, 4), ["gap"]), (gap(6, 5), ["gap", "order"]), (lambda page: page["events"].pop(0), ["order"]),
                 (lambda page: page["events"].pop(), ["cursor"]), (lambda page: page["events"].insert(0, page["events"][0]), ["order"]),
                 (lambda page: page["events"].reverse(), ["order"]), (cursor(session_id="ses-2"), ["cursor"]), (cursor(epoch=2), ["epoch"]),
                 (cursor(epoch=4), ["epoch"]), (lambda page: page.update(epoch_advanced=True), ["epoch"]),
                 (lambda page: page.update(projection="transcript"), ["projection"]))
        for at, (change, wanted) in enumerate(cases):
            with self.subTest(case=at):
                self.assertEqual(judged(change), wanted)
        self.assertEqual(judged(lambda page: None, epoch=4), [])
        params, page = page_of(0, 2, "transcript")
        del params["projection"]
        self.assertEqual(rules.page_problems(params, page), [], "a read that names no projection asks for the transcript")
        for start, end, seq, wrong in ((3, 5, 5, False), (5, 5, 5, False), (1, 5, 5, False), (0, 5, 5, True), (6, 5, 5, True),
                                       (3, 4, 5, True), (3, 5, 4, True)):
            self.assertIs(rules.gap_problem({"seq": seq, "payload": {"from": start, "to": end}}), wrong)

    def test_a_transcript_page_is_held_to_its_raw_page(self):
        def judged(start, change, change_raw=lambda raw: None):
            (asked, page), (_, raw) = page_of(start, 5, "transcript"), page_of(start, 5)
            change(page)
            change_raw(raw)
            return rules.transcript_page_problems(asked, raw, page)

        def second(**changed):
            return lambda page: page["lines"][1].update(changed)

        self.assertEqual(judged(0, second(time_rel_ms=501)), ["2:time_rel_ms"], "the page holds the log's first time")
        self.assertEqual(judged(1, second(time_rel_ms=501)), [], "a later page cannot say it")
        self.assertEqual(judged(0, second(text="b", trust="trusted")), ["2:trust", "2:text"])
        self.assertEqual(judged(0, second(event_type="usage")), ["lines"])
        self.assertEqual(judged(0, lambda page: page["lines"].pop()), ["lines", "cursor"])
        self.assertEqual(judged(0, lambda page: page.update(more=False)), ["envelope"])
        self.assertEqual(judged(0, second(), lambda raw: raw["events"][0].update(session_id="ses-2")), ["source"])
        self.assertEqual(judged(0, second(), lambda raw: raw.update(projection="transcript")), ["source"])

    def test_a_cursor_is_answered_by_its_log_then_its_epoch_then_its_position(self):
        for epoch, seq, found, wanted in ((9, 9, None, {"code": "session_unknown", "session_id": SESSION}),
                                          (4, 9, {"high_water": 5}, {"code": "request_invalid", "detail": "cursor_epoch_ahead"}),
                                          (3, 6, {"high_water": 5}, {"code": "request_invalid", "detail": "cursor_ahead"}),
                                          (3, 5, {"high_water": 5}, {"code": "ok", "epoch_advanced": False}),
                                          (1, 0, {"high_water": 0}, {"code": "ok", "epoch_advanced": True})):
            self.assertEqual(rules.cursor_answer({"session_id": SESSION, "epoch": epoch, "seq": seq}, found, 3), wanted)

    def test_the_published_line_shape_is_held_at_its_boundaries(self):
        good = {"seq": 1, "time_rel_ms": 0, "event_type": "engine.output", "source": "engine", "trust": "untrusted", "state": None,
                "text": "", "speech": None, "focus": None}
        self.assertTrue(rules.fits("transcript.line.v1.json", good))
        for field in good:
            self.assertFalse(rules.fits("transcript.line.v1.json", {key: good[key] for key in good if key != field}), field)
        for field, value in (("seq", 0), ("seq", True), ("seq", 1.5), ("seq", "1"), ("time_rel_ms", -1), ("time_rel_ms", None),
                             ("event_type", "engine.outputs"), ("source", "owner"), ("trust", "trusted"), ("state", "running"),
                             ("text", None), ("focus", "approval"), ("more", None)):
            with self.subTest(field=field, value=value):
                self.assertFalse(rules.fits("transcript.line.v1.json", {**good, field: value}))
        asked = {**good, "event_type": "approval.requested", "source": "core", "trust": "trusted", "focus": "approval"}
        self.assertTrue(rules.fits("transcript.line.v1.json", asked))
        self.assertFalse(rules.fits("transcript.line.v1.json", {**asked, "focus": None}))
        with self.assertRaisesRegex(ValueError, "propertyNames"):      # in a branch no instance reaches
            rules.fits("a.json", 1, {"a.json": {"type": "integer", "$defs": {"unused": {"propertyNames": {}}}}})


class StartIdentityTests(unittest.TestCase):
    REQUEST = {"client_key": "k", "engine": "codex", "prompt": "caf\xe9", "turn_id": "turn-1", "budget": None, "stray": 1}
    PROMPT = hashlib.sha256(b"caf\xc3\xa9").hexdigest()

    def test_the_preimage_is_exact_and_ignores_order_nulls_and_strays(self):
        preimage = '{"engine":"codex","prompt_sha256":"' + self.PROMPT + '","turn_id":"turn-1"}'
        for declared in (["turn_id", "budget"], ("budget", "turn_id", "absent")):
            self.assertEqual(rules.start_intent_text(self.REQUEST, declared), preimage)
            self.assertEqual(rules.start_key_of(self.REQUEST, declared),
                             {"client_key": "k", "engine": "codex", "prompt_sha256": self.PROMPT, "intent_version": 1,
                              "intent_sha256": hashlib.sha256(preimage.encode("ascii")).hexdigest()})
        self.assertEqual(rules.start_key_of(self.REQUEST, None), {"client_key": "k", "engine": "codex", "prompt_sha256": self.PROMPT})
        self.assertIsNone(rules.start_key_of({"prompt": "p"}, []))

    def test_a_retry_is_the_same_intent_and_nothing_else(self):
        declared, request = ["turn_id", "budget"], self.REQUEST
        plain = {**request, "turn_id": None}
        keyed, legacy = rules.start_key_of(request, declared), rules.start_key_of(request, None)
        cases = ((keyed, request, declared, "retry"), (keyed, {**request, "stray": 2}, declared, "retry"),
                 (keyed, {**request, "turn_id": "turn-2"}, declared, "client_key_reused"),
                 (keyed, {**request, "budget": 1}, declared, "client_key_reused"),
                 (keyed, {**request, "prompt": "cafe"}, declared, "client_key_reused"), (keyed, request, None, "client_key_reused"),
                 (legacy, request, None, "retry"), (legacy, plain, declared, "retry"), (legacy, request, declared, "client_key_reused"),
                 (legacy, {**plain, "engine": None}, declared, "client_key_reused"))
        for at, (stored, again, fields, wanted) in enumerate(cases):
            with self.subTest(case=at):
                self.assertEqual(rules.start_retry(stored, again, fields), wanted)


if __name__ == "__main__":
    unittest.main()
