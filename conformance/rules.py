#!/usr/bin/env python3
"""The rules of the control records that a JSON Schema cannot state, written once.

A schema can say that an approval has a digest, some rendered lines and an effect. It cannot say that
the digest is the digest of that effect, or that the lines show that effect and no other. Those rules
are here, as plain functions over plain values, so that the fixtures, the vectors beside the schemas
and any client check the same thing. This file imports the standard library only and nothing from
the product; a client in another language implements the same functions and checks the same vectors
(``schemas/control/v1/vectors``).

What is here:

* ``read_strict``: the strict reading of JSON text that came from an engine (the input of a tool call).
* ``normalised`` and ``unnormalised``: the bound form of a number, for a value that is already held.
* ``text_of``: the text of a value as RFC 8785 writes it; its UTF-8 bytes are what is hashed. With
  ``display`` on, the same text with the characters no terminal should be handed raw written as escapes.
* ``call_of``, ``call_in`` and ``check_call``: what an engine supplied for one tool call (its tool, its
  input, its directory) and the strict profile it is held to.
* ``canonical_v0``: the restricted canonical JSON ``csl-cj/v0`` that plugin effects and today's
  signatures use.
* ``effect_bytes`` and ``digest_of``: the bytes an approval's digest is taken over, by ``digest_form``.
* ``approval_lines``: the lines every surface prints for an approval (``csl-approval-lines/v0``).
* ``approval_problems``: what does not agree inside one approval record.
* ``fits``: whether a value has the shape a published schema gives it, read with the standard library.
* ``transcript_fields`` and ``transcript_problems``: what a transcript line must carry because its
  event says so.
* ``DeliveryModel``: what happens to a queued message, one happening at a time, against the binding that
  is committed before anything is written.
* ``task_of_run``, ``task_of_turn`` and ``task_problems``: the Task of a run or of a turn, derived.
* ``ApprovalModel``: approval.open and approval.answer step by step, with replay; the deadline; a change
  of content; the single consumption of an approved effect.
* ``start_intent_text``, ``start_key_of`` and ``start_retry``: the identity of a start request.
* ``cursor_answer``, ``page_problems``, ``transcript_page_problems`` and ``gap_problem``: reading a log
  from a cursor, in the projection that was asked for.
* ``post_image_digest`` and ``input_digest``: the digests an event carries.

Every one of them is a name of this module. Three groups are written in files beside it, which this file loads
and no other may: the reader of the schemas (``_rules_schema.py``), the two models (``_rules_models.py``), and
instants, transcripts, Tasks, starts and pages (``_rules_log.py``).
"""
from __future__ import annotations

import copy        # with datetime, used beside this file and kept as a name of it
import decimal
import datetime
import hashlib
import importlib.util
import json
import re
import threading
from pathlib import Path

MAX_INT = 2**53 - 1          # the largest whole number every binary64 reader keeps exact
MAX_DEPTH = 64               # of a tool's input
CJ_MAX_DEPTH = 32            # of csl-cj/v0, as plugin_security/canonical.py has it
CALL_MAX = 262144            # UTF-8 bytes of a call's text; a larger call is never drawn and never approved
LINE_PIECE = 4000            # characters of text on one rendered line, its label included; the rest continues
LINE_MAX = 4096              # characters of one rendered line, as the record's schema caps it
LINES_MAX = 200              # rendered lines of one approval; an effect that needs more is never drawn
LINES_FORM = "csl-approval-lines/v0"
DIGEST_FORMS = {"engine_tool": "rfc8785/v1", "plugin_effect": "csl-cj/v0"}


class Refused(Exception):
    """A value that a rule does not take. ``code`` is one plain word."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------------------------- reading JSON text
def read_strict(text: str):
    """Read JSON text the way the core reads a tool's input: strictly, or not at all.

    Refused, each with its own code: text that is not JSON (``not_json``); an object that names a key
    twice, at any depth (``duplicate_key``); ``NaN`` and the infinities (``not_a_number``); half of a
    surrogate pair on its own, in a string or a key (``lone_surrogate``); nesting deeper than 64
    (``too_deep``). Strings are kept exactly as written: nothing is normalised.

    NUMBERS. Admission does not depend on how a number is spelled, nor on whether the host language
    would call it an integer or a float. An integral value outside ``-MAX_INT .. MAX_INT`` is refused
    (``integer_out_of_range``) whether it is written as digits, with a fraction or with an exponent, and
    the check is made on the exact value, before any conversion that could lose it. A number whose
    conversion to binary64 gives an integral value outside that range is refused the same way. Every
    other number is a finite binary64 (one that is not finite is ``number_out_of_range``). A quantity
    or an identifier that needs more than that is sent as a string.

    Exact numeric range checks are independent of the host Decimal context and never escape as host
    arithmetic exceptions. Every integral value outside the safe range, including 1e1000000, is refused
    as integer_out_of_range.

    THE VALUE THAT IS BOUND IS THE VALUE THAT IS DISPATCHED. What this returns is normalised: a number
    whose value is integral is the whole number, so ``1.0`` is ``1`` and minus zero is ``0``. Writing an
    admitted value as RFC 8785 writes it and reading that text again gives an admitted value with the
    same bytes. ``normalised`` and ``unnormalised`` state the same rule for a value that is already
    held, and ``check_call`` refuses a held call that breaks it.
    """
    if not isinstance(text, str):
        raise Refused("not_json")

    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise Refused("duplicate_key")
            out[key] = value
        return out

    def number(token):
        try:
            exact = decimal.Decimal(token)
        except decimal.InvalidOperation:        # an exponent beyond what an exact decimal holds
            exact = None
        if exact is not None and not exact.is_finite():     # the same, where the host's context does not trap it
            exact = None
        if exact is not None and exact == exact.to_integral_value():
            # copy_abs, not abs(): abs() rounds in the host's Decimal context and raises its Overflow for 1e1000000.
            if exact.copy_abs() > MAX_INT:
                raise Refused("integer_out_of_range")
            return int(exact)
        value = float(token)
        if value != value or value in (float("inf"), float("-inf")):
            raise Refused("integer_out_of_range" if exact is None else "number_out_of_range")
        if value.is_integer():
            if abs(value) > MAX_INT:
                raise Refused("integer_out_of_range")
            return int(value)
        return value

    def constant(token):
        raise Refused("not_a_number")

    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_int=number, parse_float=number, parse_constant=constant)
    except Refused:
        raise
    except RecursionError:
        raise Refused("too_deep") from None
    except ValueError:
        raise Refused("not_json") from None
    check_value(value)
    return value


def check_value(value, depth: int = 0) -> None:
    """Refuse a value that ``read_strict`` could not have produced (a record can hold one all the same).

    A number is judged by its VALUE, not by its type in this language: an integral value outside the
    exact range is refused whether it arrives as a whole number or as a float.
    """
    if depth > MAX_DEPTH:
        raise Refused("too_deep")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        try:
            str.encode(value, "utf-8")              # one pass in C: UTF-8 refuses a lone surrogate and nothing else
        except UnicodeEncodeError:
            raise Refused("lone_surrogate") from None
    elif type(value) is int:
        if not -MAX_INT <= value <= MAX_INT:
            raise Refused("integer_out_of_range")
    elif type(value) is float:
        if value != value or value in (float("inf"), float("-inf")):
            raise Refused("number_out_of_range")
        if value.is_integer() and abs(value) > MAX_INT:
            raise Refused("integer_out_of_range")
    elif isinstance(value, list):
        for item in value:
            check_value(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise Refused("not_a_json_value")
            check_value(key, depth + 1)
            check_value(item, depth + 1)
    else:
        raise Refused("not_a_json_value")


def unnormalised(value) -> bool:
    """True when a held value carries a number that is not in its bound form: a float whose value is
    integral (``1.0``, where the bound value is the whole number ``1``) or minus zero (bound as ``0``).

    The text RFC 8785 writes is the same for both spellings, so a digest cannot see the difference; a
    dispatch can. In a language with one number type the first case does not exist and the second is
    ``Object.is(x, -0)``.
    """
    if type(value) is float:
        return value.is_integer()
    if isinstance(value, dict):
        return any(unnormalised(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(unnormalised(item) for item in value)
    return False


def normalised(value):
    """The same value in its bound form: every float whose value is integral and inside the exact range is
    the whole number, and so minus zero is ``0``. Nothing else is touched, and a value outside the profile
    is left for ``check_value`` to refuse. This is what ``read_strict`` does to what it reads; a value that
    reaches the core another way (a changed effect, a record read back from where it is durable) goes
    through this before it is digested, drawn or carried out.
    """
    if type(value) is float and value.is_integer() and abs(value) <= MAX_INT:
        return int(value)
    if isinstance(value, dict):
        return {key: normalised(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [normalised(item) for item in value]
    return value


# ------------------------------------------------------------------------------- the text of a value

def number_text(number) -> str:
    """A number as ECMAScript writes it (RFC 8785, section 3.2.2.3): ``1.0`` is ``1``, ``1e-7`` is ``1e-7``."""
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


_SHORT = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}
# Characters a surface is never handed raw, as ranges of code points (first, last). Controls; the soft
# hyphen; the marks and overrides that reorder or hide text; line and paragraph separators; the byte
# order mark; the interlinear and replacement specials; private use; tags and variation selectors; and
# everything from plane 14 up. The list is explicit so that it does not move with a Unicode version.
NOT_SHOWN_RAW = ((0x00, 0x1F), (0x7F, 0x9F), (0xAD, 0xAD), (0x34F, 0x34F), (0x61C, 0x61C), (0x115F, 0x1160),
                 (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x2028, 0x202F), (0x205F, 0x206F),
                 (0x3164, 0x3164), (0xE000, 0xF8FF), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0),
                 (0xFFF0, 0xFFFF), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0x10FFFF))


def _raw_on_a_surface(point: int) -> bool:
    return not any(first <= point <= last for first, last in NOT_SHOWN_RAW)


def _escape(point: int) -> str:
    if point >= 0x10000:
        point -= 0x10000
        return "\\u%04x\\u%04x" % (0xD800 + (point >> 10), 0xDC00 + (point & 0x3FF))
    return "\\u%04x" % point


def _one_of(pairs) -> re.Pattern:
    return re.compile("[" + "".join(re.escape(chr(first)) + "-" + re.escape(chr(last)) for first, last in pairs) + "]")


_QUOTE_AND_BACKSLASH = ((0x22, 0x22), (0x5C, 0x5C))
_ESCAPED = _one_of(((0x00, 0x1F),) + _QUOTE_AND_BACKSLASH)               # what RFC 8785 writes as an escape
_ESCAPED_ON_A_SURFACE = _one_of(NOT_SHOWN_RAW + _QUOTE_AND_BACKSLASH)    # and, with display, each one not shown raw


def _escape_found(found) -> str:
    point = ord(found.group())
    return _SHORT.get(point) or _escape(point)


def _string_text(text: str, display: bool) -> str:
    # One pass in C; each character it finds is written as a walk of each character writes it.
    return '"' + (_ESCAPED_ON_A_SURFACE if display else _ESCAPED).sub(_escape_found, text) + '"'


def text_of(value, display: bool = False) -> str:
    """The text of a value as RFC 8785 writes it: no spaces, keys in the order of their UTF-16 code
    units, numbers as ``number_text`` writes them, strings with the short escapes, lower-case ``\\u``
    escapes for the other characters below U+0020, and every other character as itself. The UTF-8 bytes
    of this text are what a digest of form ``rfc8785/v1`` is taken over.

    With ``display`` the text is the same except that each character of ``NOT_SHOWN_RAW`` is written as
    a ``\\u`` escape (a pair of them above U+FFFF). That is the text a surface prints: a character that
    could reorder, hide or forge part of a line never reaches it raw, and two different values still
    never give the same text, because an escape the engine itself wrote is shown with its backslash
    doubled.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) in (int, float):
        return number_text(value)
    if isinstance(value, str):
        return _string_text(value, display)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(text_of(item, display) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda key: key.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_string_text(key, display) + ":" + text_of(value[key], display) for key in keys) + "}"
    raise Refused("not_a_json_value")


# ------------------------------------------------------------------------------ the call of a tool

def check_call(call) -> None:
    """Refuse a call that is not in the strict profile of digest form ``rfc8785/v1``.

    A call is ``{"cwd": ..., "input": {...}, "tool": ...}`` and nothing else: the tool's name (1 to 256
    characters), the tool's input (an object) and the directory the call would run in (a string, or
    null when the engine does not say). Every value in it is one ``read_strict`` could have produced.
    The UTF-8 bytes of its text are at most ``CALL_MAX``: a larger call is refused, never cut.

    Before creating, changing or restoring a bound engine-tool effect, normalize its numeric values
    under this profile. Already-bound-effect validation and consumption must reject a nonnormalized
    effect; successful call-text parsing is not the only enforcement boundary. Digesting, rendering and
    dispatch use that same normalized value. This does not change csl-cj/v0 plugin effects or existing
    signature formats. So a held call that carries an integral float or minus zero is refused here
    (``not_normalised``): its text and its digest would be those of the normalised call, and what would
    be dispatched would not.
    """
    if type(call) is not dict or set(call) != {"cwd", "input", "tool"} or type(call["input"]) is not dict:
        raise Refused("not_a_call")
    tool, cwd = call["tool"], call["cwd"]
    if not isinstance(tool, str) or not 1 <= len(tool) <= 256:
        raise Refused("tool")
    if cwd is not None and (not isinstance(cwd, str) or not cwd):
        raise Refused("cwd")
    check_value(call)
    if unnormalised(call):
        raise Refused("not_normalised")
    if len(text_of(call).encode("utf-8")) > CALL_MAX:
        raise Refused("too_large")


def call_of(tool, input_text: str, cwd) -> dict:
    """Everything an engine supplied for one tool call, as the value an approval binds.

    ``input_text`` is the tool's input as the engine wrote it; it is read by ``read_strict`` and must be
    an object. The directory and the tool's name are held to the same rules as the input: any text, no
    half surrogate pair, no normalisation.
    """
    value = read_strict(input_text)
    if type(value) is not dict:
        raise Refused("input_not_an_object")
    call = {"cwd": cwd, "input": value, "tool": tool}
    check_call(call)
    return call


def call_in(effect: dict) -> dict:
    """The engine's own part of an engine-tool effect: its ``tool``, its ``cwd`` and its ``input``."""
    return {"cwd": effect["cwd"], "input": effect["input"], "tool": effect["tool"]}


# --------------------------------------------------------------------------- csl-cj/v0 and the digest

def canonical_v0(value) -> bytes:
    """The bytes of ``csl-cj/v0``, the restricted canonical JSON the product signs and digests today.

    Objects with ASCII keys sorted by code point, arrays, ASCII strings, true, false, null, and whole
    numbers within the exact range. No fractions. Anything else is refused. A string is written as
    ``text_of`` writes it, U+007F (DEL) as itself, so these bytes are the ``rfc8785/v1`` bytes of the value.
    """
    def check(item, depth):
        if depth > CJ_MAX_DEPTH:
            raise Refused("noncanonical_value")
        if item is None or type(item) is bool:
            return item
        if type(item) is int:
            if not -MAX_INT <= item <= MAX_INT:
                raise Refused("noncanonical_value")
        elif type(item) is str:
            if not item.isascii():
                raise Refused("noncanonical_value")
        elif type(item) in (list, tuple):
            items = item.copy() if type(item) is list else item
            return [check(inner, depth + 1) for inner in items]
        elif type(item) is dict:
            out = item.copy()
            for key, inner in out.items():
                if type(key) is not str or not key.isascii():
                    raise Refused("noncanonical_value")
                out[key] = check(inner, depth + 1)
            return out
        else:
            raise Refused("noncanonical_value")
        return item

    owned = check(value, 0)
    return json.dumps(owned, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("ascii")


def effect_bytes(digest_form: str, effect) -> bytes:
    """The bytes a digest is taken over.

    ``rfc8785/v1``: the UTF-8 bytes of ``text_of(effect)``, the whole effect, the core's own fields and
    the engine's call alike. ``csl-cj/v0``: ``canonical_v0(effect)``. A form that is not one of the two
    is refused; a later form is a new name. An effect of the first form that holds a number which is
    not normalised has no bytes here (``not_normalised``): the digest is taken over the value that is
    dispatched and over no other.
    """
    if digest_form == "rfc8785/v1":
        check_value(effect)
        if unnormalised(effect):
            raise Refused("not_normalised")
        return text_of(effect).encode("utf-8")
    if digest_form == "csl-cj/v0":
        return canonical_v0(effect)
    raise Refused("digest_form")


def digest_of(source: str, effect) -> str:
    """The digest an approval of ``effect`` carries: SHA-256, lower-case hex, over the form its source uses."""
    if source not in DIGEST_FORMS:
        raise Refused("source")
    return hashlib.sha256(effect_bytes(DIGEST_FORMS[source], effect)).hexdigest()


# ------------------------------------------------------------------------- the lines of an approval
def _wrap(text: str, trust: str) -> list:
    """One piece of text as rendered lines. A line holds at most ``LINE_PIECE`` characters of it, the label
    included; the rest continues on following lines that start with two spaces. Nothing is cut."""
    pieces = [text[start:start + LINE_PIECE] for start in range(0, len(text), LINE_PIECE)]
    return [{"text": pieces[0], "trust": trust}] + [{"text": "  " + piece, "trust": trust} for piece in pieces[1:]]


def _field_lines(fields: dict) -> list:
    lines = []
    for key in sorted(fields, key=lambda key: key.encode("utf-16-be", "surrogatepass")):
        lines += _wrap(text_of(key, display=True) + ": " + text_of(fields[key], display=True), "untrusted")
    return lines


def approval_lines(source: str, effect: dict) -> list:
    """The lines every surface prints for an approval, drawn from the bound effect and nothing else.

    EVERY VARIABLE MEMBER OF THE EFFECT IS ON A LINE, the session or log it is bound to included. A
    line that is the core's own words is ``trusted``. A line that carries anything an engine or a
    plugin supplied is ``untrusted``, and ALL such text (the directory and each field of a plugin's
    effect as much as the input) goes through one encoder: it is written as ``text_of`` writes it for
    display, quotes included, so no control character and no character that reorders or hides text
    reaches a surface and two different values never draw the same line; and it is wrapped by
    ``_wrap``, where the label counts toward the length of the line. A line that starts a field
    starts with its label or with a quote; a continuation starts with two spaces. Nothing is ever
    cut: an effect that needs more than ``LINES_MAX`` lines is refused (``too_many_lines``), and no
    approval is made of it.
    """
    def core(text):
        return [{"text": text, "trust": "trusted"}]

    def theirs(label, value):
        return _wrap(label + text_of(value, display=True), "untrusted")

    if source == "engine_tool":
        call = call_in(effect)
        check_call(call)
        lines = (core("Tool call waiting for an answer") + core("engine: " + effect["engine"])
                 + core("session: " + (effect["session_id"] if effect["session_id"] is not None else "none"))
                 + core("run: " + effect["run_id"]) + theirs("tool: ", call["tool"]) + theirs("directory: ", call["cwd"])
                 + core("input fields: %d" % len(call["input"])) + _field_lines(call["input"]))
    elif source == "plugin_effect":
        scope = effect["scope"]
        amount = text_of(effect["amount_minor"], display=True) + " minor units of " + text_of(effect["currency"], display=True)
        lines = (core("Plugin effect waiting for an answer") + theirs("plugin: ", effect["plugin_id"])
                 + theirs("kind: ", effect["kind"]) + theirs("run: ", effect["run_id"])
                 + theirs("connection: ", effect["connection"]) + theirs("account: ", scope["account"])
                 + theirs("venue: ", scope["venue"]) + theirs("contract family: ", scope["contract_family"])
                 + theirs("adapter: ", scope["adapter"]) + theirs("environment: ", scope["environment"])
                 + _wrap("amount: " + amount, "untrusted") + core("payload fields: %d" % len(effect["payload"]))
                 + _field_lines(effect["payload"]))
    else:
        raise Refused("source")
    if len(lines) > LINES_MAX:
        raise Refused("too_many_lines")
    if any(len(line["text"]) > LINE_MAX for line in lines):
        raise Refused("line_too_long")
    return lines


# Every member of an effect is on a line, and nothing else is bound: so an effect has exactly these members.
EFFECT_MEMBERS = {"engine_tool": {"kind", "engine", "session_id", "run_id", "tool", "cwd", "input"},
                  "plugin_effect": {"schema", "kind", "plugin_id", "run_id", "connection", "scope", "currency", "amount_minor",
                                    "payload"}}
SCOPE_MEMBERS = {"account", "venue", "contract_family", "adapter", "environment"}


def approval_problems(record: dict) -> list:
    """What does not agree inside one approval record; an empty list when everything does.

    ``effect``: the effect does not have exactly the members of its source's effect (and, for a plugin's
    effect, its scope exactly the five of a scope). A member more would be bound by the digest and shown
    on no line; a member less has nothing to draw. ``call``: the engine effect's call is not in its
    profile; that includes a call that holds a number which is not normalised (an integral float, minus
    zero), and such a record has no digest and no lines either. ``digest_form``: the form is not the one
    the source uses. ``digest``: the digest is not the digest of the effect. ``rendered``: the lines are
    not the lines of the effect (an effect that cannot be drawn whole has no lines, so any lines are
    wrong). ``envelope``: the record's own run, or for an engine's call its session, is not the one its
    effect is bound to. ``opened_by``: an opening names a revision the request has not reached, or the
    same showing is recorded twice.
    """
    problems = []
    source, effect = record.get("source"), record.get("effect")
    if (not isinstance(effect, dict) or set(effect) != EFFECT_MEMBERS.get(source)
            or (source == "plugin_effect" and (not isinstance(effect["scope"], dict) or set(effect["scope"]) != SCOPE_MEMBERS))):
        problems.append("effect")
    if source == "engine_tool":
        try:
            check_call(call_in(effect))
        except (Refused, KeyError, TypeError):
            problems.append("call")
    if not isinstance(source, str) or record.get("digest_form") != DIGEST_FORMS.get(source):
        problems.append("digest_form")
    try:
        if hashlib.sha256(effect_bytes(record.get("digest_form"), effect)).hexdigest() != record.get("digest"):
            problems.append("digest")
    except Refused:
        problems.append("digest")
    try:
        if approval_lines(source, effect) != record.get("rendered"):
            problems.append("rendered")
    except (Refused, KeyError, TypeError):
        problems.append("rendered")
    if isinstance(effect, dict) and (record.get("run_id") != effect.get("run_id") or (
            source == "engine_tool" and record.get("session_id") != effect.get("session_id"))):
        problems.append("envelope")
    seen = []
    for opening in record.get("opened_by") or ():
        # type, not isinstance: true is not the revision 1; and an opening that is not an object is a problem
        if (not isinstance(opening, dict) or type(opening.get("revision")) is not int
                or type(record.get("revision", 0)) is not int):
            problems.append("opened_by")
            break
        who = (opening.get("principal"), opening.get("surface"), opening["revision"])
        if who in seen or opening["revision"] > record.get("revision", 0):
            problems.append("opened_by")
            break
        seen.append(who)
    return problems


# --------------------------------------------- the published schemas, as this copy of the rules has read them
PUBLISHED = Path(__file__).resolve().parent.parent / "schemas" / "control" / "v1"
_READ: dict = {}
_READ_LOCATIONS: dict = {}      # the published set's schema locations, found once, when the whole set has been checked
_READING = threading.RLock()    # a reader of either waits for the whole of it, never takes a part


# ------------------------------------------------------------------------ digests an event carries

def post_image_digest(post_image) -> str:
    """``post_image_sha256`` of a state.changed event: the SHA-256, lower-case hex, of the UTF-8 bytes of
    the post-image as RFC 8785 writes it (the form named ``rfc8785/v1``, ``text_of``). Two events of one
    entity with the same digest carry the same image; a consumer compares with the LAST image logged
    for that entity, never with every image it has ever seen."""
    check_value(post_image)
    return hashlib.sha256(text_of(post_image).encode("utf-8")).hexdigest()


def input_digest(tool_input) -> str:
    """``input_digest`` of a tool.call event: the same form, over the tool's input."""
    check_value(tool_input)
    return hashlib.sha256(text_of(tool_input).encode("utf-8")).hexdigest()


# ------------------------------------------------------------------- the rules in the files beside this one
class _Live:
    """This module's own names as attributes, read where they are kept: one replaced here is replaced for its siblings."""

    def __init__(self, names: dict) -> None:
        self.__dict__ = names


_NS = _Live(globals())


def _load_sibling(stem: str):
    """Run ``<stem>.py`` beside this file as this copy's own, bound to this copy's names and to no other copy's.

    It is loaded by path and is not put in ``sys.modules``: this file is itself loaded by path, more than once in
    one process and with its folder not on ``sys.path``. What it defines is named as this module's, as it is found here.
    """
    path = Path(__file__).resolve().with_name(f"{stem}.py")
    spec = importlib.util.spec_from_file_location(f"{__name__}.{stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.rules = _NS
    for value in vars(module).values():
        if getattr(value, "__module__", None) == spec.name:
            value.__module__ = __name__
    return module


_schema = _load_sibling("_rules_schema")
_NOT_RULES, _DIALECT, _DOCUMENT_NAME = _schema._NOT_RULES, _schema._DIALECT, _schema._DOCUMENT_NAME
_ONE_SCHEMA, _SCHEMA_LIST, _SCHEMA_MAP = _schema._ONE_SCHEMA, _schema._SCHEMA_LIST, _schema._SCHEMA_MAP
_SAME_VALUE, _RULE_VALUE = _schema._SAME_VALUE, _schema._RULE_VALUE
_count, _number, _names, _types, _pattern = _schema._count, _schema._number, _schema._names, _schema._types, _schema._pattern
published, _pointer, _walk, _target = _schema.published, _schema._pointer, _schema._walk, _schema._target
_no_loop, _locations, _supported = _schema._no_loop, _schema._locations, _schema._supported
_kind, _same, _fits, fits = _schema._kind, _schema._same, _schema._fits, _schema.fits

_log = _load_sibling("_rules_log")
_INSTANT, _STATE_FROM, _TEXT_FROM = _log._INSTANT, _log._STATE_FROM, _log._TEXT_FROM
INTENT_VERSION, PROJECTION_DEFAULT = _log.INTENT_VERSION, _log.PROJECTION_DEFAULT
milliseconds, _plain = _log.milliseconds, _log._plain
transcript_fields, transcript_problems = _log.transcript_fields, _log.transcript_problems
_log_times, task_of_run, task_of_turn, task_problems = _log._log_times, _log.task_of_run, _log.task_of_turn, _log.task_problems
start_intent_text, start_key_of, start_retry = _log.start_intent_text, _log.start_key_of, _log.start_retry
cursor_answer, gap_problem = _log.cursor_answer, _log.gap_problem
page_problems, transcript_page_problems = _log.page_problems, _log.transcript_page_problems

_models = _load_sibling("_rules_models")
BINDING_KEYS, HOW_OF, DeliveryModel = _models.BINDING_KEYS, _models.HOW_OF, _models.DeliveryModel
TARGET_MEMBERS, EFFECT_SHAPE, BINDING_SHAPE = _models.TARGET_MEMBERS, _models.EFFECT_SHAPE, _models.BINDING_SHAPE
ApprovalModel = _models.ApprovalModel
