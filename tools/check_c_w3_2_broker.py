#!/usr/bin/env python3
"""Check C for wave 3 slice PR-W3.2: physical mutants of the Hand broker and the hand frames.

Each mutant is one physical line of ``core/recursion_core/remote/broker.py`` or ``hand_frames.py``
changed in a per-worker temporary overlay of ``core/`` (never in the live tree), and the test that guards
that line is run against the overlay in a fresh isolated interpreter (the one running this check, with its
effective GIL state and a fresh ``-X pycache_prefix``). Deterministic and provider-free; it never touches
the network. Run from the repository root:

    python -X utf8 -B tools/check_c_w3_2_broker.py
    python -X utf8 -B -X gil=0 tools/check_c_w3_2_broker.py     (free-threaded 3.14t)

``CW32-M0`` changes a line without changing behaviour; it must SURVIVE with every target test OK.
``CW32-M1`` to ``CW32-M12`` each cut one rule; each must be KILLED by its own target test, and only by
an assertion: the run's report must be a complete, well-formed unittest report in which every failure
block is an ``AssertionError`` traceback of strict ``File "...", line N, in name`` frames, every failure
and error has its progress line and its block, the counts agree with ``Ran N tests`` and the summary,
stdout is empty, and no other, indented or chained traceback appears. A report that breaks any of that
is INVALID, never KILLED; the classifier is run on malformed reports first and must refuse each one.

The live tree is hashed before and after (every file under ``core/`` and ``tools/``, less
``__pycache__``) and must be byte-identical. A pass is evidence about these tests, not acceptance.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util as _ilu
import os
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path


def _load_common():
    path = Path(__file__).resolve().with_name("_check_c_common.py")
    mod = sys.modules.get("_check_c_common")
    if mod is not None and Path(getattr(mod, "__file__", "")).resolve() == path:
        return mod
    if not path.is_file():
        raise FileNotFoundError(f"missing sibling Check-C helper: {path}")
    spec = _ilu.spec_from_file_location("_check_c_common", path)
    assert spec and spec.loader
    loaded = _ilu.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    sys.modules["_check_c_common"] = loaded
    return loaded


_COMMON = _load_common()

ROOT = Path(os.path.abspath(__file__)).parent.parent
CORE = ROOT / "core"
WATCHED = ("core", "tools")
SKIP_DIRS = {"__pycache__", ".ruff_cache"}
BROKER = "recursion_core/remote/broker.py"
FRAMES = "recursion_core/remote/hand_frames.py"
T_BROKER = "recursion_core.remote.tests.test_broker"
T_FRAMES = "recursion_core.remote.tests.test_hand_frames"
RUN_TIMEOUT_S = 600


@dataclass(frozen=True)
class Mutant:
    ident: str
    title: str
    path: str
    old: str
    new: str
    tests: tuple


def _t(module: str, case: str, name: str) -> str:
    return f"{module}.{case}.{name}"


EXPIRY = _t(T_BROKER, "GrantTests", "test_broker_grant_exclusive_expiry")
UNDECLARED = _t(T_BROKER, "GrantTests", "test_broker_undeclared_capability")
RESERVED = _t(T_BROKER, "GrantTests", "test_broker_reserved_names_refused")
CLOSED = _t(T_BROKER, "GrantTests", "test_broker_closed_schema")
MAC = _t(T_BROKER, "GrantTests", "test_broker_mac_canonical")
NO_RESUME = _t(T_BROKER, "RevocationTests", "test_broker_revoked_no_resume")
ROLLBACK = _t(T_BROKER, "RevocationTests", "test_broker_revocation_rollback_refused")
DISCARDED = _t(T_BROKER, "AckTests", "test_broker_ack_after_stop_discarded")
RACES = _t(T_BROKER, "AckTests", "test_broker_stop_races_publish")
LIMIT = _t(T_FRAMES, "ControlTests", "test_hand_frames_control_limit")
CRC = _t(T_FRAMES, "SnapshotTests", "test_hand_frames_crc")
GEOMETRY = _t(T_FRAMES, "SnapshotTests", "test_hand_frames_geometry")
TARGETS = (EXPIRY, UNDECLARED, NO_RESUME, ROLLBACK, DISCARDED, RACES, MAC, LIMIT, CRC, GEOMETRY, RESERVED, CLOSED)

MUTANTS = (
    Mutant("CW32-M0", "noop control: the TTL cap written as a product", BROKER,
           "MAX_TTL_S = 300", "MAX_TTL_S = 3 * 100", TARGETS),
    Mutant("CW32-M1", "grant valid at its expiry instant", BROKER,
           'if self._now_ms() >= body["expires_at_ms"]:', 'if self._now_ms() > body["expires_at_ms"]:', (EXPIRY,)),
    Mutant("CW32-M2", "capability membership check skipped", BROKER,
           "if name not in self._capabilities:", "if False:", (UNDECLARED,)),
    Mutant("CW32-M3", "a revoked peer accepted on resume", BROKER,
           "if hand is not None and hand in self._revoked:", "if False:", (NO_RESUME,)),
    Mutant("CW32-M4", "an older authentic revocation head accepted", BROKER,
           'raise BrokerRefused("revocation_rollback", "the head is not newer than the current one")',
           'self._rev_version, self._rev_hash, self._revoked = version, new_hash, new_revoked; return version',
           (ROLLBACK,)),
    Mutant("CW32-M5", "an ack recorded for a discarded (post-Stop) result", BROKER,
           "if self._stopped or snapshot.epoch <= self._stopped_epoch:", "if False:", (DISCARDED,)),
    Mutant("CW32-M6", "Stop latched outside the ledger lock", BROKER,
           "with self._lock:  # Stop latches under the ledger's own lock",
           "if True:  # Stop latches outside the ledger lock", (RACES,)),
    Mutant("CW32-M7", "MAC over non-canonical JSON", BROKER,
           'text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)',
           "text = json.dumps(body, ensure_ascii=True, allow_nan=False)", (MAC,)),
    Mutant("CW32-M8", "control message limit raised above 2048", FRAMES,
           "MAX_CONTROL_BYTES = 2048", "MAX_CONTROL_BYTES = 4096", (LIMIT,)),
    Mutant("CW32-M9", "CRC mismatch accepted", FRAMES,
           "if (zlib.crc32(body) & CRC_MASK) != crc:", "if False:", (CRC,)),
    Mutant("CW32-M10", "W != seq + 1 allowed", FRAMES,
           "if w != seq + 1:", "if False:", (GEOMETRY,)),
    Mutant("CW32-M11", "a host.* capability allowed in a grant", BROKER,
           "if reserved or name in REMOTE_REFUSED:", "if name in REMOTE_REFUSED:", (RESERVED,)),
    Mutant("CW32-M12", "extra fields accepted in a grant", BROKER,
           "if set(body) != GRANT_FIELDS:", "if not GRANT_FIELDS <= set(body):", (CLOSED,)),
)

# What the child runs: the copy's core first on the path, a refusal if the modules come from elsewhere,
# then exactly the named tests, reported on stderr at verbosity 2. stdout stays empty.
RUNNER = r"""
import os, sys, unittest
core = os.path.realpath(sys.argv[1])
sys.path.insert(0, core)
import recursion_core.remote.broker as broker
import recursion_core.remote.hand_frames as frames
for module in (broker, frames):
    if os.path.commonpath([os.path.realpath(module.__file__), core]) != core:
        sys.stderr.write("CW32-RUNNER: a module was imported from outside the copy\n")
        sys.exit(97)
suite = unittest.defaultTestLoader.loadTestsFromNames(sys.argv[2:])
result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
"""

# ---------------------------------------------------------------------------------------------
# The report classifier
# ---------------------------------------------------------------------------------------------

SEP_EQ = "=" * 70
SEP_DASH = "-" * 70
TRACEBACK = "Traceback (most recent call last):"
_NAME = r"test_[A-Za-z0-9_]+"
_ID = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+"
_PROGRESS = re.compile(rf"({_NAME}) \(({_ID})\) \.\.\. (ok|FAIL|ERROR|skipped '.*'|expected failure"
                       r"|unexpected success)")
_BLOCK_HEAD = re.compile(rf"(ERROR|FAIL): ({_NAME}) \(({_ID})\)")
_FRAME = re.compile(r'  File "([^"\r\n]+)", line ([1-9][0-9]*), in '
                    r"([A-Za-z_][A-Za-z0-9_]*|<lambda>|<module>|<genexpr>|<listcomp>|<dictcomp>|<setcomp>)")
_SOURCE = re.compile(r" {4,}\S.*")
_RAN = re.compile(r"Ran ([0-9]+) tests? in [0-9]+\.[0-9]+s")
_ASSERTION = re.compile(r"AssertionError(?:: .*)?")
_EXCEPTION = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*(?:: .*)?")
_FORBIDDEN = ("Traceback (most recent call last)", "During handling of the above exception",
              "The above exception was the direct cause", "Exception ignored in", "Exception Group Traceback")
_SUMMARY_KEYS = ("failures", "errors", "skipped", "expected failures", "unexpected successes")


class ReportRejected(Exception):
    """The run's report is not a complete, well-formed unittest report: the run proves nothing."""


@dataclass(frozen=True)
class Verdict:
    state: str  # KILLED, SURVIVED or NOT_KILLED
    detail: str


def _lines(stderr: str) -> list:
    text = stderr.replace("\r\n", "\n")
    if "\r" in text:
        raise ReportRejected("a lone carriage return in the report")
    if not text.endswith("\n"):
        raise ReportRejected("the report does not end with a newline")
    return text[:-1].split("\n")


def _block(lines: list, at: int) -> tuple:
    """One failure block from ``at`` (its SEP_EQ line): (flavour, name, id, exception line, next index)."""
    if at + 3 >= len(lines) or lines[at] != SEP_EQ:
        raise ReportRejected(f"line {at + 1}: a failure block must start with the separator")
    head = _BLOCK_HEAD.fullmatch(lines[at + 1])
    if head is None:
        raise ReportRejected(f"line {at + 2}: malformed block head {lines[at + 1][:80]!r}")
    if lines[at + 2] != SEP_DASH or lines[at + 3] != TRACEBACK:
        raise ReportRejected(f"line {at + 3}: a block head is followed by the separator and one traceback")
    index = at + 4
    frames = 0
    while index < len(lines) and lines[index].startswith(" "):
        line = lines[index]
        if _FRAME.fullmatch(line):
            frames += 1
        elif (frames == 0 or not _SOURCE.fullmatch(line) or line.lstrip(" ").startswith('File "')
              or any(marker in line for marker in _FORBIDDEN)):
            raise ReportRejected(f"line {index + 1}: not a strict traceback frame: {line[:80]!r}")
        index += 1
    if frames == 0:
        raise ReportRejected(f"line {at + 5}: a traceback with no frame")
    if index >= len(lines) or not _EXCEPTION.fullmatch(lines[index]) or lines[index] in (SEP_EQ, SEP_DASH):
        raise ReportRejected(f"line {index + 1}: a traceback must end with one exception line")
    exception = lines[index]
    index += 1
    while index < len(lines) and lines[index] not in (SEP_EQ, SEP_DASH):
        if _EXCEPTION.fullmatch(lines[index].lstrip()):
            raise ReportRejected(f"line {index + 1}: another exception after the first")
        if any(marker in lines[index] for marker in _FORBIDDEN) or lines[index].lstrip(" ").startswith('File "'):
            raise ReportRejected(f"line {index + 1}: a stray, indented or chained traceback in a block")
        index += 1
    if index >= len(lines) or lines[index - 1] != "":
        raise ReportRejected(f"line {index + 1}: a block must end with a blank line before a separator")
    return head.group(1), head.group(2), head.group(3), exception, index


def _summary(line: str) -> dict:
    if line == "OK":
        return {}
    for prefix in ("OK (", "FAILED ("):
        if line.startswith(prefix) and line.endswith(")"):
            counts = {}
            for part in line[len(prefix):-1].split(", "):
                key, sep, value = part.partition("=")
                if sep != "=" or key not in _SUMMARY_KEYS or key in counts or not re.fullmatch(r"[1-9][0-9]*",
                                                                                                  value):
                    raise ReportRejected(f"a malformed summary part {part[:40]!r}")
                counts[key] = int(value)
            counts["_failed"] = prefix == "FAILED ("
            return counts
    if line == "FAILED":
        raise ReportRejected("a FAILED summary without counts")
    raise ReportRejected(f"the report does not end with its summary: {line[:80]!r}")


def classify(stdout: str, stderr: str, returncode: int, expected: tuple) -> Verdict:
    """Read one run's report. ``ReportRejected`` when it is not complete and well-formed."""
    if stdout != "":
        raise ReportRejected("stdout is not empty")
    lines = _lines(_COMMON.strip_ansi(stderr))
    for line in lines:
        frame = _FRAME.fullmatch(line)
        structural = line[:frame.start(1)] + line[frame.end(1):] if frame else line
        if not structural.isascii():
            raise ReportRejected("non-ASCII outside a traceback path")
    progress = []
    index = 0
    while index < len(lines) and _PROGRESS.fullmatch(lines[index]):
        match = _PROGRESS.fullmatch(lines[index])
        if not match.group(2).endswith("." + match.group(1)):
            raise ReportRejected(f"line {index + 1}: a progress line whose id does not end with its name")
        progress.append((match.group(2), match.group(3)))
        index += 1
    if not progress:
        raise ReportRejected("no progress line")
    if index >= len(lines) or lines[index] != "":
        raise ReportRejected(f"line {index + 1}: progress must end with one blank line: {lines[index][:80]!r}"
                             if index < len(lines) else "the report ends after its progress lines")
    index += 1
    blocks = []
    while index < len(lines) and lines[index] == SEP_EQ:
        flavour, name, ident, exception, index = _block(lines, index)
        if not ident.endswith("." + name):
            raise ReportRejected("a block whose id does not end with its name")
        blocks.append((flavour, ident, exception))
    if len(lines) - index != 4 or lines[index] != SEP_DASH or lines[index + 2] != "":
        raise ReportRejected(f"line {index + 1}: the report must end with the separator, Ran, a blank, a summary")
    ran = _RAN.fullmatch(lines[index + 1])
    if ran is None:
        raise ReportRejected(f"line {index + 2}: malformed Ran line {lines[index + 1][:80]!r}")
    counts = _summary(lines[index + 3])
    if int(ran.group(1)) != len(progress):
        raise ReportRejected(f"Ran {ran.group(1)} tests but {len(progress)} progress lines")
    ids = [ident for ident, _ in progress]
    if len(set(ids)) != len(ids) or set(ids) != set(expected):
        raise ReportRejected("the tests that ran are not exactly the target tests")
    words = dict(progress)
    failing = sorted((word, ident) for ident, word in progress if word in ("FAIL", "ERROR"))
    reported = sorted((flavour, ident) for flavour, ident, _ in blocks)
    if failing != reported:
        raise ReportRejected("the FAIL and ERROR progress lines do not match the failure blocks one for one")
    if [flavour for flavour, _, _ in blocks] != sorted((f for f, _, _ in blocks), key=("ERROR", "FAIL").index):
        raise ReportRejected("the ERROR blocks do not all come before the FAIL blocks")
    fails = sum(1 for word in words.values() if word == "FAIL")
    errors = sum(1 for word in words.values() if word == "ERROR")
    skips = sum(1 for word in words.values() if word.startswith("skipped"))
    expected_failures = sum(1 for word in words.values() if word == "expected failure")
    unexpected = sum(1 for word in words.values() if word == "unexpected success")
    want = {key: value for key, value in (("failures", fails), ("errors", errors), ("skipped", skips),
                                          ("expected failures", expected_failures),
                                          ("unexpected successes", unexpected)) if value}
    failed = bool(fails or errors or unexpected)
    if {key: value for key, value in counts.items() if key != "_failed"} != want \
            or counts.get("_failed", False) != failed:
        raise ReportRejected("the summary does not match the progress lines")
    if returncode != (1 if failed else 0):
        raise ReportRejected(f"exit code {returncode} does not match the summary")
    if not failed:
        if skips or expected_failures:
            return Verdict("NOT_KILLED", "a target test was skipped")
        return Verdict("SURVIVED", f"{len(progress)} tests ran OK")
    if errors or unexpected:
        return Verdict("NOT_KILLED", "a target test raised something other than an assertion")
    for _, ident, exception in blocks:
        if not _ASSERTION.fullmatch(exception):
            return Verdict("NOT_KILLED", f"{ident} failed without an AssertionError")
    names = ", ".join(sorted(ident.rsplit(".", 1)[1] for _, ident, _ in blocks))
    return Verdict("KILLED", f"by {names} (AssertionError)")


# ---------------------------------------------------------------------------------------------
# The classifier's own check, on reports built here
# ---------------------------------------------------------------------------------------------

_T1 = "pkg.mod.Case.test_one"
_T2 = "pkg.mod.Case.test_two"


def _report(progress: list, blocks: list, ran: int, summary: str, *, tail: str = "") -> str:
    lines = [f"{ident.rsplit('.', 1)[1]} ({ident}) ... {word}" for ident, word in progress] + [""]
    for flavour, ident, body in blocks:
        lines += [SEP_EQ, f"{flavour}: {ident.rsplit('.', 1)[1]} ({ident})", SEP_DASH] + body + [""]
    lines += [SEP_DASH, f"Ran {ran} test{'s' if ran != 1 else ''} in 0.012s", "", summary]
    return "\r\n".join(lines) + "\r\n" + tail


_FRAME_LINES = ['  File "C:\\x\\test_mod.py", line 12, in test_two', "    self.assertEqual(a, b)",
                "    ~~~~~~~~~~~~~~~~^^^^^^"]
_ASSERT_BODY = [TRACEBACK] + _FRAME_LINES + ["AssertionError: 1 != 2", "- one", "", "+ two", ""]
_SOUND_KILLED = ([(_T1, "ok"), (_T2, "FAIL")], [("FAIL", _T2, _ASSERT_BODY)], 2, "FAILED (failures=1)")
_SOUND_OK = ([(_T1, "ok"), (_T2, "ok")], [], 2, "OK")


def self_test() -> tuple:
    """(malformed reports refused, sound reports read right); raises AssertionError on any miss."""
    expected = (_T1, _T2)
    sound_killed = _report(*_SOUND_KILLED)
    assert classify("", sound_killed, 1, expected).state == "KILLED"
    unicode_path = sound_killed.replace('C:\\x\\test_mod.py', '/tmp/\u00f6/\u6d4b/test_mod.py')
    assert unicode_path != sound_killed
    assert classify("", unicode_path, 1, expected).state == "KILLED"
    assert classify("", _report(*_SOUND_OK), 0, expected).state == "SURVIVED"
    type_error = [TRACEBACK] + _FRAME_LINES + ["TypeError: bad"]
    chained = _ASSERT_BODY[:-1] + ["", "During handling of the above exception, another exception occurred:", "",
                                   TRACEBACK] + _FRAME_LINES + ["AssertionError: again"]
    indented = _ASSERT_BODY[:-1] + ["    Traceback (most recent call last):", '      File "x.py", line 1, in f']
    malformed = {
        "non-empty stdout": ("noise\n", sound_killed, 1),
        "chained traceback": ("", _report([(_T1, "ok"), (_T2, "FAIL")], [("FAIL", _T2, chained)], 2,
                                          "FAILED (failures=1)"), 1),
        "indented traceback": ("", _report([(_T1, "ok"), (_T2, "FAIL")], [("FAIL", _T2, indented)], 2,
                                           "FAILED (failures=1)"), 1),
        "stray traceback after the summary": ("", sound_killed + TRACEBACK + "\r\n", 1),
        "stray traceback before the progress": ("", TRACEBACK + "\r\n" + sound_killed, 1),
        "frame without a line number": ("", sound_killed.replace(", line 12,", ", line x,"), 1),
        "frame with line 0": ("", sound_killed.replace(", line 12,", ", line 0,"), 1),
        "frame with single quotes": ("", sound_killed.replace('File "C:\\x\\test_mod.py"', "File 'x.py'"), 1),
        "progress FAIL with no block": ("", _report([(_T1, "ok"), (_T2, "FAIL")], [], 2, "FAILED (failures=1)"), 1),
        "block with no FAIL progress": ("", _report([(_T1, "ok"), (_T2, "ok")], [("FAIL", _T2, _ASSERT_BODY)], 2,
                                                    "FAILED (failures=1)"), 1),
        "Ran count mismatch": ("", _report(*_SOUND_KILLED[:2], 3, "FAILED (failures=1)"), 1),
        "summary count mismatch": ("", _report(*_SOUND_KILLED[:3], "FAILED (failures=2)"), 1),
        "summary OK with a failure": ("", _report(*_SOUND_KILLED[:3], "OK"), 0),
        "missing summary": ("", sound_killed.rsplit("FAILED", 1)[0], 1),
        "lone carriage return": ("", sound_killed.replace("- one", "- o\rne"), 1),
        "exit code mismatch": ("", _report(*_SOUND_OK), 1),
        "unexpected test set": ("", _report([(_T1, "ok")], [], 1, "OK"), 0),
        "garbage inside a progress line": ("", sound_killed.replace("test_one (pkg.mod.Case.test_one) ... ok",
                                                                    "test_one (pkg.mod.Case.test_one) ... noise ok"),
                                           1),
        "traceback with no frame": ("", _report([(_T1, "ok"), (_T2, "FAIL")],
                                                [("FAIL", _T2, [TRACEBACK, "AssertionError: x", ""])], 2,
                                                "FAILED (failures=1)"), 1),
        "two-space line that is not a frame": ("", sound_killed.replace("    self.assertEqual(a, b)",
                                                                        "  self.assertEqual(a, b)"), 1),
        "duplicate progress line": ("", _report([(_T1, "ok"), (_T1, "ok")], [], 2, "OK"), 0),
        "non-ASCII report": ("", sound_killed.replace("- one", "- \u00f6ne"), 1),
    }
    refused = 0
    for name, (stdout, stderr, code) in malformed.items():
        try:
            classify(stdout, stderr, code, expected)
        except ReportRejected:
            refused += 1
        else:
            raise AssertionError(f"the classifier accepted a malformed report: {name}")
    not_killed = {
        "an ERROR with a TypeError": _report([(_T1, "ok"), (_T2, "ERROR")], [("ERROR", _T2, type_error)], 2,
                                             "FAILED (errors=1)"),
        "a FAIL whose exception is not AssertionError": _report([(_T1, "ok"), (_T2, "FAIL")],
                                                                [("FAIL", _T2, type_error)], 2, "FAILED (failures=1)"),
        "a skipped target": _report([(_T1, "ok"), (_T2, "skipped 'no'")], [], 2, "OK (skipped=1)"),
    }
    for name, stderr in not_killed.items():
        verdict = classify("", stderr, 1 if "FAILED" in stderr else 0, expected)
        if verdict.state != "NOT_KILLED":
            raise AssertionError(f"the classifier counted {name} as {verdict.state}")
    return refused + len(not_killed), 3


# ---------------------------------------------------------------------------------------------
# The tree, the mutants and the runs
# ---------------------------------------------------------------------------------------------

def tree_digest(root: Path, tops=WATCHED) -> dict:
    """SHA-256 of every file under ``tops`` of ``root``, less ``__pycache__``, keyed by relative path."""
    digests = {}
    for top in tops:
        base = root / top
        for folder, dirs, files in os.walk(base):
            dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS)
            for name in sorted(files):
                path = Path(folder) / name
                digests[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def overall(digests: dict) -> str:
    return hashlib.sha256("".join(f"{path}\0{digest}\n" for path, digest in sorted(digests.items()))
                          .encode("utf-8")).hexdigest()


def mutate(original: bytes, mutant: Mutant) -> bytes:
    """The file with exactly one physical line changed; refuses a mutant that does not match once."""
    text = original.decode("ascii")
    if "\n" in mutant.old or "\n" in mutant.new or mutant.old == mutant.new:
        raise ValueError(f"{mutant.ident}: a mutant is one changed line")
    if text.count(mutant.old) != 1:
        raise ValueError(f"{mutant.ident}: the cut line occurs {text.count(mutant.old)} times, not once")
    changed = text.replace(mutant.old, mutant.new)
    before, after = text.split("\n"), changed.split("\n")
    if len(before) != len(after) or sum(1 for a, b in zip(before, after) if a != b) != 1:
        raise ValueError(f"{mutant.ident}: the mutant changes more than one physical line")
    return changed.encode("ascii")


def child_argv(core: Path, tests: tuple, *, pycache_prefix: str | Path | None = None) -> list:
    flags = _COMMON.interpreter_flags(isolated=True, pycache_prefix=pycache_prefix)
    return [sys.executable, *flags, "-c", RUNNER, str(core), *tests]


def run_tests(core: Path, tests: tuple):
    """Run ``tests`` against the copy at ``core`` in a fresh interpreter: (stdout, stderr, exit code)."""
    import subprocess

    env = _COMMON.child_env(strip_all_python=True)
    with _COMMON.temp_dir("cw32-pycache-") as prefix:
        done = subprocess.run(child_argv(core, tests, pycache_prefix=prefix), cwd=str(core), env=env,
                              capture_output=True, timeout=RUN_TIMEOUT_S)
    try:
        return done.stdout.decode("utf-8"), _COMMON.strip_ansi(done.stderr.decode("utf-8")), done.returncode
    except UnicodeDecodeError:
        return "", "\ufffd", done.returncode


def _stage_remote_overlay(copy: Path, mutant_path: str | None = None) -> Path | None:
    staged: dict[str, Path] = {}
    for rel in (BROKER, FRAMES):
        staged[rel] = _COMMON.stage_overlay_file(copy, CORE, rel)
    if mutant_path is None:
        return None
    if mutant_path in staged:
        return staged[mutant_path]
    return _COMMON.stage_overlay_file(copy, CORE, mutant_path)


def check(*, run=run_tests, mutants=MUTANTS, jobs: int | None = None) -> tuple:
    """Every mutant run once on a temporary copy. (all good, lines to print)."""
    out = []
    refused, sound = self_test()
    out.append(f"CW32 classifier self-test: {refused} malformed or not-killed reports refused, "
               f"{sound} sound reports read right")
    live_before = tree_digest(ROOT)
    good = True
    killed = 0
    noop_ok = False

    def _exec_mutant(idx: int, mutant: Mutant) -> tuple:
        with _COMMON.temp_dir(f"cw32-m{idx}-") as scratch:
            copy = scratch / "core"
            target = _stage_remote_overlay(copy, mutant.path)
            assert target is not None
            staged_before = tree_digest(scratch, ("core",))
            original = target.read_bytes()
            target.write_bytes(mutate(original, mutant))
            try:
                stdout, stderr, code = run(copy, mutant.tests)
            finally:
                target.write_bytes(original)
            if tree_digest(scratch, ("core",)) != staged_before:
                raise RuntimeError(f"{mutant.ident}: the staged copy did not end identical to before the cut")
        try:
            verdict = classify(stdout, stderr, code, mutant.tests)
        except ReportRejected as exc:
            verdict = Verdict("INVALID", f"report refused: {exc}")
        return mutant, verdict, stderr

    ordered = _COMMON.run_parallel_ordered(mutants, _exec_mutant, jobs=jobs)
    for mutant, verdict, stderr in ordered:
        if mutant.ident == "CW32-M0":
            ok = verdict.state == "SURVIVED"
            noop_ok = ok
            out.append(f"{mutant.ident} {'SURVIVED / OK' if ok else verdict.state + ' / BAD'} "
                       f"({mutant.title}; {verdict.detail})")
        else:
            ok = verdict.state == "KILLED"
            killed += ok
            out.append(f"{mutant.ident} {verdict.state} {verdict.detail} ({mutant.title})")
        good = good and ok
        if not ok and stderr:
            out.append("    " + "\n    ".join(stderr.replace("\r\n", "\n").rstrip("\n").split("\n")[-40:]))
    live_after = tree_digest(ROOT)
    identical = live_after == live_before
    good = good and identical
    cuts = len([mutant for mutant in mutants if mutant.ident != "CW32-M0"])
    out.append(f"CW32 live tree {'byte-identical' if identical else 'CHANGED'} before and after: "
               f"{len(live_before)} files, sha256 {overall(live_before)}")
    out.append(f"CW32 result: {'PASS' if good else 'FAIL'}: CW32-M0 {'SURVIVED / OK' if noop_ok else 'BAD'}, "
               f"{killed}/{cuts} KILLED")
    return good, out


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check C for PR-W3.2: physical mutants of the Hand broker.")
    parser.add_argument("--self-test", action="store_true", help="only check the report classifier")
    parser.add_argument("--jobs", "-j", type=int, default=None, help="parallel mutant workers")
    args = parser.parse_args(argv)
    jobs = _COMMON.parse_jobs_or_error(parser, args.jobs)
    gil = sys._is_gil_enabled() if hasattr(sys, "_is_gil_enabled") else True
    print(f"CW32 interpreter: {sys.version.split()[0]} {'GIL' if gil else 'free-threaded, GIL off'} "
          f"({sys.executable})")
    if args.self_test:
        refused, sound = self_test()
        print(f"CW32 classifier self-test: {refused} refused, {sound} sound reports read right")
        return 0
    good, lines = check(jobs=jobs)
    for line in lines:
        print(line)
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
