#!/usr/bin/env python3
"""Check-C for slice W2.2 (the TBW1 turn log): a strict physical mutant harness.

Each mutant is an exact textual cut of one line (CW22-M12: the swap of two adjacent lines) in a COPY of
``core/recursion_core/__init__.py`` and ``core/recursion_core/events/`` made in a temporary folder; the live
tree is never written, and it is hashed before and after to prove it byte-identical. Every anchor must occur
exactly once in its file. The mutated copy runs its target test in a child interpreter (the same interpreter,
with the same ``-X gil`` option, ``-B`` and ``-W error::ResourceWarning``)::

    CW22-M0   a behaviour-preserving cut: all three new test modules must pass     -> SURVIVED / OK
    CW22-M1.. each must be KILLED by its target test, and killed CLEANLY: exit code 1, nothing on stdout, and
    CW22-M12  stderr one complete unittest report whose every entry is a FAIL ending in an AssertionError;
              an ERROR, a stray or indented traceback, a chained exception, an exception group, a count that
              does not match or any text after the report is not a kill.

Run from the repository root:  python -X utf8 -B tools/check_c_w2_2_turnlog.py
Exit 0 only when CW22-M0 survived, 12/12 mutants were killed cleanly and the live tree is unchanged.
Python stdlib only; no network.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util as _ilu
import re
import shutil
import sys
from pathlib import Path


def _load_common():
    path = Path(__file__).resolve().with_name('_check_c_common.py')
    mod = sys.modules.get('_check_c_common')
    if mod is not None and Path(getattr(mod, '__file__', '')).resolve() == path:
        return mod
    if not path.is_file():
        raise FileNotFoundError(f'missing sibling Check-C helper: {path}')
    spec = _ilu.spec_from_file_location('_check_c_common', path)
    assert spec and spec.loader
    loaded = _ilu.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    sys.modules['_check_c_common'] = loaded
    return loaded


_COMMON = _load_common()

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / 'core'
PACKAGE = 'recursion_core'
TESTS = 'recursion_core.events.tests.'
CODEC_T = TESTS + 'test_turn_codec.TurnCodecTests.'
LOG_T = TESTS + 'test_turnlog.TurnLogTests.'
FAULT_T = TESTS + 'test_turnlog_faults.TurnLogFaultTests.'
ALL_MODULES = (TESTS + 'test_turn_codec', TESTS + 'test_turnlog', TESTS + 'test_turnlog_faults')
CODEC = 'events/turn_codec.py'
LOG = 'events/turnlog.py'
FAULTS = 'events/tests/test_turnlog_faults.py'
SUPPORT = 'events/tests/turnlog_support.py'
TIMEOUT_S = 900

# (id, what it breaks, file under recursion_core/, exact anchor text, replacement, target)
MUTANTS = (
    ('CW22-M0', 'behaviour-preserving control: the header size spelled as its parts', CODEC,
     'HEADER_SIZE = 45\n', 'HEADER_SIZE = 4 + 1 + 4 + 4 + 32\n', None),
    ('CW22-M1', 'accept a CRC-only change', CODEC,
     '    if zlib.crc32(data) != crc:\n', '    if False:\n', CODEC_T + 'test_turn_codec_chain'),
    ('CW22-M2', 'accept a wrong predecessor hash', CODEC,
     '    if prev != expected_prev:\n', '    if False:\n', CODEC_T + 'test_turn_codec_chain'),
    ('CW22-M3', 'LZ4 match length short by one (minmatch 3)', CODEC,
     'LZ4_MINMATCH = 4\n', 'LZ4_MINMATCH = 3\n', CODEC_T + 'test_turn_codec_lz4_vector'),
    ('CW22-M4', 'inline every payload', LOG,
     "            big = isinstance(value, str) and len(value.encode('utf-8')) >= self._threshold\n",
     '            big = False\n', LOG_T + 'test_turnlog_write_ratio'),
    ('CW22-M5', 'key blobs by turn instead of content', LOG,
     '                digest = hashlib.sha256(data).digest()\n',
     "                digest = hashlib.sha256(turn_id.encode('ascii') + data).digest()\n",
     LOG_T + 'test_turnlog_write_ratio'),
    ('CW22-M6', 'skip the snapshot-referenced blobs on resume', LOG,
     '                loaded = self._load_blobs(conn, counter, digests)\n', '                loaded = {}\n',
     LOG_T + 'test_turnlog_resume_snapshot_blobs'),
    ('CW22-M7', 'resume scans from genesis', LOG,
     '        snap = self._latest_snapshot(conn, counter)\n', '        snap = None\n',
     LOG_T + 'test_turnlog_resume_constant_reads'),
    ('CW22-M8', 'settle the effect ticket before the commit', LOG,
     "                conn.execute('COMMIT')    # the group is durable from here on\n",
     "                _settle_all(tickets); conn.execute('COMMIT')    # the group is durable from here on\n",
     LOG_T + 'test_turnlog_effect_after_commit'),
    ('CW22-M9', 'a retry inserts a new row on a lost response', LOG,
     '            if existing is not None:\n', '            if False:\n', LOG_T + 'test_turnlog_lost_response_retry'),
    ('CW22-M10', 'commit after the reader fault latch tripped', LOG,
     '        if self._fault is not None:\n', '        if False:\n', FAULT_T + 'test_turnlog_fault_latch'),
    ('CW22-M11', "remove the fault-harness reader's close (824-F1 again)", FAULTS,
     '        reader.close()\n', '        pass\n', FAULT_T + 'test_no_open_handles_before_cleanup'),
    ('CW22-M12', "swap the fixture helper's addCleanup order", SUPPORT,
     '    case.addCleanup(tmp.cleanup)\n    case.addCleanup(log.close)\n',
     '    case.addCleanup(log.close)\n    case.addCleanup(tmp.cleanup)\n',
     FAULT_T + 'test_no_open_handles_before_cleanup'),
)

SEPARATOR = '=' * 70
RULE = '-' * 70
_RAN = re.compile(r'Ran (\d+) tests? in \d+\.\d+s')
_FAILED = re.compile(r'FAILED \(failures=(\d+)\)')
_HEADER = re.compile(r'(FAIL|ERROR): (test_\w+) \(([\w.]+)\)(?: \(.*\))?')
_FRAME = re.compile(r'  File "[^"\r\n]+", line [1-9][0-9]*, in .+')
_CARET = re.compile(r'    [ ~^]*[~^][ ~^]*')
_POISON = ('During handling of the above exception', 'The above exception was the direct cause',
           'ExceptionGroup', 'Exception ignored', 'Traceback (most recent call last)', 'Warning:')


# ----------------------------------------------------------------------------------- the live tree


def live_files() -> list:
    files = [CORE / PACKAGE / '__init__.py', Path(__file__).resolve()]
    for path in sorted((CORE / PACKAGE / 'events').rglob('*')):
        if path.is_file() and '__pycache__' not in path.parts:
            files.append(path)
    return files


def tree_digest() -> dict:
    return {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() for path in live_files()}


def copy_tree(dest: Path) -> Path:
    core = dest / 'core'
    (core / PACKAGE).mkdir(parents=True)
    shutil.copy2(CORE / PACKAGE / '__init__.py', core / PACKAGE / '__init__.py')
    shutil.copytree(CORE / PACKAGE / 'events', core / PACKAGE / 'events',
                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    _COMMON.copy_tool_pair(__file__, dest / 'tools')
    return core


def apply_cut(core: Path, rel: str, anchor: str, replacement: str) -> None:
    path = core / PACKAGE / rel
    data = path.read_bytes()
    eol = b'\r\n' if b'\r\n' in data else b'\n'
    old = anchor.encode('ascii').replace(b'\n', eol)
    new = replacement.encode('ascii').replace(b'\n', eol)
    found = data.count(old)
    if found != 1:
        raise SystemExit(f'STOP: anchor occurs {found} times in {rel}: {anchor!r}')
    mutated = data.replace(old, new, 1)
    if mutated == data:
        raise SystemExit(f'STOP: the cut changed nothing in {rel}')
    path.write_bytes(mutated)


# --------------------------------------------------------------------------------------- running


def run_tests(core: Path, targets) -> tuple:
    """(returncode, stdout, stderr) of a child interpreter running ``targets`` on the copy at ``core``."""
    import subprocess

    env = _COMMON.child_env(pythonpath=core, io_encoding='ascii:backslashreplace')
    with _COMMON.temp_dir('cw22-pycache-') as prefix:
        flags = _COMMON.interpreter_flags(utf8=False, pycache_prefix=prefix)
        command = [sys.executable, *flags, '-m', 'unittest', *targets]
        done = subprocess.run(command, cwd=str(core), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=TIMEOUT_S, check=False)
    return done.returncode, done.stdout, _COMMON.strip_ansi_bytes(done.stderr)


def _lines(stderr: bytes):
    stderr = _COMMON.strip_ansi_bytes(stderr)
    try:
        text = stderr.decode('ascii')
    except UnicodeDecodeError:
        return None
    text = text.replace('\r\n', '\n')
    if '\r' in text or not text.endswith('\n'):
        return None
    return text[:-1].split('\n')


def classify_ok(returncode: int, stdout: bytes, stderr: bytes) -> tuple:
    """('OK', ran) for one complete passing report and nothing else; else ('NOT_OK', why)."""
    if returncode != 0:
        return 'NOT_OK', f'exit code {returncode}'
    if stdout:
        return 'NOT_OK', 'text on stdout'
    lines = _lines(stderr)
    if lines is None:
        return 'NOT_OK', 'invalid stderr encoding or line ending'
    if len(lines) != 5 or not re.fullmatch(r'\.+', lines[0]) or lines[1] != RULE or lines[3] != '':
        return 'NOT_OK', 'not one complete passing report'
    ran = _RAN.fullmatch(lines[2])
    if ran is None or lines[4] != 'OK' or int(ran.group(1)) != len(lines[0]):
        return 'NOT_OK', 'report counts do not match'
    return 'OK', int(ran.group(1))


def classify_kill(returncode: int, stdout: bytes, stderr: bytes, target: str) -> tuple:
    """('KILLED', failures) for a complete report of assertion-only failures of ``target``; else
    ('NOT_KILLED', why)."""
    if returncode != 1:
        return 'NOT_KILLED', f'exit code {returncode}'
    if stdout:
        return 'NOT_KILLED', 'text on stdout'
    lines = _lines(stderr)
    if lines is None:
        return 'NOT_KILLED', 'invalid stderr encoding or line ending'
    if len(lines) < 4:
        return 'NOT_KILLED', 'no complete report'
    if not re.fullmatch(r'F+', lines[0]):
        return 'NOT_KILLED', f'progress line {lines[0][:20]!r}'
    failed = _FAILED.fullmatch(lines[-1])
    ran = _RAN.fullmatch(lines[-3])
    if failed is None or ran is None or lines[-2] != '' or lines[-4] != RULE:
        return 'NOT_KILLED', 'the report does not end with Ran / FAILED (failures=N) and nothing after it'
    if int(ran.group(1)) != 1:
        return 'NOT_KILLED', f'ran {ran.group(1)} tests, not the one target'
    body = lines[1:-4]
    blocks, current = [], None
    for line in body:
        if line == SEPARATOR:
            current = []
            blocks.append(current)
            continue
        if current is None:
            return 'NOT_KILLED', 'text before the first entry'
        current.append(line)
    if len(blocks) != int(failed.group(1)) or not blocks:
        return 'NOT_KILLED', 'entry count does not match the failure count'
    if len(lines[0]) != len(blocks):
        return 'NOT_KILLED', 'progress count does not match the failure count'
    method, cls = target.rsplit('.', 1)[1], target.rsplit('.', 1)[0]
    for block in blocks:
        why = _check_block(block, method, cls)
        if why is not None:
            return 'NOT_KILLED', why
    return 'KILLED', len(blocks)


def _check_block(block: list, method: str, cls: str):
    if len(block) < 5:
        return 'entry too short'
    header = _HEADER.fullmatch(block[0])
    if header is None or header.group(1) != 'FAIL':
        return f'entry is not a FAIL: {block[0][:60]!r}'
    if header.group(2) != method or header.group(3) != f'{cls}.{method}':
        return f'entry names another test: {block[0][:80]!r}'
    if block[1] != RULE or block[2] != 'Traceback (most recent call last):':
        return 'entry is not one traceback'
    index = 3
    while index < len(block) and _FRAME.fullmatch(block[index]):
        index += 1
        if index >= len(block) or not block[index].startswith('    ') or not block[index].strip():
            return 'frame without source line'
        while index < len(block) and block[index].startswith('    '):
            if not block[index].strip() or _CARET.fullmatch(block[index]):
                return 'frame without source line'
            if any(mark in block[index] for mark in _POISON):
                return 'invalid frame source'
            index += 1
            if index < len(block) and _CARET.fullmatch(block[index]):
                index += 1
    if index == 3 or index >= len(block):
        return 'traceback without frames or without its exception'
    if not (block[index] == 'AssertionError' or block[index].startswith('AssertionError: ')):
        return f'exception is not an AssertionError: {block[index][:60]!r}'
    for line in block[3:index]:
        if any(mark in line for mark in _POISON):
            return 'indented traceback or chained exception inside a frame list'
    rest = block[index + 1:]
    while rest and rest[-1] == '':
        rest.pop()
    for line in rest:
        if re.match(r'\s*(?:[\w.]*(?:Error|Exception|Warning)|KeyboardInterrupt|SystemExit)(?::|$)', line):
            return 'another exception after the assertion'
        if any(mark in line for mark in _POISON) or line.lstrip().startswith('File "'):
            return 'stray traceback, chaining or exception group after the assertion'
    return None


# ------------------------------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Check-C for slice W2.2 (the TBW1 turn log).')
    parser.add_argument('--jobs', '-j', type=int, default=None, help='parallel mutant workers')
    args = parser.parse_args(argv)
    jobs = _COMMON.parse_jobs_or_error(parser, args.jobs)
    before = tree_digest()
    killed, control = 0, None

    def _exec_mutant(number: int, item: tuple):
        ident, what, rel, anchor, replacement, target = item
        with _COMMON.temp_dir(f'check-c-w22-m{number}-') as scratch:
            core = copy_tree(scratch)
            apply_cut(core, rel, anchor, replacement)
            if target is None:
                returncode, stdout, stderr = run_tests(core, ALL_MODULES)
                verdict, detail = classify_ok(returncode, stdout, stderr)
                ok = verdict == 'OK'
                line = (f'{ident} SURVIVED / OK ({detail} tests) - {what}' if ok
                        else f'{ident} NOT OK ({detail}) - {what}')
                return True, ok, line, b''
            returncode, stdout, stderr = run_tests(core, (target,))
            verdict, detail = classify_kill(returncode, stdout, stderr, target)
            is_killed = verdict == 'KILLED'
            name = target.rsplit('.', 1)[1]
            line = (f'{ident} KILLED by {name} (failures={detail}) - {what}' if is_killed
                    else f'{ident} NOT KILLED by {name}: {detail} - {what}')
            return False, is_killed, line, (b'' if is_killed else stderr)

    ordered = _COMMON.run_parallel_ordered(MUTANTS, _exec_mutant, jobs=jobs)
    for is_ctrl, passed, line, err_tail in ordered:
        if is_ctrl:
            control = passed
        else:
            killed += passed
        if err_tail:
            sys.stdout.write(err_tail.decode('ascii', 'backslashreplace')[-3000:] + '\n')
        print(line, flush=True)
    after = tree_digest()
    same = before == after
    total = len(MUTANTS) - 1
    print(f'Check-C W2.2: control {"SURVIVED / OK" if control else "FAILED"}; {killed}/{total} killed; '
          f'live tree {"byte-identical" if same else "CHANGED"} ({len(before)} files hashed before and after)')
    return 0 if control and killed == total and same else 1


if __name__ == '__main__':
    sys.exit(main())
