#!/usr/bin/python3 -I
"""STAND-IN ENGINE for the daemon evidence harness (``evidence_e2e.py``). Not Claude Code.

It speaks the stream-json lines ``routes.claude_code.ClaudeCodeAdapter`` reads (``system``,
``assistant``, ``result``) so the real daemon, launcher and adapter can be driven end to end
with no subscription, no API key, no model and no network. Every line it prints carries
``"stand_in_engine": true``. The harness installs a copy named ``claude`` because the adapter
launches only a binary with that name.

Behaviour: read stdin to EOF (the one user message), start one helper process that ignores
SIGINT (so a Stop has to end the tree, not just the engine; ``helper=0`` in the prompt skips it),
then print one ``assistant`` line every half second (``fast=1``: every 50 ms). ``ticks=N`` in the
prompt ends the run with a ``result`` line after N ticks; without it the engine runs until it is
stopped. SIGINT prints a ``stand_in_sigint`` line and exits. With no user message it exits at once.
Prompt text that is not a string is bad input (``stand_in_bad_input``) and is not used; with no
string prompt the process exits 2.
``limit=1`` in the prompt ends the run at once with a STAND-IN typed limit result (``error:
"rate_limit"`` on an error ``result`` line, one of the typed fields the adapter reads), so the
connection breaker can be tripped without any vendor: no real limit was hit.
"""
import errno
import io
import json
import os
import re
import signal
import subprocess
import sys
import time

LABEL = 'stand-in engine: not Claude Code; no model, no network, no credential'
_SIGINT_LINE = (json.dumps({
    'stand_in_engine': True,
    'type': 'system',
    'subtype': 'stand_in_sigint',
    'note': 'SIGINT received: the daemon told the engine to stop',
}) + '\n').encode('utf-8')
_sigint_fd = 1
_in_partial_line = False
_sigint_handling = False


def _stdout_fd():
    stream = sys.stdout
    if stream is None:
        return None
    fileno = getattr(stream, 'fileno', None)
    if not callable(fileno):
        return None
    try:
        fd = fileno()
    except (OSError, ValueError, io.UnsupportedOperation):
        return None
    return fd if isinstance(fd, int) and not isinstance(fd, bool) and fd >= 0 else None


def _write_all_fd(fd, data, *, track_partial=False):
    global _in_partial_line
    view = memoryview(data)
    if track_partial and view:
        _in_partial_line = True
    while view:
        try:
            written = os.write(fd, view)
        except InterruptedError:
            continue
        if written <= 0:
            raise OSError(errno.EIO, 'short write returned 0 bytes')
        view = view[written:]
        if track_partial:
            _in_partial_line = bool(view)


def emit(**fields):
    line = json.dumps({'stand_in_engine': True, **fields}) + '\n'
    fd = _stdout_fd()
    if fd is None:
        sys.stdout.write(line)
        sys.stdout.flush()
        return
    payload = line.encode('utf-8')
    mask = getattr(signal, 'pthread_sigmask', None)
    sigint = getattr(signal, 'SIGINT', None)
    if mask is not None and sigint is not None:
        old = mask(signal.SIG_BLOCK, {sigint})
        try:
            _write_all_fd(fd, payload, track_partial=True)
        finally:
            mask(signal.SIG_SETMASK, old)
        return
    _write_all_fd(fd, payload, track_partial=True)


def on_sigint(*_):
    global _sigint_handling
    if _sigint_handling:
        return
    _sigint_handling = True
    try:
        payload = b'\n' + _SIGINT_LINE if _in_partial_line else _SIGINT_LINE
        _write_all_fd(_sigint_fd, payload)
    except OSError:
        pass
    finally:
        os._exit(130)


def main():
    global _sigint_fd, _in_partial_line, _sigint_handling
    fd = _stdout_fd()
    _sigint_fd = 1 if fd is None else fd
    _in_partial_line = False
    _sigint_handling = False
    signal.signal(signal.SIGINT, on_sigint)
    # Names only: shows which variables the child-environment policy let through, never a value.
    emit(type='system', subtype='init', note=LABEL, argv=sys.argv[1:], env_names=sorted(os.environ),
         pid=os.getpid(), home=os.environ.get('HOME'))
    prompt = None
    for line in sys.stdin:
        try:
            message = json.loads(line)
            text = message['message']['content'][0]['text']
            # A number (or any other non-string) is bad input, not a prompt to search.
            if not isinstance(text, str):
                raise TypeError
            prompt = text
        except (ValueError, KeyError, IndexError, TypeError, RecursionError):
            emit(type='system', subtype='stand_in_bad_input')
    emit(type='system', subtype='stand_in_stdin_eof', note='stdin closed; not treated as cancellation')
    if prompt is None:  # started by hand or by a probe: do nothing, start nothing
        emit(type='result', subtype='error_during_execution', is_error=True, result='stand-in engine got no user message')
        return 2
    if 'limit=1' in prompt:
        emit(type='result', subtype='error_during_execution', is_error=True, error='rate_limit',
             result='stand-in engine: simulated typed limit, no vendor was contacted')
        return 1
    helper = None
    if 'helper=0' not in prompt:  # unit tests have no cgroup to end an escaped session with
        helper = subprocess.Popen(
            [sys.executable, '-I', '-c',
             'import signal, time; signal.signal(signal.SIGINT, signal.SIG_IGN); time.sleep(3600)'],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        if helper is not None:
            emit(type='system', subtype='stand_in_helper', helper_pid=helper.pid,
                 note='helper ignores SIGINT and sits in its own session: only a tree kill ends it')
        match = re.search(r'ticks=(\d+)', prompt)
        ticks = int(match.group(1)) if match else None
        count = 0
        while ticks is None or count < ticks:
            count += 1
            emit(type='assistant', message={'content': [{'type': 'text', 'text': f'stand-in engine tick {count}'}]})
            time.sleep(0.05 if 'fast=1' in prompt else 0.5)
    finally:
        if helper is not None:
            helper.kill()
            helper.wait()
    emit(type='result', subtype='success', is_error=False, result=f'stand-in engine finished after {count} ticks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
