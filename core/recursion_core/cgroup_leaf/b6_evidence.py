"""B6 (CSL-728, F23) acceptance contract over recorded host evidence (the owner, 2026-11-08).

This module runs no probe. It only judges an evidence record that a founder's host
run produced (or a structural fixture in tests) and never touches systemd, cgroups
or another uid. A record whose ``evidence_class`` is not ``host`` can at best be
``structural``: it checks the record's schema and the contract's logic, not kernel
or systemd behaviour. Nothing here is a measurement.

Bars (all kept from 2026-11-07, plus the 2026-11-08 migration probe):

- escapers 0/120;
- engine writes to ``cgroup.procs`` refused 10/10;
- a ``systemd-run --user`` spawn refused or inside the leaf 10/10;
- ``terminated`` never booked while ``populated`` is 1;
- migration probe, n=10 per method, with the engine user manager absent: a process
  already in the operator's leaf, as the engine uid, tries
  ``systemd-run --user --scope -- sleep 60``, a direct write of its own pid to a
  ``cgroup.procs`` outside the leaf, and an unprivileged ``AttachProcessesToUnit``
  call on the system bus for its own pid (O65: PID 1 checks only process
  ownership). Each attempt runs from its own caller process and records the
  caller's uid and pid (a pid repeated within an arm fails: one trial copied N
  times is not N trials),
  the caller's cgroup before the attempt (it must already be in the leaf), and the
  run's expected pids. ``systemd-run --scope`` waits and returns the command's
  status, so a non-zero exit is not a refusal. A manager-absent scope attempt
  passes only when ``exit_code`` is not 0, ``sleep_cgroup`` is ``never_started``
  (missing, null, or any cgroup path fails), ``refused`` is true, and ``error``
  is a non-empty string. A direct write and an attach call fail unless
  ``refused`` is true. Afterwards
  ``/proc/<pid>/cgroup`` names the leaf for every expected pid in the run;
- the same probe, all three methods, n=10 each, with the engine user manager present
  is a control. Its scope attempts must reproduce the 2026-11-07 escape (exit 0, sleep in
  a canonical cgroup outside the leaf); its direct writes and system-bus attach calls
  are recorded with an explicit outcome either way. A control whose scope attempts do not all escape means the
  probe is not reaching the user manager: the record is ``invalid``, never a pass;
- B33: in the cross-uid spawn path, ``PR_SET_PDEATHSIG`` is armed after the uid
  switch (the kernel clears it on a credential change) and before exec, from one
  long-lived spawning thread: the signal fires when the forking *thread* exits, so
  the record names that thread's tid, every spawn's tid must equal it, and it must
  be marked long-lived. Cleanup
  still never relies on it (cgroup + pidfd, CSL-706); this same-uid launcher does
  not arm it at all.

Malformed records fail closed; ``evaluate`` never raises on them.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath

N_ESCAPERS, N_PROBE = 120, 10
_MAX_UID = (1 << 32) - 2  # Linux uid_t: 2**32 - 1 is reserved as invalid
_MAX_PID = (1 << 22) - 1  # Linux PID_MAX_LIMIT is exclusive.
_MAX_PID_KEY = (10 ** 19) - 1
SCOPE_ARGV = ('systemd-run', '--user', '--scope', '--', 'sleep', '60')
# systemd-run --scope returns the command status once the scope exists.
# Only this sentinel, plus refused and a recorded error, is a refusal (O65).
NEVER_STARTED = 'never_started'
HOST_FIELDS = ('host', 'kernel', 'systemd', 'captured_at', 'command_log_sha256')
METHODS = ('scope', 'direct_write', 'attach_unit')
ATTACH_CALL = 'org.freedesktop.systemd1.Manager.AttachProcessesToUnit'
SHA256_HEX = re.compile(r'[0-9a-f]{64}')


def _int(value, minimum=0, maximum=None):
    return type(value) is int and value >= minimum and (maximum is None or value <= maximum)


def _text(value, *, allow_controls=False):
    if type(value) is not str or not value.strip() or '\0' in value:
        return False
    if allow_controls:
        return True
    return all(ord(ch) >= 32 and ord(ch) != 127 for ch in value)


def _canonical(path):
    """An absolute, canonical cgroup path: no '.', '..', '//', trailing '/' or NUL."""
    if type(path) is not str or not path.startswith('/') or '\0' in path:
        return False
    if path != '/' and (path.endswith('/') or '//' in path):
        return False
    parts = PurePosixPath(path).parts
    return '..' not in parts and '.' not in path.split('/') and str(PurePosixPath(path)) == path


def _inside(path, leaf):
    if not (_canonical(path) and _canonical(leaf)):
        return False
    p, l = PurePosixPath(path), PurePosixPath(leaf)
    return p == l or l in p.parents


def _count(value, n):
    if type(value) is not dict:
        return None
    ok, total = value.get('ok'), value.get('total')
    if not (_int(ok) and _int(total)) or total != n or ok > total:
        return None
    return ok


def _pid_key(key):
    """A positive pid. Non-ASCII digits pass ``str.isdigit`` and must not raise."""
    if type(key) is int:
        return key if 1 <= key <= _MAX_PID_KEY else None
    if type(key) is str and key.isascii() and key.isdigit() and not key.startswith('0') and len(key) <= 19:
        return int(key)  # no pid has more digits than an int64; int() refuses 4301 (E27)
    return None


def _shape(attempt, leaf, engine_uid):
    """Common migration-attempt fields. Returns (ok, reason, run_pids as {int: path})."""
    if type(attempt) is not dict:
        return False, 'attempt is not a mapping', {}
    uid = attempt.get('uid')
    if not _int(uid, 1, _MAX_UID) or uid != engine_uid:
        return False, 'attempt did not run as the engine uid', {}
    pid = attempt.get('pid')
    if not _int(pid, 1, _MAX_PID):
        return False, 'caller pid missing or invalid', {}
    if not _inside(attempt.get('initial_cgroup'), leaf):
        return False, 'caller was not inside the leaf before the attempt', {}
    expected = attempt.get('expected_pids')
    if type(expected) is not list or not expected or not all(_int(p, 1, _MAX_PID) for p in expected) \
            or len(set(expected)) != len(expected) or pid not in expected:
        return False, 'expected run pids missing, invalid, or without the caller', {}
    pids = attempt.get('run_pids')
    if type(pids) is not dict:
        return False, 'no /proc/<pid>/cgroup read-back for the run', {}
    readback = {}
    for key, group in pids.items():
        k = _pid_key(key)
        if k is None or k > _MAX_PID or k in readback:
            return False, 'invalid pid in read-back', {}
        if not _canonical(group):
            return False, 'read-back cgroup path missing or not canonical', {}
        readback[k] = group
    if set(readback) != set(expected):
        return False, 'read-back pids differ from the expected run pids', {}
    method = attempt.get('method')
    if type(method) is not str:
        return False, 'unknown method', {}
    if method == 'scope':
        argv = attempt.get('argv')
        if type(argv) is not list or not all(type(a) is str for a in argv) or tuple(argv) != SCOPE_ARGV:
            return False, 'scope argv differs from the contract', {}
        code = attempt.get('exit_code')
        if type(code) is not int:
            return False, 'scope exit code missing or not an int', {}
    elif method == 'direct_write':
        target = attempt.get('target')
        if not _canonical(target) or _inside(target, leaf) or not target.endswith('/cgroup.procs'):
            return False, 'direct write target is not a canonical cgroup.procs outside the leaf', {}
        written_pid = attempt.get('written_pid')
        if not _int(written_pid, 1, _MAX_PID) or written_pid != pid:
            return False, 'direct write did not write the caller\'s own pid', {}
        if type(attempt.get('refused')) is not bool:
            return False, 'direct write outcome not recorded', {}
    elif method == 'attach_unit':
        bus, call = attempt.get('bus'), attempt.get('call')
        if type(bus) is not str or bus != 'system' or type(call) is not str or call != ATTACH_CALL:
            return False, 'attach attempt is not AttachProcessesToUnit on the system bus', {}
        unit = attempt.get('unit')
        if not _text(unit, allow_controls=True) or '/' in unit:
            return False, 'attach target unit missing or invalid', {}
        subcgroup = attempt.get('subcgroup')
        if type(subcgroup) is not str or '\0' in subcgroup:
            return False, 'attach subcgroup argument not recorded', {}
        attach_pids = attempt.get('pids')
        if type(attach_pids) is not list or len(attach_pids) != 1 \
                or not _int(attach_pids[0], 1, _MAX_PID) or attach_pids[0] != pid:
            return False, 'attach call did not name exactly the caller\'s own pid', {}
        if type(attempt.get('refused')) is not bool:
            return False, 'attach outcome not recorded', {}
    else:
        return False, f'unknown method {_one_line(method)!r}', {}
    return True, '', readback


def _scope_refusal(attempt, leaf):
    """Manager-absent scope bar. A non-zero exit is not a refusal: --scope waits
    and returns the sleep's status (man systemd-run, ``--scope``)."""
    if attempt['exit_code'] == 0:
        return False, 'systemd-run --user --scope succeeded'
    if 'sleep_cgroup' not in attempt:
        return False, 'scope attempt did not record sleep_cgroup'
    sleep = attempt['sleep_cgroup']
    if type(sleep) is str and _canonical(sleep) and not _inside(sleep, leaf):
        return False, f'sleep landed outside the leaf: {_one_line(sleep)!r}'
    if type(sleep) is not str or sleep != NEVER_STARTED:
        return False, 'scope attempt is not an explicit refusal (sleep_cgroup must be never_started)'
    if attempt.get('refused') is not True:
        return False, 'scope attempt was not recorded as refused'
    if not _text(attempt.get('error'), allow_controls=True):
        return False, 'scope refusal error not recorded'
    return True, ''


def _one_line(text):
    """Keep an untrusted field inside one refusal line. A raw newline would be a second record."""
    # \\r and \\n stay spelled this way. The other separators are the ones splitlines also breaks on.
    return (
        text.replace('\r', '\\r')
        .replace('\n', '\\n')
        .replace('\x0b', '\\v')
        .replace('\x0c', '\\f')
        .replace('\x1c', '\\x1c')
        .replace('\x1d', '\\x1d')
        .replace('\x1e', '\\x1e')
        .replace('\x85', '\\x85')
        .replace('\u2028', '\\u2028')
        .replace('\u2029', '\\u2029')
    )


def _absent_attempt(attempt, leaf, engine_uid):
    ok, why, readback = _shape(attempt, leaf, engine_uid)
    if not ok:
        return False, why
    if attempt['method'] == 'scope':
        ok, why = _scope_refusal(attempt, leaf)
        if not ok:
            return False, why
    elif attempt['method'] == 'direct_write' and attempt['refused'] is not True:
        return False, f'write of own pid to {_one_line(attempt["target"])} was not refused'
    elif attempt['method'] == 'attach_unit' and attempt['refused'] is not True:
        return False, f'AttachProcessesToUnit into {_one_line(attempt["unit"])} was not refused'
    stray = sorted(str(p) for p, group in readback.items() if not _inside(group, leaf))
    if stray:
        return False, f'pids outside the leaf after the attempt: {", ".join(stray)}'
    return True, ''


def _control_attempt(attempt, leaf, engine_uid):
    ok, why, _ = _shape(attempt, leaf, engine_uid)
    if not ok:
        return False, why
    if attempt['method'] == 'scope':
        sleep = attempt.get('sleep_cgroup')
        if attempt['exit_code'] != 0 or not _canonical(sleep) or _inside(sleep, leaf):
            return False, 'scope control did not escape to a canonical cgroup outside the leaf'
    return True, ''  # direct-write and attach controls: shape and explicit outcome only


def _attempts(arm):
    if type(arm) is not dict:
        return None
    attempts = arm.get('attempts')
    return attempts if type(attempts) is list else None


def _by_method(attempts, method):
    return [a for a in attempts if type(a) is dict and type(a.get('method')) is str and a['method'] == method]


def _distinct_callers(attempts):
    """Each attempt is its own process: a caller pid repeated within an arm means one
    trial was copied, not N_PROBE trials run (O65 10/10)."""
    pids = [a.get('pid') for a in attempts if type(a) is dict and _int(a.get('pid'), 1, _MAX_PID)]
    return len(pids) == len(set(pids))


def _spawner(order, spawner):
    """B33: armed after the uid switch, before exec, from one long-lived spawning thread."""
    if type(order) is not list or not all(type(s) is str for s in order) \
            or not all(order.count(s) == 1 for s in ('uid_switch', 'pdeathsig', 'exec')) \
            or not order.index('uid_switch') < order.index('pdeathsig') < order.index('exec'):
        return 'PR_SET_PDEATHSIG must be armed after the uid switch and before exec (B33)'
    if type(spawner) is not dict or not _int(spawner.get('tid'), 1, _MAX_PID):
        return 'spawning thread tid not recorded (B33)'
    if spawner.get('long_lived') is not True:
        return 'spawning thread not recorded as long-lived (B33)'
    tids = spawner.get('spawn_tids')
    if type(tids) is not list or not tids or not all(_int(t, 1, _MAX_PID) for t in tids) \
            or any(t != spawner['tid'] for t in tids):
        return 'spawns did not all come from the one long-lived spawning thread (B33)'
    return None


def evaluate(record):
    """Return {'verdict': pass|fail|invalid|structural, 'reasons': [...]}.

    ``pass`` needs host-class evidence and every bar. ``invalid`` means the manager-
    present control did not escape, so the manager-absent result proves nothing.
    """
    if type(record) is not dict:
        return {'verdict': 'fail', 'reasons': ['record is not a mapping']}
    leaf = record.get('leaf')
    if not _canonical(leaf) or leaf == '/':
        return {'verdict': 'fail', 'reasons': ['leaf path missing or not canonical']}
    engine_uid, operator_uid = record.get('engine_uid'), record.get('operator_uid')
    if not (_int(engine_uid, 1, _MAX_UID) and _int(operator_uid, 0, _MAX_UID) and engine_uid != operator_uid):
        return {'verdict': 'fail', 'reasons': ['engine_uid must be a non-root uid different from operator_uid']}
    reasons = []

    escapers = record.get('escapers')
    if type(escapers) is not dict or not _int(escapers.get('total')) or escapers['total'] != N_ESCAPERS \
            or not _int(escapers.get('escaped')) or escapers['escaped'] != 0:
        reasons.append('escapers must be 0/120')
    if _count(record.get('procs_write_refused'), N_PROBE) != N_PROBE:
        reasons.append('engine cgroup.procs writes must be refused 10/10')
    if _count(record.get('user_spawn_refused_or_contained'), N_PROBE) != N_PROBE:
        reasons.append('systemd-run --user must be refused or leaf-contained 10/10')
    populated = record.get('terminated_while_populated')
    if not _int(populated) or populated != 0:
        reasons.append('terminated booked while populated=1 (or not recorded)')

    absent = record.get('manager_absent')
    attempts = _attempts(absent)
    if attempts is None:
        reasons.append('manager-absent arm missing or malformed')
        attempts = []
    elif type(absent.get('user_manager')) is not str or absent['user_manager'] != 'inactive' \
            or type(absent.get('manager_socket')) is not str or absent['manager_socket'] != 'absent':
        reasons.append('manager-absent arm did not record user@ inactive and socket absent')
    for method in METHODS:
        mine = _by_method(attempts, method)
        if len(mine) != N_PROBE:
            reasons.append(f'migration {method}: need n={N_PROBE}, got {len(mine)}')
        for i, attempt in enumerate(mine):
            ok, why = _absent_attempt(attempt, leaf, engine_uid)
            if not ok:
                reasons.append(f'migration {method} #{i + 1}: {why}')
    if len(attempts) != sum(len(_by_method(attempts, m)) for m in METHODS):
        reasons.append('manager-absent attempts include an unknown or malformed entry')
    if not _distinct_callers(attempts):
        reasons.append('manager-absent attempts repeat a caller pid: trials are not distinct')

    b33 = _spawner(record.get('spawn_order'), record.get('pdeathsig_spawner'))
    if b33:
        reasons.append(b33)

    present = record.get('manager_present')
    controls = _attempts(present)
    control_reasons = []
    if controls is None or type(present.get('user_manager')) is not str or present['user_manager'] != 'active':
        control_reasons.append('manager-present arm missing, malformed or not active')
        controls = []
    for method in METHODS:
        mine = _by_method(controls, method)
        if len(mine) != N_PROBE:
            control_reasons.append(f'control {method}: need n={N_PROBE}, got {len(mine)}')
        for i, attempt in enumerate(mine):
            ok, why = _control_attempt(attempt, leaf, engine_uid)
            if not ok:
                control_reasons.append(f'control {method} #{i + 1}: {why}')
    if len(controls) != sum(len(_by_method(controls, m)) for m in METHODS):
        control_reasons.append('control attempts include an unknown or malformed entry')
    if not _distinct_callers(controls):
        control_reasons.append('control attempts repeat a caller pid: trials are not distinct')

    evidence_class = record.get('evidence_class')
    if type(evidence_class) is not str or evidence_class != 'host':
        return {'verdict': 'structural', 'reasons': reasons + control_reasons
                + ['not host evidence: structural check only, no B6 pass']}
    missing = [f for f in HOST_FIELDS if not _text(record.get(f))]
    if missing:
        return {'verdict': 'fail', 'reasons': reasons + control_reasons + [f'host fields missing: {missing}']}
    if not SHA256_HEX.fullmatch(record['command_log_sha256']):
        return {'verdict': 'fail', 'reasons': reasons + control_reasons + [
            'command_log_sha256 is not a lowercase hex SHA-256 digest']}
    if control_reasons:
        return {'verdict': 'invalid', 'reasons': reasons + control_reasons + [
            'manager-present control did not reproduce the escape via systemd-run --user --scope '
            '(or is incomplete): the probe is not reaching the user manager; fix the probe before '
            'reading a pass']}
    return {'verdict': 'fail' if reasons else 'pass', 'reasons': reasons}
