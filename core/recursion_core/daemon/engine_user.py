"""Engine-user invariants for the later cross-uid path (CSL-738 B9, the owner's Nov 8 call).

The engine user gets no linger and no systemd user manager; the operator keeps
linger. Nothing here enables, disables, masks or starts anything: the probe only
reads `loginctl`, `systemctl is-active` and the presence of one socket path.

This module does not choose the engine spawn path. B7 (CSL-734) picks it. It only
provides a guard that refuses launch wrappers that would open a PAM/logind session
for the engine user and so start `user@<engine uid>.service` again.

Nothing in the daemon calls these yet: the cross-uid path is not implemented and
`RECURSION_ENGINE_USER` is refused, so the daemon does not enforce engine-manager
absence today. Same-uid operator runs (`Daemon.start`) are not filtered by them.
"""
from __future__ import annotations

from collections.abc import Mapping
import os
from pathlib import Path
import re
import subprocess

from recursion_core.setup.signin_stores import SIGNIN_STORES  # noqa: F401  re-exported by this name

# What this package actually does today (PR #324). Recorded, not chosen here.
SPAWN_PATH = {
    'path': ("same-uid transient unit in the operator's user manager: "
             "systemd-run --user --unit=recursion-run-<id>.service --service-type=exec "
             "--property=KillMode=control-group --property=Delegate=yes "
             "--property=RemainAfterExit=yes -- <argv>"),
    'engine_uid': 'none (RECURSION_ENGINE_USER is refused; Nov 11 is same-uid)',
    'pam_or_logind_session': 'none (no su, runuser, sudo, login or PAMName=)',
    'cross_uid_owner': 'B7 (CSL-734) picks the cross-uid spawn path; not implemented here',
}

USER = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
# loginctl's answer when logind has no record of the user (not logged in, no linger).
NO_SESSION = ('is not logged in or lingering', 'org.freedesktop.login1.NoSuchUser')

# Launchers that run a PAM session stack (pam_systemd) or open a logind session, which
# would start the engine user's manager. Refused whatever their flags: which of them
# runs pam_systemd depends on the distribution's PAM config, so none is trusted.
SESSION_LAUNCHERS = frozenset({
    'su', 'sudo', 'sudoedit', 'runuser', 'login', 'machinectl', 'pkexec', 'doas',
    'ssh', 'sshd', 'systemd-run0', 'run0',
})
PAM_PROPERTY = re.compile(r'PAMName=', re.IGNORECASE)
# systemd-run's options that take the next word as their value (systemd-run(1)). A ``--`` standing there
# is that value and does not end the options.
_RUN_VALUE_FLAGS = 'CEpu'
_RUN_VALUE_OPTIONS = (
    '--background', '--capsule', '--description', '--expand-environment', '--gid', '--job-mode', '--json', '--nice',
    '--on-active', '--on-boot', '--on-calendar', '--on-startup', '--on-unit-active', '--on-unit-inactive',
    '--path-property', '--property', '--service-type', '--setenv', '--slice', '--socket-property',
    '--timer-property', '--uid', '--unit', '--working-directory',
)
_MAX_UID = 2 ** 32 - 2  # (uid_t)-1 names no user, and a larger number wraps, 2**32 to root


class EngineManagerPresent(RuntimeError):
    """The engine user may have a user manager; refuse cross-uid runs."""


class SessionLaunchRefused(ValueError):
    """The launch would open a PAM/logind session."""


def refuse_session_launch(argv):
    """Refuse argv that would open a PAM/logind session (e.g. `su -`, `runuser -l`).

    For the later cross-uid engine spawn (B7, CSL-734), not for same-uid operator runs.
    """
    # A str is a sequence of one-character strings, so it is refused by its type, not by its items.
    argv = tuple(argv) if isinstance(argv, (list, tuple)) else ()
    if not argv or not all(type(a) is str and '\0' not in a for a in argv) or not argv[0]:
        raise SessionLaunchRefused('argv must be a non-empty list of strings')
    # Under its own name and under the name of the file a link leads to.
    names = {os.path.basename(argv[0]), os.path.basename(os.path.realpath(argv[0]))}
    for name in sorted(names & SESSION_LAUNCHERS):
        raise SessionLaunchRefused(f'{name} opens a PAM/logind session; refused')
    if 'systemd-run' in names:
        _refuse_session_options(argv[1:])


def _refuse_session_options(words):
    """Refuse the systemd-run options that open a PAM session. Only the words before the command matter.

    A property PAMName= opens one for the unit. ``--machine=user@.host`` reaches that user's manager through
    a login session, and ``--host`` through ssh.
    """
    value = False  # this word is the value of the option before it
    for word in words:
        if word == '--' and not value:
            return
        if PAM_PROPERTY.search(word):
            raise SessionLaunchRefused('systemd-run PAMName= opens a PAM session; refused')
        if value:
            value = False
        elif word.startswith('--'):
            name, given, _ = word.partition('=')  # getopt takes any unambiguous start of a name
            if '--machine'.startswith(name) or '--host'.startswith(name):
                raise SessionLaunchRefused(f'systemd-run {name} opens a session; refused')
            value = not given and any(option.startswith(name) for option in _RUN_VALUE_OPTIONS)
        elif word.startswith('-'):
            for end, flag in enumerate(word[1:], 2):
                if flag in 'HM':
                    raise SessionLaunchRefused(f'systemd-run -{flag} opens a session; refused')
                if flag in _RUN_VALUE_FLAGS:
                    value = end == len(word)
                    break


def _positive_uid(uid):
    return type(uid) is int and 0 < uid <= _MAX_UID


def _account_uid(user):
    """The uid the password database gives ``user``, or None when it names no such account."""
    try:
        import pwd
        return pwd.getpwnam(user).pw_uid
    except (ImportError, KeyError):
        return None


def _runtime_root(root):
    try:
        path = Path(root)
    except (TypeError, ValueError) as exc:
        raise EngineManagerPresent('invalid runtime root') from exc
    if not path.is_absolute() or '\0' in str(path):
        raise EngineManagerPresent('invalid runtime root')
    return path


def _refuse_present(path, found):
    """Raise unless nothing stands at ``path``.

    ``os.path.lexists`` also answers False for a path it may not look at, and another user's
    ``/run/user/<uid>`` is mode 0700: that is doubt, never absence.
    """
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return
    except (OSError, ValueError) as exc:
        raise EngineManagerPresent(f'{path} could not be looked at: {type(exc).__name__}') from exc
    raise EngineManagerPresent(f'{path} exists: {found}')


def check_engine_no_user_manager(user, uid, *, operator_uid=None, call=subprocess.run,
                                 runtime_root=Path('/run/user')):
    """Read-only B9 pass probe for the engine user. Returns evidence; raises on doubt.

    Pass needs all three: `loginctl show-user <engine> -p Linger` says `no` or logind
    has no such user; `systemctl is-active user@<uid>.service` says `inactive`;
    `<runtime_root>/<uid>/systemd/private` does not exist. Anything else, including
    a probe that cannot run, fails closed. Masking user@<uid>.service is not part of
    the bar: it is proposed hardening, unmeasured.
    """
    if type(user) is not str or not USER.fullmatch(user) or user == 'root':
        raise ValueError('invalid engine user name')
    if not _positive_uid(uid):
        raise ValueError('engine uid must be a positive int (never root)')
    # The probe reads linger by name and the manager by uid: both must be one account's.
    account = _account_uid(user)
    if account is not None and (not _positive_uid(account) or account != uid):
        raise ValueError('engine user name and uid are two different accounts')
    if operator_uid is None:
        if not hasattr(os, 'getuid'):  # Windows: no uid to compare, so no pass
            raise EngineManagerPresent('platform_unsupported: no os.getuid to name the operator uid')
        operator_uid = os.getuid()
    if type(operator_uid) is not int or not 0 <= operator_uid <= _MAX_UID:
        raise ValueError('operator uid must be an int in range')
    if uid == operator_uid:
        raise EngineManagerPresent('engine uid equals the operator uid, which keeps linger')
    socket = _runtime_root(runtime_root) / str(uid) / 'systemd' / 'private'
    evidence = {}
    try:
        linger = call(['loginctl', 'show-user', user, '--property=Linger', '--value'],
                      check=False, text=True, capture_output=True, timeout=15)
        active = call(['systemctl', 'is-active', f'user@{uid}.service'],
                      check=False, text=True, capture_output=True, timeout=15)
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise EngineManagerPresent(f'probe could not run: {type(exc).__name__}') from exc

    if (type(linger.returncode) is not int or type(active.returncode) is not int
            or type(linger.stdout) is not str or type(linger.stderr) is not str or type(active.stdout) is not str):
        raise EngineManagerPresent('probe could not run: invalid response')
    out, err = linger.stdout.strip(' \t\r\n'), linger.stderr.strip(' \t\r\n')
    if linger.returncode == 0 and out == 'no':
        evidence['linger'] = 'no'
    elif linger.returncode == 1 and not out and any(marker in err for marker in NO_SESSION):
        evidence['linger'] = 'no such user session'
    else:
        raise EngineManagerPresent(f'engine Linger not confirmed off (rc={linger.returncode}, '
                                   f'out={out[:40]!r})')

    state = active.stdout.strip(' \t\r\n')
    if state != 'inactive' or active.returncode != 3:
        raise EngineManagerPresent(f'user@{uid}.service is {state[:40]!r}, not inactive')
    evidence['user_manager'] = 'inactive'

    _refuse_present(socket, 'an engine user manager is listening')
    evidence['manager_socket'] = 'absent'
    return evidence


# SIGNIN_STORES (imported above) is where each engine keeps its own CLI login when no session D-Bus is reachable;
# it stands in setup.signin_stores, which imports nothing, so setup.deny reads it without this package.
SIGNED_IN_RUN = 'pending founder-attended signed-in run (not performed; no provider call)'
SESSION_BUS_NAMES = ('DBUS_SESSION_BUS_ADDRESS', 'DBUS_STARTER_ADDRESS', 'DBUS_STARTER_BUS_TYPE')


def signin_without_session_bus(engine_env, uid, runtime_root=Path('/run/user')):
    """Offline B9 check: the engine env reaches no session bus and no user manager.

    It never opens a credential store and never reports sign-in success: the verdict
    is at best `pending`, because only an operator-attended signed-in run of each engine
    can confirm that its login still works with the bus absent.
    """
    if not _positive_uid(uid):
        raise ValueError('engine uid must be a positive int (never root)')
    if not isinstance(engine_env, Mapping):
        raise EngineManagerPresent('engine environment must be a mapping')
    engine_env = dict(engine_env)
    runtime = engine_env.get('XDG_RUNTIME_DIR')
    if 'XDG_RUNTIME_DIR' in engine_env and (type(runtime) is not str or not os.path.isabs(runtime) or '\0' in runtime):
        raise EngineManagerPresent('engine XDG_RUNTIME_DIR is not an absolute path')
    if not all(type(k) is str and k and '=' not in k and '\0' not in k and type(v) is str and '\0' not in v
               for k, v in engine_env.items()):
        raise EngineManagerPresent('engine environment needs valid names and text values')
    leaked = sorted(name for name in SESSION_BUS_NAMES if name in engine_env)
    if leaked:
        raise EngineManagerPresent(f'engine env names a session bus: {", ".join(leaked)}')
    buses = [_runtime_root(runtime_root) / str(uid) / 'bus']
    if runtime is not None:
        buses.append(Path(runtime) / 'bus')  # sd-bus falls back to $XDG_RUNTIME_DIR/bus
    for bus in buses:
        _refuse_present(bus, 'a session bus is reachable for the engine')
    return {
        'session_bus': 'absent from engine env',
        'xdg_runtime_dir': 'unset' if runtime is None else 'set (not a bus address)',
        'engines': {name: dict(row, signed_in_run=SIGNED_IN_RUN)
                    for name, row in SIGNIN_STORES.items()},
        'verdict': 'pending',
    }
