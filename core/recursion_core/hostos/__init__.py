"""Start-path hooks for each host the daemon can be asked to run on.

``select`` returns the hooks the daemon entry and the control client use at
startup. Linux keeps the calls those two already make. macOS checks that this
process is a LaunchAgent and uses a private runtime directory. Windows
raises the same typed refusal the daemon already raises there.

Only the daemon makes the macOS runtime directory or sets its mode. A client
asks with ``create=False`` and gets a check only: a folder that is not the
private one raises ``RuntimeDirRefused``, and nothing on disk changes.

``subprocess`` is imported inside the two operator reads, never at the top:
the control client imports this module, and the CLI start does not pay for it.
"""

from __future__ import annotations

import os
import re
import stat
import sys

# The runtime directory has no byte bound of its own. Darwin's AF_UNIX sun_path is
# 104 bytes, and each socket binder refuses a path it cannot bind: the operator
# reads socket before any directory, the control socket at bind. The default,
# /tmp/recursion-<uid>, is short by construction.
_LAUNCH_AGENT_REFUSAL = 'run as the Recursion LaunchAgent'
_RUNTIME_REFUSAL = 'runtime directory must be a private 0700 path'
_DAEMON_REFUSAL = (
    'platform_unsupported: the user daemon needs Linux '
    '(flock, uid ownership checks, O_NOFOLLOW, systemd user units)'
)
_LABEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')


class RuntimeDirRefused(RuntimeError):
    """The runtime directory is not the private 0700 folder the start path needs."""


def select(platform=None):
    """Return the start-path hooks for ``platform`` (this interpreter, when omitted)."""
    if platform is None:
        platform = sys.platform
    if platform == 'darwin':
        return DarwinHooks()
    if platform == 'win32':
        return Win32Hooks()
    # Linux, and any other platform, keep today's calls. Darwin is the only
    # POSIX host whose start path differs.
    return LinuxHooks()


class LinuxHooks:
    """Today's Linux start path."""

    def check_operator(self, user, call=None, environ=None):
        """Read-only linger probe. Never enables or disables lingering."""
        import subprocess

        call = subprocess.run if call is None else call
        if type(user) is not str or not user or user.startswith('-') or not user.isprintable():
            raise RuntimeError('Linger=yes required for operator (invalid user)')
        refusal = f'Linger=yes required for operator {user}; run loginctl enable-linger {user}'
        try:
            result = call(['loginctl', 'show-user', user, '--property=Linger', '--value'],
                          check=True, text=True, capture_output=True, timeout=15)
        except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
            # logind unknown user, logind not running, loginctl missing or hung: fail closed
            # with the named refusal, not a raw traceback.
            raise RuntimeError(f'{refusal} (linger probe failed: {type(exc).__name__}: {exc})') from exc
        stdout = getattr(result, 'stdout', None)
        if type(stdout) is not str or stdout.strip() != 'yes':
            raise RuntimeError(refusal)

    def runtime_dir(self, environ=None, *, create=True):
        """``$XDG_RUNTIME_DIR`` when it is set, otherwise ``/run/user/<uid>``.

        ``create`` is taken so every platform shares one call. Linux never makes it here.
        """
        environ = os.environ if environ is None else environ
        return _runtime_setting(environ) or f'/run/user/{os.getuid()}'


class DarwinHooks:
    """A LaunchAgent check, and a private runtime directory."""

    def check_operator(self, user, call=None, environ=None):
        """The process must be the Recursion LaunchAgent.

        ``user`` is accepted so every platform shares one call. The read itself
        is the label in ``XPC_SERVICE_NAME`` and ``launchctl print gui/<uid>/<label>``.
        """
        import subprocess

        call = subprocess.run if call is None else call
        environ = os.environ if environ is None else environ
        label = environ.get('XPC_SERVICE_NAME')
        if type(label) is not str or not _LABEL.fullmatch(label) or not hasattr(os, 'getuid'):
            raise RuntimeError(_LAUNCH_AGENT_REFUSAL)
        service = f'gui/{os.getuid()}/{label}'
        try:
            result = call(['launchctl', 'print', service],
                          check=True, text=True, capture_output=True, timeout=15)
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as exc:
            raise RuntimeError(_LAUNCH_AGENT_REFUSAL) from exc
        stdout = getattr(result, 'stdout', None)
        if type(stdout) is not str or not _running_service(stdout, service):
            raise RuntimeError(_LAUNCH_AGENT_REFUSAL)

    def runtime_dir(self, environ=None, *, create=True):
        """A private 0700 directory, never ``/run/user/<uid>``.

        ``$XDG_RUNTIME_DIR`` is used when it is set. Otherwise the directory is
        ``/tmp/recursion-<uid>``. ``create=True`` is the daemon: it makes the
        folder and sets 0700. ``create=False`` is a client: no mkdir and no
        chmod. A folder that is not there yet is returned as named (the connect
        then reports nothing listening); one that is there must already be a
        0700 folder of this user, not a link.
        """
        environ = os.environ if environ is None else environ
        if type(create) is not bool:
            raise RuntimeDirRefused(_RUNTIME_REFUSAL)
        chosen = _runtime_setting(environ)
        if not chosen:
            if not hasattr(os, 'getuid'):
                raise RuntimeDirRefused(_RUNTIME_REFUSAL)
            chosen = f'/tmp/recursion-{os.getuid()}'
        return _check_private_runtime(chosen, create=create)


class Win32Hooks:
    """The daemon's existing Windows refusal, with the same text."""

    def check_operator(self, user, call=None, environ=None):
        _raise_daemon_unsupported()

    def runtime_dir(self, environ=None, *, create=True):
        _raise_daemon_unsupported()


def _raise_daemon_unsupported():
    from recursion_core.daemon import PlatformUnsupported

    raise PlatformUnsupported(_DAEMON_REFUSAL)


def _read_bounded_fd(fd, limit):
    """Read through EOF or one byte beyond the limit without allocating the limit up front."""
    data = bytearray()
    while len(data) <= limit:
        chunk = os.read(fd, min(65536, limit + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def _running_service(stdout, service):
    """Read the service's own state, ignoring nested launchctl records."""
    lines = iter(stdout.splitlines())
    if next(lines, '').strip() != service + ' = {':
        return False
    depth = 1
    running = False
    for line in lines:
        field = line.strip()
        if field == '}':
            depth -= 1
            if not depth:
                return running
        elif field.endswith(' = {'):
            depth += 1
        elif depth == 1 and field.startswith('state = '):
            if running or field != 'state = running':
                return False
            running = True
    return False


def _runtime_setting(environ):
    path = environ.get('XDG_RUNTIME_DIR', '')
    if type(path) is not str or '\0' in path:
        raise RuntimeDirRefused(_RUNTIME_REFUSAL)
    return path


def _lexical_runtime(path):
    if not isinstance(path, str) or '\0' in path or not path.startswith('/') or path == '/':
        raise RuntimeDirRefused(_RUNTIME_REFUSAL)
    path = path.rstrip('/')
    parts = path.split('/')
    if any(part in ('', '.', '..') for part in parts[1:]):
        raise RuntimeDirRefused(_RUNTIME_REFUSAL)
    try:
        raw = os.fsencode(path)
    except UnicodeEncodeError as exc:
        raise RuntimeDirRefused(_RUNTIME_REFUSAL) from exc
    if not raw:
        raise RuntimeDirRefused(_RUNTIME_REFUSAL)
    if not hasattr(os, 'O_NOFOLLOW') or not hasattr(os, 'O_DIRECTORY') or not hasattr(os, 'geteuid'):
        raise RuntimeDirRefused(_RUNTIME_REFUSAL)
    return path


def _check_private_runtime(path, *, create=False):
    """Only a daemon may create or repair the directory. Check the open leaf in both cases."""
    path = _lexical_runtime(path)
    try:
        if create:
            try:
                os.mkdir(path, 0o700)
            except FileExistsError:
                pass
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            if not create:
                return path
            raise
        try:
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise RuntimeDirRefused(_RUNTIME_REFUSAL)
            if create and stat.S_IMODE(info.st_mode) != 0o700:
                os.fchmod(fd, 0o700)
                info = os.fstat(fd)
            if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
                raise RuntimeDirRefused(_RUNTIME_REFUSAL)
        finally:
            os.close(fd)
    except OSError as exc:
        raise RuntimeDirRefused(_RUNTIME_REFUSAL) from exc
    return path


try:
    from recursion_core.hostos.persistence import (  # noqa: E402 - wired after start-path hooks, keeping lazy subprocess invariant
        DarwinPersistence,
        HostPersistence,
        InstanceLock,
        LinuxPersistence,
        PersistenceRefused,
        ServicePlan,
        StateRootCheck,
        Win32Persistence,
        describe_host,
        normalize_platform,
        persistence_for,
    )
except ModuleNotFoundError:
    if __name__ == "recursion_core.hostos":
        raise

__all__ = [
    "DarwinHooks",
    "DarwinPersistence",
    "HostPersistence",
    "InstanceLock",
    "LinuxHooks",
    "LinuxPersistence",
    "PersistenceRefused",
    "RuntimeDirRefused",
    "ServicePlan",
    "StateRootCheck",
    "Win32Hooks",
    "Win32Persistence",
    "describe_host",
    "normalize_platform",
    "persistence_for",
    "select",
]
