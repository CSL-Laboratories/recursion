"""Exec an engine child with exactly the environment the daemon built (CSL-738).

Runs as the main process of a transient ``recursion-run-*.service`` unit, started with
``python -I -S <this file> <env fifo> -- <executable> <argv...>``. It reads one
length-prefixed JSON object of strings from the FIFO. The engine never sees the user
manager's environment: only the names the child-environment policy
(``recursion_core.child_env``, B1) accepted.

Two shapes, chosen by the daemon in the frame's header (the person's run isolation setting):

* a plain header (``unit_only``): this process replaces itself with the engine through
  ``execve``, so the engine keeps the unit's main pid and cgroup;
* a header that starts with ``ISOLATED_MARK`` (``namespaces``, the shipped default): this
  process moves into a user namespace that maps only its own uid and gid, a mount namespace,
  a cgroup namespace rooted at the unit's own cgroup and a pid namespace. Its one child is
  the run's init (pid 1 of the run, with a fresh ``/proc``); the init starts the engine as its child, forwards SIGINT, SIGTERM and
  SIGHUP to it and reaps every orphan of the run. The kernel then refuses a move of any of
  the run's processes to a cgroup outside the unit, and when the init ends it ends every
  process of the run, wherever its cgroup is. This process stays the unit's main process and
  exits with the engine's own status the moment the engine ends; the init stays while the
  run's pid namespace has members, as the engine's leftovers did before.
  It tells the daemon the init's pid and start time, or which namespace the host refused,
  through ``REPORT_FIFO`` beside the environment FIFO.

The environment is never an argument or a unit property, so a credential in it is not
visible in ``/proc/<pid>/cmdline`` or ``systemctl show``. This file imports only the
standard library and nothing from ``recursion_core``. Any failure exits 127 without
running the engine.
"""
import errno
import json
import os
import signal
import sys

MAX_ENV_BYTES = 60000  # under the 64 KiB a Linux FIFO buffers, so the daemon's write never blocks
# The first byte of a frame whose run gets namespaces of its own. Part of the frame format, not a setting.
ISOLATED_MARK = b'N'
# Beside the environment FIFO; made by the daemon for an isolated run. Part of the protocol, not a setting.
REPORT_FIFO = 'report.fifo'
# The namespaces of an isolated run, in the order a refusal is named (the user namespace lets an
# unprivileged user make the other three).
NAMESPACES = (('user', 'CLONE_NEWUSER'), ('mnt', 'CLONE_NEWNS'), ('cgroup', 'CLONE_NEWCGROUP'),
              ('pid', 'CLONE_NEWPID'))
FORWARDED = ('SIGINT', 'SIGTERM', 'SIGHUP')
# mount(2) flags from the kernel's ABI.
MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_REC, MS_PRIVATE = 2, 4, 8, 16384, 1 << 18


def _read_frame(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        header = b''
        while not header.endswith(b'\n'):
            byte = os.read(fd, 1)
            if not byte or len(header) > 8:
                raise ValueError('environment header')
            header += byte
        isolated = header.startswith(ISOLATED_MARK)
        size = int(header[len(ISOLATED_MARK):] if isolated else header)
        if not 0 <= size <= MAX_ENV_BYTES:
            raise ValueError('environment size')
        body = b''
        while len(body) < size:
            chunk = os.read(fd, size - len(body))
            if not chunk:
                raise ValueError('environment truncated')
            body += chunk
    finally:
        os.close(fd)
    env = json.loads(body)
    if not isinstance(env, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and k and '=' not in k and '\0' not in k + v
            for k, v in env.items()):
        raise ValueError('environment shape')
    return env, isolated


def read_env(path):
    return _read_frame(path)[0]


def read_launch(path):
    """``(env, isolated)``: the environment, and whether the daemon asked for namespaces of its own."""
    return _read_frame(path)


def errname(number):
    return errno.errorcode.get(number, str(number))


def _probe_in_child(bits):
    """0 when a child can unshare ``bits``, else the errno it got. The child exits at once."""
    pid = os.fork()
    if pid == 0:
        try:
            os.unshare(bits)
            os._exit(0)
        except OSError as exc:
            os._exit(exc.errno or 1)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def _write(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
    try:
        os.write(fd, text.encode('ascii'))
    finally:
        os.close(fd)


def enter_namespaces(unshare=None, probe=None):
    """Move this process into the run's four namespaces. None, or ``(which, errno name)`` refused.

    The pid namespace takes effect for this process's children only. On a refusal the namespace
    is named by trying each with the user namespace in a throwaway child.
    """
    unshare = unshare or os.unshare
    probe = probe or _probe_in_child
    flags = [(name, getattr(os, attr)) for name, attr in NAMESPACES]
    bits = 0
    for _, flag in flags:
        bits |= flag
    # Read before the unshare: inside a user namespace with no map yet they read as the overflow ids.
    uid, gid = os.getuid(), os.getgid()
    try:
        unshare(bits)
    except OSError as exc:
        user = flags[0][1]
        for name, flag in flags:
            code = probe(user | flag)
            if code:
                return name, errname(code)
        return 'namespaces', errname(exc.errno)
    try:
        _write('/proc/self/setgroups', 'deny')
        _write('/proc/self/uid_map', '%d %d 1' % (uid, uid))
        _write('/proc/self/gid_map', '%d %d 1' % (gid, gid))
    except OSError as exc:
        return 'user', errname(exc.errno)
    return None


def _mount(source, target, fstype, flags):
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p]
    enc = (lambda s: s.encode() if s is not None else None)
    if libc.mount(enc(source), enc(target), enc(fstype), flags, None) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))


def _line(fd):
    data = b''
    while not data.endswith(b'\n'):
        try:
            byte = os.read(fd, 1)
        except InterruptedError:
            continue
        if not byte:
            break
        data += byte
    return data.decode('ascii', 'replace').strip()


def _init(executable, argv, env, go_r, ready_w, status_w):
    """pid 1 of the run. Never returns."""
    try:
        _line(go_r)  # the main read this process's start time before /proc is replaced
        os.close(go_r)
        _mount(None, '/', None, MS_REC | MS_PRIVATE)
        _mount('proc', '/proc', 'proc', MS_NOSUID | MS_NODEV | MS_NOEXEC)
    except OSError as exc:
        os.write(ready_w, b'refused mnt %s\n' % errname(exc.errno).encode())
        os._exit(127)
    engine = [0]

    def forward(signum, _frame):
        if engine[0]:
            try:
                os.kill(engine[0], signum)
            except OSError:
                pass
    for name in FORWARDED:
        signal.signal(getattr(signal, name), forward)
    pid = os.fork()
    if pid == 0:
        try:
            for name in FORWARDED:
                signal.signal(getattr(signal, name), signal.SIG_DFL)
            os.close(ready_w)
            os.close(status_w)
            os.execve(executable, argv, env)
        except BaseException as exc:  # noqa: BLE001 - as in main(): the class only, then 127
            sys.stderr.write('recursion engine_exec: launch refused: %s\n' % type(exc).__name__)
        os._exit(127)
    engine[0] = pid
    os.write(ready_w, b'ok\n')
    os.close(ready_w)
    while True:
        try:
            child, status = os.wait()
        except ChildProcessError:
            break  # pid 1 of the run with no child left: nothing of the run lives but this process
        if child == pid and status_w is not None:
            engine[0] = 0
            os.write(status_w, b'%d\n' % status)
            os.close(status_w)
            status_w = None
    os._exit(0)


def run_isolated(env, argv, report_path, *, unshare=None, probe=None):
    """The ``namespaces`` shape. Exits with the engine's status; never returns."""
    report = os.open(report_path, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    refusal = enter_namespaces(unshare, probe)
    if refusal is not None:
        os.write(report, b'refused %s %s\n' % (refusal[0].encode(), refusal[1].encode()))
        sys.stderr.write('recursion engine_exec: launch refused: run isolation: this host refused the %s '
                         'namespace (%s)\n' % refusal)
        os._exit(127)
    go_r, go_w = os.pipe()
    ready_r, ready_w = os.pipe()
    status_r, status_w = os.pipe()
    init = os.fork()
    if init == 0:
        for fd in (report, go_w, ready_r, status_r):
            os.close(fd)
        try:
            _init(argv[0], argv, env, go_r, ready_w, status_w)
        finally:
            os._exit(127)
    for fd in (go_r, ready_w, status_w):
        os.close(fd)
    for name in FORWARDED:
        # The init forwards these to the engine; this process waits for the engine's status.
        signal.signal(getattr(signal, name), signal.SIG_IGN)
    with open('/proc/%d/stat' % init) as f:
        stat = f.read()
    start = stat[stat.rindex(')') + 2:].split()[19]
    os.write(go_w, b'go\n')
    os.close(go_w)
    ready = _line(ready_r)
    os.close(ready_r)
    if ready != 'ok':
        os.write(report, (ready if ready.startswith('refused ') else 'refused init -').encode() + b'\n')
        os._exit(127)
    os.write(report, b'ok %d %s\n' % (init, start.encode()))
    os.close(report)
    line = _line(status_r)
    if not line.isdigit():
        os._exit(127)  # the init ended before the engine did
    status = int(line)
    if os.WIFSIGNALED(status):
        signum = os.WTERMSIG(status)
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)
    os._exit(os.waitstatus_to_exitcode(status) if os.WIFEXITED(status) else 127)


def main(argv):
    try:
        if len(argv) < 4 or argv[2] != '--' or not os.path.isabs(argv[3]):
            raise ValueError('usage')
        env, isolated = read_launch(argv[1])
        if isolated:
            run_isolated(env, argv[3:], os.path.join(os.path.dirname(argv[1]), REPORT_FIFO))
        os.execve(argv[3], argv[3:], env)
    except BaseException as exc:  # noqa: BLE001 - nothing may fall through to a half-built launch
        # The class only: an exception message could quote a value.
        sys.stderr.write('recursion engine_exec: launch refused: %s\n' % type(exc).__name__)
        os._exit(127)


if __name__ == '__main__':
    main(sys.argv)
