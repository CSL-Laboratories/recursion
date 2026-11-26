"""Exec an engine child with exactly the environment the daemon built (CSL-738).

Runs as the main process of a transient ``recursion-run-*.service`` unit, started with
``python -I -S <this file> <env fifo> -- <executable> <argv...>``. It reads one
length-prefixed JSON object of strings from the FIFO. The engine never sees the user
manager's environment: only the names the child-environment policy
(``recursion_core.child_env``, B1) accepted.

In both shapes this process stays the unit's main process and starts one child, the run's
first process, which starts the engine as its own child and adopts every orphan of the run.
Run by hand, with no ``REPORT_FIFO`` beside the environment FIFO, it execs the engine itself.
This process exits with the engine's own status the moment the engine ends; the first
process stays while the run has members, as the engine's leftovers did before, and the
daemon holds what that first process holds. It tells the daemon the first process's pid and
start time, or what the host refused, through ``REPORT_FIFO`` beside the environment FIFO,
before the engine is started. Two shapes, chosen by the daemon in the frame's header (the
person's run isolation setting):

* a plain header (``unit_only``, the shipped default): the first process is the kernel's
  child subreaper of the run, so every orphan of the run becomes its child wherever its
  cgroup is. At Stop the daemon walks that tree before the unit is stopped, again and again
  until a walk finds nothing new, stops each member outside the unit, and ends every member,
  also one that moved out of the unit. It answers stopped only where it knows the whole run:
  where the run ended its own first process (the same user can), the daemon was started
  again during the Stop, or the walk passed its bound, it answers that it could not confirm.
  What Stop can still miss here: a process the run moves out of the unit while the unit is
  being stopped, after the last walk, when the process that started it ends before the first
  process does. When the first process ends on its own, with no child left, it says so through
  the mark channel (``MARK_SOCKET``), a socket only it holds: this process connects it and takes
  its path away before the first process or the engine exists, and the first process makes
  itself non-dumpable so that no process of the run can reach its descriptors through /proc;
* a header that starts with ``ISOLATED_MARK`` (``namespaces``): this process moves into a
  user namespace that maps only its own uid and gid, a mount namespace, a cgroup namespace
  rooted at the unit's own cgroup and a pid namespace, and the first process is pid 1 of the
  run, with a fresh ``/proc``. The kernel then refuses a move of any of the run's processes
  to a cgroup outside the unit, and when the first process ends it ends every process of
  the run, wherever its cgroup is.

In neither shape does Stop reach a process that the run asked another service of the
person (the user's service manager, over the user's message bus) to start: that process is
not the run's descendant, and it lives on while Stop answers stopped (a known open gap, said
in the status of the setting).

The environment is never an argument or a unit property, so a credential in it is not
visible in ``/proc/<pid>/cmdline`` or ``systemctl show``. This file imports only the
standard library and nothing from ``recursion_core``. Any failure exits 127 without
running the engine.
"""
import errno
import fcntl
import json
import os
import signal
import socket
import sys

MAX_ENV_BYTES = 60000  # under the 64 KiB a Linux FIFO buffers, so the daemon's write never blocks
# The first byte of a frame whose run gets namespaces of its own. Part of the frame format, not a setting.
ISOLATED_MARK = b'N'
# Beside the environment FIFO; made by the daemon for every run. Part of the protocol, not a setting.
REPORT_FIFO = 'report.fifo'
# Beside the environment FIFO: a datagram socket the daemon binds for every unit_only run, with credentials passed.
# The main connects to it and takes the path away before the first process exists; the first process sends
# ENDED_CLEAN through it when it ends on its own, with no child left: nothing it adopted still lives. The daemon takes
# the mark only with the first process's own pid as its sender. Part of the protocol, not a setting.
MARK_SOCKET = 'mark.sock'
ENDED_CLEAN = b'clean\n'
# The namespaces of an isolated run, in the order a refusal is named (the user namespace lets an
# unprivileged user make the other three).
NAMESPACES = (('user', 'CLONE_NEWUSER'), ('mnt', 'CLONE_NEWNS'), ('cgroup', 'CLONE_NEWCGROUP'),
              ('pid', 'CLONE_NEWPID'))
FORWARDED = ('SIGINT', 'SIGTERM', 'SIGHUP')
# mount(2) flags from the kernel's ABI.
MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_REC, MS_PRIVATE = 2, 4, 8, 16384, 1 << 18
# prctl(2) option and fcntl(2) command from the kernel's ABI.
PR_SET_CHILD_SUBREAPER = 36
PR_SET_DUMPABLE = 4
F_SETOWN = getattr(fcntl, 'F_SETOWN', 8)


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


def _libc():
    import ctypes
    return ctypes, ctypes.CDLL(None, use_errno=True)


def _mount(source, target, fstype, flags):
    ctypes, libc = _libc()
    libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p]
    enc = (lambda s: s.encode() if s is not None else None)
    if libc.mount(enc(source), enc(target), enc(fstype), flags, None) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))


def _prctl(option, value):
    ctypes, libc = _libc()
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    if libc.prctl(option, value, 0, 0, 0) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))


def become_subreaper():
    """Make this process the adopter of every orphan among its descendants (prctl(2)), and non-dumpable, so that
    no process of the run (the same user) can open its descriptors through /proc or trace it."""
    _prctl(PR_SET_CHILD_SUBREAPER, 1)
    _prctl(PR_SET_DUMPABLE, 0)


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


def _first(executable, argv, env, isolated, go_r, ready_w, status_w, handover, mark=None):
    """The run's first process: pid 1 of the run, or its child subreaper. Never returns."""
    for name in FORWARDED:
        # Never delivered here: the unit's stop reaches every process of the run itself, and this process
        # must stay to adopt until the stop ends it. The main forwards what only it was sent.
        signal.signal(getattr(signal, name), signal.SIG_IGN)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, _held())
    try:
        if _line(go_r) != 'go':  # the main read this process's start time (before /proc is replaced)
            os._exit(127)
        if isolated:
            _mount(None, '/', None, MS_REC | MS_PRIVATE)
            _mount('proc', '/proc', 'proc', MS_NOSUID | MS_NODEV | MS_NOEXEC)
        else:
            become_subreaper()
    except OSError as exc:
        os.write(ready_w, b'refused %s %s\n' % (b'mnt' if isolated else b'subreaper', errname(exc.errno).encode()))
        os._exit(127)
    os.write(ready_w, b'ready\n')
    os.close(ready_w)
    if _line(go_r) != 'run':  # the main put this process on the report first
        os._exit(127)
    os.close(go_r)
    pid = os.fork()
    if pid == 0:
        try:
            for name in FORWARDED:
                signal.signal(getattr(signal, name), signal.SIG_DFL)
            os.close(status_w)
            handover.close()
            if mark is not None:
                mark.close()
            os.execve(executable, argv, env)
        except BaseException as exc:  # noqa: BLE001 - as in main(): the class only, then 127
            sys.stderr.write('recursion engine_exec: launch refused: %s\n' % type(exc).__name__)
        os._exit(127)
    try:
        engine = os.pidfd_open(pid)
        socket.send_fds(handover, [b'e'], [engine])  # the main forwards to the engine by this pidfd
        os.close(engine)
    except OSError:
        pass  # the main then forwards nothing; the unit's stop still reaches the engine
    handover.close()
    while True:
        try:
            child, status = os.wait()
        except ChildProcessError:
            if mark is not None:
                try:
                    mark.send(ENDED_CLEAN)  # the daemon takes it from this pid only: not ended from outside
                except OSError:
                    pass
            break  # no child left: nothing of the run lives but this process
        if child == pid and status_w is not None:
            os.write(status_w, b'%d\n' % status)
            os.close(status_w)
            status_w = None
    os._exit(0)


def _forwarded():
    return {getattr(signal, name) for name in FORWARDED}


def _held():
    """What the main holds and takes with sigwaitinfo: FORWARDED, and SIGIO from its status pipe."""
    return _forwarded() | {signal.SIGIO}


def _wait_status(status_r, engine, manager):
    """The engine's status line, or '' when the first process ended first. Meanwhile each of FORWARDED
    that this process is sent goes on to the engine, unless the unit's manager sent it: under
    KillMode=control-group the manager signals every process of the unit itself, so the engine already
    has its own. One interrupt reaches the run either way. One thread only: a process that unshared a
    pid namespace cannot start another."""
    os.set_blocking(status_r, False)
    fcntl.fcntl(status_r, F_SETOWN, os.getpid())
    fcntl.fcntl(status_r, fcntl.F_SETFL, fcntl.fcntl(status_r, fcntl.F_GETFL) | os.O_ASYNC)
    data = b''
    while True:
        try:
            chunk = os.read(status_r, 64)
        except BlockingIOError:
            chunk = None
        if chunk == b'':
            return ''
        if chunk:
            data += chunk
            if data.endswith(b'\n'):
                return data.decode('ascii', 'replace').strip()
            continue
        info = signal.sigwaitinfo(_held())
        if info.si_signo == signal.SIGIO or engine is None or info.si_pid == manager:
            continue
        try:
            signal.pidfd_send_signal(engine, info.si_signo)
        except OSError:
            pass


def run_first(env, argv, report_path, isolated, *, unshare=None, probe=None):
    """Start the run under its first process. Exits with the engine's status; never returns."""
    manager = os.getppid()  # the unit's manager started this process
    # Held from here on (and inherited by the first process, which ignores them): one forwarder takes them.
    signal.pthread_sigmask(signal.SIG_BLOCK, _held())
    report = os.open(report_path, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    mark = None
    if not isolated:
        path = os.path.join(os.path.dirname(report_path), MARK_SOCKET)
        try:
            mark = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            mark.connect(path)
        except OSError:
            if mark is not None:
                mark.close()
            mark = None  # a daemon that bound no such socket: the first process then marks nothing
        try:
            os.unlink(path)  # connected: nothing else can reach the daemon's end by its path from now on
        except OSError:
            pass
    if isolated:
        refusal = enter_namespaces(unshare, probe)
        if refusal is not None:
            os.write(report, b'refused %s %s\n' % (refusal[0].encode(), refusal[1].encode()))
            which = 'the four namespaces together' if refusal[0] == 'namespaces' else 'the %s namespace' % refusal[0]
            sys.stderr.write('recursion engine_exec: launch refused: run isolation: this host refused %s (%s)\n'
                             % (which, refusal[1]))
            os._exit(127)
    go_r, go_w = os.pipe()
    ready_r, ready_w = os.pipe()
    status_r, status_w = os.pipe()
    handover, handover_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    first = os.fork()
    if first == 0:
        for fd in (report, go_w, ready_r, status_r):
            os.close(fd)
        handover.close()
        try:
            _first(argv[0], argv, env, isolated, go_r, ready_w, status_w, handover_child, mark)
        finally:
            os._exit(127)
    for fd in (go_r, ready_w, status_w):
        os.close(fd)
    if mark is not None:
        mark.close()  # the first process alone holds it from here on
    handover_child.close()
    with open('/proc/%d/stat' % first) as f:
        stat = f.read()
    start = stat[stat.rindex(')') + 2:].split()[19]
    os.write(go_w, b'go\n')
    ready = _line(ready_r)
    os.close(ready_r)
    if ready != 'ready':
        os.write(report, (ready if ready.startswith('refused ') else 'refused first -').encode() + b'\n')
        os._exit(127)
    # On the report before the engine exists, so nothing the engine does can write it first.
    os.write(report, b'ok %d %s\n' % (first, start.encode()))
    os.close(report)
    os.write(go_w, b'run\n')
    os.close(go_w)
    try:
        _, fds, _, _ = socket.recv_fds(handover, 1, 1)
    except OSError:
        fds = []
    handover.close()
    line = _wait_status(status_r, fds[0] if fds else None, manager)
    if not line.isdigit():
        os._exit(127)  # the first process ended before the engine did
    status = int(line)
    if os.WIFSIGNALED(status):
        signum = os.WTERMSIG(status)
        signal.signal(signum, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signum})
        signal.raise_signal(signum)
    os._exit(os.waitstatus_to_exitcode(status) if os.WIFEXITED(status) else 127)


def run_isolated(env, argv, report_path, *, unshare=None, probe=None):
    """The ``namespaces`` shape of ``run_first``."""
    run_first(env, argv, report_path, True, unshare=unshare, probe=probe)


def main(argv):
    try:
        if len(argv) < 4 or argv[2] != '--' or not os.path.isabs(argv[3]):
            raise ValueError('usage')
        env, isolated = read_launch(argv[1])
        report = os.path.join(os.path.dirname(argv[1]), REPORT_FIFO)
        if not isolated and not os.path.lexists(report):
            # Run by hand, with no report beside the environment: no daemon would hold a first process.
            os.execve(argv[3], argv[3:], env)
        run_first(env, argv[3:], report, isolated)
    except BaseException as exc:  # noqa: BLE001 - nothing may fall through to a half-built launch
        # The class only: an exception message could quote a value.
        sys.stderr.write('recursion engine_exec: launch refused: %s\n' % type(exc).__name__)
        os._exit(127)


if __name__ == '__main__':
    main(sys.argv)
