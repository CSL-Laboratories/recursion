"""Run a command with the interpreter's audit hook handed to the Python processes it starts (through
PYTHONPATH), and judge the network addresses that the processes which loaded the hook reported.

Usage: python3 tools/network_audit.py [--allow-program NAME ...] [--] [command ...]
       (no command: every test file the hosted gate runs, the list TEST_GLOBS of tools/ci_gate.py less its
       TEST_EXCLUDE, read from that file when the command runs and run one file at a time by the gate's own
       run_test_file, with the programs of tools/network_audit.toml allowed)

A temporary folder holds a sitecustomize module that each Python process of the command loads at start
(through PYTHONPATH); it records the socket connections, binds, name lookups, program starts and
foreign-function loads that its process reports into the folder. After the command ends, each reached
address must be a door on this machine: a Unix socket path, or a loopback address. A bind is judged apart: it
passes only for a Unix socket path or a loopback address, and a bind to the address of every interface ('', 0.0.0.0,
:: or ::ffff:0.0.0.0) is refused, for it listens where other machines reach it. The command itself is
judged as a start of this audit, by the rules of a start the hook sees. A Python process whose start is seen
(the command's included) and that is started with -I, -S, -E or a cleared environment does not load the
hook, and is refused. The run matches each process to a load of the hook in that same process, never by a sum and
never by its parent and its command line alone: each load carries its process's identity (its number and its start
time, counted in hundredths of a second, which an os.exec keeps; two processes share both only when a number is given
again within one such tick, which takes a process that may set the number given next, root of its process-number
space), its parent's identity and its own command line, read only where /proc shows the process's own
process-number space (the link /proc/self names os.getpid()) and from a file of that /proc, and what /proc shows it
(the device of /proc and the links of its process-number space and its clock), which the audit compares with what
/proc shows the audit: a load in a process-number space other than the one /proc shows, or in a space, a clock or a
/proc other than the audit's, carries no start time and is named. The audit runs nothing where /proc does not show
its own process-number space. For each start the hook sees, the starting process reads the identity of the process it made at once,
before that process can be waited for (the hook's wrappers of _posixsubprocess.fork_exec, which subprocess and
multiprocessing call, and of os.posix_spawn and os.posix_spawnp record it; a forked child records its own); a load
is matched to a start only when the load's identity is the one recorded and, for a Python start, its command line
is the start's. An os.exec into Python (whose new program loads the hook anew in the same process) is matched by a
later load in that process with its command line, the command by the load in the process this audit started (whose
identity this audit reads when it starts it), and a forked child by its fork from a hooked process. A start that no
load matches (its process did not load the hook), a start whose process's identity could not be read when it
started (a start by a way that gives no number, such as a copy of _posixsubprocess made anew on CPython 3.14), a
process without the hook that is the parent of a hooked one, and a load that no start accounts for (a process
started by a way the hook did not see, so one started that way without the hook would not be counted either) are
each named and make the run NOT PROVEN. A sub-interpreter loads the hook again inside its process: it is not a
process, and what it reaches is judged with the rest. A program is taken for Python by its file whatever its name (this interpreter's own file, or a
program file that holds the interpreter's entry point; the hook looks at the file when the start happens,
found under every PATH and folder the start and a launcher it names may use, a relative or empty PATH entry
taken from that folder); a program named like Python (python3, python3.N, python3.Nt) whose file is not an
interpreter is a program that is not Python. An event made by hand that holds no look at the file is judged
by the program's name. The audit refuses to start at all when its own PATH holds a relative or empty entry.
A start through the low-level function _posixsubprocess.fork_exec (what multiprocessing uses) reports no
event of its own before CPython 3.14: the hook wraps it at start so that it is seen and counted like any
other start. A hooked process still running when the command ends makes the run NOT PROVEN, a child forked
without a new start included (the hook gives it an events file of its own at the fork). A program that is
not Python is not watched at all: the report names each one whose start it sees, the command included, and
each must be allowed by name (--allow-program, or the list file for the suite); a program that starts
another (a [[launcher]] row: env, unshare) is judged by the program it starts; an option of it that is not
exactly one of its row's option words, or a start with more arguments than the hook looks at
(RECURSION_AUDIT_MAX_ARGS), is refused, and so is an option its row refuses by name (an option of unshare that
makes a process-number space, a /proc or a clock of its own, or changes the root folder), named with its reason.
Exit status 1 when an address that is not local was reached or looked up, a program not allowed was started, a
foreign-function module was loaded, a Python start or a load of the hook was not matched to the other, or no
process was seen at all (a hook that saw nothing is a broken hook), or the command itself ended with a
status other than 0 (what it did not run was not watched).

PROVEN means: every address that a process which loaded the hook reached or looked up was a door on this
machine, and each Python process whose start the run saw was matched to a load of the hook in that same process as
above. It does not mean that no Python process ran without the hook.
The list, as the README and row G22 of tools/network_gaps.toml give it: what the whole-suite run cannot see,
so that a Python process can run without the hook under a PROVEN line: (1) a start by a program that is not
Python: what such a program starts is not seen (the command itself when it is not Python and you allow it by
name, a shell, a static binary, the system's program loader, a program you allow by name), so a Python
process it starts without the hook is neither seen nor counted; (2) a program judged by its name: a program
you allow by name, and a launcher (`env`, `unshare`), is taken for what its name says and is not looked at
by its file; (3) a process that ran without the hook and then put itself in the place of a hooked one: the run
matches each process to its own load of the hook by its number and its start time, which the process that started
it read when it started it, and by its command line, and an
`os.exec` with the same command line keeps all three, so a Python process that runs code without the hook and
then runs itself again with the hook by such an `os.exec` is matched as one hooked process;
(4) code that runs before the hook loads, or code that hides from the hook: a `.pth` file of a site folder
runs in a Python process before the hook loads, and code that switches the hook off or calls the operating
system directly is not seen (the hook sees only what Python code reports to it); (5) a way of starting a
process that reports nothing to the hook: a copy of the module `_posixsubprocess` made anew, a unit started
by `systemd-run`; (6) a process outside the run that the run asks to act.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python before 3.11 is not supported
    tomllib = None

ROOT = Path(__file__).resolve().parents[1]
PROGRAMS_FILE = Path("tools/network_audit.toml")

HOOK = r'''
import json, os, sys, threading
_dir = os.environ.get("RECURSION_AUDIT_DIR")
if _dir:
    _lock = threading.Lock()
    _path = os.path.join(_dir, "events-%d.jsonl" % os.getpid())
    _out = open(_path, "a", buffering=1, encoding="utf-8")  # the file says the process loaded the hook
    _MAX_ARGS = int(os.environ.get("RECURSION_AUDIT_MAX_ARGS", "64"))
    _tl = threading.local()  # the start this thread reported last, until the process it made is recorded
    _count = [0]  # the number of each start that makes a process, in this events file
    def _ident(pid):
        """A process's identity in this run: its number and its start time (field 22 of /proc/<pid>/stat, clock ticks
        after boot: hundredths of a second). It is read only where /proc shows this process's own process-number space
        (the link /proc/self names os.getpid()) and from a file of that /proc: in a space other than the one /proc
        shows, the number names another process. A number is given again only after its process ended; two processes
        share number and start time only when it is given again within the same tick, which takes a process that may
        set the number given next (root of its process-number space). [pid, None] when the start time cannot be read
        so."""
        try:
            if os.readlink("/proc/self") != str(os.getpid()):
                return [pid, None]
            with open("/proc/%d/stat" % pid, "rb") as fh:
                if os.fstat(fh.fileno()).st_dev != os.stat("/proc").st_dev:
                    return [pid, None]
                return [pid, int(fh.read().rsplit(b")", 1)[1].split()[19])]
        except Exception:
            return [pid, None]
    def _space():
        """What /proc shows this process, which the audit compares with what it shows the audit: [the device of /proc,
        the link /proc/self/ns/pid (the process-number space), the link /proc/self/ns/time (the clock; None where the
        system has none)]. None when the link /proc/self does not name os.getpid(): /proc shows another space."""
        try:
            if os.readlink("/proc/self") != str(os.getpid()):
                return None
            links = []
            for name in ("pid", "time"):
                try:
                    links.append(os.readlink("/proc/self/ns/" + name))
                except FileNotFoundError:
                    links.append(None)
            return [os.stat("/proc").st_dev] + links
        except Exception:
            return None
    def _cmdline(pid):
        """The command line a process runs (its first RECURSION_AUDIT_MAX_ARGS words), or None (also where /proc does
        not show this process's own process-number space, as for _ident)."""
        try:
            if os.readlink("/proc/self") != str(os.getpid()):
                return None
            with open("/proc/%d/cmdline" % pid, "rb") as fh:
                if os.fstat(fh.fileno()).st_dev != os.stat("/proc").st_dev:
                    return None
                words = fh.read().split(b"\x00")[:-1]
            return [w.decode("utf-8", "replace") for w in words[:_MAX_ARGS]]
        except Exception:
            return None
    def _interpreter():
        """'main' in a process's main interpreter, 'sub' in a sub-interpreter (which loads site and this hook again
        inside the same process), None when it cannot be told."""
        try:
            try:
                import _interpreters as _i
            except ImportError:
                import _xxsubinterpreters as _i
            cur, main = _i.get_current(), _i.get_main()
            cur, main = (cur[0] if isinstance(cur, tuple) else cur), (main[0] if isinstance(main, tuple) else main)
            return "main" if int(cur) == int(main) else "sub"
        except Exception:
            return None
    _kind = _interpreter()
    _parent = os.getppid()
    # The load: its parent's number (the run tells the command from a child), this process's identity, its parent's
    # identity and command line, its own command line, the interpreter it runs in, and what /proc shows it. A
    # sub-interpreter's load is an event of its own: a sub-interpreter is not a process.
    _out.write(json.dumps(["hook.subinterpreter" if _kind == "sub" else "hook.start",
                           [_parent, _ident(os.getpid()), _ident(_parent), _cmdline(_parent),
                            list(getattr(sys, "orig_argv", sys.argv)), _kind, _space()]]) + "\n")
    _once = set()
    def _plain(v):
        if isinstance(v, (str, int, float, bool)) or v is None:
            return v
        if isinstance(v, bytes):
            return v.decode("utf-8", "replace")
        if isinstance(v, (tuple, list)):
            return [_plain(x) for x in v]
        if isinstance(v, os.PathLike):
            return os.fspath(v)
        return type(v).__name__
    _watched = ("socket.connect", "socket.sendto", "socket.sendmsg", "socket.bind", "socket.getaddrinfo",
                "socket.gethostbyname", "socket.gethostbyname_ex", "socket.gethostbyaddr", "socket.getnameinfo",
                "subprocess.Popen", "urllib.Request", "http.client.connect", "os.system", "os.posix_spawn",
                "os.exec", "_posixsubprocess.fork_exec", "recursion.fork_exec")
    _launchers = set(filter(None, os.environ.get("RECURSION_AUDIT_LAUNCHERS", "").split(",")))
    def _launcher(exe):
        try:
            return os.path.basename(os.fsdecode(exe)) in _launchers
        except Exception:
            return True
    _seen_files = {}
    _this = os.path.realpath(sys.executable)
    _sub = os.path.join(os.path.dirname(os.__file__), "subprocess.py")
    def _from_subprocess(code):
        return code.co_name == "_execute_child" and code.co_filename == _sub
    def _under_subprocess():
        """Whether the os.posix_spawn running now is subprocess's own, which its event subprocess.Popen reported."""
        try:
            f = sys._getframe(2)
            for _ in range(3):
                if f is None:
                    return False
                if f.f_code.co_name == "_posix_spawn" and f.f_code.co_filename == _sub:
                    return True
                f = f.f_back
        except Exception:
            pass
        return False
    def _child(pid):
        """The record of the process a start made: the start's number in this events file (set by the start's own
        event, in this thread) and the process's own number and start time, read at once, before the process can be
        waited for. The run matches a load of the hook to that start only when the load is in that process."""
        n = getattr(_tl, "start", None)
        _tl.start = None
        line = json.dumps(["recursion.child", [n, _ident(pid)]])
        with _lock:
            _out.write(line + "\n")
    def _one(exes, argv):
        """The program of a low-level start: its one file, or the name it looks for along PATH."""
        return os.fsdecode(exes[0]) if len(exes) == 1 else (argv[0] if argv else None)
    def _env(env):
        """A low-level start's environment (a list of NAME=value) as a mapping, or None."""
        if env is None:
            return None
        pairs = [os.fsdecode(x) for x in env]
        return dict(p.split("=", 1) for p in pairs if "=" in p)
    def _folder(cwd):
        """The absolute folder a start runs in: its own (cwd), taken from this process's folder when relative."""
        try:
            return os.path.abspath(os.fsdecode(cwd)) if isinstance(cwd, (str, bytes, os.PathLike)) else os.getcwd()
        except Exception:
            return None
    def _py(name, path, base):
        """Whether the file a start runs is a Python interpreter, whatever its name: this interpreter's own
        file, or a program file that holds the interpreter's entry point. base is the absolute folder the start
        looks from: a name with a folder part, and a relative or empty PATH entry, are taken from it. None: it
        is there and cannot be read, or the folder cannot be told."""
        try:
            name = os.fsdecode(name)
        except Exception:
            return False
        if not name or "\x00" in name:
            return False
        if base is None:
            return None
        if os.sep in name:
            found = os.path.join(base, name)
            if not os.path.isfile(found):
                return False
        else:
            found = None
            for d in (path if path is not None else os.defpath).split(os.pathsep):
                c = os.path.join(base, d, name)
                if os.path.isfile(c) and os.access(c, os.X_OK):
                    found = c
                    break
            if found is None:
                return False
        try:
            real = os.path.realpath(found)
            st = os.stat(real)
            key = (real, st.st_size, st.st_mtime_ns)
            if key in _seen_files:
                return _seen_files[key]
            answer = real == _this
            if not answer:
                import mmap
                with open(real, "rb") as fh:
                    if fh.read(4) == b"\x7fELF" and st.st_size:
                        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as m:
                            answer = m.find(b"Py_BytesMain") >= 0 or m.find(b"Py_Main") >= 0
            _seen_files[key] = answer
            return answer
        except Exception:
            return None
    def _places(argv, path, cwd):
        """Every (PATH, absolute folder) under which a launcher may look for the program it starts: the start's
        own, a PATH= the launcher sets, the system's default search path (env -i, env -u PATH), and a folder the
        launcher changes to (-C, --chdir, -w, --wd), taken from each folder before it when it is relative."""
        paths, dirs = [path, None], [_folder(cwd)]
        words = []
        for word in argv:
            try:
                words.append(os.fsdecode(word))
            except Exception:
                words.append("")
        for k, word in enumerate(words):
            if word.startswith("PATH="):
                paths.append(word[5:])
            new = None
            for opt in ("--chdir=", "--wd=", "-C", "-w"):
                if word.startswith(opt) and len(word) > len(opt):
                    new = word[len(opt):]
            if word in ("-C", "--chdir", "-w", "--wd") and k + 1 < len(words):
                new = words[k + 1]
            if new is not None:
                dirs.extend([os.path.join(d, new) if d is not None else None for d in list(dirs)])
        return [(p, d) for p in paths for d in dict.fromkeys(dirs)]
    def _hook(event, args):
        if event == "os.posix_spawn" and _under_subprocess():
            return  # subprocess's own os.posix_spawn: its event subprocess.Popen reported the start already
        if event == "_posixsubprocess.fork_exec":
            # The event of CPython 3.14 and later: (files, argv, env). One raised under the wrapper or by subprocess
            # is reported already; any other (a copy of the module made anew) is a start, its folder this one's.
            try:
                code = sys._getframe(1).f_code
                if _from_subprocess(code) or (_fork_exec is not None and code is _fork_exec.__code__):
                    return
                argv = [os.fsdecode(x) for x in (args[1] or [])]
                event, args = "recursion.fork_exec", (_one(list(args[0] or []), argv), argv, None,
                                                      _env(args[2] if len(args) > 2 else None))
            except Exception:
                event, args = "recursion.fork_exec", (None, ["unreadable"], None, None)
        if event.startswith("ctypes."):
            if event in _once:
                return
            _once.add(event)
        elif not event.startswith(_watched):
            return
        record = None
        try:
            plain = [_plain(a) for a in args[:3]]
            if event in ("subprocess.Popen", "os.posix_spawn", "os.exec", "recursion.fork_exec"):
                popen = event in ("subprocess.Popen", "recursion.fork_exec")
                env = (args[3] if len(args) > 3 else None) if popen else (args[2] if len(args) > 2 else None)
                path = env.get("PATH") if hasattr(env, "get") else os.environ.get("PATH")
                path = path if isinstance(path, str) else None
                cwd = args[2] if popen and len(args) > 2 else None
                argv = list(args[1]) if len(args) > 1 and isinstance(args[1], (list, tuple)) else []
                exe = args[0] if args and args[0] else (argv[0] if argv else None)
                while len(plain) < 3:
                    plain.append(None)
                record = {"PATH": path,
                              "audit": (env.get("RECURSION_AUDIT_DIR") is not None) if hasattr(env, "get") else True,
                              "py_prog": _py(exe, path, _folder(cwd)),
                              "py_args": [k for k in range(1, min(len(argv), _MAX_ARGS))
                                          if any(_py(argv[k], p, d) for p, d in _places(argv, path, cwd))]
                                          if _launcher(exe) else [],
                              "py_args_cut": bool(_launcher(exe) and len(argv) > _MAX_ARGS)}
                plain.append(record)
        except Exception:
            plain, record = ["unrecorded"], None
        with _lock:
            if event in ("subprocess.Popen", "os.posix_spawn", "recursion.fork_exec"):
                # A start that makes a process is numbered in this events file; the record of the process it made,
                # written by the wrapper that made it in this thread, names that number.
                _count[0] += 1
                _tl.start = _count[0] if record is not None else None
                if record is not None:
                    record["n"] = _count[0]
            try:
                line = json.dumps([event, plain])
            except Exception:
                line = json.dumps([event, ["unrecorded"]])
            _out.write(line + "\n")
    def _forked():
        # A child forked without a new start keeps this hook: it gets an events file of its own, so the run
        # counts it and sees whether it is still running when the command ends.
        global _out, _lock
        _lock = threading.Lock()
        _tl.start = None
        try:
            _out = open(os.path.join(_dir, "events-%d.jsonl" % os.getpid()), "a", buffering=1, encoding="utf-8")
            _out.write(json.dumps(["os.fork.child", [os.getppid(), _ident(os.getpid()), _ident(os.getppid()),
                                                     _space()]]) + "\n")
        except Exception:
            pass
    os.register_at_fork(after_in_child=_forked)
    try:
        import _posixsubprocess
        _real_fork_exec = _posixsubprocess.fork_exec
        def _fork_exec(*a, **k):
            # A start through _posixsubprocess.fork_exec (multiprocessing calls it) reports no event of its own
            # before CPython 3.14, and the event of 3.14 does not carry the folder: this one reports it, shaped
            # like a Popen start; subprocess's own call is already reported as one.
            if not _from_subprocess(sys._getframe(1).f_code):
                try:
                    argv = [os.fsdecode(x) for x in a[0]] if a and a[0] is not None else []
                    exes = list(a[1]) if len(a) > 1 and a[1] is not None else []
                    sys.audit("recursion.fork_exec", _one(exes, argv), argv, a[4] if len(a) > 4 else None,
                              _env(a[5] if len(a) > 5 else None))
                except Exception:
                    sys.audit("recursion.fork_exec", None, ["unreadable"], None, None)
            pid = _real_fork_exec(*a, **k)
            _child(pid)  # read at once, before the process can be waited for
            return pid
        _posixsubprocess.fork_exec = _fork_exec
    except ImportError:
        _fork_exec = None
    def _spawner(real):
        def _spawn(*a, **k):
            pid = real(*a, **k)
            _child(pid)  # read at once, before the process can be waited for
            return pid
        return _spawn
    for _name in ("posix_spawn", "posix_spawnp"):
        if hasattr(os, _name):
            setattr(os, _name, _spawner(getattr(os, _name)))
    sys.addaudithook(_hook)
'''

LOCAL_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


def _is_local_host(host) -> bool:
    if not isinstance(host, str):
        return host is None
    bare = host.strip("[]").split("%", 1)[0]
    if bare.lower() in LOCAL_NAMES or bare == "":
        return True
    try:
        address = ipaddress.ip_address(bare)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return (mapped or address).is_loopback or (mapped or address).is_unspecified


def _bound_where(host):
    """Where a bind listens: 'loopback' for an address only this machine reaches (a loopback address, an
    IPv4-mapped one read as its IPv4 address, or a name of LOCAL_NAMES), 'every' for the address of every interface
    ('', 0.0.0.0, :: or ::ffff:0.0.0.0), None for any other."""
    if not isinstance(host, str):
        return None
    bare = host.strip("[]").split("%", 1)[0]
    if bare.lower() in LOCAL_NAMES:
        return "loopback"
    if bare == "":
        return "every"
    try:
        address = ipaddress.ip_address(bare)
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    address = mapped if mapped is not None else address
    if address.is_loopback:
        return "loopback"
    return "every" if address.is_unspecified else None


def program_of(event, args):
    """The program a start names: its last path part (the hook records the call, not the file run)."""
    if event in ("subprocess.Popen", "recursion.fork_exec"):
        prog = args[0] if args and args[0] else (args[1][0] if len(args) > 1 and isinstance(args[1], list)
                                                 and args[1] else args[1] if len(args) > 1 else None)
    elif event == "os.system":
        return "a shell (os.system)"
    else:
        prog = args[0] if args else None
    return os.path.basename(str(prog)) if prog is not None else "an unnamed program"


# A Python interpreter by its file name (python, python3, python3.12, python3.14t) or by its real path.
PYTHON_NAME = re.compile(r"python(3(\.[0-9]+)?t?)?")
# Options of a Python start that keep it from loading the hook (no site, no PYTHONPATH).
PYTHON_UNHOOKED = set("ISE")


def is_python(prog: str) -> bool:
    """True only for a real Python interpreter: a name like python3.12 or the real path of this one."""
    prog = str(prog)
    if PYTHON_NAME.fullmatch(os.path.basename(prog)):
        return True
    return os.path.sep in prog and os.path.realpath(prog) == os.path.realpath(sys.executable)


# What the whole-suite run cannot see: the names of the list that the README, the docstring and row G22 of
# tools/network_gaps.toml give in full. A PROVEN line names them.
CANNOT_SEE = ('a start by a program that is not Python', 'a program judged by its name', 'a process that ran without the hook and then put itself in the place of a hooked one', 'code that runs before the hook loads, or code that hides from the hook', 'a way of starting a process that reports nothing to the hook', 'a process outside the run that the run asks to act')


def _start_look():
    """The hook's own functions that look at the file a start runs (_folder, _py, _places), taken from the
    hook's text, so that the command is looked at exactly as the hook looks at a start it sees."""
    begin = HOOK.index("    def _folder(cwd):")
    end = HOOK.index("    def _hook(event, args):")
    look = {"os": os, "sys": sys, "_this": os.path.realpath(sys.executable), "_seen_files": {}}
    exec(textwrap.dedent(HOOK[begin:end]), look)
    return look


def command_record(command, env, launchers):
    """The record of the command's own start, made as the hook makes one for a start it sees: whether its
    program's file is a Python interpreter, and for a launcher which of its arguments name one."""
    look = _start_look()
    path = env.get("PATH")
    cwd = str(ROOT)
    bound = int(env.get("RECURSION_AUDIT_MAX_ARGS", "64"))
    launcher = os.path.basename(command[0]) in launchers
    return {"PATH": path, "audit": env.get("RECURSION_AUDIT_DIR") is not None,
            "py_prog": look["_py"](command[0], path, look["_folder"](cwd)),
            "py_args": [k for k in range(1, min(len(command), bound))
                        if any(look["_py"](command[k], p, d) for p, d in look["_places"](command, path, cwd))]
            if launcher else [],
            "py_args_cut": bool(launcher and len(command) > bound)}


def _argv(event, args):
    """The program and its arguments of a start, as far as the hook recorded them."""
    if event in ("subprocess.Popen", "recursion.fork_exec"):
        argv = args[1] if len(args) > 1 and isinstance(args[1], list) else []
        prog = args[0] if args and args[0] else (argv[0] if argv else None)
        return (str(prog) if prog is not None else None), [str(x) for x in argv]
    if event.startswith(("os.posix_spawn", "os.exec")):
        argv = args[1] if len(args) > 1 and isinstance(args[1], list) else []
        return (str(args[0]) if args else None), [str(x) for x in argv]
    return None, []


def _python_unhooked(argv, start):
    """Why a Python start does not load the hook, or None."""
    i = 1
    while i < len(argv):
        opt = argv[i]
        if not opt.startswith("-") or opt in ("-c", "-m", "-"):
            break
        if opt in ("-X", "-W"):  # an option that takes the next argument as its value
            i += 2
            continue
        if not opt.startswith("--") and not opt.startswith(("-X", "-W")) and PYTHON_UNHOOKED & set(opt[1:]):
            return f"it is started with {opt}"
        i += 1
    if isinstance(start, dict) and start.get("audit") is False:
        return "its environment does not carry the hook"
    return None


def _assignment(word):
    """Whether a word is an assignment of the grammar the audit knows: NAME=value, NAME of letters, digits
    and '_' (not first a digit). env reads any word that holds '=' before the program as an assignment."""
    name = word.split("=", 1)[0]
    return name.isascii() and name.isidentifier()


def _inner(argv, row, refused=None):
    """The program a launcher (env, unshare) starts, read by an exact grammar: the launcher's options (each
    exactly one of the option words of its row, with the values of those that take one), an optional
    '--', then for env only its assignments, then the program. None when it cannot be told: an option the
    row does not hold (an abbreviation of a long option, env's split-string option in any form), a word
    holding '=' before the program that is not an assignment of a plain name (env reads assignments after
    '--' too), a program word that holds '=', or no program at all. An option the row refuses (its refused
    rows) is read like an option word, and (option, reason) is added to refused."""
    no = row.get("refused", {})
    options, value_options = set(row["options"]) | set(no), row["value_options"]
    is_env = os.path.basename(argv[0]) == "env"
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "--":
            i += 1
            break
        if a.startswith("--"):
            word = a.split("=", 1)[0]
            if word not in options:
                return None  # not an option word of the row: what the launcher makes of it is not told
            if word in no and refused is not None:
                refused.append((word, no[word]))
            i += 2 if (word in value_options and "=" not in a) else 1
            continue
        if a == "-" and is_env:
            i += 1  # env's '-' is -i
            continue
        if a.startswith("-") and a != "-":
            letters = a[1:]
            step = 1
            for k, letter in enumerate(letters):
                if "-" + letter not in options:
                    return None  # a letter the row does not hold (env's -S among them): not told
                if "-" + letter in no and refused is not None:
                    refused.append(("-" + letter, no["-" + letter]))
                if "-" + letter in value_options:  # it takes the rest of the group, or the next argument
                    step = 2 if k == len(letters) - 1 else 1
                    break
            i += step
            continue
        break
    while is_env and i < len(argv) and "=" in argv[i]:
        if not _assignment(argv[i]):
            return None  # a word env takes for an assignment that the grammar does not know: not told
        i += 1
    rest = argv[i:]
    if not rest or "=" in rest[0]:
        return None  # no program, or a program word that holds '=': not told
    return rest


def _judge_start(pid, prog, argv, start, allowed_programs, launchers, problems, depth=0, base=0, pystarts=None,
                 argvs=None):
    """Judge one start; True when its program is taken for Python. The program is taken for Python by its file,
    which the hook looked at when the start happened; a record made by hand that holds no such look is judged by
    the program's name. argvs, when given, receives the command line the Python program is started with (after a
    launcher, the part it starts): the run matches it to the command line its process loads the hook with."""
    name = os.path.basename(prog) if prog else "an unnamed program"
    record = start if isinstance(start, dict) else {}
    looked = ("py_prog" in record) if base == 0 else ("py_args" in record)
    by_file = record.get("py_prog") if base == 0 else (base in (record.get("py_args") or ()))
    if prog and (by_file if looked else is_python(prog)):
        if pystarts is not None:
            pystarts.append(pid)
        if argvs is not None:
            argvs.append(list(argv) if argv else [prog])
        why = _python_unhooked([prog] + argv[1:], start)
        if why:
            problems.append(f"process {pid}: started the Python program {prog!r}, which does not load the "
                            f"audit hook ({why}): what it reaches is not watched")
        return True
    if name in launchers:
        if record.get("py_args_cut"):
            problems.append(f"process {pid}: started {name!r} with {len(argv)} arguments, more than the hook "
                            f"looks at (RECURSION_AUDIT_MAX_ARGS): its arguments were not all looked at, so "
                            f"which program it starts cannot be told for sure: refused")
            return False
        refused = []
        inner = _inner([prog] + argv[1:], launchers[name], refused)
        for opt, reason in refused:
            problems.append(f"process {pid}: started {name!r} with the option {opt!r}: {reason}: refused")
        if not inner or depth > 8:
            problems.append(f"process {pid}: started {name!r}, which starts another program, and which one "
                            f"cannot be told from {argv!r}: refused")
            return False
        # env -i clears the environment (also inside a group, -vi): a Python program it starts does not
        # carry the hook.
        before = [prog] + argv[1:]
        before = before[1:len(before) - len(inner)]
        cleared = name == "env" and any(a in ("--ignore-environment", "-") or (a.startswith("-") and not
                                        a.startswith("--") and "i" in a[1:]) for a in before)
        _judge_start(pid, inner[0], inner, dict(record, audit=False) if cleared else start, allowed_programs,
                     launchers, problems, depth + 1, base + len(before) + 1, pystarts, argvs)
        return False
    if prog and record.get("py_prog", False) is None and base == 0:
        problems.append(f"process {pid}: started {name!r}, whose file could not be read when it started, so "
                        f"whether it is a Python interpreter cannot be told: refused")
        return False
    if name not in allowed_programs:
        named = (f"{name!r}, named like Python but its file is not a Python interpreter,"
                 if prog and looked and is_python(prog) else f"{name!r},")
        problems.append(f"process {pid}: started {named} a program that is not Python and is not "
                        f"allowed: what it reaches is not watched (allow it by name only if it "
                        f"reaches no network)")
    return False

def judge(events, allowed_programs=(), launchers=None, pystarts=None, others=None):
    """Every reach that is not a door on this machine, and every program that is not watched and not
    allowed, as words. A launcher (a program that starts another, such as env or unshare) is judged by
    the program it starts."""
    launchers = load_launchers(ROOT) if launchers is None else launchers
    problems = []
    for pid, event, args in events:
        if event in ("socket.connect", "socket.sendto", "socket.sendmsg", "socket.bind"):
            address = args[1] if len(args) > 1 else None
            if isinstance(address, str) or address is None:
                continue  # a Unix socket path (or an unnamed one)
            if event == "socket.bind":
                where = _bound_where(address[0]) if isinstance(address, list) and address else None
                if where == "loopback":
                    continue
                if where == "every":
                    problems.append(f"process {pid}: socket.bind to {address}, which listens on every interface of "
                                    f"this machine, so other machines can reach it: bind it to a loopback address "
                                    f"(127.0.0.1 or ::1) or to a Unix socket path")
                    continue
            elif isinstance(address, list) and address and _is_local_host(address[0]):
                continue
            problems.append(f"process {pid}: {event} to {address}, which is not a door on this machine")
        elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex",
                       "socket.gethostbyaddr"):
            if not (args and _is_local_host(args[0])):
                problems.append(f"process {pid}: {event} looked up {args[:1]}, which is not this machine")
        elif event == "socket.getnameinfo":
            sockaddr = args[0] if args else None
            if not (isinstance(sockaddr, list) and sockaddr and _is_local_host(sockaddr[0])):
                problems.append(f"process {pid}: {event} of {sockaddr}")
        elif event in ("urllib.Request", "http.client.connect"):
            # http.client.connect is raised with (connection, host, port); urllib.Request with (url, ...).
            target = (args[1] if len(args) > 1 else None) if event == "http.client.connect" else (
                args[0] if args else None)
            host = target if event == "http.client.connect" else None
            if host is None and isinstance(target, str):
                from urllib.parse import urlsplit
                host = urlsplit(target).hostname
            if not _is_local_host(host):
                problems.append(f"process {pid}: {event} {target}")
        elif event == "os.system":
            if others is not None:
                others["a shell (os.system)"] = others.get("a shell (os.system)", 0) + 1
            if "a shell (os.system)" not in allowed_programs:
                problems.append(f"process {pid}: started a shell (os.system): what it reaches is not watched")
        elif event.startswith(("subprocess.Popen", "os.posix_spawn", "os.exec", "recursion.fork_exec")):
            prog, argv = _argv(event, args)
            start = args[3] if len(args) > 3 and isinstance(args[3], dict) else None
            # os.exec keeps its process and its events file, but a Python program it runs loads the hook anew
            # (one more line hook.start in that file): it is counted like any other Python start.
            taken = _judge_start(pid, prog, argv, start, allowed_programs, launchers, problems, pystarts=pystarts)
            if others is not None and not taken:
                p = program_of(event, args)
                others[p] = others.get(p, 0) + 1
        elif event.startswith("ctypes."):
            problems.append(f"process {pid}: {event}: a foreign-function call; what it reaches is not watched")
    return problems


def read(folder: Path):
    events, pids = [], set()
    for path in sorted(folder.glob("events-*.jsonl")):
        pid = int(path.stem.split("-", 1)[1])
        pids.add(pid)
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip():
                event, args = json.loads(line)
                events.append((pid, event, args))
    return events, pids


def _same(argv):
    """A command line as the run compares it: each word as the bytes it stands for, read as UTF-8 (a word the hook
    could not decode is compared with its replacement characters)."""
    words = []
    for word in argv or ():
        word = str(word)
        try:
            word = word.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
        except UnicodeError:
            pass
        words.append(word)
    return tuple(words)


def _identity(value, pid):
    """An identity as the hook writes it ([number, start time]), as a pair; (pid, None) when it is not one."""
    if isinstance(value, list) and len(value) == 2 and isinstance(value[0], int) and not isinstance(value[0], bool) \
            and (value[1] is None or (isinstance(value[1], int) and not isinstance(value[1], bool))):
        return (value[0], value[1])
    return (pid, None)


def read_processes(folder: Path, space=None):
    """The processes of the run that loaded the hook, keyed by identity (number, start time), each with what its
    events file holds for it, in order: its loads of the hook (each with its parent's identity and command line and
    its own command line) and its events, the hooked process it was forked from, and how many sub-interpreters
    loaded the hook in it. A number given again in the run begins another process in the same file, at its own
    line hook.start or os.fork.child. space, when given, is what /proc shows this audit (own_space()): a load or a
    fork whose hook wrote that /proc showed it another process-number space ('other': the link /proc/self did not
    name its number), or a space, a clock or a /proc other than this audit's ('foreign'), carries its number with no
    start time, and its process is marked so ('space'). A record that names no space (one made by hand, as no load of
    the hook is) is read as it stands."""
    procs = {}
    for path in sorted(folder.glob("events-*.jsonl")):
        pid = int(path.stem.split("-", 1)[1])
        current = None
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            event, args = json.loads(line)
            args = args if isinstance(args, list) else []
            if event in ("hook.start", "os.fork.child", "hook.subinterpreter"):
                current = _identity(args[1] if len(args) > 1 else None, pid)
                at = 3 if event == "os.fork.child" else 6
                apart = None
                if space is not None and len(args) > at and args[at] != space:
                    apart = "other" if args[at] is None else "foreign"
                    current = (current[0], None)
                p = procs.setdefault(current, {"seq": [], "fork": None, "subs": 0})
                if apart:
                    p["space"] = apart
                ppid = args[0] if args and isinstance(args[0], int) else None
                parent = _identity(args[2] if len(args) > 2 else None, ppid)
                parent = (parent[0], None) if apart else parent
                if event == "hook.start":
                    p["seq"].append(("load", {"parent": parent, "parent_cmd": args[3] if len(args) > 3 else None,
                                              "argv": args[4] if len(args) > 4 and isinstance(args[4], list) else None,
                                              "kind": args[5] if len(args) > 5 else None}))
                elif event == "os.fork.child":
                    p["fork"] = parent
                else:
                    p["subs"] += 1
                continue
            who = current if current is not None else (pid, None)
            procs.setdefault(who, {"seq": [], "fork": None, "subs": 0})["seq"].append(("event", (pid, event, args)))
    return procs


def _words(argv):
    return repr(list(argv)) if isinstance(argv, list) else "not readable"


def account(procs, me, command, own_argvs, allowed_programs=(), launchers=None, own_refused=False):
    """Match each process of the run to a load of the hook in that same process, never by a sum and never by its parent
    and its command line alone. For each start the hook sees, the starting process records the identity (number and
    start time) of the process it made, read at once (the record recursion.child, written by the hook's wrappers of
    _posixsubprocess.fork_exec, os.posix_spawn and os.posix_spawnp): a load of the hook is matched to that start only
    when the load's own identity is the recorded one and, for a Python start, its command line is the start's. An
    os.exec into Python is matched by a later load in the same process with its command line (an exec keeps the
    identity), the command by the load whose identity is command (read by this audit when it started it), and a
    forked child by its fork from a hooked process. A start whose process's identity was not recorded is matched to
    no load. A sub-interpreter loads the hook inside a process that is accounted for already: it is not a process.
    Returns (problems, Python starts seen, loads of the hook, 1 when the command is accounted for, sub-interpreters,
    loads in a process that a start of a program that is not Python made and that became Python by an exec).
    """
    launchers = load_launchers(ROOT) if launchers is None else launchers
    problems, births, unhooked, waiting, made = [], [], {}, [], {}
    other = object()  # in made: a process made by a start of a program that is not Python (it may exec into Python)
    starts = loads = subs = via = 0
    hooked = {who for who, p in procs.items() if p["fork"] is not None or any(k == "load" for k, _ in p["seq"])}
    for who, p in sorted(procs.items(), key=lambda kv: (kv[0][0], kv[0][1] if kv[0][1] is not None else -1)):
        subs += p["subs"]
        if who[1] is None:
            argvs = [_words(item["argv"]) for kind, item in p["seq"] if kind == "load"]
            where = f" ({argvs[0]})" if argvs else ""
            if p.get("space") == "other":
                problems.append(f"hook load in process {who[0]}{where}: a load of the hook in a process-number space "
                                f"other than the one /proc shows: its identity could not be read (the link /proc/self "
                                f"did not name its number, so a number read there is another process), so no start of "
                                f"this run can be matched to it and what it did cannot be vouched for")
            elif p.get("space") == "foreign":
                problems.append(f"hook load in process {who[0]}{where}: a load of the hook in a process-number space, a "
                                f"clock or a /proc other than this audit's: its identity could not be read as this audit "
                                f"reads one, so no start of this run can be matched to it and what it did cannot be "
                                f"vouched for")
            else:
                problems.append(f"hook load in process {who[0]}: its number and start time could not be read, so no "
                                f"start of this run can be matched to it and what it did cannot be vouched for")
            continue
        if who not in hooked:
            problems.append(f"process {who[0]}: events were written for it with no load of the hook before them, by "
                            f"a way the hook does not see: no start of this run accounts for them")
            continue
        if p["fork"] is not None and p["fork"] not in hooked:
            unhooked.setdefault(p["fork"], []).append((who, None))
        kids = {}  # the number of a start in this process -> the identity of the process it made
        for kind, item in p["seq"]:
            if kind == "event" and item[1] == "recursion.child":
                args = item[2] if isinstance(item[2], list) else []
                n = args[0] if args else None
                if isinstance(n, int) and not isinstance(n, bool):
                    kids.setdefault(n, _identity(args[1] if len(args) > 1 else None, None))
        pending, born = [], p["fork"] is not None
        for kind, item in p["seq"]:
            if kind == "event":
                pid, event, args = item
                if not event.startswith(("subprocess.Popen", "os.posix_spawn", "os.exec", "recursion.fork_exec")):
                    continue
                prog, argv = _argv(event, args)
                start = args[3] if len(args) > 3 and isinstance(args[3], dict) else None
                n = start.get("n") if start is not None else None
                child = kids.get(n) if isinstance(n, int) and not isinstance(n, bool) else None
                child = child if child is not None and child[1] is not None else None
                said, got = [], []
                _judge_start(pid, prog, argv, start, allowed_programs, launchers, said, argvs=got)
                refused = any("does not load the audit hook" in line for line in said)  # the judge names it already
                if event.startswith("os.exec"):
                    for line in ([] if refused else got):
                        starts += 1
                        pending.append([_same(line), pid, os.path.basename(str(line[0])) if line else str(prog), line])
                    continue
                if refused or not got:
                    if child is not None:
                        made.setdefault(child, other)
                    continue
                for line in got:
                    starts += 1
                    entry = [_same(line), pid, os.path.basename(str(line[0])) if line else str(prog), line, child]
                    waiting.append(entry)
                    if child is not None:
                        made.setdefault(child, entry)
                continue
            loads += 1
            if item["kind"] != "main":
                problems.append(f"hook load in process {who[0]} ({_words(item['argv'])}): no start of this run accounts "
                                f"for it: whether it is a sub-interpreter or a new program cannot be told (the "
                                f"interpreter's own module for it could not be read)")
                continue
            key = _same(item["argv"])
            hit = next((e for e in pending if e[0] == key), None)
            if hit is not None:
                pending.remove(hit)  # the new program of an os.exec into Python
            elif not born:
                born = True
                births.append((who, item))
            else:
                problems.append(f"hook load in process {who[0]} ({_words(item['argv'])}): no start of this run "
                                f"accounts for it: the process loaded the hook anew with no os.exec into Python of "
                                f"this command line before it, so it was not a new program started by a way the "
                                f"hook sees, and the run cannot vouch for what ran before it")
        for e in pending:
            problems.append(f"process {e[1]}: ran the Python program {e[2]!r} ({_words(e[3])}) by an os.exec, and it "
                            f"did not load the audit hook: no later load of the hook in this process has that command "
                            f"line, so what it ran is not watched")
    own = 0
    own_keys = [_same(a) for a in own_argvs]
    for who, load in births:
        parent, key = load["parent"], _same(load["argv"])
        if who[0] == command[0] and parent == me and not own:
            if who != command:
                problems.append(f"hook load in process {who[0]} ({_words(load['argv'])}): no start of this run "
                                f"accounts for it: it has the number of the process this audit started, but "
                                + ("that process's start time could not be read when it started, so it cannot be "
                                   "told for that process" if command[1] is None else
                                   "another start time, so it is another process"))
                continue
            if own_keys and key not in own_keys:
                problems.append(f"hook load in process {who[0]} ({_words(load['argv'])}): no start of this run "
                                f"accounts for it: it is the process this audit started, but its command line is "
                                f"not the command's, so the command ran something else before it")
                continue
            own = 1
            continue
        hit = made.pop(who, None)
        if hit is other:
            via += 1  # no Python start is counted for it: the two numbers the PROVEN line prints can differ by these
            continue  # a program that is not Python, started as this very process, became this Python program by an exec
        if hit is not None:
            if hit[0] == key:
                waiting = [e for e in waiting if e is not hit]
                continue
            problems.append(f"hook load in process {who[0]} ({_words(load['argv'])}): no start of this run accounts "
                            f"for it: its process was made by process {hit[1]} as a start of the Python program "
                            f"{hit[2]!r} ({_words(hit[3])}), and it loaded the hook with another command line, so it "
                            f"ran another program before it, which is not watched")
            continue
        if parent in hooked:
            problems.append(f"hook load in process {who[0]} ({_words(load['argv'])}): no start of this run accounts "
                            f"for it: its parent, process {parent[0]}, loaded the hook and recorded no start that made "
                            f"a process of this number and start time, so it was started by a way the hook does not "
                            f"see, and a process started the same way without the hook would not have been counted "
                            f"either")
        elif parent == me:
            problems.append(f"hook load in process {who[0]} ({_words(load['argv'])}): no start of this run accounts "
                            f"for it: its parent is this audit, which started only the command")
        else:
            unhooked.setdefault(parent, []).append((who, load))
    for parent, kids in sorted(unhooked.items(), key=lambda kv: (kv[0][0] or 0, kv[0][1] or 0)):
        cmd = next((l["parent_cmd"] for _w, l in kids if l and isinstance(l.get("parent_cmd"), list)), None)
        problems.append(f"process {parent[0]}: did not load the audit hook, and it is the parent of the hooked Python "
                        f"process(es) {', '.join(str(w[0]) for w, _l in kids)}: no start the hook saw accounts for "
                        f"them, so what process {parent[0]} ran is not watched, nor what it started without the hook "
                        f"(its command line: {_words(cmd)}; a process that took in a child whose parent had ended is "
                        f"named the same way)")
    for e in waiting:
        if e[4] is None:
            problems.append(f"process {e[1]}: started the Python program {e[2]!r} ({_words(e[3])}), and the number and "
                            f"start time of the process it made could not be read when it started (a start by a way "
                            f"that gives no number, or a process that ended and was waited for first), so no load of "
                            f"the hook can be matched to it, and it is taken as a process that did not load the audit "
                            f"hook: what it ran is not watched")
        else:
            problems.append(f"process {e[1]}: started the Python program {e[2]!r} ({_words(e[3])}) as process "
                            f"{e[4][0]}, which did not load the audit hook with that command line: no load of the hook "
                            f"in this run is in that process (its number {e[4][0]} and start time {e[4][1]}) with that "
                            f"command line, so what it ran is not watched")
    if own_argvs and not own and not own_refused:
        name = os.path.basename(str(own_argvs[0][0])) if own_argvs[0] else "the command"
        problems.append(f"{os.getpid()} (this audit, starting the command): started the Python program {name!r} "
                        f"({_words(own_argvs[0])}), whose process did not load the audit hook: what it ran is not "
                        f"watched")
    return problems, starts, loads, own, subs, via


def _hook_reads():
    """The hook's own functions that read /proc (_ident and _space), taken from its text."""
    look = {"os": os}
    begin = HOOK.index("    def _ident(pid):")
    end = HOOK.index("    def _cmdline(pid):")
    exec(textwrap.dedent(HOOK[begin:end]), look)
    return look


def identity_of(pid):
    """A process's identity (its number and start time), read as the hook reads one (the hook's own function, taken
    from its text); (pid, None) when the start time cannot be read, or where /proc does not show this process's own
    process-number space."""
    return tuple(_hook_reads()["_ident"](pid))


def own_identity():
    """This process's identity, read as the hook reads one."""
    return identity_of(os.getpid())


def own_space():
    """What /proc shows this audit, read as the hook reads it for its own process (the device of /proc and the links
    of its process-number space and its clock); None when the link /proc/self does not name this process's number."""
    return _hook_reads()["_space"]()


def load_programs(root: Path = ROOT):
    """The programs the whole suite may start that are not Python, each with its reason."""
    with open(root / PROGRAMS_FILE, "rb") as fh:
        rows = tomllib.load(fh).get("program", [])
    return {row["name"]: row.get("reason", "") for row in rows if str(row.get("reason", "")).strip()}


def load_launchers(root: Path = ROOT):
    """The programs that start another program, each with its exact option words and the options that take
    a value: no row allows one of them by name; each is judged by the program it starts."""
    try:
        with open(root / PROGRAMS_FILE, "rb") as fh:
            rows = tomllib.load(fh).get("launcher", [])
    except OSError:
        return {}
    return {row["name"]: {"options": set(row.get("options", [])), "value_options": set(row.get("value_options", [])),
                          "refused": {opt: str(group.get("reason", "")) for group in row.get("refused", [])
                                      for opt in group.get("options", [])}}
            for row in rows}


def relative_path_entries(path):
    """The entries of a PATH value that are not absolute folders (an empty entry is the current folder)."""
    if path is None:
        return []
    return [entry for entry in path.split(os.pathsep) if not os.path.isabs(entry)]


def whole_suite_note(problems):
    """The words a whole-suite run prints when Python children did not load the hook, or None."""
    n = sum(("does not load the audit hook" in p) or ("did not load the audit hook" in p) for p in problems)
    if not n:
        return None
    return (f"The whole suite is NOT PROVEN today on a clean checkout: the product's own tests start Python "
            f"children with -I or with a cleared environment, which the hook cannot reach ({n} of the "
            f"problems above). The README says so; this run names what it could not watch.")


# Runs in the one process the whole-suite run starts: the gate's own function runs each file of the gate's list,
# and a file that fails is named at the end (the process then ends with status 1).
SUITE_DRIVER = r'''
import importlib.util, sys
spec = importlib.util.spec_from_file_location("ci_gate", sys.argv[1])
gate = importlib.util.module_from_spec(spec)
sys.modules["ci_gate"] = gate
spec.loader.exec_module(gate)
failed = []
for rel in sys.argv[2:]:
    try:
        gate.run_test_file(rel)
    except (SystemExit, Exception) as exc:
        failed.append(str(exc) or type(exc).__name__)
print("the gate's own run of %d test file(s) ended with %d failure(s)" % (len(sys.argv) - 2, len(failed)))
for line in failed:
    print("  - " + line)
raise SystemExit(1 if failed else 0)
'''


def suite_files(root: Path = ROOT):
    """The test files the hosted gate runs, read from the gate's own file now: its globs less its exclusions."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("ci_gate", root / "tools" / "ci_gate.py")
    gate = importlib.util.module_from_spec(spec)
    sys.modules["ci_gate"] = gate
    spec.loader.exec_module(gate)
    return [rel for rel in gate.glob_suite_tests(root) if rel not in gate.TEST_EXCLUDE]


def suite_command(root: Path = ROOT):
    """(command, files): the one command that runs every file of the gate's list, built when it is called."""
    files = suite_files(root)
    return [sys.executable, "-B", "-c", SUITE_DRIVER, str(root / "tools" / "ci_gate.py"), *files], files


def not_judged(root: Path = ROOT):
    """What the static scan refuses under core/ as a place the interpreter may import in place of a module
    (or cannot see into): the audit runs nothing while one is there."""
    import importlib.util
    try:
        spec = importlib.util.spec_from_file_location("network_reach", root / "tools" / "network_reach.py")
        nr = importlib.util.module_from_spec(spec)
        sys.modules.setdefault("network_reach", nr)
        spec.loader.exec_module(nr)
        return [f"{f.file}: {f.text}" for f in nr._unseen(root)]
    except Exception as exc:  # the scan cannot be read: nothing is judged
        return [f"tools/network_reach.py could not be loaded ({type(exc).__name__}: {exc})"]


def still_running(pids, events_dir, space=None):
    """The hooked processes that are still running (not ended, not a zombie) and are of this run: what they
    reach after the run is judged is not watched. A live process of the events set is told by its start time (field
    22 of /proc/<pid>/stat, which an exec does not change and which reads during an exec): it is of this run when the
    events folder holds that start time for its number (a load of the hook or a fork), and another process, given
    the number since, when the folder holds only other start times for it. Only where the folder holds no start time
    for the number at all is a live process dropped when its environment can be read and carries no folder setting
    of the hook. One whose start time or environment cannot be read is taken as still running. A number whose every
    load or fork was written where /proc showed another space (space, as for read_processes) is a number of that
    space, not of this /proc: it is not looked up here (each such load is named by the account)."""
    known, apart = {}, {}
    try:
        for (number, started), p in read_processes(Path(events_dir), space).items():
            known.setdefault(number, set()).add(started)
            apart.setdefault(number, set()).add(bool(p.get("space")))
    except Exception:  # the events cannot be read: each number is told by its environment, as below
        known, apart = {}, {}
    running = []
    for pid in sorted(pids):
        if apart.get(pid) == {True}:
            continue  # a number of another process-number space
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        except OSError:
            pass
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                rest = fh.read().rsplit(b")", 1)[-1].split()
            if rest[:1] == [b"Z"]:
                continue
            times = known.get(pid)
            if times:
                if None not in times and int(rest[19]) not in times:
                    continue  # another start time: the number was given to another process since
                running.append(pid)
                continue
            with open(f"/proc/{pid}/environ", "rb") as fh:
                if not any(v.startswith(b"RECURSION_AUDIT_DIR=") and len(v) > len(b"RECURSION_AUDIT_DIR=")
                           for v in fh.read().split(b"\x00")):
                    continue  # it carries no folder of the hook: the number was given to another process since
        except (OSError, ValueError, IndexError):
            pass  # cannot be told: it is taken as still running
        running.append(pid)
    return running


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    allowed = []
    while argv[:1] == ["--allow-program"] and len(argv) > 1:
        allowed.append(argv[1])
        argv = argv[2:]
    if argv[:1] == ["--"]:
        argv = argv[1:]
    command = argv
    suite = not command
    loose = relative_path_entries(os.environ.get("PATH"))
    if loose:
        print(f"NOT PROVEN: nothing was run. Your PATH holds a relative or empty entry "
              f"({', '.join(repr(e) for e in loose)}): a program that a process of this run starts by name would "
              f"then be looked for in whatever folder that process runs in, and the audit could not tell for sure "
              f"which file runs. Take that entry out of PATH (or write its folder as an absolute path), then run "
              f"again.")
        return 1
    refused = not_judged(ROOT)
    if refused:
        print("NOT PROVEN: nothing was run. Under core/, which is on the import path of every process of "
              "this run, the static scan (tools/network_reach.py) refuses what it cannot judge:")
        for line in refused:
            print(f"  - {line}")
        print("Take each of these out (or run python3 tools/network_reach.py to read why), then run again.")
        return 1
    if not command:
        try:
            command, files = suite_command(ROOT)
        except Exception as exc:  # the gate's list cannot be read: nothing is judged
            print(f"NOT PROVEN: nothing was run. The list of test files the hosted gate runs could not be read from "
                  f"tools/ci_gate.py ({type(exc).__name__}: {exc}). Read that file, then run again.")
            return 1
        if not files:
            print("NOT PROVEN: nothing was run. The hosted gate's list of test files (tools/ci_gate.py) holds no file "
                  "here. Run the audit from a checkout of the product, then run again.")
            return 1
        allowed.extend(load_programs(ROOT))
    space = own_space()
    if space is None:
        print(f"NOT PROVEN: nothing was run. Here /proc does not show this audit's own process-number space: the link "
              f"/proc/self does not name its number ({os.getpid()}), so a number read in /proc would be another "
              f"process, and no process of the run could be told by its number and start time. Run the audit where "
              f"/proc is the one of its own process-number space (outside the space, or with a /proc mounted for it), "
              f"then run again.")
        return 1
    with tempfile.TemporaryDirectory(prefix="rc-audit-") as name:
        folder = Path(name)
        hook_dir = folder / "hook"
        hook_dir.mkdir()
        (hook_dir / "sitecustomize.py").write_text(HOOK, encoding="utf-8")
        events_dir = folder / "events"
        events_dir.mkdir()
        events_dir = Path(os.path.realpath(events_dir))  # the one spelling the run hands on
        env = dict(os.environ)
        env["RECURSION_AUDIT_DIR"] = str(events_dir)
        env["RECURSION_AUDIT_LAUNCHERS"] = ",".join(sorted(load_launchers(ROOT)))
        env["PYTHONPATH"] = os.pathsep.join([str(hook_dir), str(ROOT / "core")] +
                                            ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
        launchers = load_launchers(ROOT)
        record = command_record(command, env, launchers)
        me = own_identity()
        with subprocess.Popen(command, cwd=str(ROOT), env=env) as done:
            started = identity_of(done.pid)  # read at once, before the command can be waited for
            done.wait()
        events, pids = read(events_dir)
        pystarts, others = [], {}
        problems = judge(events, allowed, launchers=launchers, pystarts=pystarts, others=others)
        # The command is a start of this audit: judged by the rules of a start the hook sees, and named when it
        # is not taken for Python.
        own, own_starts, own_argvs = [], [], []
        if not _judge_start(f"{os.getpid()} (this audit, starting the command)", command[0], command, record,
                            allowed, launchers, own, pystarts=own_starts, argvs=own_argvs):
            label = f"{os.path.basename(command[0])} (the command)"
            others[label] = others.get(label, 0) + 1
        problems = own + problems
        if own_space() != space:
            problems.append(f"{os.getpid()} (this audit): what /proc shows this audit changed while the command ran, so "
                            f"no process's number and start time read now can be told for sure")
        running = still_running(pids, events_dir, space)
        if running:
            problems.append(f"{len(running)} hooked process(es) still running when the command ended (pid "
                            f"{', '.join(str(p) for p in running[:10])}): what they reach later is not watched")
        # Each process whose start was seen is matched to a load of the hook in that same process: by the identity
        # (number and start time) that its starting process read when it made it, and by its command line. A start
        # whose process's identity was not read, a process without a load of its own, and a load that no start
        # accounts for are each named: a sum that balances is no proof, nor are a parent and a command line.
        matched, starts, loads, own_count, subs, via = account(
            read_processes(events_dir, space), me, started, own_argvs, allowed, launchers,
            own_refused=any("does not load the audit hook" in line for line in own))
        problems.extend(matched)
        expected = starts + own_count
        counted = f"{starts} seen by the hook" + (" and the command" if own_count else "")
    kinds, hosts = {}, set()
    for _pid, event, args in events:
        kinds[event] = kinds.get(event, 0) + 1
        if event in ("socket.connect", "socket.sendto", "socket.bind") and len(args) > 1 \
                and isinstance(args[1], list) and args[1]:
            hosts.add(str(args[1][0]))
        elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr") and args:
            hosts.add(str(args[0]))
        elif event == "http.client.connect" and len(args) > 1:
            hosts.add(str(args[1]))
    print(f"command exit status {done.returncode}; Python processes seen by the hook: {len(pids)}; "
          f"events: {', '.join(f'{k} {v}' for k, v in sorted(kinds.items())) or 'none'}")
    if subs:
        print(f"{subs} sub-interpreter(s) loaded the hook inside a process of the run; a sub-interpreter is not a "
              f"process, so its load is not counted as one, and what it reached is judged with the rest")
    print(f"hosts and addresses seen: {', '.join(sorted(hosts)) or 'none'} (Unix socket paths not shown)")
    other = others
    print(f"programs started that are not Python (what they reach is not watched): "
          f"{', '.join(f'{p} {n}' for p, n in sorted(other.items())) or 'none'}")
    for p in problems:
        print(p)
    failed = done.returncode != 0
    if failed:
        print(f"NOT PROVEN: the command ended with status {done.returncode}, so the run did not finish what it was "
              f"asked to run, and what it did not run was not watched. Run the command by itself, read why it "
              f"failed, then run this audit again.")
    if not pids:
        print("NOT PROVEN: the hook saw no process at all, so it saw nothing (a broken hook).")
        return 1
    if problems:
        print(f"NOT PROVEN: {len(problems)} problem(s): a reach of an address that is not on this machine, "
              f"a program that is not watched and not allowed, a foreign-function call, or a Python start or a load "
              f"of the hook that the run could not match to the other; each is named above.")
        note = whole_suite_note(problems) if suite else None
        if note:
            print(note)
        return 1
    if failed:
        return 1
    print(f"PROVEN: every address reached or looked up by a process that loaded the hook was a door on this "
          f"machine, and each Python process whose start the run saw was matched to a load of the hook in that same "
          f"process, by the number and start time its starting process read when it made it (an os.exec keeps them; "
          f"a forked child records its own) and by its command line. The run saw {expected} Python start(s) "
          f"({counted}) and {loads} load(s) of the hook, {via} of them in a process that a start of a program that is "
          f"not Python made (a program allowed by name, a shell) and that became Python by an exec, for which no "
          f"Python start is counted: the reason the two numbers can differ. The programs that are not Python are "
          f"named above and are not watched. It does not mean that no Python process ran without the hook.")
    print("Not watched by this run: code that hides from the hook (it sees only what Python code reports; "
          "the tests themselves are not scanned), what a unit started by systemd-run runs, and the other "
          "run-time ways past it that are known and not built: the rows of tools/network_gaps.toml, named "
          "in the README.")
    print("What this run cannot see, so that a Python process may have run without the hook under this line: "
          + "; ".join(f"({k}) {w}" for k, w in enumerate(CANNOT_SEE, 1))
          + ". Each is told in the README (section 'What Recursion connects to', the list 'what the whole-suite "
          "run cannot see') and in row G22 of tools/network_gaps.toml.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
