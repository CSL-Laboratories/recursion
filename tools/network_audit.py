"""Run a command with the interpreter's audit hook in every Python process it starts, and judge
every network address those processes reached.

Usage: python3 tools/network_audit.py [--allow-program NAME ...] [--] [command ...]
       (no command: every test file the hosted gate runs, the list TEST_GLOBS of tools/ci_gate.py less its
       TEST_EXCLUDE, read from that file when the command runs and run one file at a time by the gate's own
       run_test_file, with the programs of tools/network_audit.toml allowed)

A temporary folder holds a sitecustomize module that each Python process of the command loads at
start (through PYTHONPATH); it records every socket connection, bind, name lookup, program start and
foreign-function load into the folder. After the command ends, each reached address must be a door on
this machine: a Unix socket path, or a loopback address. A Python process started with -I, -S, -E or a
cleared environment does not load the hook, and is refused; so is a run whose count of hooked processes
differs from the count of Python starts the hook saw (fewer: some did not load it; more: some were started by
a way the hook did not see, so one started that way without the hook would not be counted either). A real
interpreter is taken for Python: by its name (python3, python3.N, python3.Nt), or by its file whatever its
name (this interpreter's own file, or a program file that holds the interpreter's entry point; the hook
looks at the file when the start happens, found under every PATH and folder the start and a launcher it
names may use, a relative or empty PATH entry taken from that folder). The audit refuses to start at all
when its own PATH holds a relative or empty entry. A start through the low-level function
_posixsubprocess.fork_exec (what multiprocessing uses) reports no event of its own before CPython 3.14:
the hook wraps it at start so that it is seen and counted like any other start. A hooked process still running when the
command ends makes the run NOT PROVEN, a child forked without a new start included (the hook gives it an
events file of its own at the fork). A program that is not Python is not watched at all: the report names each one, and
each must be allowed by name (--allow-program, or the list file for the suite); a program that starts
another (a [[launcher]] row: env, unshare) is judged by the program it starts; an option of it that is
not exactly one of its row's option words, or a start with more arguments than the hook looks at
(RECURSION_AUDIT_MAX_ARGS), is refused. Exit status 1
when an address that is not local was reached or looked up, a program not allowed was started, a
foreign-function module was loaded, or no process was seen at all (a hook that saw nothing is a broken
hook), or the command itself ended with a status other than 0 (what it did not run was not watched).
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
    _out.write(json.dumps(["hook.start", [os.getppid()]]) + "\n")  # its parent: the run tells the command from a child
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
    _MAX_ARGS = int(os.environ.get("RECURSION_AUDIT_MAX_ARGS", "64"))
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
                plain.append({"PATH": path,
                              "audit": (env.get("RECURSION_AUDIT_DIR") is not None) if hasattr(env, "get") else True,
                              "py_prog": _py(exe, path, _folder(cwd)),
                              "py_args": [k for k in range(1, min(len(argv), _MAX_ARGS))
                                          if any(_py(argv[k], p, d) for p, d in _places(argv, path, cwd))]
                                          if _launcher(exe) else [],
                              "py_args_cut": bool(_launcher(exe) and len(argv) > _MAX_ARGS)})
            line = json.dumps([event, plain])
        except Exception:
            line = json.dumps([event, ["unrecorded"]])
        with _lock:
            _out.write(line + "\n")
    def _forked():
        # A child forked without a new start keeps this hook: it gets an events file of its own, so the run
        # counts it and sees whether it is still running when the command ends.
        global _out, _lock
        _lock = threading.Lock()
        try:
            _out = open(os.path.join(_dir, "events-%d.jsonl" % os.getpid()), "a", buffering=1, encoding="utf-8")
            _out.write(json.dumps(["os.fork.child", [os.getppid()]]) + "\n")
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
            return _real_fork_exec(*a, **k)
        _posixsubprocess.fork_exec = _fork_exec
    except ImportError:
        _fork_exec = None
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


def _inner(argv, row):
    """The program a launcher (env, unshare) starts, read by an exact grammar: the launcher's options (each
    exactly one of the option words of its row, with the values of those that take one), an optional
    '--', then for env only its assignments, then the program. None when it cannot be told: an option the
    row does not hold (an abbreviation of a long option, env's split-string option in any form), a word
    holding '=' before the program that is not an assignment of a plain name (env reads assignments after
    '--' too), a program word that holds '=', or no program at all."""
    options, value_options = row["options"], row["value_options"]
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


def _judge_start(pid, prog, argv, start, allowed_programs, launchers, problems, depth=0, base=0, pystarts=None):
    name = os.path.basename(prog) if prog else "an unnamed program"
    record = start if isinstance(start, dict) else {}
    by_file = record.get("py_prog") if base == 0 else (base in (record.get("py_args") or ()))
    if prog and (is_python(prog) or by_file):
        if pystarts is not None:
            pystarts.append(pid)
        why = _python_unhooked([prog] + argv[1:], start)
        if why:
            problems.append(f"process {pid}: started the Python program {prog!r}, which does not load the "
                            f"audit hook ({why}): what it reaches is not watched")
        return
    if name in launchers:
        if record.get("py_args_cut"):
            problems.append(f"process {pid}: started {name!r} with {len(argv)} arguments, more than the hook "
                            f"looks at (RECURSION_AUDIT_MAX_ARGS): its arguments were not all looked at, so "
                            f"which program it starts cannot be told for sure: refused")
            return
        inner = _inner([prog] + argv[1:], launchers[name])
        if not inner or depth > 8:
            problems.append(f"process {pid}: started {name!r}, which starts another program, and which one "
                            f"cannot be told from {argv!r}: refused")
            return
        # env -i clears the environment (also inside a group, -vi): a Python program it starts does not
        # carry the hook.
        before = [prog] + argv[1:]
        before = before[1:len(before) - len(inner)]
        cleared = name == "env" and any(a in ("--ignore-environment", "-") or (a.startswith("-") and not
                                        a.startswith("--") and "i" in a[1:]) for a in before)
        _judge_start(pid, inner[0], inner, dict(record, audit=False) if cleared else start, allowed_programs,
                     launchers, problems, depth + 1, base + len(before) + 1, pystarts)
        return
    if prog and record.get("py_prog", False) is None and base == 0:
        problems.append(f"process {pid}: started {name!r}, whose file could not be read when it started, so "
                        f"whether it is a Python interpreter cannot be told: refused")
        return
    if name not in allowed_programs:
        problems.append(f"process {pid}: started {name!r}, a program that is not Python and is not "
                        f"allowed: what it reaches is not watched (allow it by name only if it "
                        f"reaches no network)")


def judge(events, allowed_programs=(), launchers=None, pystarts=None):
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
            if isinstance(address, list) and address and _is_local_host(address[0]):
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
            if "a shell (os.system)" not in allowed_programs:
                problems.append(f"process {pid}: started a shell (os.system): what it reaches is not watched")
        elif event.startswith(("subprocess.Popen", "os.posix_spawn", "os.exec", "recursion.fork_exec")):
            prog, argv = _argv(event, args)
            start = args[3] if len(args) > 3 and isinstance(args[3], dict) else None
            # os.exec keeps its process (and its events file): it is not a new Python start to count.
            _judge_start(pid, prog, argv, start, allowed_programs, launchers, problems,
                         pystarts=pystarts if event in ("subprocess.Popen", "os.posix_spawn",
                                                        "recursion.fork_exec") else None)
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
    return {row["name"]: {"options": set(row.get("options", [])), "value_options": set(row.get("value_options", []))}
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


def still_running(pids, events_dir):
    """The hooked processes that are still running (not ended, not a zombie) and are of this run: what they
    reach after the run is judged is not watched. A live process of the events set is dropped only when
    its environment can be read and carries no folder setting of the hook at all (its number was given to
    another process); one whose setting names the folder in any spelling, or whose environment cannot be
    read, is taken as still running."""
    running = []
    for pid in sorted(pids):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        except OSError:
            pass
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                if fh.read().rsplit(b")", 1)[-1].split()[:1] == [b"Z"]:
                    continue
            with open(f"/proc/{pid}/environ", "rb") as fh:
                if not any(v.startswith(b"RECURSION_AUDIT_DIR=") and len(v) > len(b"RECURSION_AUDIT_DIR=")
                           for v in fh.read().split(b"\x00")):
                    continue  # it carries no folder of the hook: the number was given to another process since
        except OSError:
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
        done = subprocess.run(command, cwd=str(ROOT), env=env)
        events, pids = read(events_dir)
        pystarts = []
        problems = judge(events, allowed, pystarts=pystarts)
        running = still_running(pids, events_dir)
        if running:
            problems.append(f"{len(running)} hooked process(es) still running when the command ended (pid "
                            f"{', '.join(str(p) for p in running[:10])}): what they reach later is not watched")
        # Every Python start must have a process that wrote an events file; fewer means some did not load it.
        starts = len(pystarts)
        expected = starts + (1 if command and is_python(command[0]) else 0)
        forked = {pid for pid, event, _args in events if event == "os.fork.child"}
        seen = len(pids - forked)  # a forked child has a file of its own but is not a start
        # The command itself (a launcher such as env may become the Python program) is the process whose parent
        # is this one; every other hooked process must be a start the hook saw.
        me = os.getpid()
        top = {pid for pid, event, args in events if event == "hook.start" and args[:1] == [me]} - forked
        if seen < expected:
            problems.append(f"{expected - seen} Python process(es) did not load the audit hook "
                            f"({expected} started, {seen} seen): what they reached is not watched")
        elif seen - len(top) > starts:
            problems.append(f"{seen - len(top) - starts} hooked Python process(es) that no start the hook saw "
                            f"accounts for ({starts} Python start(s) seen, {seen - len(top)} hooked child "
                            f"process(es)): they were started by a way the hook does not see, so a process "
                            f"started the same way without the hook would not have been counted either")
    kinds, hosts, programs = {}, set(), {}
    for _pid, event, args in events:
        kinds[event] = kinds.get(event, 0) + 1
        if event in ("socket.connect", "socket.sendto", "socket.bind") and len(args) > 1 \
                and isinstance(args[1], list) and args[1]:
            hosts.add(str(args[1][0]))
        elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr") and args:
            hosts.add(str(args[0]))
        elif event == "http.client.connect" and len(args) > 1:
            hosts.add(str(args[1]))
        if event.startswith(("subprocess.Popen", "os.system", "os.posix_spawn", "os.exec",
                             "recursion.fork_exec")):
            p = program_of(event, args)
            programs[p] = programs.get(p, 0) + 1
    print(f"command exit status {done.returncode}; Python processes seen by the hook: {len(pids)}; "
          f"events: {', '.join(f'{k} {v}' for k, v in sorted(kinds.items())) or 'none'}")
    print(f"hosts and addresses seen: {', '.join(sorted(hosts)) or 'none'} (Unix socket paths not shown)")
    other = {p: n for p, n in programs.items() if not is_python(p)}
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
              f"a program that is not watched and not allowed, or a foreign-function call.")
        note = whole_suite_note(problems) if suite else None
        if note:
            print(note)
        return 1
    if failed:
        return 1
    print("PROVEN: every address reached or looked up by a watched process was a door on this machine; "
          "the programs that are not Python are named above and are not watched.")
    print("Not watched by this run: code that hides from the hook (it sees only what Python code reports; "
          "the tests themselves are not scanned), what a unit started by systemd-run runs, and the other "
          "run-time ways past it that are known and not built: the rows of tools/network_gaps.toml, named "
          "in the README.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
