"""Run one plugin on the host end of a daemon channel.

What this host is and is not. Plugin code runs in this very process. Every frame on the channel is the
plugin's voice: the plugin can read the daemon's next message and write any frame this host may write,
by the channel's two descriptors, and neither a guard in this module nor a wall around the process can
keep it from those descriptors. The guards here (one plugin and one load per host, nothing before hello,
core requests only from the plugin's own thread and one at a time) keep an honest plugin in order; they
are not a boundary. The boundary is on the daemon's side, which must check every request that arrives on the
channel against that plugin's grant and must take no result on trust (the daemon's reader of this
channel is a later draft and that rule is its first requirement), and the wall around the process,
which limits what the process can do to the machine. With this draft alone, do not run a plugin you
do not trust.

``wall_linux``: the wall a host applies to itself on Linux (Landlock and one seccomp filter, through
``ctypes`` and ``os``) and the probe that proves it from inside and returns the record ``wall.v1``.
Nothing here imports the daemon, and importing this package walls nothing: only a call does.

The wall. Before it reads its first load, the host walls itself in (``wall_linux.apply_wall``, with the
Python install as the only path it may read) and proves that wall from inside (``wall_linux.probe_wall``,
with a canary file it writes in its own working folder just before the wall and its starter as the other
process); its hello carries the record (``wall.v1``). The probe also tries each kind of write on that canary and in a
write folder made beside it for the purpose; both are gone again before any plugin byte runs, and a host that finds
either still there after its helper ended refuses every load.
A host whose record is not proven, or whose wall was refused, answers every load with
``plugin_wall_unproven`` naming what is missing, loads nothing and runs no plugin byte. Nothing on
the channel, in a manifest, in a file or in a setting reaches that step: it runs once, before the host
reads any message, and nothing here offers a way around it. Outside Linux there is no wall, so no load
is ever taken there.
"""

from __future__ import annotations

import base64
import io
import os
import re
import sys
import types
from collections import Counter, deque
from contextlib import contextmanager
from itertools import count
from threading import get_ident

from recursion_core.control_transport.errors import FrameError
from recursion_core.control_transport.framing import HEADER
from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security.limits import ARTIFACT
from recursion_core.plugin_security.runtime import GilProbe

from . import wall_linux

# This becomes a setting in the person's own settings file. The daemon alone passes it.
DEFAULT_GIL_CHECK = "on"


# The restart (POSIX). The host goes on only when the environment block it holds is clean, and it
# never decides by this marker alone: a starter can set any variable, the marker too. The block is clean
# when it holds nothing at all, or exactly this one variable with the value 1 and nothing else. Why this
# one: it is the only variable the restart itself passes on, and it is what the restarted image holds.
# On Linux the block is read from the kernel's own record (/proc/self/environ), to which the interpreter
# adds nothing: its locale step (PEP 538) sets LC_CTYPE only inside the running process, never in that
# record. Where that record cannot be read (no /proc), os.environ is all there is to read, and it can
# hide a starter's own LC_CTYPE, which the locale step may overwrite. So there an image counts as clean
# only when this host made it itself (it carries RESTARTED) and os.environ then holds the marker alone;
# the one name the interpreter itself may add to os.environ is LC_CTYPE, and it is set aside only with
# a value that locale step writes. On macOS the platform itself writes one more name: CoreFoundation,
# which the interpreter links there, writes __CF_USER_TEXT_ENCODING into the environment of a process
# that lacks it, so the image the restart makes holds it although the restart passed the marker alone.
# It is set aside on macOS only, and only with a value of the form CoreFoundation writes: three numbers
# joined by colons, the first in hex (the user, the text encoding, the region). Any other name, or that
# name with any other value or on any other system, still leaves the image not clean.
RESTART_GUARD = "CSL_PLUGIN_HOST_CLEAN"
_LOCALE_NAME, _LOCALE_VALUES = "LC_CTYPE", ("C.UTF-8", "C.utf8", "UTF-8")
_MACOS_NAME = "__CF_USER_TEXT_ENCODING"
_MACOS_VALUE = re.compile(r"0x[0-9A-Fa-f]{1,8}(?::(?:0x[0-9A-Fa-f]{1,8}|[0-9]{1,10})){2}")

# How many restarts there are is decided by the mechanism, not by a figure: a restart appends this one
# word to the command line, and an image that carries it never restarts again. A host whose block is
# still not clean after its one restart ends in one typed refusal. Where the kernel's record can be
# read, a starter that writes the word itself gets only that refusal, never a host that runs plugin code
# with the starter's variables. Where it cannot be read, such a starter whose os.environ holds the marker
# and at most one locale value of the kind the interpreter's locale step writes gets a running host: that
# one value is the starter's own, and main clears it from os.environ before any plugin code runs. No
# other variable gets past that check.
RESTARTED = "--restarted-once"

# A host that cannot start clean says so on the channel (START_REFUSED, with the detail named below) and
# ends with one of these statuses. They are named parts of this program's interface, not settings:
# 71 (sysexits EX_OSERR) the restart could not be made; 78 (EX_CONFIG) the environment was not clean
# after the restart. 0 is a clean end and 1 an internal failure of the host.
# 66 (EX_NOINPUT) the folder handed for Recursion's own code is not one that holds it, or Recursion's code
# there fails to import (see START_CODE).
START_REFUSED = "host_start_refused"
EXIT_RESTART_FAILED = 71
EXIT_ENVIRONMENT_NOT_CLEAN = 78
EXIT_FOLDER_REFUSED = 66

# What the daemon reads when a restart could not find this host's own code (the detail begins with the
# word restart_failed, as for every restart that could not be made).
RESTART_NOT_FOUND = (
    "restart_failed: the plugin host could not start again without the environment it was started with, "
    "because Recursion's own code was found only through that environment (PYTHONPATH), so no plugin code "
    "ran. Start the host with the folder that holds Recursion's code as its argument, as the daemon does, "
    "or reinstall Recursion by its recipe.")
FOLDER_REFUSED = "core_folder_not_usable"
_FOLDER_TEXT = (
    ": the plugin host could not start because the folder it was given for Recursion's own code is not "
    "an absolute folder that holds that code, so no plugin code ran. Reinstall Recursion by its recipe, or "
    "give the daemon's plugin hosts the folder that holds recursion_core. The folder given: ")
# What the daemon reads when the folder holds Recursion's code but that code fails to import: the exception's type and
# the first line of its words stand between the two parts.
CORE_CODE_FAILED = "core_code_failed"
_FAILED_TEXT = (
    ": the plugin host could not start because Recursion's own code in the folder it was given failed to import (")
_FAILED_TAIL = (
    "), so no plugin code ran. Reinstall Recursion by its recipe, or give the daemon's plugin hosts a folder whose "
    "recursion_core imports whole. The folder given: ")
# The channel's own limit on a refusal's detail (host_channel), not a setting.
_DETAIL_MAX = 1000

# How the daemon starts a host: python -I -c START_CODE <folder>. Isolated mode (-I) reads no variable of
# the environment, PYTHONPATH among them, and puts neither the working folder nor a script's folder on the
# import path; so the folder that holds Recursion's own code (the one with recursion_core in it) is handed
# as the one argument after this code and is never taken from the environment. This code puts that folder
# first on the import path, in the first image and in the image of the restart alike (the restart keeps
# the argv). A folder that is not absolute, is not a folder or holds no recursion_core is refused on the
# channel (START_REFUSED, detail FOLDER_REFUSED and the words above) and the host ends with
# EXIT_FOLDER_REFUSED; it writes those two frames itself, because the channel's codec is part of the code it
# could not find. A folder that holds that code but whose code fails to import (an import error inside the tree,
# a syntax error, any exception) is refused the same way and with the same status, with the detail
# CORE_CODE_FAILED and words that name the exception's type and the first line of its words; the words above stay
# for a folder where recursion_core or its plugin_host is not found. The code holds no dollar sign and no percent
# sign, so no launcher reads a variable or a specifier into it.
START_CODE = "\n".join((
    "import os, sys",
    "folder = sys.argv[1] if len(sys.argv) > 1 else ''",
    "start = None",
    "failed = ''",
    "if os.path.isabs(folder) and os.path.isfile(os.path.join(folder, 'recursion_core', '__init__.py')):",
    "    sys.path.insert(0, folder)",
    "    try:",
    "        import recursion_core.plugin_host as _ph",
    "        _pkg = os.path.realpath(os.path.join(folder, 'recursion_core')) + os.sep",
    "        _mod = os.path.realpath(getattr(_ph, '__file__', '') or '')",
    "        if _mod.startswith(_pkg):",
    "            start = _ph.start",
    "    except BaseException as exc:",
    "        start = None",
    "        if not (isinstance(exc, ModuleNotFoundError) and exc.name in %r):"
    % (('recursion_core', 'recursion_core.plugin_host'),),
    "            lines = str(exc).splitlines()",
    "            failed = type(exc).__name__ + ': ' + (lines[0] if lines else '')",
    "if start is None:",
    "    import json, struct",
    "    if failed:",
    "        detail = (%r + failed + %r + repr(folder))[:%d]" % (CORE_CODE_FAILED + _FAILED_TEXT, _FAILED_TAIL,
                                                               _DETAIL_MAX),
    "    else:",
    "        detail = (%r + repr(folder))[:%d]" % (FOLDER_REFUSED + _FOLDER_TEXT, _DETAIL_MAX),
    "    frames = b''",
    "    for message in ({'type': 'hello', 'channel': %r}," % hc.CHANNEL,
    "                    {'type': 'refusal', 'id': None, 'code': %r, 'detail': detail}):" % START_REFUSED,
    "        body = json.dumps(message).encode()",
    "        frames += struct.pack(%r, len(body)) + body" % HEADER.format,
    "    try:",
    "        while frames:",
    "            frames = frames[os.write(1, frames):]",
    "    except OSError:",
    "        pass",
    "    raise SystemExit(%d)" % EXIT_FOLDER_REFUSED,
    "start(folder)",
    "",
))
_handed_folder = None  # the folder START_CODE was given; None when the host was started another way

# A host whose own wall is not proven answers every load with this refusal and runs no plugin byte.
WALL_UNPROVEN = "plugin_wall_unproven"


def _install_paths():
    """The Python install this host runs from: the only paths its wall lets it read (the environment's
    own folder and the install it was made from, real paths resolved; one folder when they are the same)."""
    return sorted({os.path.realpath(sys.prefix), os.path.realpath(sys.base_prefix)})


# The probe's canary: a regular file this host writes in its own working folder just before the wall, named
# for this process. The probe must find it unreadable behind the wall, so a wall that leaves file reads open
# is never proven (a folder alone would not show that). It holds nothing of anyone's: one line of its own.
# Beside it, the write folder (the same name with WRITE_FOLDER_SUFFIX) is made for the probe's write kinds;
# the probe also tries the writes on the canary itself.
CANARY_PREFIX = ".csl-plugin-host-canary-"
WRITE_FOLDER_SUFFIX = ".d"


def _canary(close_in_helper=()):
    """(canary path, write folder path, remove call, helper pid, write pipe fd), or ('', '', None, None, None).

    Uses a random-suffixed name, keeps pinned directory descriptors in the cleanup helper (closed in the parent
    before the wall), removes only known flat probe entries via dir_fd with device/inode verification (zero
    recursion, zero shutil.rmtree), shuts inherited channel descriptors in the helper, and exits the helper
    via os._exit inside try/finally."""
    cwd_fd = folder_fd = None
    canary_name = folder_name = ""
    canary_id = folder_id = None
    try:
        cwd = os.getcwd()
        cwd_fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        canary_name = f"{CANARY_PREFIX}{os.getpid()}-{os.urandom(8).hex()}"
        folder_name = canary_name + WRITE_FOLDER_SUFFIX
        made = os.open(
            canary_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=cwd_fd,
        )
    except OSError:
        if cwd_fd is not None:
            os.close(cwd_fd)
        return "", "", None, None, None
    path = os.path.join(cwd, canary_name)
    folder = os.path.join(cwd, folder_name)
    try:
        try:
            st = os.fstat(made)
            canary_id = (st.st_dev, st.st_ino)
            os.write(made, b"canary\n")
        finally:
            os.close(made)
        os.mkdir(folder_name, 0o700, dir_fd=cwd_fd)
        folder_fd = os.open(
            folder_name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=cwd_fd,
        )
        fst = os.fstat(folder_fd)
        folder_id = (fst.st_dev, fst.st_ino)
        lst = os.lstat(folder_name, dir_fd=cwd_fd)
        if (lst.st_dev, lst.st_ino) != folder_id:
            raise OSError("write folder changed during setup")
        wall_linux.prepare_write_folder(folder)
        read_end, write_end = os.pipe()
    except (OSError, ValueError):
        _remove_probe_files(cwd_fd, canary_name, canary_id, folder_fd, folder_name, folder_id)
        return "", "", None, None, None
    try:
        helper = os.fork()
    except OSError:
        os.close(read_end)
        os.close(write_end)
        _remove_probe_files(cwd_fd, canary_name, canary_id, folder_fd, folder_name, folder_id)
        return "", "", None, None, None
    if helper == 0:
        exit_code = 1
        try:
            os.close(write_end)
            for fd in close_in_helper:
                try:
                    os.close(fd)
                except OSError:
                    pass
            os.read(read_end, 1)
            os.close(read_end)
            _remove_probe_files(cwd_fd, canary_name, canary_id, folder_fd, folder_name, folder_id)
            exit_code = 0
        except BaseException:
            exit_code = 1
        finally:
            os._exit(exit_code)
    os.close(read_end)
    os.close(folder_fd)
    os.close(cwd_fd)

    def remove():
        os.close(write_end)
        _, status = os.waitpid(helper, 0)
        left = [os.path.basename(name) for name in (path, folder) if os.path.lexists(name)]
        if not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
            left.append("helper")
        return left

    return path, folder, remove, helper, write_end


def _remove_probe_files(cwd_fd, canary_name, canary_id, folder_fd, folder_name, folder_id):
    """Remove only the known probe entries through the pinned directory descriptors (no recursion, no rmtree),
    checking device and inode identity before unlinking the canary or removing the empty write folder."""
    try:
        if folder_fd is not None:
            for name in wall_linux.PROBE_FILES:
                try:
                    os.unlink(name, dir_fd=folder_fd)
                except OSError:
                    pass
            for name in wall_linux.PROBE_DIRS:
                try:
                    os.rmdir(name, dir_fd=folder_fd)
                except OSError:
                    pass
            os.close(folder_fd)
            folder_fd = None
        if cwd_fd is not None and canary_name and canary_id is not None:
            try:
                st = os.lstat(canary_name, dir_fd=cwd_fd)
                if (st.st_dev, st.st_ino) == canary_id:
                    os.unlink(canary_name, dir_fd=cwd_fd)
            except OSError:
                pass
        if cwd_fd is not None and folder_name and folder_id is not None:
            try:
                st = os.lstat(folder_name, dir_fd=cwd_fd)
                if (st.st_dev, st.st_ino) == folder_id:
                    os.rmdir(folder_name, dir_fd=cwd_fd)
            except OSError:
                pass
    finally:
        if folder_fd is not None:
            try:
                os.close(folder_fd)
            except OSError:
                pass
        if cwd_fd is not None:
            try:
                os.close(cwd_fd)
            except OSError:
                pass


# The fcntl command that reads a descriptor's owner for signals together with its kind (struct f_owner_ex: the
# kind, then the id, which is 0 when no owner is set). A number of the kernel's interface, not a setting. F_GETOWN
# is not used: it gives a process group as a negative number, which Python's fcntl takes for an error.
_F_GETOWN_EX = 16


def _signal_descriptors(unreadable=None):
    """The descriptors this process holds that would let the kernel send a signal for it, by number: those with
    an owner for signals of any kind (a process, a process group or a thread, read with F_GETOWN_EX) or with the
    asynchronous flag (O_ASYNC) set. Linux only, and read before the wall from /proc/self/fd, the kernel's own
    list of them, so a descriptor of any number is seen. A descriptor whose flags or owner cannot be read, and
    "unknown" when the descriptors cannot be listed, go into ``unreadable`` when a list is given, else among the
    others: either way the start is refused, never taken on trust. The owner is a property of the open file, so
    whoever shares it (the starter, the other end of a pipe) may have set it; a walled process that sets the
    asynchronous flag on such a descriptor makes the kernel signal that owner when the descriptor is ready."""
    import errno
    import fcntl
    import struct

    found, cannot = [], []
    try:
        listed = sorted(int(name) for name in os.listdir("/proc/self/fd"))
    except OSError:
        listed, cannot = [], ["unknown"]
    for descriptor in listed:
        try:
            if fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_ASYNC:
                found.append(str(descriptor))
                continue
            _kind, owner = struct.unpack("ii", fcntl.fcntl(descriptor, _F_GETOWN_EX, bytes(8)))
        except OSError as exc:
            if exc.errno != errno.EBADF:  # EBADF: the listing's own descriptor, already shut
                cannot.append(str(descriptor))
            continue
        if owner != 0:
            found.append(str(descriptor))
    if unreadable is None:
        return found + cannot
    unreadable.extend(cannot)
    return found


def _wall(channel=None):
    """Wall this process in, then probe the wall from inside: (the wall.v1 record or None, the refusal).

    Runs once, before the host reads any message. Keeps standard null descriptors, channel descriptors, and the
    canary helper pipe across apply_wall, allows only the single canary cleanup helper pid in _children, and
    closes the helper pipe and reaps the helper in finally before returning."""
    channel_fds = channel.descriptors() if channel is not None else ()
    if sys.platform.startswith("linux"):
        canary, folder, remove, helper, write_end = _canary(close_in_helper=channel_fds)
    else:
        canary, folder, remove, helper, write_end = "", "", None, None, None
    refused, left = "", []
    unreadable = []
    try:
        signals = _signal_descriptors(unreadable) if sys.platform.startswith("linux") else []
        keep = tuple(sorted({0, 1, 2, *channel_fds, *([write_end] if write_end is not None else [])}))
        try:
            wall_linux.apply_wall(_install_paths(), keep_descriptors=keep, _canary_helper_pid=helper)
        except wall_linux.WallRefused as exc:
            refused = exc.code
        except Exception as exc:  # a path that cannot be opened, or any other failure: no wall is in place
            refused = "apply_wall_" + type(exc).__name__
        try:
            record = wall_linux.probe_wall(canary, os.getppid(), write_file=canary or None,
                                           write_folder=folder or None)
        except Exception:  # wall_system_unsupported, or a probe that cannot run: nothing is proven
            record = None
    finally:
        if remove is not None:
            try:
                left = remove()
            except OSError:
                left = ["unknown"]
    if signals or unreadable:  # a descriptor through which the walled host could (or might) make the kernel signal
        refused = ", ".join(filter(None, [refused] + [SIGNAL_DESCRIPTOR + "." + name for name in signals]
                                   + [UNREADABLE_DESCRIPTOR + "." + name for name in unreadable]))
    if left:  # the canary or the write folder is still there: a plugin would not find its folder as it was
        refused = ", ".join(filter(None, [refused, CANARY_LEFT]))
    return record, refused


# The refusal named when the canary or the write folder is still there after the helper ended.
CANARY_LEFT = "canary_left"
# The refusal named, with the descriptor's number after a dot, for a descriptor held at the wall that could
# make the kernel signal another process (see _signal_descriptors).
SIGNAL_DESCRIPTOR = "descriptor_signals"
# The refusal named, with the descriptor's number after a dot ("unknown" when the descriptors cannot be listed),
# for a descriptor held at the wall whose owner for signals or flags cannot be read.
UNREADABLE_DESCRIPTOR = "descriptor_unreadable"
_SIGNAL_TEXT = (
    "The plugin host held a descriptor ({descriptors}) that can make the kernel send a signal to another "
    "process (an owner for signals or the asynchronous flag was set on it before the host shut itself in), "
    "and the sandbox does not keep a plugin from using it, so nothing was loaded. What you can do: start the "
    "plugin host as the daemon does; whatever starts it must not set an owner for signals of any kind (a "
    "process, a process group or a thread: F_SETOWN or F_SETOWN_EX) or the asynchronous flag (O_ASYNC) on a "
    "descriptor it hands to the host.")
_UNREADABLE_TEXT = (
    "The plugin host could not read who gets the signals of a descriptor it held ({descriptors}), or its flags, "
    "so it could not tell whether a plugin could make the kernel send a signal to another process through it, "
    "and nothing was loaded. What you can do: start the plugin host as the daemon does, on a Linux kernel that "
    "reads a descriptor's owner with its kind (F_GETOWN_EX, Linux 2.6.32 and later); whatever starts it must "
    "hand it only descriptors it can read.")
_FILTER_ONLY_TEXT = (
    "The wall's record says that its filter, not Landlock, refused {what}, on a kernel whose Landlock (ABI "
    "{abi}) refuses that by itself, so the record shows the filter and not the part of the sandbox that holds "
    "files, and nothing was loaded. What you can do: start the plugin host again; if it is still refused, keep "
    "this message, as the host's own proof never gives such a record.")


def _wall_missing(record, refused):
    """What keeps the wall from being proven: the refusal, then each check of the record that the kernel
    did not refuse, then any write or scope attribution mismatch, then 'proven'. Empty only for a proven wall."""
    missing = [refused] if refused else []
    if type(record) is not dict:
        return missing + ["no_record"]
    missing += [name for name in wall_linux.RECORD_CHECKS if record.get(name) is not True]
    writes = record.get("writes") if isinstance(record.get("writes"), dict) else {}
    abi = record.get("landlock_abi")
    missing += ["writes." + kind for kind in wall_linux.WRITE_KINDS
                if writes.get(kind) not in _refused_by_wall(kind, abi)]
    if not wall_linux.scopes_ok(record.get("landlock_scopes"), abi):
        missing.append("landlock_scopes")
    if record.get("proven") is not True:
        missing.append("proven")
    return missing


def _refused_by_wall(kind, abi):
    """The single write outcome that shows this wall refused ``kind`` at Landlock ABI ``abi``."""
    return (wall_linux.expected_write_outcome(kind, abi),)


def _environment_is_clean():
    """True when the environment block holds nothing, or exactly RESTART_GUARD=1 (see above).

    Without the kernel's record it is true only for an image this host made by its own restart, and the
    names the interpreter and, on macOS, the platform write there are set aside as said above."""
    try:
        with open("/proc/self/environ", "rb") as record:
            held = [item for item in record.read().split(b"\0") if item]
    except OSError:
        held = None
    if held is not None:
        return held in ([], [RESTART_GUARD.encode() + b"=1"])
    if sys.orig_argv[-1:] != [RESTARTED]:
        return False
    environment = dict(os.environ)
    if environment.get(_LOCALE_NAME) in _LOCALE_VALUES:
        del environment[_LOCALE_NAME]
    if sys.platform == "darwin" and _MACOS_VALUE.fullmatch(environment.get(_MACOS_NAME, "")):
        del environment[_MACOS_NAME]
    return environment in ({}, {RESTART_GUARD: "1"})


def _refuse_start(detail, status):
    """Say on the starter's own standard output that this host cannot start clean, then end with status.

    The hello and the refusal go in one write, so a daemon that reads the hello finds the refusal with it."""
    try:
        data = b"".join(hc.encode(hc.check_message(message, receiver="daemon"))
                        for message in ({"type": "hello", "channel": hc.CHANNEL},
                                        hc.refusal(None, hc.ChannelRefusal(START_REFUSED, detail))))
        while data:
            data = data[os.write(1, data):]
    except OSError:
        pass  # the write side is not there; the exit status still says it
    raise SystemExit(status)


def _found_after_restart():
    """True when the restarted image, which holds no variable but the marker, finds this very package.

    The restarted image has the same argv, so the same flags and the folder START_CODE puts first; what it
    loses is every variable, and the variable that adds folders to the import path is PYTHONPATH (isolated
    mode reads none). So its import path is this one without PYTHONPATH's folders, the handed folder kept,
    and each finder on sys.meta_path is asked with that path, as the restarted image would ask it."""
    taken = Counter()
    if not (sys.flags.isolated or sys.flags.ignore_environment):
        taken = Counter(os.path.abspath(entry) for entry in os.environ.get("PYTHONPATH", "").split(os.pathsep) if entry)
    if _handed_folder is not None:
        taken.pop(os.path.abspath(_handed_folder), None)
    path = []
    for entry in sys.path:
        key = os.path.abspath(entry)
        if taken[key] > 0:
            taken[key] -= 1
            continue
        path.append(entry)
    own = os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    saved = sys.path[:]
    sys.path[:] = path
    try:
        for finder in sys.meta_path:
            find = getattr(finder, "find_spec", None)
            spec = find(__name__.partition(".")[0], None) if find is not None else None
            if spec is not None:
                return own in {os.path.realpath(place) for place in spec.submodule_search_locations or ()}
    except Exception:  # noqa: BLE001 - a finder that cannot answer: the restart cannot be shown to find it
        return False
    finally:
        sys.path[:] = saved
    return False


def _restart_with_clean_environment():
    """Go on only when the environment is clean; otherwise start this same program again, once.

    Clearing os.environ does not touch the block the kernel keeps for the process (it stays readable
    in /proc/self/environ), so the host replaces its own process image before anything else runs, with
    an environment of RESTART_GUARD=1 alone. The channel descriptors are unchanged by this: the new
    image reads the same standard descriptors. The new image's first word is the interpreter's own
    path, the one given to execve, so a host started by bare name through PATH keeps its prefix in an
    environment that has no PATH. An image that already carries RESTARTED and is still
    not clean is refused, and so is a restart that cannot be made: one whose image would not find this
    host's own code (RESTART_NOT_FOUND), and one whose channel descriptors cannot be kept open across it.
    Windows has no such call (it would end the starter's handle on this process), so it is not done there
    and os.environ is cleared in main as before.
    """
    if os.name == "nt" or _environment_is_clean():
        return
    if sys.orig_argv[-1:] == [RESTARTED]:
        _refuse_start("environment_not_clean", EXIT_ENVIRONMENT_NOT_CLEAN)
    if not _found_after_restart():
        _refuse_start(RESTART_NOT_FOUND, EXIT_RESTART_FAILED)
    try:
        # The channel is descriptors 0 and 1. A starter may have left them close-on-exec, and execve would
        # then close them: the new image would have no channel and could say nothing.
        os.set_inheritable(0, True)
        os.set_inheritable(1, True)
        os.execve(sys.executable, [sys.executable, *sys.orig_argv[1:], RESTARTED], {RESTART_GUARD: "1"})
    except (OSError, ValueError, TypeError):
        _refuse_start("restart_failed", EXIT_RESTART_FAILED)


def _close_inherited():
    first = 2 + 1
    if os.name == "nt":
        # The Windows UCRT low-level descriptor table ends here.
        os.closerange(first, 8192)
        return
    if sys.platform.startswith("linux"):
        try:
            descriptors = os.listdir("/proc/self/fd")
        except OSError:
            pass
        else:
            # The directory iterator's fd has already closed. An fd can also
            # be above the current limit if the parent lowered that limit.
            for entry in descriptors:
                fd = int(entry)
                if fd >= first:
                    os.closerange(fd, fd + 1)
            return

    import resource

    # A descriptor can sit above a limit the starter lowered, so the range ends past the largest of the
    # limits, the system's own figure and the highest descriptor the platform lists (/dev/fd on macOS and
    # the BSDs).
    bounds = [limit for limit in resource.getrlimit(resource.RLIMIT_NOFILE) if limit != resource.RLIM_INFINITY]
    try:
        bounds.append(os.sysconf("SC_OPEN_MAX"))
    except (OSError, ValueError):
        pass
    for listing in ("/dev/fd", "/proc/self/fd"):
        try:
            bounds.extend(int(entry) + 1 for entry in os.listdir(listing) if entry.isdigit())
        except OSError:
            pass
    os.closerange(first, max(bounds, default=first))


class _Channel:
    """Own the two streams and carry the channel codec over them."""

    def __init__(self, reader, writer):
        self._reader, self._writer = reader, writer

    def descriptors(self) -> tuple[int, int]:
        return (self._reader.fileno(), self._writer.fileno())

    @classmethod
    @contextmanager
    def from_stdio(cls):
        with os.fdopen(os.dup(0), "rb") as reader, os.fdopen(os.dup(1), "wb") as writer:
            for stream in (reader, writer):
                os.set_inheritable(stream.fileno(), False)
            # Plugin code gets the null device on all three standard descriptors, so a stray read
            # or print does not touch the channel or the starter. This is not a boundary: the channel's
            # two descriptors stay open in this process and plugin code can name them by number.
            with open(os.devnull, "rb") as null_in, open(os.devnull, "wb") as null_out:
                os.dup2(null_in.fileno(), 0)
                os.dup2(null_out.fileno(), 1)
                os.dup2(null_out.fileno(), 2)
            sys.stdin = sys.__stdin__ = open(0, "r", encoding="utf-8", closefd=False)
            sys.stdout = sys.__stdout__ = open(1, "w", encoding="utf-8", buffering=1, closefd=False)
            sys.stderr = sys.__stderr__ = open(
                2, "w", encoding="utf-8", errors="backslashreplace", buffering=1, closefd=False)
            yield cls(reader, writer)

    def _read(self, size):
        data = bytearray()
        while len(data) < size:
            chunk = self._reader.read(size - len(data))
            if chunk is None:
                raise BlockingIOError("frame input would block")
            if not chunk:
                break
            if len(chunk) == size:
                return chunk
            data.extend(chunk)
        return bytes(data)

    def receive(self):
        header = self._read(HEADER.size)
        if not header:
            return None
        if len(header) != HEADER.size:
            raise hc.ChannelRefusal("message_invalid", "frame_truncated")
        (length,) = HEADER.unpack(header)
        if length > hc.frame_limit("daemon"):
            # Consume this frame so the next header is still at a frame boundary.
            while length:
                chunk = self._reader.read(min(length, io.DEFAULT_BUFFER_SIZE))
                if not chunk:
                    break
                length -= len(chunk)
            raise hc.ChannelRefusal("message_invalid", "frame_too_large")
        body = self._read(length)
        if len(body) != length:
            raise hc.ChannelRefusal("message_invalid", "frame_truncated")
        return hc.decode(body, sender="daemon")

    def send(self, message):
        frame = hc.encode(hc.check_message(message, receiver="daemon"))
        pending = memoryview(frame)
        while pending:
            written = self._writer.write(pending)
            if not written:
                raise OSError("frame output made no progress")
            pending = pending[written:]
        self._writer.flush()


class _Package:
    def __init__(self, files):
        self._files = files

    def read(self, path):
        try:
            return self._files[path]
        except KeyError:
            raise FileNotFoundError(path) from None


def _check_json(value):
    """Check the return value before the encoder can coerce tuples or keys."""
    kind = type(value)
    if value is None or kind is str or kind is bool or kind is int or kind is float:
        return
    if kind is list:
        for item in value:
            _check_json(item)
        return
    if kind is dict:
        for key, item in value.items():
            if type(key) is not str:
                break
            _check_json(item)
        else:
            return
    raise TypeError("expected a JSON value")


def _ran(answer, failure):
    """Whether plugin code may have run for one load or call that has ended.

    False only when the channel's own checks refused the work before any plugin code ran: the answer is a refusal
    of any code but call_failed and nothing was raised (an unknown, reserved or not offered call name, arguments
    that are not the call's own, a load of another plugin or a second load). Everything else ran: a result, a load
    that bound, and every failure, also a plugin's SystemExit (an artifact that does not compile at a load before any
    plugin code ran in this host is refused message_invalid by the load itself, so it did not run)."""
    if failure is not None or answer is None or answer["type"] != "refusal":
        return True
    return answer["code"] == "call_failed"


# The detail of a load whose artifact does not compile before any plugin code ran in this host (message_invalid).
_NOT_COMPILED = "load: the artifact does not compile"


class _HostEnds(BaseException):
    """Carries a KeyboardInterrupt or SystemExit raised inside compile, at a load before any plugin code ran in this
    host, out to _work: the host's own end."""


# The words of a core request made inside another one's wait on the same thread (a ChannelReentered).
_NESTED = ("core requests do not nest: an earlier core request of this plugin is still waiting for its answer; "
           "make this request after that one returns")


class _Program:
    def __init__(self, channel, probe, wall=(None, "wall_not_applied")):
        self._channel, self._probe = channel, probe
        self._wall_record, refused = wall
        self._wall_missing = _wall_missing(self._wall_record, refused)
        self._handlers = {}
        self._end = hc.HostEnd(self._handlers)
        self._deferred = deque()
        self._core_ids = count()
        self._thread = get_ident()
        self._plugin_id = self._module = None
        self._greeted = self._closed = self._gil_latched = self._core_pending = self._worked = False
        self._gil_check, self._gil = DEFAULT_GIL_CHECK, "unknown"
        # Set just before the module's code is first executed: from then on plugin code has run in this host.
        self._plugin_code_ran = False

    def status(self) -> dict:
        """Snapshot of the GIL gate and the latest GIL reading: "enabled", "disabled", "unknown" before any work,
        or "enabled_between_calls" when it was found enabled at the start of a load or call, not after one."""
        # The policy is set before work begins. Read the result first so a
        # concurrent hello cannot pair a new result with the default policy.
        gil = self._gil
        check = self._gil_check
        accepting = check == "off" or gil not in ("enabled", "enabled_between_calls")
        return {"gil_check": check, "gil": gil, "accepting_work": accepting}

    def serve(self):
        """Send this host's hello, then answer the daemon until the channel ends.

        The channel ends at the end of input, or at the daemon's bye at ANY time, also before the
        daemon's hello and while a core request waits: the host then sends nothing more (its own
        hello is already out), reads no later frame and returns, so nothing after a bye is taken.
        """
        hello = {"type": "hello", "channel": hc.CHANNEL}
        if type(self._wall_record) is dict:
            hello["wall"] = self._wall_record
        self._channel.send(hello)
        while not self._closed:
            message = self._deferred.popleft() if self._deferred else self._read_peer()
            if message is not None:
                self._dispatch(message)

    def _read_peer(self):
        while True:
            message = None
            try:
                message = self._channel.receive()
                if message is None:
                    self._closed = True
                    return None
                hc.check_message(message, receiver="host")
                kind = message["type"]
                if kind == "bye":
                    self._closed = True
                    return None
                if kind == "hello":
                    if self._greeted:
                        raise hc.ChannelRefusal("message_invalid", "hello: already received")
                    self._greeted = True
                    self._gil_check = message.get("gil_check", DEFAULT_GIL_CHECK)
                    continue
                if not self._greeted and kind != "refusal":
                    raise hc.ChannelRefusal("message_invalid", "expected hello")
                return message
            except hc.ChannelRefusal as exc:
                self._channel.send(hc.refusal(message, exc))

    def _dispatch(self, message):
        kind = message["type"]
        if kind in ("load", "call"):
            self._work(message)
            return
        if kind == "core":
            answer = hc.refusal(message, hc.ChannelRefusal("message_invalid", "core: no pending request"))
        else:
            answer = self._end.receive(message)
        if answer is not None:
            self._channel.send(answer)

    def _read_gil_at_start(self):
        """True when an enforcing host that is still taking work reads its GIL as enabled before a load or call.

        Read only from the second load or call on: before the first one no plugin code has run in this host, and
        the read at the end of that first work sees the host's own state as before."""
        return not self._gil_latched and self._worked and self._gil_check != "off" and self._probe.gil_enabled()

    def _latch(self):
        self._gil_latched = True
        self._handlers.clear()
        self._module = None

    def _work(self, message):
        if message["type"] == "load" and self._wall_missing:
            self._channel.send(self._wall_refusal(message))
            return
        # The lock found on at the START: it turned on between calls (a thread of the plugin, say), so this work
        # is not charged with it: it does not run and is answered not_run, and the record says between calls.
        between = self._read_gil_at_start()
        if between:
            self._gil = "enabled_between_calls"
            self._latch()
        if self._gil_latched:
            self._channel.send(self._gil_refusal(message, hc.GIL_WORK_NOT_RUN))
            return
        self._worked = True
        answer = failure = None
        try:
            answer = self._load(message) if message["type"] == "load" else self._end.receive(message)
        except _HostEnds as end:
            # Nothing is sent for this load: no answer may say that it ran, and the host ends with the exception.
            self._closed = True
            raise end.args[0] from None
        except BaseException as exc:
            # A plugin can raise SystemExit too. Read the GIL before answering.
            failure = exc
        self._gil = "enabled" if self._probe.gil_enabled() else "disabled"
        if self._gil == "enabled" and self._gil_check != "off":
            self._latch()
            answer = self._gil_refusal(message, hc.GIL_WORK_RAN if _ran(answer, failure) else hc.GIL_WORK_NOT_RUN)
        elif failure is not None:
            answer = self._failed(message, failure)
        if not self._closed and answer is not None:
            try:
                if answer["type"] == "result":
                    _check_json(answer["value"])
                self._channel.send(answer)
            except (FrameError, RecursionError, TypeError, ValueError) as exc:
                self._channel.send(self._failed(message, exc))

    def _wall_refusal(self, message):
        return hc.refusal(message, hc.ChannelRefusal(WALL_UNPROVEN, _unproven_detail(self._wall_record,
                                                                                      self._wall_missing)))

    @staticmethod
    def _gil_refusal(message, word):
        """host_gil_enabled, its detail the word that says whether the work it answers ran in this host."""
        return hc.refusal(message, hc.ChannelRefusal("host_gil_enabled", word))

    @staticmethod
    def _failed(message, exc):
        detail = type(exc).__name__.encode("utf-8", "backslashreplace").decode("utf-8")
        return hc.refusal(message, hc.ChannelRefusal("call_failed", detail))

    def _load(self, message):
        """Load the package of ``message``. A load without an id is answered as at draft 10: nothing on success.
        A load with an id (host.v1.json draft 11) is answered with one result: the call names its plugin offers and
        what its bind_core did (``bound``, ``absent`` or ``failed:<Type>``); a bind_core that raises then keeps the
        module, so that load is not taken again. Every refusal carries the load's id through ``hc.refusal``."""
        answer_id = message.get("id")
        plugin_id = message["plugin_id"]
        if self._plugin_id is None:
            self._plugin_id = plugin_id
        if plugin_id != self._plugin_id or self._module is not None or ARTIFACT not in message["files"]:
            exc = hc.ChannelRefusal("message_invalid", "load: expected the channel's inactive plugin and its artifact")
            return hc.refusal(message, exc)

        # Verification and admission already ran. The manifest stays opaque.
        files = {path: base64.b64decode(data) for path, data in message["files"].items()}
        # At a load before any plugin code ran in this host (the first, or one retried after artifacts that did not
        # compile), what compile raises comes from the compiler alone. Once plugin code has run (a load whose module
        # raised at its top level, or whose bind_core raised, may be retried), plugin code it left behind (a trace
        # or profile function, say) may run inside compile and raise there: the host cannot tell it from the
        # compiler, so anything compile raises is then handled as every other failure of plugin code (call_failed,
        # or ran with the lock on), the safer word: the work may have run.
        try:
            code = compile(files[ARTIFACT], "<plugin %s>" % plugin_id, "exec", dont_inherit=True)
        except Exception:
            if self._plugin_code_ran:
                raise
            # No plugin code ran, whatever compile raised (a SyntaxError, a ValueError for a null byte, a
            # RecursionError or a MemoryError for an artifact nested too deep): the load cannot be taken
            # (call_failed is kept for plugin code that ran).
            return hc.refusal(message, hc.ChannelRefusal("message_invalid", _NOT_COMPILED))
        except BaseException as exc:
            if self._plugin_code_ran:
                raise
            # A KeyboardInterrupt or SystemExit inside compile before any plugin code ran in this host: the
            # exception is the host's own end, never an answer.
            raise _HostEnds(exc) from None
        module = types.ModuleType("csl_plugin_" + plugin_id.replace(".", "_").replace("-", "_"))
        module.__dict__["package"] = _Package(files)
        self._plugin_code_ran = True
        exec(code, module.__dict__)
        bind = module.__dict__.get("bind_core")
        bound = "absent"
        if callable(bind) and answer_id is None:
            bind(self._relay_core)
        elif callable(bind):
            try:
                bind(self._relay_core)
                bound = "bound"
            except BaseException as exc:  # noqa: BLE001 - the module stays loaded; the answer names the type only
                bound = "failed:" + type(exc).__name__.encode("utf-8", "backslashreplace").decode("utf-8")
        self._handlers.update((name, module.__dict__.get(name)) for name in hc.CALL_NAMES)
        self._module = module
        if answer_id is None:
            return None
        offers = sorted(name for name in hc.CALL_NAMES if callable(self._handlers.get(name)))
        return {"type": "result", "id": answer_id, "value": {"offers": offers, "bind_core": bound}}

    def _relay_core(self, request: bytes) -> bytes:
        """Send one core request for the plugin and return the daemon's answer.

        ONE RULE for a request made from inside another on the same thread (plugin code that a trace or
        profile function, a signal handler or a finalizer runs): while a core request waits for its
        answer, or while this thread is inside the channel end's own section, a core request is refused at
        the plugin's own call with ``hc.ChannelReentered`` (a ``RuntimeError``) before anything is sent or
        read, so it never waits on the channel or on the end's lock and no answer of it comes late; the
        request the thread was busy with still gets its own answer when the handler or trace function that
        made the nested request catches its refusal, and a request made after it returns is sent as usual
        with the next id. A refusal that a signal handler or a trace function lets escape unwinds the
        waiting request, as any exception raised there does: the waiting request raises it, the call is
        answered ``call_failed`` unless the plugin's own code catches it, the daemon's answer that arrives
        after it is refused ``message_invalid`` (detail ``core: no pending request``), and the host goes
        on. A request is refused as nested only while a wait of this program's
        ``_relay_core`` is still running below it on this thread (its frame is on the stack): a mark left
        set by plugin code that raised at the first or the last line of a wait (a trace function, say) is
        cleared, and the request goes on. A refusal of this request that arrives is raised as
        ``hc.ChannelRefusal`` whatever its code: a code this release does not list is kept as it came
        (``known`` is then False).
        """
        if get_ident() != self._thread:
            raise RuntimeError("core requests run on the plugin dispatch thread")
        if self._core_pending:
            if self._waiting_below():
                raise hc.ChannelReentered(_NESTED)
            # Left set by plugin code that raised at the first or the last line of a wait: no wait runs below.
            self._core_pending = False
        if self._end._is_inside():
            raise hc.ChannelReentered()
        if self._closed:
            raise EOFError("plugin channel ended")
        if type(request) is not bytes:
            raise TypeError("core requests are bytes")
        id_ = next(self._core_ids)
        try:
            self._core_pending = True
            self._channel.send({"type": "core", "id": id_, "bytes_b64": base64.b64encode(request).decode("ascii")})
            while (message := self._read_peer()) is not None:
                kind = message["type"]
                if kind == "core" and message["id"] == id_:
                    return base64.b64decode(message["bytes_b64"])
                if kind == "refusal" and message["id"] == id_:
                    raise hc._read_refusal(message)
                if kind in ("call", "load"):
                    self._deferred.append(message)
                else:
                    self._dispatch(message)
            raise EOFError("plugin channel ended")
        finally:
            self._core_pending = False

    def _waiting_below(self):
        """True while a frame of this program's ``_relay_core`` runs below the caller's own frame on this thread."""
        frame = sys._getframe(2)
        while frame is not None:
            if frame.f_code is _Program._relay_core.__code__ and frame.f_locals.get("self") is self:
                return True
            frame = frame.f_back
        return False



def _unproven_detail(record, missing):
    """The detail of a load refused for the wall: the sentences a person reads (wall_linux.WORDS), as many as
    fit, then the names of what is missing, which always fit and come last."""
    prefixes = (UNREADABLE_DESCRIPTOR + ".", SIGNAL_DESCRIPTOR + ".")
    parts = [part for item in missing for part in item.split(", ") if part]
    descriptor_parts = [part for part in parts if part.startswith(prefixes)]
    ordered_missing = descriptor_parts + [part for part in parts if not part.startswith(prefixes)]
    if type(record) is not dict:  # no record at all (no Linux, or a probe that could not run): the short form
        return ("the wall around this host is not proven, so it loads nothing and runs no plugin code; "
                "missing: " + ", ".join(ordered_missing))
    words = wall_linux.why_not_proven(record) or [wall_linux.WORDS["not_loaded"]]
    if CANARY_LEFT in parts:
        words.insert(1, wall_linux.WORDS["canary_left"])
    descriptor_words = []
    for code, text in ((UNREADABLE_DESCRIPTOR, _UNREADABLE_TEXT), (SIGNAL_DESCRIPTOR, _SIGNAL_TEXT)):
        named = [name.split(".", 1)[1] for name in descriptor_parts if name.startswith(code + ".")]
        if named:
            descriptor_words.append(text.format(descriptors=", ".join(named)))
    writes = record.get("writes") if isinstance(record.get("writes"), dict) else {}
    filtered = [kind for kind in wall_linux.WRITE_KINDS
                if "writes." + kind in parts and writes.get(kind) == "refused_by_filter"]
    if filtered:
        what = (wall_linux.WORDS[filtered[0]] if len(filtered) == 1
                else "%d kinds of write, each named at the end" % len(filtered))
        words.insert(1, _FILTER_ONLY_TEXT.format(what=what, abi=record.get("landlock_abi")))
    if descriptor_words:
        words = descriptor_words + words
    tail = " Missing: " + ", ".join(ordered_missing)
    room = _DETAIL_MAX - len(tail)
    kept = []
    for i, line in enumerate(words):
        rest = len(words) - i - 1
        cost = len(" ".join(kept + [line]))
        if cost + (len(" " + wall_linux.WORDS["more"]) if rest else 0) > room:
            if not kept and cost <= room:
                kept.append(line)
            else:
                kept.append(wall_linux.WORDS["more"])
            break
        kept.append(line)
    text = " ".join(kept)
    return (text[:room] + tail)[-_DETAIL_MAX:] if len(text) > room else text + tail



def start(folder):
    """The entry of START_CODE: run the host with Recursion's own code taken from ``folder``.

    ``folder`` is on the import path already. ``main`` is read here, at the call, so a stand-in for it
    is the one that runs. Once ``main`` returns (the channel has ended), this entry point ends the process
    with ``os._exit(0)``, as ``__main__.py`` does, so a plugin's non-daemon thread or ``atexit`` hook cannot
    outlive the channel; exceptions raised by ``main`` still unwind normally."""
    global _handed_folder
    _handed_folder = folder
    main()
    os._exit(0)


def main(*, gil_probe: GilProbe | None = None) -> dict:
    """Start the stdio host and return its final status to the local caller."""
    _restart_with_clean_environment()
    _close_inherited()
    keep = {"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" and "SYSTEMROOT" in os.environ else {}
    os.environ.clear()
    os.environ.update(keep)
    with _Channel.from_stdio() as channel:
        # The wall comes after the inherited descriptors are shut and the standard ones point at the null
        # device, and before the first message is read or sent: nothing the daemon sends reaches it.
        wall = _wall(channel)
        program = _Program(channel, GilProbe() if gil_probe is None else gil_probe, wall)
        program.serve()
    return program.status()
