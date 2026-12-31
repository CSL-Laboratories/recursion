#!/usr/bin/env python3
"""STAND-IN ENGINE for lane EVAL's runner. Not Claude Code: no model, no network, no credential.

It speaks the stream-json lines the Claude Code adapter reads (``system``, ``assistant``, ``result``;
the same shape as core/recursion_core/daemon/evidence_standin_engine.py, every line marked
``"stand_in_engine": true``) and it EDITS THE WORK TREE as a scripted plan says, so that the runner,
the grader and the calculator can be driven end to end offline. It is an oracle: the plan carries the
task's reference solution. Nothing it produces is a measurement of any engine.

Input: one stream-json user message on stdin (what the adapter sends), then EOF.
Plan: the JSON file named by EVAL_STANDIN_PLAN (written by the runner, one task per file); the trial
number is EVAL_STANDIN_TRIAL (1-based). The plan's ``outcomes`` list picks the behaviour of each trial
(cycling when shorter than the trial number):

  solve    write the reference solution, finish with a success result
  wrong    write the plan's ``wrong`` files, finish with a success result (a false "done")
  idle     change nothing, finish with a success result (a false "done")
  give_up  change nothing, finish with an error result (no claim of being done)
  crash    exit 3 with no result line
  limit    a typed rate-limit error result (as a vendor limit reads)
  auth     a typed sign-in failure result
  hang     start a helper in the same session and sleep until killed

``usage`` in the plan, when present, is put on the result line as Claude Code puts its own (with
``total_cost_usd`` beside it); without it the result carries no usage, so every token count is
unknown (null), never 0.
"""
import json
import os
import posixpath
import stat
import subprocess
import sys
import time

VERSION = "eval-standin/1"
LABEL = "stand-in engine (lane EVAL): not Claude Code; no model, no network, no credential"
BEHAVIOURS = ("solve", "wrong", "idle", "give_up", "crash", "limit", "auth", "hang")
_WIN_REPARSE_POINT = 0x400


def emit(**fields):
    sys.stdout.write(json.dumps({"stand_in_engine": True, **fields}) + "\n")
    sys.stdout.flush()


def _stat_is_link_or_reparse(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_POINT)


def _is_link_or_reparse(name):
    try:
        st = os.lstat(name)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        exc.add_note(f"while inspecting {name!r}")
        raise
    return _stat_is_link_or_reparse(st)


def _chmod_dir_safe(path):
    if os.name != "nt" and hasattr(os, "fchmod") and hasattr(os, "O_NOFOLLOW"):
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_DIRECTORY", 0)
        try:
            fd = os.open(path, flags)
        except PermissionError:
            fd = -1
        if fd >= 0:
            try:
                os.fchmod(fd, 0o700)
            finally:
                os.close(fd)
            return
    st = os.lstat(path)
    if _stat_is_link_or_reparse(st) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"refusing chmod on non-directory {path!r}")
    os.chmod(path, 0o700)


def _remove_link(name, st):
    if os.name == "nt" and stat.S_ISDIR(st.st_mode):
        os.rmdir(name)
    elif os.name == "nt":
        try:
            os.unlink(name)
        except (IsADirectoryError, PermissionError):
            os.rmdir(name)
    else:
        os.unlink(name)


def _unlink_regular(name, st, *, parent=None):
    try:
        os.unlink(name)
        return
    except PermissionError:
        if parent is not None:
            _chmod_dir_safe(parent)
            try:
                os.unlink(name)
                return
            except PermissionError:
                pass
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            raise
        os.chmod(name, 0o600)
        os.unlink(name)


def _remove_tree(root):
    stack = [(root, False, None)]
    while stack:
        current, visited, parent = stack.pop()
        if visited:
            try:
                os.rmdir(current)
            except PermissionError:
                if parent is not None:
                    _chmod_dir_safe(parent)
                    try:
                        os.rmdir(current)
                        continue
                    except PermissionError:
                        pass
                _chmod_dir_safe(current)
                os.rmdir(current)
            continue
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except PermissionError:
            _chmod_dir_safe(current)
            with os.scandir(current) as it:
                entries = list(it)
        stack.append((current, True, parent))
        for entry in entries:
            child = entry.path
            try:
                cst = os.lstat(child)
            except PermissionError:
                _chmod_dir_safe(current)
                cst = os.lstat(child)
            if _stat_is_link_or_reparse(cst):
                try:
                    _remove_link(child, cst)
                except PermissionError:
                    _chmod_dir_safe(current)
                    _remove_link(child, cst)
            elif stat.S_ISDIR(cst.st_mode):
                stack.append((child, False, current))
            else:
                _unlink_regular(child, cst, parent=current)


def _remove(name):
    try:
        st = os.lstat(name)
    except FileNotFoundError:
        return
    if _stat_is_link_or_reparse(st):
        _remove_link(name, st)
    elif stat.S_ISDIR(st.st_mode):
        _remove_tree(name)
    else:
        _unlink_regular(name, st)


def _plain_above(name):
    """True when every folder above ``name`` is a real folder (no file, no link)."""
    parts = name.split("/")
    for i in range(1, len(parts)):
        above = "/".join(parts[:i])
        if _is_link_or_reparse(above) or not os.path.isdir(above):
            return False
    return True


def write_files(files, modes=None):
    """Deletions first, then the files written, so a file replaced by a folder (or the reverse) is laid out
    whatever the order of the plan; what stands in a written path's way is removed, a link never followed."""
    good = {}
    for name, content in (files or {}).items():
        if (not name or name == "." or name.startswith("/") or ".." in name.split("/")
                or any(c in name for c in ("\0", "\\", ":")) or posixpath.normpath(name) != name
                or any(part.lower() in (".git", "git~1") for part in name.split("/"))):
            emit(type="system", subtype="stand_in_bad_path", path=name)
            continue
        good[name] = content
    for name, content in good.items():
        if content is None and _plain_above(name) and os.path.lexists(name):
            _remove(name)
    for name, content in good.items():
        if content is None:
            continue
        parts = name.split("/")
        for i in range(1, len(parts)):
            above = "/".join(parts[:i])
            if _is_link_or_reparse(above) or (os.path.lexists(above) and not os.path.isdir(above)):
                _remove(above)
        if os.path.lexists(name):
            _remove(name)
        folder = os.path.dirname(name)
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(name, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        if modes is not None:
            os.chmod(name, modes.get(name, 0o644))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--version":
        print(VERSION)
        return 0
    emit(type="system", subtype="init", note=LABEL, version=VERSION, pid=os.getpid(), cwd=os.getcwd(),
         tmpdir=os.environ.get("TMPDIR"), xdg_runtime_dir=os.environ.get("XDG_RUNTIME_DIR"),
         dbus_session_bus_address_set="DBUS_SESSION_BUS_ADDRESS" in os.environ,
         effort=os.environ.get("EVAL_STANDIN_EFFORT"))
    prompt = None
    for line in sys.stdin:
        try:
            prompt = json.loads(line)["message"]["content"][0]["text"]
        except (ValueError, KeyError, IndexError, TypeError, RecursionError):
            emit(type="system", subtype="stand_in_bad_input")
    if prompt is None:
        emit(type="result", subtype="error_during_execution", is_error=True, result="stand-in engine got no prompt")
        return 2
    plan = {}
    plan_path = os.environ.get("EVAL_STANDIN_PLAN")
    if plan_path:
        with open(plan_path, encoding="utf-8") as handle:
            plan = json.load(handle)
    number = os.environ.get("EVAL_STANDIN_TRIAL") or "1"
    trial = int(number) if number.isascii() and number.isdigit() else 0
    outcomes = (plan.get("outcomes") or ["idle"]) if isinstance(plan, dict) else None
    # Trial 0 would count back from the end of the list, and one string would be read as its letters.
    if trial < 1 or not isinstance(outcomes, list):
        emit(type="result", subtype="error_during_execution", is_error=True,
             result="stand-in engine got no usable plan or trial number")
        return 2
    behaviour = outcomes[(trial - 1) % len(outcomes)]
    if behaviour not in BEHAVIOURS:
        emit(type="system", subtype="stand_in_unknown_behaviour", behaviour=behaviour)
        behaviour = "give_up"
    emit(type="assistant", message={"content": [{"type": "text",
                                                 "text": f"stand-in engine: trial {trial}, behaviour {behaviour}"}]})
    if behaviour == "crash":
        return 3
    if behaviour == "hang":
        helper = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(3600)"],
                                  stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        emit(type="system", subtype="stand_in_helper", helper_pid=helper.pid,
             note="helper in the engine's own session; it holds stdout until it is killed")
        while True:
            time.sleep(3600)
    if behaviour == "limit":
        emit(type="result", subtype="error_during_execution", is_error=True, error="rate_limit",
             result="stand-in engine: simulated typed limit, no vendor was contacted")
        return 1
    if behaviour == "auth":
        emit(type="result", subtype="error_during_execution", is_error=True, error="authentication_failed",
             result="stand-in engine: simulated sign-in failure, no vendor was contacted")
        return 1
    if behaviour == "give_up":
        emit(type="result", subtype="error_during_execution", is_error=True,
             result="stand-in engine: gave up without changing anything")
        return 1
    if behaviour == "solve":
        write_files(plan.get("solution"), plan.get("modes"))
    elif behaviour == "wrong":
        write_files(plan.get("wrong"))
    result = {"type": "result", "subtype": "success", "is_error": False,
              "result": f"stand-in engine: done ({behaviour})", "num_turns": 1}
    usage = plan.get("usage")
    if isinstance(usage, dict):
        result["usage"] = {k: v for k, v in usage.items() if k != "total_cost_usd"}
        if "total_cost_usd" in usage:
            result["total_cost_usd"] = usage["total_cost_usd"]
    emit(**result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
