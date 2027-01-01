#!/usr/bin/env python3
"""A53 dual-runtime check: one checkout, two CPython lanes, the same answers.

contract/PRODUCT.pin.json names the product contract; its A53 sets the runtimes. The primary lane is
CPython 3.12 to 3.14 built with the GIL. The opt-in lane is free-threaded CPython 3.14 (3.14t) started
with -X gil=0. This check starts each named interpreter on one probe and compares what they report.
Deterministic and provider-free; it never touches the network. Run from the repository root:

    python -X utf8 -B tools/check_a53_dual_runtime.py --gil PATH --free-threaded PATH
    python -X utf8 -B tools/check_a53_dual_runtime.py --gil PATH --free-threaded PATH --json

Each lane runs the probe isolated (-I -X utf8 -B) with core/ first on its path; the free-threaded lane
adds -X gil=0. The probe reads the interpreter with recursion_core.plugin_security.runtime.runtime_report(),
imports every module the wheel ships, and reads the interpreter again. The modules the wheel ships are the
.py files under core/recursion_core that the wheel-exclude rules of pyproject.toml keep, less the
__main__ modules (importing one would start its program). The check fails when:

* the product pin is malformed or not pinned (tools/check_product_pin.py gives the reason);
* the GIL lane is not CPython 3.12 to 3.14 built with the GIL, or its GIL is off;
* the free-threaded lane is not CPython 3.14 built free-threaded, started with -X gil=0, with the GIL
  off both before and after the imports;
* a lane is below the requires-python floor of pyproject.toml, or imports no module at all;
* the lanes disagree on a module: one imports it and the other raises, or they raise different errors.

A module that raises alike in both lanes (a POSIX-only import on Windows, say) is reported, not failed:
this check is about the two runtimes agreeing, and the platform tests own each platform. A pass does not
accept, admit or bind the contract, and it does not start the daemon.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import re
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(os.path.abspath(__file__)).parent.parent
CORE = ROOT / "core"
PACKAGE = "recursion_core"
PYPROJECT = ROOT / "pyproject.toml"

_SPEC = importlib.util.spec_from_file_location("check_product_pin", ROOT / "tools" / "check_product_pin.py")
pin_check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pin_check)
PIN = pin_check.PIN
_SPEC = importlib.util.spec_from_file_location("_a53_ci_parallel", ROOT / "tools" / "_ci_parallel.py")
_TREES = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_TREES)
_DEFAULT_RUN = subprocess.run

GIL = "GIL"
FREE_THREADED = "free-threaded"
LANES = (GIL, FREE_THREADED)
GIL_VERSIONS = ((3, 12), (3, 14))  # the primary lane, both ends included
FREE_THREADED_VERSION = (3, 14)
PROBE_TIMEOUT_SECONDS = 300
MARKER = "A53-PROBE "
_FLOOR = re.compile(r">=\s*(\d+)\.(\d+)(?:\.(\d+))?")

# The probe each lane runs: argv is [core folder, pin file]; stdin is the JSON list of module names.
PROBE = r"""
import contextlib, hashlib, importlib, io, json, sys
core, pin = sys.argv[1], sys.argv[2]
sys.path.insert(0, core)
from recursion_core.plugin_security import runtime
names = json.loads(sys.stdin.read())
before = runtime.runtime_report()
modules = {}
with contextlib.redirect_stdout(io.StringIO()):
    for name in names:
        try:
            importlib.import_module(name)
        except (Exception, SystemExit) as exc:
            modules[name] = type(exc).__name__
        else:
            modules[name] = "ok"
after = runtime.runtime_report()
with open(pin, "rb") as handle:
    digest = hashlib.sha256(handle.read()).hexdigest()
print("A53-PROBE " + json.dumps({"before": before, "after": after, "modules": modules, "pin_sha256": digest},
                                sort_keys=True))
"""


def strict_json(text: str) -> object:
    """json.loads that refuses what it would hide: a repeated key, NaN, an infinity, endless nesting."""
    def pairs(items):
        out = dict(items)
        if len(out) != len(items):
            raise ValueError("a JSON object repeats a key")
        return out

    def constant(token):
        raise ValueError(f"{token} is not a JSON number")

    def number(token):
        value = float(token)
        return value if math.isfinite(value) else constant(token)

    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=constant, parse_float=number)
    except RecursionError:
        raise ValueError("the JSON is nested too deeply") from None


def _dotted(version) -> str:
    return ".".join(str(part) for part in version)


def _pattern(glob: str) -> re.Pattern:
    """A wheel-exclude glob as a regular expression over posix paths: '**/' is any folders, '*' and '?'
    stay inside one path segment."""
    out, i = [], 0
    while i < len(glob):
        if glob.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif glob[i] == "*":
            out.append("[^/]*")
            i += 1
        elif glob[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(glob[i]))
            i += 1
    return re.compile("".join(out))


def excluded(path: str, globs) -> bool:
    """True when a glob matches the posix path or one of its parent folders (a matched folder takes
    everything under it, as the build backend does)."""
    globs = [globs] if isinstance(globs, str) else globs  # one glob, not a list of its characters
    parts = path.split("/")
    candidates = ["/".join(parts[:end]) for end in range(1, len(parts) + 1)]
    return any(_pattern(glob).fullmatch(candidate) for glob in globs for candidate in candidates)


def wheel_excludes(pyproject: Path = PYPROJECT) -> list[str]:
    with open(pyproject, "rb") as handle:
        globs = tomllib.load(handle)["tool"]["uv"]["build-backend"]["wheel-exclude"]
    if type(globs) is not list or not all(type(glob) is str for glob in globs):
        raise ValueError("wheel-exclude must be a list of strings")
    return globs


def shipped_modules(core: Path = CORE, globs=None) -> list[str]:
    """The dotted names of the modules the wheel ships, less the __main__ modules, sorted."""
    def onerror(error: OSError) -> None:
        raise error

    globs = wheel_excludes() if globs is None else globs
    names = []
    for dirpath, dirnames, filenames in os.walk(core / PACKAGE, onerror=onerror):
        dirnames[:] = sorted(name for name in dirnames if name != "__pycache__")
        for filename in filenames:
            if not filename.endswith(".py") or filename == "__main__.py":
                continue
            rel = Path(dirpath, filename).relative_to(core).as_posix()
            if excluded(rel, globs):
                continue
            dotted = rel[: -len(".py")].replace("/", ".")
            names.append(dotted[: -len(".__init__")] if dotted.endswith(".__init__") else dotted)
    return sorted(names)


def requires_python_floor(text: object):
    """The floor of a requires-python of the one form '>=X.Y' or '>=X.Y.Z', as a tuple; None otherwise."""
    match = _FLOOR.fullmatch(text.strip()) if isinstance(text, str) else None
    return None if match is None else tuple(int(group) for group in match.groups() if group is not None)


def lane_argv(python: str, lane: str, core: Path = CORE, pin: Path = PIN) -> list[str]:
    gil_off = ["-X", "gil=0"] if lane == FREE_THREADED else []
    return [python, "-I", "-X", "utf8", "-B", *gil_off, "-c", PROBE, str(core), str(pin)]


def _run_probe(argv: list[str], text: str, timeout: float) -> subprocess.CompletedProcess:
    """Run one probe. A probe that runs out of time is ended with every process it started."""
    if subprocess.run is not _DEFAULT_RUN:  # a caller's own runner, as in tools/_ci_parallel.py
        return subprocess.run(argv, input=text, capture_output=True, text=True, encoding="utf-8",
                              errors="backslashreplace", timeout=timeout)
    done = _TREES.run_captured_tree(argv, timeout=timeout, stdin=text.encode("utf-8"))
    out, err = (raw.decode("utf-8", "backslashreplace").replace("\r\n", "\n") for raw in (done.stdout, done.stderr))
    return subprocess.CompletedProcess(argv, done.returncode, out, err)


def run_lane(python: str, lane: str, modules: list[str], *, core: Path = CORE, pin: Path = PIN,
             timeout: int = PROBE_TIMEOUT_SECONDS):
    """(report, None) from one lane's probe, or (None, the reason it gave no report)."""
    try:
        timeout = _TREES.checked_timeout(timeout)
        done = _run_probe(lane_argv(python, lane, core, pin), json.dumps(modules), timeout)
    except subprocess.TimeoutExpired:
        return None, f"{lane} lane: the probe ran past {timeout} seconds"
    except (OSError, ValueError) as exc:
        return None, f"{lane} lane: cannot start {python!a}: {exc}"
    if done.returncode != 0:
        tail = " | ".join(done.stderr.strip().splitlines()[-3:]) or "no output"
        return None, f"{lane} lane: the probe exited {done.returncode}: {tail}"
    lines = [line for line in done.stdout.splitlines() if line.startswith(MARKER)]
    if len(lines) > 1:  # an imported module can print a line of its own, also at exit
        return None, f"{lane} lane: the probe gave {len(lines)} reports, not one"
    try:
        report = strict_json(lines[0][len(MARKER):])
    except (IndexError, ValueError):
        return None, f"{lane} lane: the probe gave no report"
    return report, None


def _valid_runtime(state: dict) -> bool:
    version = state["version"]
    return (type(state["implementation"]) is str
            and type(version) is list and len(version) >= 2 and all(type(part) is int for part in version)
            and type(state["gil_enabled"]) is bool and type(state["free_threaded_build"]) is bool
            and (state["gil_xoption"] is None or type(state["gil_xoption"]) is str))


def lane_errors(lane: str, report: object, floor: tuple) -> list[str]:
    """Every way one lane's report breaks A53; empty means the lane is what A53 names."""
    name = f"{lane} lane"
    try:
        before, after, modules = report["before"], report["after"], report["modules"]
        if not (_valid_runtime(before) and _valid_runtime(after) and type(report["pin_sha256"]) is str
                and type(modules) is dict and all(type(k) is str and type(v) is str for k, v in modules.items())):
            raise TypeError
    except (KeyError, TypeError):
        return [f"{name}: the probe report is malformed"]
    implementation, version = before["implementation"], tuple(before["version"])
    states = (("before the imports", before["gil_enabled"]), ("after the imports", after["gil_enabled"]))
    free_threaded_build, gil_xoption = before["free_threaded_build"], before["gil_xoption"]
    out = []
    if implementation != "cpython":
        out.append(f"{name}: {implementation} is not CPython")
    padded = max(len(version), len(floor))
    if version + (0,) * (padded - len(version)) < floor + (0,) * (padded - len(floor)):
        out.append(f"{name}: {_dotted(version)} is below requires-python >={_dotted(floor)}")
    if lane == GIL:
        low, high = GIL_VERSIONS
        if not low <= version[:2] <= high:
            out.append(f"{name}: {_dotted(version)} is outside {_dotted(low)} to {_dotted(high)}")
        if free_threaded_build:
            out.append(f"{name}: a free-threaded build; this lane is a GIL build")
        out.extend(f"{name}: the GIL is off {when}" for when, enabled in states if not enabled)
    else:
        if version[:2] != FREE_THREADED_VERSION:
            out.append(f"{name}: {_dotted(version)} is not {_dotted(FREE_THREADED_VERSION)}")
        if not free_threaded_build:
            out.append(f"{name}: not a free-threaded build")
        if gil_xoption != "0":
            out.append(f"{name}: not started with -X gil=0")
        out.extend(f"{name}: the GIL is on {when}" for when, enabled in states if enabled)
    if "ok" not in modules.values():
        out.append(f"{name}: the probe imported no module")
    return out


def parity_errors(gil_report: dict, free_threaded_report: dict) -> list[str]:
    """Every module (and the pin) the two lanes disagree on; empty means they agree."""
    out = []
    if gil_report["pin_sha256"] != free_threaded_report["pin_sha256"]:
        out.append("the lanes read different product pin bytes")
    left, right = gil_report["modules"], free_threaded_report["modules"]
    for module in sorted(set(left) | set(right)):
        here, there = left.get(module, "absent"), right.get(module, "absent")
        if here != there:
            out.append(f"{module}: {here} in the {GIL} lane, {there} in the {FREE_THREADED} lane")
    return out


def check(gil_python: str, free_threaded_python: str, *, pin_path: Path = PIN, core: Path = CORE,
          pyproject: Path = PYPROJECT) -> dict:
    """The whole check as plain values: {"problems": [...], "pin": ..., "lanes": ..., "alike": [...]}."""
    result = {"problems": [], "pin": None, "lanes": {}, "alike": []}
    try:
        if not stat.S_ISREG(os.lstat(pin_path).st_mode):  # a FIFO would hold the check forever
            raise OSError("not a regular file")
        pin_bytes = Path(pin_path).read_bytes()
        pin = strict_json(pin_bytes.decode("utf-8"))
    except (OSError, ValueError) as exc:
        result["problems"].append(f"cannot read {pin_path}: {exc}")
        return result
    problems = pin_check.errors(pin)
    if not problems and pin.get("status") != "pinned":
        problems = [f"the product pin is {pin.get('status')}: no pinned contract names the runtimes"]
    if problems:
        result["problems"].extend(f"product pin: {problem}" for problem in problems)
        return result
    result["pin"] = {"commit": pin["commit"], "sha256": pin["sha256"],
                     "file_sha256": hashlib.sha256(pin_bytes).hexdigest()}
    try:
        with open(pyproject, "rb") as handle:
            requires = tomllib.load(handle)["project"].get("requires-python")
        globs = wheel_excludes(pyproject)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        result["problems"].append(f"cannot read the wheel rules of {pyproject}: {type(exc).__name__}: {exc}")
        return result
    floor = requires_python_floor(requires)
    if floor is None:
        result["problems"].append(f"pyproject.toml requires-python {requires!r} is not one '>=X.Y' floor")
        return result
    try:
        modules = shipped_modules(core, globs)
    except OSError as exc:
        result["problems"].append(f"cannot enumerate shipped modules: {exc}")
        return result
    expected = set(modules)
    reports = {}
    for lane, python in ((GIL, gil_python), (FREE_THREADED, free_threaded_python)):
        report, problem = run_lane(python, lane, modules, core=core, pin=pin_path)
        if problem:
            result["problems"].append(problem)
            continue
        reports[lane] = report
        result["lanes"][lane] = {"python": python, "runtime": report.get("before") if isinstance(report, dict) else None}
        errors = lane_errors(lane, report, floor)
        result["problems"].extend(errors)
        if not errors and report["modules"].keys() != expected:
            found = report["modules"].keys()
            result["problems"].append(f"{lane} lane: missing modules {sorted(expected - found)}, "
                                      f"unexpected modules {sorted(found - expected)}")
    if len(reports) == len(LANES) and not result["problems"]:
        result["problems"].extend(parity_errors(reports[GIL], reports[FREE_THREADED]))
        if reports[GIL]["pin_sha256"] != result["pin"]["file_sha256"]:
            result["problems"].append("the lanes read other product pin bytes than this check")
        result["alike"] = sorted(module for module, outcome in reports[GIL]["modules"].items() if outcome != "ok")
        result["modules"] = len(modules)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gil", required=True, help="a CPython 3.12 to 3.14 interpreter built with the GIL")
    parser.add_argument("--free-threaded", required=True, help="a free-threaded CPython 3.14 interpreter")
    parser.add_argument("--pin", type=Path, default=PIN)
    parser.add_argument("--json", action="store_true", help="print the whole result as one JSON object")
    args = parser.parse_args(argv)
    result = check(args.gil, args.free_threaded, pin_path=args.pin)
    if args.json:
        print(pin_check._printable(json.dumps(result, sort_keys=True)))
        return 1 if result["problems"] else 0
    if result["problems"]:
        for problem in result["problems"]:
            print(pin_check._printable(f"FAIL: {problem}"))
        return 1
    for module in result["alike"]:
        print(f"NOTE: {module} raises alike in both lanes on this system")
    gil, free = result["lanes"][GIL]["runtime"], result["lanes"][FREE_THREADED]["runtime"]
    print(f"PASS: A53 lanes agree on {result['modules']} modules "
          f"({GIL}: CPython {_dotted(gil['version'])}; {FREE_THREADED}: CPython {_dotted(free['version'])} "
          f"-X gil=0, GIL off); product pin {result['pin']['commit'][:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
