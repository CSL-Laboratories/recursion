"""Offline installed-wheel import and cold-start contracts for the pure Python beta."""

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import sysconfig
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(os.path.realpath(__file__)).parents[1]
VERSION = "0.1.0b1"
STEM = "csl_recursion-" + VERSION
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
SCRIPTS = {
    "recursion": "recursion_core._entrypoints:main",
    "recursiond": "recursion_core._entrypoints:main",
    "recursion-control": "recursion_core.control.__main__:main",
}
EXCLUDED = {"tests", "eval", "conformance", "tools", "scripts", "native"}
PUBLIC = set("""
    approvals child_env control control_transport daemon daemon_install events
    fleet gui hostos mesh plugin_host plugin_security remote routes routing
    sessions settings setup shown_address subscription_routes tui vfs win32 workspace
""".split())
# Shipped modules that cannot be imported elsewhere, with the sys.platform values
# that support them. All other shipped modules must import on every platform.
PLATFORM_ONLY_MODULES = {"recursion_core.win32._api": frozenset({"win32"})}


def _partition_modules(modules, platform):
    """Return the shipped modules to import and to skip on one sys.platform value."""
    stale = PLATFORM_ONLY_MODULES.keys() - modules
    if stale:
        raise AssertionError(f"platform-only modules missing from wheel: {sorted(stale)}")
    skipped = {name for name, supported in PLATFORM_ONLY_MODULES.items() if platform not in supported}
    return modules - skipped, skipped


def _packaging_tool():
    # Use the same offline builder and archive checks as the release gate.
    path = ROOT / "tools" / "check_beta_packaging.py"
    spec = importlib.util.spec_from_file_location("check_beta_packaging", path)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    return tool


def _missing_modules(tool, backend):
    names = EXCLUDED | {"recursion_core." + name for name in EXCLUDED}
    patterns = tool._patterns(backend, "wheel-exclude")
    source = ROOT / backend["module-root"]
    # Probe excluded directory roots directly, including namespace packages.
    for base, dirs, files in os.walk(source / backend["module-name"]):
        folder = Path(base).relative_to(source)
        for name in dirs.copy():
            path = (folder / name).as_posix()
            if name == "__pycache__":
                dirs.remove(name)
            elif tool.REACH.is_excluded(path, patterns):
                names.add(path.replace("/", "."))
                dirs.remove(name)
        for name in files:
            path = (folder / name).as_posix()
            if name.endswith(".py") and tool.REACH.is_excluded(path, patterns):
                names.add(tool.REACH.path_to_module(path)[0])
    return sorted(names)


# Keep the measuring process free of test-runner and reporting imports.
PROBE = r"""
import sys

site, utf8, free, case, *targets = sys.argv[1:]
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
assert sys.flags.utf8_mode == int(utf8)
# -I ignores PYTHONPATH and PYTHONIOENCODING. Apply both explicitly.
sys.path.insert(0, site)
for stream in (sys.stdin, sys.stdout, sys.stderr):
    stream.reconfigure(encoding="ascii", errors="strict")

def check_gil():
    if free == "1":
        # Leave automatic GIL reactivation enabled for incompatible extensions.
        assert "gil" not in sys._xoptions
        assert sys._is_gil_enabled() is False

check_gil()
platform = sys.modules["nt" if sys.platform == "win32" else "posix"]
write_flags = platform.O_WRONLY | platform.O_RDWR | platform.O_CREAT | platform.O_TRUNC | platform.O_APPEND
forbidden = {
    "os.mkdir", "os.remove", "os.rename", "os.rmdir", "os.link", "os.symlink",
    "os.truncate", "os.chmod", "os.chown", "os.utime", "os.chdir", "os.mknod",
    "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork",
    "os.forkpty", "os.spawn", "os.startfile", "_winapi.CreateProcess",
}
violations = []

def audit(event, args):
    if (event.startswith("socket.") or event in forbidden or
            (event == "open" and args[2] & write_flags)):
        violations.append((event, args))
        raise AssertionError(violations)

sys.addaudithook(audit)
optional = {"cryptography", "csl_recursion_native", "pytest", "_pytest", "pip", "setuptools"}
heavy = (
    "sqlite3", "ssl", "http.client", "urllib.request", "multiprocessing",
    "concurrent.futures", "ctypes", "tkinter", "asyncio", "xml", "email",
    "cryptography", "socket", "importlib.metadata", "zipfile",
)

class NoExtras:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.partition(".")[0] in optional:
            raise ModuleNotFoundError(fullname, name=fullname)

def require_missing(name):
    try:
        __import__(name)
    except ModuleNotFoundError as exc:
        assert exc.name == name, (name, exc.name)
    else:
        raise AssertionError("unexpected import: " + name)

def core(name):
    return name.partition(".")[0] == "recursion_core"

assert not any(core(name) for name in sys.modules)
assert optional.isdisjoint(sys.modules)
# A custom finder makes version discovery delegate to importlib.metadata.
# Cold probes rely on -I -S and the verified pure wheel alone.
if case in ("public", "shipped", "missing"):
    sys.meta_path.insert(0, NoExtras())

before = set(sys.modules)
if case == "public":
    name, = targets
    __import__(name)
    assert name in sys.modules
    check_gil()
    if name == "recursion_core._native":
        assert sys.modules[name].probe() is None
    for extra in sorted(optional):
        require_missing(extra)
elif case in ("shipped", "missing", "stdlib"):
    for name in targets:
        # Keep the active module available even if the batch times out.
        print(name, flush=True)
        if case == "missing":
            require_missing(name)
        else:
            __import__(name)
            check_gil()
else:
    sys.argv = [case, "--version"]
    import recursion_core
    check_gil()
    if case != "import":
        target, = targets
        module, attr = target.split(":")
        __import__(module)
        status = getattr(sys.modules[module], attr)(["--version"])
        assert type(status) is int and status == 0, status

after = set(sys.modules)
check_gil()
assert not before - after, before - after
assert not {m for m in after if m.partition(".")[0] in optional}
if case not in ("public", "shipped", "missing"):
    eager = sorted(m for m in after if any(m == h or m.startswith(h + ".") for h in heavy))
    assert not eager, eager

# Do path checks and serialization only after taking the second snapshot.
import os
import json

for name in sorted(filter(core, after)):
    module = sys.modules[name]
    path = os.path.realpath(module.__file__, strict=True)
    base = os.path.join(site, *name.split("."))
    assert path in (base + ".py", os.path.join(base, "__init__.py")), (name, path)
    assert os.path.realpath(module.__spec__.origin, strict=True) == path, name
assert not violations, violations
print(json.dumps(sorted(after - before)))
"""


class BetaInstalledImports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = Path(os.path.realpath(cls.enterClassContext(tempfile.TemporaryDirectory())))
        if tmp.is_relative_to(ROOT):
            raise AssertionError("temporary site must be outside checkout")
        cls.cwd = tmp / "empty"
        cls.cwd.mkdir()
        cls.site = tmp / "site-packages"
        tool = _packaging_tool()
        with (ROOT / "pyproject.toml").open("rb") as handle:
            config = tomllib.load(handle)
        archives, _ = tool._acquire(ROOT, config, tmp, None, None, False)
        if archives.wheel.name != STEM + "-py3-none-any.whl":
            raise AssertionError(archives.wheel.name)
        with zipfile.ZipFile(archives.wheel) as wheel:
            tool._check_wheel(wheel, ROOT, config, STEM + ".dist-info")
            cls.members = set(wheel.namelist())
            wheel.extractall(cls.site)
        cls.project = config["project"]
        cls.missing = _missing_modules(tool, config["tool"]["uv"]["build-backend"])
        cls.entrypoints = set(tool.REACH.DEFAULT_ENTRYPOINTS)
        paths = {p.relative_to(cls.site).as_posix() for p in (cls.site / "recursion_core").rglob("*.py")}
        if paths != {p for p in cls.members if p.endswith(".py")}:
            raise AssertionError("unpacked Python files differ from wheel inventory")
        cls.modules = {tool.REACH.path_to_module(p)[0] for p in paths}
        if len(cls.modules) != len(paths):
            raise AssertionError("multiple wheel files map to the same module")
        cls.public = {".".join(m.split(".")[:2]) for m in cls.modules} | cls.entrypoints

    def probe(self, utf8, case, *targets):
        # Strip both PYTHON_GIL and PYTHONGIL along with other runner settings.
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "RECURSION_"))}
        env.update(PYTHONPATH=str(self.site), PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1",
                   PYTHONIOENCODING="ascii:strict")
        flags = ["-I", "-B", "-S", "-X", "utf8" if utf8 else "utf8=0"]
        self.assertEqual(list(self.cwd.iterdir()), [])
        batch = case in ("shipped", "missing", "stdlib")
        try:
            result = subprocess.run(
                [sys.executable, *flags, "-c", PROBE, self.site, str(utf8), str(int(FREE_THREADED)),
                 case, *targets],
                cwd=self.cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                text=True, encoding="ascii", errors="backslashreplace", timeout=60,
            )
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout or ""
            if isinstance(output, bytes):
                output = output.decode("ascii", "backslashreplace")
            progress = output.splitlines()
            name = targets[0] if targets else "recursion_core"
            if batch and progress:
                name = progress[-1]
            self.fail(f"{case} probe timed out after 60s at {name} (utf8={utf8})")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(list(self.cwd.iterdir()), [])
        lines = result.stdout.splitlines()
        self.assertTrue(lines, "missing module report")
        expected = [VERSION] if case in SCRIPTS else []
        self.assertEqual(lines[:-1], list(targets) if batch else expected)
        return set(json.loads(lines[-1]))

    def test_timeout_reports_active_module(self):
        progress = "first\r\nactive\r\n"
        for output in (progress, progress.encode("ascii")):
            with self.subTest(output=output):
                error = subprocess.TimeoutExpired("probe", 60, output=output)
                with patch.object(subprocess, "run", side_effect=error):
                    with self.assertRaises(AssertionError) as caught:
                        self.probe(1, "shipped", "first", "active", "pending")
                self.assertEqual(str(caught.exception), "shipped probe timed out after 60s at active (utf8=1)")

    def test_winapi_process_launch_blocked(self):
        script = PROBE + '\nsys.audit("_winapi.CreateProcess")'
        with patch(__name__ + ".PROBE", script):
            with self.assertRaises(AssertionError) as caught:
                self.probe(1, "stdlib", "sys")
        self.assertIn("AssertionError: [('_winapi.CreateProcess', ())]", str(caught.exception))

    def test_wheel_inventory(self):
        self.assertEqual(self.project["dependencies"], [])
        self.assertEqual(self.project["scripts"], SCRIPTS)
        self.assertLessEqual(self.entrypoints, self.modules)
        self.assertLessEqual({"recursion_core." + name for name in PUBLIC}, self.modules)
        self.assertIn("recursion_core._native", self.modules)
        self.assertIn("recursion_core.setup.tests", self.missing)
        for path in self.members:
            parts = path.lower().rstrip("/").split("/")
            self.assertFalse(EXCLUDED.intersection(parts), path)
            # control/mcp/tools.py is shipped. The repository's tools tree is not.
            self.assertNotIn(parts[0].split(".")[0], EXCLUDED, path)

    def test_public_imports_without_extras(self):
        for utf8 in (1, 0):
            for name in sorted(self.public):
                with self.subTest(utf8=utf8, module=name):
                    self.assertIn(name, self.probe(utf8, "public", name))

    def test_platform_partition(self):
        api = "recursion_core.win32._api"
        for platform, expected in (("win32", set()), ("linux", {api}), ("darwin", {api})):
            with self.subTest(platform=platform):
                selected, skipped = _partition_modules(self.modules, platform)
                self.assertEqual(skipped, expected)
                self.assertEqual(selected, self.modules - expected)
                with self.assertRaisesRegex(AssertionError, re.escape(api)):
                    _partition_modules(self.modules - {api}, platform)

    def test_all_shipped_imports(self):
        selected, skipped = _partition_modules(self.modules, sys.platform)
        for utf8 in (1, 0):
            with self.subTest(utf8=utf8):
                delta = self.probe(utf8, "shipped", *sorted(selected))
                loaded = {m for m in delta if m.split(".")[0] == "recursion_core"}
                self.assertEqual(loaded, selected)
                self.assertEqual(self.modules - loaded, skipped)
            for name in sorted(skipped):
                # A skip is valid only while the module's own import still fails here.
                failure = re.escape(name.replace(".", "/")) + r'\.py", line \d+, in <module>'
                with self.subTest(utf8=utf8, skipped=name):
                    with self.assertRaisesRegex(AssertionError, failure):
                        self.probe(utf8, "shipped", name)

    def test_excluded_imports(self):
        for utf8 in (1, 0):
            with self.subTest(utf8=utf8):
                self.probe(utf8, "missing", *self.missing)

    def test_cold_import(self):
        for utf8 in (1, 0):
            with self.subTest(utf8=utf8):
                self.assertEqual(self.probe(utf8, "import"), {"recursion_core"})

    def test_cold_versions(self):
        # Measure stdlib dependencies separately on this interpreter. Their
        # transitive imports differ between CPython versions and platforms.
        for utf8 in (1, 0):
            cli = self.probe(utf8, "stdlib", "__future__", "argparse", "json", "os", "sysconfig")
            control = self.probe(utf8, "stdlib", "os")
            for command, target in SCRIPTS.items():
                with self.subTest(utf8=utf8, command=command):
                    if command == "recursion-control":
                        expected = control | {"recursion_core", "recursion_core.control",
                                              "recursion_core.control.__main__"}
                    else:
                        expected = cli | {"recursion_core", "recursion_core._entrypoints"}
                    delta = self.probe(utf8, command, target)
                    self.assertEqual(delta, expected, f"{command} added {len(delta)} modules: {sorted(delta)}")


if __name__ == "__main__":
    unittest.main()
