"""Source guards always run. Binary guards require the actual extension."""

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

import importlib.util
import os
import re
import shutil
import subprocess
import sysconfig
import tomllib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core import _native
from recursion_core.plugin_security import _native_dispatch as dispatch

HAS_NATIVE = importlib.util.find_spec("csl_recursion_native") is not None
REQUIRE_NATIVE = os.environ.get("RECURSION_REQUIRE_NATIVE") == "1"
NATIVE = REPO / "native"
CRATES = NATIVE / "crates"
SHELL = CRATES / "csl-recursion-native"
WORKFLOW = REPO / ".github/workflows/wave3a-w31a-native.yml"
ALLOCATORS = re.compile(r"\bmi_(malloc|free|zalloc|realloc|calloc)\b|mimalloc|_rjem_|je_malloc", re.I)
ENTRY = "PyInit_csl_recursion_native"


def binary_path():
    spec = importlib.util.find_spec("csl_recursion_native")
    # Maturin can place the binary inside a re-exporting package.
    if spec.submodule_search_locations is not None:
        spec = importlib.util.find_spec("csl_recursion_native.csl_recursion_native")
    return Path(spec.origin)


def run(*argv):
    return subprocess.check_output(argv, text=True, errors="replace", timeout=60)


def dumpbin():
    tool = shutil.which("dumpbin")
    if tool:
        return tool
    root = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio"
    vswhere = root / "Installer/vswhere.exe"
    install = run(vswhere, "-latest", "-products", "*", "-requires",
                  "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath")
    candidates = sorted(Path(install.strip()).glob("VC/Tools/MSVC/*/bin/Hostx64/x64/dumpbin.exe"))
    if not candidates:
        raise AssertionError("dumpbin required for PE export inspection")
    return candidates[-1]


def symbol_report(path):
    if sys.platform == "win32":
        tool = dumpbin()
        exports = run(tool, "/nologo", "/exports", path)
        names = re.findall(r"(?im)^\s*\d+\s+[0-9a-f]+\s+[0-9a-f]+\s+(\S+)", exports)
        report = exports + run(tool, "/nologo", "/dependents", path)
        return set(names), report + path.read_bytes().decode("latin1")
    if sys.platform == "darwin":
        exports = run("nm", "-gU", path)
        names = {line.split()[-1].removeprefix("_") for line in exports.splitlines() if line.strip()}
        return names, exports + run("otool", "-L", path)
    exports = run("nm", "-D", "--defined-only", path)
    names = {line.split()[-1] for line in exports.splitlines() if line.strip()}
    return names, exports + run("readelf", "-d", path)


class SourceGuards(unittest.TestCase):
    def test_required_wheel_present(self):
        if REQUIRE_NATIVE:
            self.assertTrue(HAS_NATIVE, "E_NATIVE_REQUIRED")
            self.assertIsNotNone(_native.probe(), "E_NATIVE_REQUIRED")

    def test_allocation_policy(self):
        bans = tomllib.loads((NATIVE / "deny.toml").read_text("ascii"))["bans"]
        names = {row["crate"] for row in bans["deny"]}
        self.assertLessEqual({"mimalloc", "libmimalloc-sys", "jemallocator", "tikv-jemallocator"}, names)
        wrappers = {row["crate"]: set(row["wrappers"]) for row in bans["deny"] if "wrappers" in row}
        self.assertEqual(wrappers, {
            "pyo3": {"csl-recursion-native"},
            "pyo3-ffi": {"pyo3"},
            "pyo3-macros": {"pyo3"},
            "pyo3-macros-backend": {"pyo3-macros"},
        })
        for path in [*NATIVE.rglob("Cargo.toml"), *NATIVE.rglob("Cargo.lock")]:
            with self.subTest(path=path.name):
                self.assertNotRegex(path.read_text("ascii"), r"(?i)mimalloc|jemalloc|snmalloc")
        guard = (SHELL / "src/alloc_guard.rs").read_text("ascii")
        self.assertRegex(guard, r"#\[global_allocator\]\s+static GLOBAL: std::alloc::System = std::alloc::System;")
        for item in ("try_reserve_exact", "1_048_576", "GuardedBuf::new", "E_ALLOC_BOUND",
                     "PyObject_GetBuffer", "PyBuffer_Release", "pthread_atfork", "OnceLock<()>"):
            self.assertIn(item, guard)

    def test_manifest_and_build_tag(self):
        clippy = dict.fromkeys(("disallowed_methods", "disallowed_types", "undocumented_unsafe_blocks",
                               "multiple_unsafe_ops_per_block", "unwrap_used", "expect_used", "panic"), "deny")
        manifests = list(CRATES.glob("*/Cargo.toml"))
        self.assertEqual(len(manifests), 4)
        for path in manifests:
            manifest = tomllib.loads(path.read_text("ascii"))
            self.assertEqual(manifest["lints"]["clippy"], clippy)
            self.assertEqual(manifest["lints"]["rust"]["unsafe_op_in_unsafe_fn"], "deny")
            self.assertEqual(manifest["lints"]["rust"]["unexpected_cfgs"]["level"], "deny")
            deps = manifest.get("dependencies", {})
            self.assertTrue({"verus", "kani"}.isdisjoint(deps))
            if path.parent != SHELL:
                self.assertNotIn("pyo3", deps)
                continue
            self.assertEqual(manifest["lib"]["crate-type"], ["cdylib"])
            self.assertEqual(deps["pyo3"], {"version": "0.30.1"})
            self.assertEqual(manifest["features"], {"default": [], "extension-module": ["pyo3/extension-module"]})
            self.assertNotIn("abi3", path.read_text("ascii"))
        config = tomllib.loads((NATIVE / "pyproject.toml").read_text("ascii"))
        self.assertEqual(config["tool"]["maturin"]["features"], ["extension-module"])
        lib = (SHELL / "src/lib.rs").read_text("ascii")
        self.assertIn('pub const BUILD_TAG: &str = env!("CSL_BUILD_TAG");', lib)
        self.assertRegex(lib, r"const _: \(\) = assert!\(\s*valid_build_tag\(BUILD_TAG\)")
        validator = lib.split("const fn valid_build_tag", 1)[1].split("}", 1)[0]
        self.assertEqual(re.findall(r'b"([^"]+)"', validator), ["cp312", "cp313", "cp314", "cp314t"])
        self.assertIn("#[pymodule(gil_used = false)]", lib)
        self.assertFalse(list(NATIVE.rglob("build.rs")))
        self.assertFalse(list(NATIVE.rglob("clippy.toml")))

    def test_pybuffer_as_slice_banned(self):
        """AT-W31A-02. Verifier names are matched at identifier boundaries."""
        banned = (
            r"\bPyBuffer(?:\s*::\s*<[^>]*>)?\s*::\s*as_(?:mut_)?slice\b",
            r"\bstatic\s+mut\b|\b(?:GILOnceCell|GILProtected|unsendable)\b",
            r"\b(?:std::)?env::(?:set_var|remove_var)\b|\blibc::(?:v?fork|daemon)\b",
            r"\bMutex::lock\b|\.lock\s*\(|\bRwLock\b",
        )
        allocators, classes = [], []
        for path in CRATES.rglob("*.rs"):
            src = path.read_text("ascii")
            owner = path.relative_to(CRATES).parts[0]
            with self.subTest(file=path):
                for regex in banned:
                    self.assertNotRegex(src, regex)
                if owner != "csl-ring-verus":
                    self.assertNotRegex(src, r"\bverus\s*!|\b(?:vstd|verus_builtin|builtin_macros)::|verus_keep_ghost")
                if owner != "csl-ffi-kani":
                    self.assertNotRegex(src, r"\bkani\s*::|\bcfg\s*\(\s*kani\b")
                if owner != SHELL.name:
                    self.assertNotRegex(src, r"\bpyo3\b|#\[py(?:class|function|module|methods)")
                allocators.extend([path] * len(re.findall(r"#\s*\[\s*global_allocator\s*\]", src)))
                for attr in re.findall(r"#\s*\[\s*pyclass\b[^\]]*\]", src):
                    self.assertRegex(attr, r"\bfrozen\b")
                    classes.append(attr)
        self.assertEqual(allocators, [SHELL / "src/alloc_guard.rs"])
        self.assertEqual(len(classes), 2)
        workflow = WORKFLOW.read_text("ascii")
        self.assertIn('export CLIPPY_CONF_DIR="$RUNNER_TEMP/clippy"', workflow)
        self.assertIn("clippy.toml", workflow)
        for token in ("disallowed-methods", "disallowed-types", "PyBuffer::as_slice", "PyBuffer::as_mut_slice",
                      "std::sync::Mutex::lock", "std::sync::RwLock", "std::env::set_var", "std::env::remove_var",
                      "libc::fork", "libc::vfork", "libc::daemon", "GILOnceCell", "GILProtected"):
            self.assertIn(token, workflow)

    def test_ft_wheel_tag_guard(self):
        """AT-W31A-09. Always exercise both failure modes, including wheel-free CI."""
        with patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="0"):
            for tag in ("cp312-abi3", "cp314" if _native.build_tag() == "cp314t" else "cp314t", None):
                wrong = SimpleNamespace(BUILD_TAG=tag, crc32c_masked=lambda _: -1)
                with self.subTest(tag=tag), patch.dict(sys.modules, {_native.MODULE: wrong}):
                    self.assertFalse(dispatch.native_available())
                    self.assertEqual(dispatch.impl("jcs_canonicalize")(True), b"true")
            with patch.object(_native.importlib, "import_module", side_effect=ImportError("DLL load failed")):
                self.assertFalse(dispatch.native_available())
                self.assertEqual(dispatch.impl("crc32c_masked")(b""), 0xA282EAD8)

    def test_mocked_gil_latch(self):
        with (patch.dict(os.environ, RECURSION_NATIVE="auto"),
              patch.object(dispatch, "_GIL_REENABLED", False),
              patch.object(_native, "probe", return_value=object()),
              patch.object(_native, "free_threaded_build", return_value=True),
              patch.object(sys, "_is_gil_enabled", return_value=True, create=True)):
            with self.assertLogs(dispatch.__name__, level="ERROR") as logs:
                self.assertIs(dispatch.native_available(), False)
                self.assertTrue(dispatch._GIL_REENABLED)
                self.assertIs(dispatch.native_available(), False)
                self.assertEqual(dispatch.impl("crc32c_masked")(b""), 0xA282EAD8)
                with patch.dict(os.environ, RECURSION_NATIVE="1"):
                    self.assertIs(dispatch.native_available(), False)
                    for name in ("crc32c_masked", "spsc_ring"):
                        with self.assertRaisesRegex(dispatch.NativeDispatchError, "E_FT_GIL_REENABLED"):
                            dispatch.impl(name)
            self.assertEqual(len(logs.records), 1)
            self.assertIn("E_FT_GIL_REENABLED", logs.output[0])


@unittest.skipUnless(HAS_NATIVE or REQUIRE_NATIVE, "compiled extension absent")
class BinaryGuards(unittest.TestCase):
    def setUp(self):
        self.assertTrue(HAS_NATIVE, "E_NATIVE_REQUIRED")

    def test_no_exported_allocator_symbols(self):
        """AT-W31A-01. Inspect the binary and its dependencies, including PE strings."""
        SourceGuards("test_allocation_policy").test_allocation_policy()
        path = binary_path()
        self.assertIn(path.suffix, (".pyd", ".so", ".dylib"))
        names, report = symbol_report(path)
        self.assertEqual(names, {ENTRY}, f"E_ABI_SYMBOL_LEAK {names!r}")
        self.assertIsNone(ALLOCATORS.search(report), "E_ABI_SYMBOL_LEAK allocator")

    def test_gil_reenable_tripwire(self):
        """AT-W31A-05."""
        self.assertTrue(binary_path().name.endswith(sysconfig.get_config_var("EXT_SUFFIX")))
        with patch.dict(os.environ, RECURSION_NATIVE="1"):
            module = _native.probe()
            self.assertIsNotNone(module)
            self.assertEqual(module.BUILD_TAG, _native.build_tag())
            self.assertTrue(dispatch.native_available())
            if _native.free_threaded_build():
                env = os.environ.copy()
                env.pop("PYTHON_GIL", None)
                command = [sys.executable, "-X", "utf8", "-B", "-W", "error::RuntimeWarning",
                           "-c", "import sys, csl_recursion_native; assert sys._is_gil_enabled() is False"]
                subprocess.run(command, env=env, check=True, timeout=60)
                with (patch.object(sys, "_is_gil_enabled", return_value=True),
                      patch.object(dispatch, "_GIL_REENABLED", False)):
                    with self.assertRaisesRegex(dispatch.NativeDispatchError, "E_FT_GIL_REENABLED"):
                        dispatch.impl("jcs_parse_strict")


if __name__ == "__main__":
    unittest.main()
