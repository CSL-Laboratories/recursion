"""Contract tests for zero-importlib.metadata cold-boot version lookup."""

from __future__ import annotations

import importlib.metadata
import json
import os
import pathlib
import subprocess
import sys
import sysconfig
import tempfile
import unittest
import zipfile
from unittest import mock

import recursion_core

CORE = pathlib.Path(__file__).resolve().parents[3]
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
HEAVY = ("importlib.metadata", "zipfile", "email", "inspect", "pathlib", "shutil", "re")


def _fresh_json(code: str, extra_args: tuple[str, ...] = ()) -> dict:
    flags = ["-I", "-S", "-B", *(["-X", "gil=0"] if FREE_THREADED else [])]
    script = f"import sys\n{code}\nimport json as _json\nprint(_json.dumps(_RESULT))\n"
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"})
    proc = subprocess.run(
        [sys.executable, *flags, "-c", script, str(CORE), *extra_args],
        capture_output=True, text=True, cwd=str(CORE), env=env, timeout=120,
    )
    if proc.returncode != 0:
        raise AssertionError(f"child exited {proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _write_dist_info(site_dir: str, dirname: str, metadata: str | bytes) -> None:
    dist_dir = os.path.join(site_dir, dirname)
    os.makedirs(dist_dir, exist_ok=True)
    meta_path = os.path.join(dist_dir, "METADATA")
    mode = "wb" if isinstance(metadata, bytes) else "w"
    kwargs = {} if isinstance(metadata, bytes) else {"encoding": "utf-8", "newline": ""}
    with open(meta_path, mode, **kwargs) as handle:
        handle.write(metadata)


class FastVersionColdBootTests(unittest.TestCase):
    def test_installed_dist_info_reads_version_without_importing_heavy_stdlib(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fast_ver_") as td:
            _write_dist_info(
                td, "csl_recursion-0.1.0b1.dist-info",
                "Metadata-Version: 2.3\r\nName: csl-recursion\r\nVersion: 0.1.0b1\r\n\r\nVersion: 9.9.9\r\n",
            )
            missing_dir = os.path.join(td, "does_not_exist")
            got = _fresh_json(
                "sys.path[:0] = [sys.argv[1], sys.argv[3], sys.argv[2]]\n"
                "import recursion_core\n"
                "ver = recursion_core.__version__\n"
                f"loaded = [m for m in {HEAVY!r} if m in sys.modules]\n"
                "mod_count = len(sys.modules)\n"
                "import importlib.metadata as md\n"
                "_RESULT = {'ver': ver, 'loaded': loaded, 'mods': mod_count, 'ref': md.version(recursion_core.DISTRIBUTION)}",
                (td, missing_dir),
            )
            self.assertEqual(got["ver"], "0.1.0b1")
            self.assertEqual(got["ref"], "0.1.0b1")
            self.assertEqual(got["loaded"], [])
            self.assertLessEqual(got["mods"], 38)

    def test_case_insensitive_normalized_names_and_missing_dist_match_importlib_metadata(self) -> None:
        cases = (
            ("CSL_Recursion-0.1.0b1.dist-info", "csl-recursion", "0.1.0b1"),
            ("csl.recursion-0.1.0b1.dist-info", "CSL_Recursion", "0.1.0b1"),
            ("csl_recursion.dist-info", "csl.recursion", "0.1.0b1"),
            ("CSL-Recursion-0.1.0b1.dist-info", "csl-recursion", "0+unknown"),
            ("other_pkg-9.9.9.dist-info", "other-pkg", "0+unknown"),
        )
        for dirname, hdr_name, expected in cases:
            with self.subTest(dirname=dirname), tempfile.TemporaryDirectory(prefix="fast_norm_") as td:
                _write_dist_info(td, dirname, f"Metadata-Version: 2.1\nName: {hdr_name}\nVersion: 0.1.0b1\n")
                got = _fresh_json(
                    "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                    "import recursion_core\n"
                    "ver = recursion_core.__version__\n"
                    f"loaded = [m for m in {HEAVY!r} if m in sys.modules]\n"
                    "import importlib.metadata as md\n"
                    "try: ref = md.version(recursion_core.DISTRIBUTION)\n"
                    "except md.PackageNotFoundError: ref = recursion_core.UNKNOWN_VERSION\n"
                    "_RESULT = {'ver': ver, 'loaded': loaded, 'ref': ref}",
                    (td,),
                )
                self.assertEqual(got, {"ver": expected, "loaded": [], "ref": expected})

    def test_mismatched_name_corrupt_metadata_zip_egg_and_missing_version_warning(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fast_mismatch_") as td:
            _write_dist_info(
                td, "csl_recursion-0.1.0b1.dist-info",
                "Metadata-Version: 2.1\nName: other-pkg\nVersion: 9.9.9\n",
            )
            got = _fresh_json(
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "ver = recursion_core.__version__\n"
                "used_md = 'importlib.metadata' in sys.modules\n"
                "import importlib.metadata as md\n"
                "_RESULT = {'ver': ver, 'used_md': used_md, 'ref': md.version(recursion_core.DISTRIBUTION)}",
                (td,),
            )
            self.assertTrue(got["used_md"])
            self.assertEqual(got["ver"], got["ref"])

        with tempfile.TemporaryDirectory(prefix="fast_badutf8_") as td:
            _write_dist_info(
                td, "csl_recursion-0.1.0b1.dist-info",
                b"Metadata-Version: 2.1\nName: csl-recursion\nVersion: 0.1.0b1\n\nbody \xff\xfe\n",
            )
            got = _fresh_json(
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "_RESULT = {'ver': recursion_core.__version__}",
                (td,),
            )
            self.assertEqual(got["ver"], recursion_core.UNKNOWN_VERSION)

        with tempfile.TemporaryDirectory(prefix="fast_nover_") as td:
            _write_dist_info(td, "csl_recursion-0.1.0b1.dist-info", "Name: csl-recursion\n")
            got = _fresh_json(
                "import warnings\n"
                "warnings.simplefilter('error', DeprecationWarning)\n"
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "try:\n"
                "    val = recursion_core.__version__\n"
                "    warned = False\n"
                "except DeprecationWarning:\n"
                "    val, warned = None, True\n"
                "_RESULT = {'val': val, 'warned': warned, 'used_md': 'importlib.metadata' in sys.modules}",
                (td,),
            )
            self.assertTrue(got["used_md"])
            self.assertTrue(got["warned"])

        with tempfile.TemporaryDirectory(prefix="fast_zip_") as td:
            zip_path, later_dir = os.path.join(td, "early.zip"), os.path.join(td, "later")
            os.makedirs(later_dir)
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr(
                    "csl_recursion-1.2.3.dist-info/METADATA",
                    "Metadata-Version: 2.1\nName: csl-recursion\nVersion: 1.2.3\n",
                )
            _write_dist_info(
                later_dir, "csl_recursion-0.1.0.dist-info",
                "Metadata-Version: 2.1\nName: csl-recursion\nVersion: 0.1.0\n",
            )
            got = _fresh_json(
                "sys.path[:0] = [sys.argv[1], sys.argv[2], sys.argv[3]]\n"
                "import recursion_core\n"
                "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}",
                (zip_path, later_dir),
            )
            self.assertEqual(got, {"ver": "1.2.3", "used_md": True})

        with tempfile.TemporaryDirectory(prefix="fast_egg_") as td:
            with open(os.path.join(td, "csl_recursion-2.0.0.egg-info"), "w", encoding="utf-8") as handle:
                handle.write("Metadata-Version: 2.1\nName: csl-recursion\nVersion: 2.0.0\n")
            got = _fresh_json(
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}",
                (td,),
            )
            self.assertEqual(got, {"ver": "2.0.0", "used_md": True})

    def test_wrapped_path_finder_descriptors_and_path_errors_match_stdlib(self) -> None:
        # Decorated PathFinder.find_distributions using functools.wraps must not be bypassed.
        got_wrap = _fresh_json(
            "import functools\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import recursion_core\n"
            "pf = sys.modules['_frozen_importlib_external'].PathFinder\n"
            "class _D:\n    version = '7.8.9'\n"
            "@functools.wraps(pf.find_distributions)\n"
            "def _custom(context=None): return [_D()]\n"
            "pf.find_distributions = staticmethod(_custom)\n"
            "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}"
        )
        self.assertEqual(got_wrap, {"ver": "7.8.9", "used_md": True})

        # Filename-preserving in-place __code__ replacement on PathFinder.find_distributions must delegate.
        got_code = _fresh_json(
            "sys.path.insert(0, sys.argv[1])\n"
            "import recursion_core\n"
            "pf = sys.modules['_frozen_importlib_external'].PathFinder\n"
            "fn = pf.find_distributions\n"
            "def _custom(*a, **kw): return [type('_D', (), {'version': '7.8.9'})()]\n"
            "fn.__code__ = _custom.__code__.replace(co_filename=fn.__code__.co_filename)\n"
            "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}"
        )
        self.assertEqual(got_code, {"ver": "7.8.9", "used_md": True})

        # Rebinding PathFinder.find_distributions as classmethod(fn) must delegate and raise TypeError.
        got_cm = _fresh_json(
            "sys.path.insert(0, sys.argv[1])\n"
            "import recursion_core\n"
            "pf = sys.modules['_frozen_importlib_external'].PathFinder\n"
            "pf.find_distributions = classmethod(pf.find_distributions)\n"
            "try:\n"
            "    recursion_core.__version__\n"
            "    raised = None\n"
            "except TypeError:\n"
            "    raised = 'TypeError'\n"
            "_RESULT = {'raised': raised, 'used_md': 'importlib.metadata' in sys.modules}"
        )
        self.assertEqual(got_cm, {"raised": "TypeError", "used_md": True})

        # Custom descriptor whose metaclass __eq__ raises OSError must not fail preflight.
        got_meta_eq = _fresh_json(
            "sys.path.insert(0, sys.argv[1])\n"
            "import recursion_core\n"
            "pf = sys.modules['_frozen_importlib_external'].PathFinder\n"
            "def _custom(*a, **kw): return [type('_D', (), {'version': '7.8.9'})()]\n"
            "class _Meta(type):\n"
            "    def __eq__(self, other): raise OSError('unexpected_eq')\n"
            "class _Desc(metaclass=_Meta):\n"
            "    def __get__(self, obj, owner): return _custom\n"
            "pf.find_distributions = _Desc()\n"
            "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}"
        )
        self.assertEqual(got_meta_eq, {"ver": "7.8.9", "used_md": True})

        # Late/early raising @property find_distributions and stateful descriptor finders.
        with tempfile.TemporaryDirectory(prefix="fast_finders_") as td:
            _write_dist_info(
                td, "csl_recursion-0.1.0b1.dist-info",
                "Metadata-Version: 2.1\nName: csl-recursion\nVersion: 0.1.0b1\n",
            )
            got_late = _fresh_json(
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "class _Late:\n"
                "    def find_spec(self, *a): return None\n"
                "    @property\n"
                "    def find_distributions(self): raise OSError('late_unavailable')\n"
                "sys.meta_path.append(_Late())\n"
                "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}",
                (td,),
            )
            self.assertEqual(got_late, {"ver": "0.1.0b1", "used_md": True})

            got_early = _fresh_json(
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "class _Early:\n"
                "    def find_spec(self, *a): return None\n"
                "    @property\n"
                "    def find_distributions(self): raise OSError('early_unavailable')\n"
                "sys.meta_path.insert(0, _Early())\n"
                "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}",
                (td,),
            )
            self.assertEqual(got_early, {"ver": "0+unknown", "used_md": True})

            # Scan-specific PermissionError delegates to stdlib (os.listdir) and finds installed version.
            got_perm = _fresh_json(
                "import os\n"
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "orig_scandir = os.scandir\n"
                "def _denied(p):\n"
                "    if p == sys.argv[2]: raise PermissionError('denied')\n"
                "    return orig_scandir(p)\n"
                "os.scandir = _denied\n"
                "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}",
                (td,),
            )
            self.assertEqual(got_perm, {"ver": "0.1.0b1", "used_md": True})

            # Mixed FileNotFoundError+ValueError and NotADirectoryError+ValueError must delegate, not skip.
            for base_exc in ("FileNotFoundError", "NotADirectoryError"):
                got_mixed = _fresh_json(
                    "import os\n"
                    "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                    "import recursion_core\n"
                    f"class _Mixed({base_exc}, ValueError): pass\n"
                    "orig_scandir = os.scandir\n"
                    "def _mixed(p):\n"
                    "    if p == sys.argv[2]: raise _Mixed('mixed')\n"
                    "    return orig_scandir(p)\n"
                    "os.scandir = _mixed\n"
                    "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}",
                    (td,),
                )
                self.assertEqual(got_mixed, {"ver": "0.1.0b1", "used_md": True})

            # Raising str subclass in co_name or nested co_consts must delegate without calling __eq__.
            got_co_name = _fresh_json(
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "class _S(str):\n"
                "    def __eq__(self, other): raise OSError('co_eq')\n"
                "fn = sys.modules['_frozen_importlib_external'].PathFinder.find_distributions\n"
                "fn.__code__ = fn.__code__.replace(co_name=_S(fn.__code__.co_name))\n"
                "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}",
                (td,),
            )
            self.assertEqual(got_co_name, {"ver": "0.1.0b1", "used_md": True})

            got_const_doc = _fresh_json(
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "class _S(str):\n"
                "    def __eq__(self, other): raise OSError('const_eq')\n"
                "fn = sys.modules['_frozen_importlib_external'].PathFinder.find_distributions\n"
                "consts = (_S(fn.__code__.co_consts[0]), *fn.__code__.co_consts[1:])\n"
                "fn.__code__ = fn.__code__.replace(co_consts=consts)\n"
                "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}",
                (td,),
            )
            self.assertEqual(got_const_doc, {"ver": "0.1.0b1", "used_md": True})

            got_nested_const = _fresh_json(
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "class _S(str):\n"
                "    def __eq__(self, other): raise OSError('nested_const_eq')\n"
                "fn = sys.modules['_frozen_importlib_external'].PathFinder.find_distributions\n"
                "consts = tuple((tuple(_S(x) for x in c) if type(c) is tuple else c) for c in fn.__code__.co_consts)\n"
                "fn.__code__ = fn.__code__.replace(co_consts=consts)\n"
                "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}",
                (td,),
            )
            self.assertEqual(got_nested_const, {"ver": "0+unknown", "used_md": True})

            # Raising or falsy dict subclass on fn.__dict__ must delegate without calling __bool__/__len__.
            for body in (
                "def __bool__(self): raise OSError('dict_bool')",
                "def __bool__(self): return False",
                "def __len__(self): raise OSError('dict_len')",
            ):
                got_dict = _fresh_json(
                    "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                    "import recursion_core\n"
                    "class _D(dict):\n"
                    f"    {body}\n"
                    "fn = sys.modules['_frozen_importlib_external'].PathFinder.find_distributions\n"
                    "fn.__dict__ = _D(marker=1)\n"
                    "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}",
                    (td,),
                )
                self.assertEqual(got_dict, {"ver": "0.1.0b1", "used_md": True})

        got_stateful = _fresh_json(
            "sys.path.insert(0, sys.argv[1])\n"
            "import recursion_core\n"
            "class _D:\n    version = '7.8.9'\n"
            "class _Once:\n"
            "    def __init__(self): self.calls = 0\n"
            "    def find_spec(self, *a): return None\n"
            "    @property\n"
            "    def find_distributions(self):\n"
            "        self.calls += 1\n"
            "        return (lambda ctx=None: [_D()]) if self.calls == 1 else (lambda ctx=None: [])\n"
            "finder = _Once()\n"
            "sys.meta_path.insert(0, finder)\n"
            "_RESULT = {'ver': recursion_core.__version__, 'calls': finder.calls}"
        )
        self.assertEqual(got_stateful, {"ver": "7.8.9", "calls": 1})

        # Cached embedded-NUL path in sys.path must return UNKNOWN_VERSION instead of raising ValueError.
        got_nul = _fresh_json(
            "sys.path.insert(0, sys.argv[1])\n"
            "import recursion_core\n"
            "bad = 'bad\\0path'\n"
            "sys.path.append(bad)\n"
            "sys.path_importer_cache[bad] = None\n"
            "_RESULT = {'ver': recursion_core.__version__, 'used_md': 'importlib.metadata' in sys.modules}"
        )
        self.assertEqual(got_nul, {"ver": "0+unknown", "used_md": True})

        # Already-loaded importlib.metadata patches remain honored.
        with mock.patch.object(importlib.metadata, "version", return_value="9.8.7"):
            self.assertEqual(recursion_core._installed_version(), "9.8.7")
        missing = importlib.metadata.PackageNotFoundError(recursion_core.DISTRIBUTION)
        with mock.patch.object(importlib.metadata, "version", side_effect=missing):
            self.assertEqual(recursion_core._installed_version(), recursion_core.UNKNOWN_VERSION)

    def test_concurrent_freethreaded_cold_version_lookup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fast_ft_") as td:
            _write_dist_info(
                td, "csl_recursion-0.1.0b1.dist-info",
                "Metadata-Version: 2.3\nName: csl-recursion\nVersion: 0.1.0b1\n",
            )
            got = _fresh_json(
                "import threading\n"
                "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
                "import recursion_core\n"
                "bar = threading.Barrier(16, timeout=15)\n"
                "out = [None] * 16\n"
                "def worker(idx):\n"
                "    bar.wait()\n"
                "    out[idx] = recursion_core.__version__\n"
                "threads = [threading.Thread(target=worker, args=(i,)) for i in range(16)]\n"
                "for t in threads: t.start()\n"
                "for t in threads: t.join(15)\n"
                "_RESULT = {'out': out, 'md_loaded': 'importlib.metadata' in sys.modules}",
                (td,),
            )
            self.assertEqual(got, {"out": ["0.1.0b1"] * 16, "md_loaded": False})


if __name__ == "__main__":
    unittest.main()
