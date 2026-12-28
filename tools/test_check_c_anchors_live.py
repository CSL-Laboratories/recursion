"""Live anchor and syntax checks across every tools/check_c_*.py mutant verifier."""

from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"


def _load_verifier(path: Path):
    name = f"_check_c_anchor_{path.stem}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(name, None)
    return module


def _apply_file_cut(raw_bytes: bytes, rel: str, cut_fn) -> bytes:
    with tempfile.TemporaryDirectory(prefix="check-c-live-") as td:
        base = Path(td)
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw_bytes)
        cut_fn(base, target)
        return target.read_bytes()


def _cut_vfs_bytes(raw_bytes: bytes, cuts) -> bytes:
    crlf = b"\r\n" in raw_bytes
    text = raw_bytes.decode("ascii").replace("\r\n", "\n")
    for old, new, count in cuts:
        if text.count(old) != count:
            raise ValueError(f"expected {count} matches, got {text.count(old)}: {old!r}")
        text = text.replace(old, new)
    return (text.replace("\n", "\r\n") if crlf else text).encode("ascii")


def _iter_specs(stem: str, mod):
    """Yield (mutant_id, target_path, apply_bytes_fn) using each verifier's real cut semantics."""
    if stem == "check_c_stage2_h0_flight_recorder":
        for ident, _, rel, old, new, _ in mod.MUTANTS:
            yield ident, mod.WORKSPACE / rel, (
                lambda raw, o=old, n=new, i=ident, r=rel: mod.mutate_line(raw.decode("ascii"), o, n, i, r).encode("ascii")
            )
    elif stem == "check_c_w1_1_codemode":
        for ident, rel, old, new, _ in mod.MUTANTS:
            yield ident, mod.ROOT / "core" / rel, (
                lambda raw, r=rel, o=old, n=new: _apply_file_cut(raw, r, lambda _base, p: mod.mutate(p, o, n))
            )
    elif stem == "check_c_w1_2_120hz":
        base = mod.CORE / mod.PACKAGE / "tui"
        for mutant in mod.MUTANTS:
            yield mutant.id, base / mutant.path, (
                lambda raw, m=mutant: mod.mutate(raw.decode("utf-8"), m).encode("utf-8")
            )
    elif stem == "check_c_w1_3_rex_cli":
        for ident, rel, old, new, _, _ in (mod.CONTROL, *mod.MUTANTS):
            yield ident, mod.CORE / rel, (
                lambda raw, o=old, n=new: mod.mutate(raw.decode("utf-8"), o, n).encode("utf-8")
            )
    elif stem == "check_c_w1_4_ring_swar":
        for ident, rel, old, new, _ in (mod.CONTROL, *mod.CUTS):
            yield ident, mod.CORE / rel, (
                lambda raw, r=rel, o=old, n=new: _apply_file_cut(raw, r, lambda base, _p: mod._cut(base, r, o, n))
            )
    elif stem == "check_c_w1_5_render_plan":
        target = mod.CORE / mod.PLAN
        for ident, old, new, _, _ in (mod.CONTROL, *mod.MUTANTS):
            yield ident, target, (
                lambda raw, o=old, n=new: mod.mutate(raw.decode("utf-8"), o, n).encode("utf-8")
            )
    elif stem == "check_c_w2_1a_dst":
        base = Path(mod.DST)
        for ident, rel, old, new, _ in mod.MUTANTS:
            yield ident, base / rel, (
                lambda raw, r=rel, o=old, n=new: _apply_file_cut(raw, r, lambda _base, p: mod.apply(str(p), o, n))
            )
    elif stem == "check_c_w2_1b_ports":
        for ident, rel, old, new, _, _ in (mod.CONTROL, *mod.MUTANTS):
            yield ident, mod.CORE / rel, (
                lambda raw, o=old, n=new: mod.mutate(raw.decode("utf-8"), o, n).encode("utf-8")
            )
    elif stem == "check_c_w2_2_turnlog":
        base = mod.CORE / mod.PACKAGE
        for ident, _, rel, old, new, _ in mod.MUTANTS:
            yield ident, base / rel, (
                lambda raw, r=rel, o=old, n=new: _apply_file_cut(
                    raw, f"{mod.PACKAGE}/{r}", lambda d, _p: mod.apply_cut(d, r, o, n)
                )
            )
    elif stem == "check_c_w3_1_vfs":
        for ident, _, rel, cuts, _ in mod.MUTANTS:
            yield ident, mod.VFS / rel, (lambda raw, items=cuts: _cut_vfs_bytes(raw, items))
    elif stem == "check_c_w3_2_broker":
        for mutant in mod.MUTANTS:
            yield mutant.ident, mod.CORE / mutant.path, (lambda raw, m=mutant: mod.mutate(raw, m))
    elif stem == "check_c_w4_1_eval":
        for ident, rel, old, new, _, _ in (mod.CONTROL, *mod.MUTANTS):
            yield ident, mod.EVAL / rel, (
                lambda raw, o=old, n=new: mod.mutate(raw.decode("utf-8"), o, n).encode("utf-8")
            )
    else:
        raise AssertionError(f"unregistered check_c verifier: {stem}")


class CheckCAnchorIntegrityTests(unittest.TestCase):
    def test_every_check_c_verifier_anchor_matches_uniquely_and_compiles(self) -> None:
        scripts = sorted(TOOLS.glob("check_c_*.py"))
        self.assertGreaterEqual(len(scripts), 12)
        total_cuts = 0
        for script in scripts:
            mod = _load_verifier(script)
            specs = list(_iter_specs(script.stem, mod))
            self.assertGreaterEqual(len(specs), 12, script.name)
            seen_ids: set[str] = set()
            for ident, target_path, apply_fn in specs:
                with self.subTest(script=script.name, mutant=ident):
                    self.assertNotIn(ident, seen_ids)
                    seen_ids.add(ident)
                    self.assertTrue(target_path.is_file(), f"missing target {target_path}")
                    raw_bytes = target_path.read_bytes()
                    mutated = apply_fn(raw_bytes)
                    self.assertNotEqual(mutated, raw_bytes)
                    compile(mutated, str(target_path), "exec")
                    total_cuts += 1
        self.assertGreaterEqual(total_cuts, 155)

    def test_guard_matches_verifier_eol_tab_indent_and_ascii_semantics(self) -> None:
        # Turnlog verifier selects CRLF across the file when any CRLF exists; mixed CRLF/LF must fail.
        w22 = _load_verifier(TOOLS / "check_c_w2_2_turnlog.py")
        _, codec_path, cut_cw22_m0 = next(s for s in _iter_specs("check_c_w2_2_turnlog", w22) if s[0] == "CW22-M0")
        codec_bytes = codec_path.read_bytes().replace(b"\r\n", b"\n")
        mixed = codec_bytes.replace(b"\n", b"\r\n", 1)
        with self.assertRaises(SystemExit):
            cut_cw22_m0(mixed)
        uniform_crlf = codec_bytes.replace(b"\n", b"\r\n")
        compile(cut_cw22_m0(uniform_crlf), str(codec_path), "exec")

        # Ring verifier preserves tab indentation so tab-indented targets stay syntactically valid.
        w14 = _load_verifier(TOOLS / "check_c_w1_4_ring_swar.py")
        _, ring_path, cut_cw14_m5 = next(s for s in _iter_specs("check_c_w1_4_ring_swar", w14) if s[0] == "CW14-M5")
        cw14_m5_rep = next(row[3] for row in w14.CUTS if row[0] == "CW14-M5").encode("ascii")
        ring_lines = ring_path.read_bytes().decode("ascii").splitlines(keepends=True)
        tabbed = "".join(
            ("\t" * (lead // 4) + " " * (lead % 4) + ln[lead:]) if (lead := len(ln) - len(ln.lstrip(" "))) >= 4 else ln
            for ln in ring_lines
        ).encode("ascii")
        tabbed_mut = cut_cw14_m5(tabbed)
        self.assertIn(b"\t" + cw14_m5_rep, tabbed_mut)
        compile(tabbed_mut, str(ring_path), "exec")

        # ASCII-only verifiers must refuse non-ASCII bytes through the guard as well.
        for stem, ident in (("check_c_w1_1_codemode", "CW11-M0"), ("check_c_w3_1_vfs", "CW31-M0")):
            mod = _load_verifier(TOOLS / f"{stem}.py")
            _, target_path, apply_fn = next(s for s in _iter_specs(stem, mod) if s[0] == ident)
            non_ascii = target_path.read_bytes() + b"# caf\xc3\xa9\n"
            with self.assertRaises(UnicodeDecodeError, msg=stem):
                apply_fn(non_ascii)

    def test_all_builtin_check_c_classifier_self_tests_pass(self) -> None:
        scripts = sorted(TOOLS.glob("check_c_*.py"))
        checked = 0
        for script in scripts:
            mod = _load_verifier(script)
            with self.subTest(script=script.name), contextlib.redirect_stdout(io.StringIO()):
                if hasattr(mod, "classifier_faults"):
                    self.assertEqual(mod.classifier_faults(), [])
                    checked += 1
                elif hasattr(mod, "_self_check"):
                    res = mod._self_check()
                    if res is not None:
                        self.assertGreater(res, 0)
                    checked += 1
                elif hasattr(mod, "self_test"):
                    res = mod.self_test()
                    if isinstance(res, bool):
                        self.assertTrue(res)
                    elif isinstance(res, list):
                        self.assertEqual(res, [])
                    elif isinstance(res, tuple):
                        self.assertGreater(res[0], 0)
                        self.assertGreater(res[1], 0)
                    checked += 1
        self.assertGreaterEqual(checked, 8)
        # Ring verifier _self_check must not depend on assert statements stripped by python -O.
        ring_tree = ast.parse((TOOLS / "check_c_w1_4_ring_swar.py").read_text(encoding="ascii"))
        self_check_fn = next(n for n in ring_tree.body if isinstance(n, ast.FunctionDef) and n.name == "_self_check")
        self.assertEqual([n for n in ast.walk(self_check_fn) if isinstance(n, ast.Assert)], [])


if __name__ == "__main__":
    unittest.main()
