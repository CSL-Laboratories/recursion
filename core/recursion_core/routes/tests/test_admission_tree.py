"""The whole tree: no file of the product starts a process unless a row here names that start.

The structure test of ``test_admission_roads`` reads the road files it is told of. This one reads every
Python file of the product (``core/``, ``eval/`` and ``desktop/``, tests and their stand-ins left out),
finds every place that starts a process or hands a process start on, and holds each against one row:
either a road that must take its admission (``require_admitted``) before the start, or a start that is
not a metered run, with the reason beside it. A new file, or a new start in an old file, that no row
names turns the test red; so does a row whose start is gone, so the table stays the tree's.

Nothing is started: the files are parsed, never imported or run.
"""

from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SCANNED = ("core", "eval", "desktop")

# What starts a process, by the module it comes from. A name imported from one of these modules, or reached
# through any name the module was imported as, counts the same.
STARTS = {
    "subprocess": {"Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"},
    "os": {"system", "popen", "posix_spawn", "posix_spawnp", "fork", "forkpty", "execl", "execle", "execlp",
           "execlpe", "execv", "execve", "execvp", "execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv",
           "spawnve", "spawnvp", "spawnvpe"},
    "asyncio": {"create_subprocess_exec", "create_subprocess_shell"},
    "pty": {"spawn", "fork"},
}
# The product's own process starts, by the name they are called with.
OWN_STARTS = {"spawn", "run_process"}

GATED = "gated"  # the function must call require_admitted before each start

# One row per function that starts a process: GATED, or why the start is not a metered run.
ROWS = {
    # The roads (each takes its admission before the start).
    ("core/recursion_core/subscription_routes/own_loop.py", "_spawn_checked"): GATED,
    ("core/recursion_core/subscription_routes/validated_launch.py", "spawn_route_process"): GATED,
    ("eval/arms.py", "DirectArm.run"): GATED,
    # The engine launcher. Every road of the product reaches it through the route service, which asks
    # admission first; the launcher's own check of the run's admission is not in this tree yet, so a run
    # context with no breaker that is handed to it directly still launches with no admission.
    ("core/recursion_core/daemon/launcher.py", "ProductionLauncher.__call__"):
        "the engine launcher, reached through the route service's admission; its own check is still to come",
    # Primitives whose every caller is a row of this table (a new caller is a start of its own).
    ("core/recursion_core/child_env/launch.py", "spawn"):
        "starts one engine child with a checked environment; each caller hands it its launcher and is a row",
    ("eval/arms.py", "run_process"):
        "the direct arm's one process primitive; its only caller is DirectArm.run, a gated road",
    # Starts that are not a metered run.
    ("core/recursion_core/cgroup_leaf/__init__.py", "LeafRun._spawn"):
        "the cgroup leaf's own trampoline child; no road of the product calls it",
    ("core/recursion_core/daemon/__init__.py", "SystemdUserManager._call"):
        "systemctl and systemd-run of the person's own user manager; the engine unit is named by the launcher",
    ("core/recursion_core/daemon/__init__.py", "check_operator_linger"):
        "asks loginctl whether lingering is on; it starts no engine",
    ("core/recursion_core/daemon/engine_user.py", "check_engine_no_user_manager"):
        "asks loginctl and systemctl about the engine user; it starts no engine",
    ("core/recursion_core/daemon/engine_exec.py", "main"):
        "runs inside the unit the launcher started and becomes the engine that launch named",
    ("core/recursion_core/daemon/evidence_e2e.py", "Harness.run"):
        "the evidence harness, run by hand; it drives a stand-in engine, never a paid route",
    ("core/recursion_core/daemon/evidence_e2e.py", "Harness.start_daemon"):
        "the evidence harness, run by hand; it starts a daemon on stand-in routes",
    ("core/recursion_core/daemon/evidence_standin_engine.py", "main"):
        "the evidence harness's stand-in engine; it spends nothing",
    ("core/recursion_core/routes/tools/attended_codex.py", "_run"):
        "codex --version and its schema generation; no sign-in is used",
    ("eval/arms.py", "DirectArm.engine_version"):
        "asks the engine its --version; no sign-in is used",
    ("eval/gitutil.py", "git"):
        "git for the evaluation's scratch trees; it starts no engine",
    ("eval/standin_engine.py", "main"):
        "the evaluation's stand-in engine; it spends nothing",
}


def _module_names(tree: ast.AST) -> tuple[dict, dict]:
    """(names a start module is reached by, names that are themselves a start) in one file."""

    mods: dict[str, str] = {}
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if alias.name in STARTS:
                    mods[alias.asname or alias.name] = alias.name
                elif top in STARTS and alias.asname is None:
                    mods[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module in STARTS and node.level == 0:
            for alias in node.names:
                if alias.name in STARTS[node.module]:
                    names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
                elif alias.name == "*":
                    for name in STARTS[node.module]:
                        names[name] = f"{node.module}.{name}"
    return mods, names


def _start_of(node: ast.AST, mods: dict, names: dict) -> str | None:
    """What process start ``node`` is (a call or a bare reference), or None."""

    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
        return names.get(node.id)
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
        base = node.value
        if isinstance(base, ast.Name) and base.id in mods and node.attr in STARTS[mods[base.id]]:
            return f"{mods[base.id]}.{node.attr}"
        if isinstance(base, ast.Attribute) and base.attr in STARTS and node.attr in STARTS[base.attr]:
            return f"{base.attr}.{node.attr}"  # e.g. asyncio.subprocess or a module reached by attribute
        if node.attr == "start" and isinstance(base, ast.Attribute) and base.attr == "_daemon":
            return "daemon.start"
    return None


def _own_start(node: ast.Call) -> str | None:
    f = node.func
    if isinstance(f, ast.Name) and f.id in OWN_STARTS:
        return f.id
    if isinstance(f, ast.Attribute) and f.attr in OWN_STARTS and isinstance(f.value, ast.Name) \
            and f.value.id in ("child_env", "launch"):
        return f"{f.value.id}.{f.attr}"
    return None


def _owner(tree: ast.AST) -> dict:
    """Each node's innermost named function (Class.method; nested functions count as their outer one)."""

    owner: dict[int, str] = {}

    def visit(node: ast.AST, qual: str, prefix: str, inside: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef) and not inside:
                visit(child, qual, f"{prefix}{child.name}.", False)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and not inside:
                name = f"{prefix}{child.name}"
                owner[id(child)] = name
                visit(child, name, prefix, True)
            else:
                owner[id(child)] = qual
                visit(child, qual, prefix, inside)

    visit(tree, "<module>", "", False)
    return owner


def product_files(root: Path = REPO) -> list[str]:
    out = []
    for top in SCANNED:
        base = root / top
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            parts = rel.split("/")
            if "tests" in parts or "__pycache__" in parts or parts[-1].startswith(("test_", "tests_")):
                continue
            out.append(rel)
    return out


def starts(root: Path = REPO) -> dict:
    """{(file, function): [(line, what), ...]} for every process start of the product."""

    found: dict[tuple[str, str], list] = {}
    for rel in product_files(root):
        tree = ast.parse((root / rel).read_text(encoding="utf-8"))
        mods, names = _module_names(tree)
        owner = _owner(tree)
        skip: set[int] = set()  # a type annotation names Popen; it starts nothing
        for node in ast.walk(tree):
            notes = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args
                notes = [node.returns, *(a.annotation for a in (*args.posonlyargs, *args.args,
                                                                *args.kwonlyargs, args.vararg, args.kwarg) if a)]
            elif isinstance(node, (ast.AnnAssign, ast.arg)):
                notes = [node.annotation]
            for note in notes:
                if note is not None:
                    skip |= {id(sub) for sub in ast.walk(note)}
        for node in ast.walk(tree):
            what = None
            if isinstance(node, ast.Call):
                what = _own_start(node)
                if what is None:
                    what = _start_of(node.func, mods, names)
                    if what is not None:
                        skip.add(id(node.func))
            elif id(node) not in skip:
                what = _start_of(node, mods, names)
            if what is not None and id(node) not in skip:
                found.setdefault((rel, owner.get(id(node), "<module>")), []).append((node.lineno, what))
    return {key: sorted(set(value)) for key, value in found.items()}


def _gate_lines(root: Path, rel: str, qual: str) -> list[int]:
    tree = ast.parse((root / rel).read_text(encoding="utf-8"))
    owner = _owner(tree)
    return [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call) and owner.get(id(n)) == qual and (
        (isinstance(n.func, ast.Name) and n.func.id == "require_admitted")
        or (isinstance(n.func, ast.Attribute) and n.func.attr == "require_admitted"))]


def tree_findings(root: Path = REPO, rows: dict = ROWS) -> list[str]:
    found = []
    seen = starts(root)
    for key, places in sorted(seen.items()):
        rel, qual = key
        row = rows.get(key)
        if row is None:
            line, what = places[0]
            found.append(f"{rel}: {qual} starts a process ({what}) at line {line} and no row names it")
        elif row == GATED:
            gates = _gate_lines(root, rel, qual)
            for line, what in places:
                if not any(g < line for g in gates):
                    found.append(f"{rel}: {qual} line {line} starts a process ({what}) before require_admitted")
    for key in sorted(set(rows) - set(seen)):
        found.append(f"{key[0]}: {key[1]} has a row but starts no process; remove the row")
    return found


class TreeTest(unittest.TestCase):
    def test_every_process_start_of_the_product_has_a_row(self) -> None:
        self.assertEqual(tree_findings(), [])

    def test_a_row_says_why_or_is_a_gated_road(self) -> None:
        for key, row in ROWS.items():
            with self.subTest(key=key):
                self.assertTrue(row == GATED or (isinstance(row, str) and len(row) > 20), row)

    def copy(self, tmp: str) -> Path:
        root = Path(tmp)
        for rel in product_files():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text((REPO / rel).read_text(encoding="utf-8"), encoding="utf-8")
        return root

    def test_a_new_file_that_starts_an_engine_is_named(self) -> None:
        for name, text in (
                ("sneak_start.py", "import subprocess\n\ndef go():\n    subprocess.Popen(['claude', '-p', 'x'])\n"),
                ("sneak_alias.py", "import subprocess as sp\n\ndef go():\n    sp.run(['claude', '-p', 'x'])\n"),
                ("sneak_from.py", "from subprocess import Popen as P\n\ndef go():\n    P(['claude', '-p', 'x'])\n"),
                ("sneak_os.py", "from os import execvp\n\ndef go():\n    execvp('claude', ['claude'])\n"),
                ("sneak_handed.py", "import subprocess\n\ndef go(spawn_with=subprocess.Popen):\n    pass\n"),
                ("sneak_module.py", "import os\nos.system('claude -p x')\n")):
            with self.subTest(name=name), tempfile.TemporaryDirectory(prefix="admission-tree-") as tmp:
                root = self.copy(tmp)
                (root / "core/recursion_core/routes" / name).write_text(text, encoding="utf-8")
                findings = tree_findings(root)
                self.assertTrue(any(name in f and "no row names it" in f for f in findings), findings)

    def test_a_gated_road_with_its_gate_removed_is_named(self) -> None:
        for (rel, qual), row in ROWS.items():
            if row != GATED:
                continue
            with self.subTest(rel=rel), tempfile.TemporaryDirectory(prefix="admission-tree-") as tmp:
                root = self.copy(tmp)
                text = (root / rel).read_text(encoding="utf-8")
                (root / rel).write_text("".join(
                    line if "import" in line else line.replace("require_admitted(", "str(")
                    for line in text.splitlines(keepends=True)), encoding="utf-8")
                self.assertTrue(any(rel in f and "before require_admitted" in f for f in tree_findings(root)))


if __name__ == "__main__":
    unittest.main()
