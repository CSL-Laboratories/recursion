"""Verify documented CLI invocations and runtime requirements against live parsers and code."""

from __future__ import annotations

import argparse
import ast
import re
import shlex
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

from recursion_core import _entrypoints as entry
from recursion_core.control import cli as control_cli
from recursion_core.daemon import _crossos_cli as crossos_cli, control_adapter
from recursion_core.events import db as events_db
from recursion_core.gui import surface as gui_surface

PS_LANGS = frozenset({"powershell", "pwsh", "ps1", "cmd"})
SHELL_LANGS = frozenset({"", "bash", "sh", "shell", "zsh", "console"}) | PS_LANGS
FENCE_RE = re.compile(r"^\s*(```+|~~~+)\s*([^\s`~]*)")
PY_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+t?)?)?|py)$")
ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
COMMENT_RE = re.compile(r"""('[^']*'|"(?:\\.|[^"\\])*")|(?:^|(?<=[ \t\n;&|]))#[^\n]*""", re.M)
CMD_SUB_RE = re.compile(r"\$\(([^()]+)\)")
NON_SHELL_CLI_RE = re.compile(
    r"(?m)(?:^|[;&|]\s*)(?:\$\s+|PS>\s+)?(?:[A-Za-z_]\w*=\S+\s+)*"
    r"(?:\S*(?:recursiond?(?:\.exe)?|recursion-control(?:\.exe)?)\s+"
    r"|\S*(?:python\S*|py(?:\.exe)?)\s+.*-m\s*recursion_core\b)"
)
MOD_MAP = {
    "recursion_core": "daemon", "recursion_core._entrypoints": "daemon",
    "recursion_core.daemon.crossos_runtime": "crossos", "recursion_core.control": "control",
    "recursion_core.daemon": "daemon_main", "recursion_core.workspace.replay": "replay",
    "recursion_core.control.tui": "tui",
}


class _StrictParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise AssertionError(f"{self.prog}: {message}")


def _fenced_blocks(markdown: str) -> list[tuple[str, str]]:
    blocks, fence, lang, buf = [], None, "", []
    for line in markdown.splitlines():
        if fence is None:
            if (m := FENCE_RE.match(line)):
                fence, lang, buf = m.group(1), m.group(2).lower(), []
        elif re.fullmatch(re.escape(fence[0]) + "{%d,}" % len(fence), line.strip()):
            blocks.append((lang, "\n".join(buf)))
            fence = None
        else:
            buf.append(line)
    if fence is not None:
        raise AssertionError("Unclosed fenced code block")
    return blocks


def _shell_commands(block: str, *, powershell: bool = False) -> list[list[str]]:
    clean = COMMENT_RE.sub(lambda m: m.group(1) or "", block if powershell else re.sub(r"\\\r?\n", " ", block))
    lexer = shlex.shlex(clean, posix=True, punctuation_chars="\n;&|")
    lexer.commenters, lexer.whitespace, lexer.whitespace_split = "", " \t", True
    lexer.escape = "" if powershell else lexer.escape
    cmds, cur = [], []
    for tok in lexer:
        if tok and all(ch in "\n;&|" for ch in tok):
            if cur:
                cmds, cur = [*cmds, cur], []
        else:
            cur.append(tok)
    cmds.extend([cur] if cur else [])
    for inner in CMD_SUB_RE.findall(clean):
        cmds.extend(_shell_commands(inner, powershell=powershell))
    return cmds


def _strip_prefixes(words: list[str]) -> list[str]:
    i, n = 0, len(words)
    while i < n:
        w = words[i]
        if w in ("$", "PS>") or ENV_RE.fullmatch(w):
            i += 1
        elif w == "env":
            i += 1
            while i < n and (words[i].startswith("-") or ENV_RE.fullmatch(words[i])):
                i += 2 if words[i] == "-u" else 1
        elif w in ("sudo", "uvx") or (w == "uv" and i + 1 < n and words[i + 1] == "run"):
            i += 2 if w == "uv" else 1
            while i < n and words[i].startswith("-"):
                i += 2 if (w == "uv" and words[i] in ("-p", "--python")) else 1
        else:
            break
    return words[i:]


def extract_doc_cli_commands(markdown: str) -> list[tuple[str, list[str]]]:
    """Return ``(surface, argv)`` pairs for Recursion CLI invocations in fenced blocks."""
    found: list[tuple[str, list[str]]] = []
    for lang, block in _fenced_blocks(markdown):
        if lang not in SHELL_LANGS:
            if NON_SHELL_CLI_RE.search(block):
                raise AssertionError(f"Recursion CLI invocation in non-shell fence {lang!r}")
            continue
        for raw in _shell_commands(block, powershell=lang in PS_LANGS):
            if not (words := _strip_prefixes(raw)):
                continue
            base = Path(words[0].replace("\\", "/")).name.lower().removesuffix(".exe")
            args = words[1:]
            if base in ("recursion", "recursiond"):
                found.append(("daemon", args))
            elif base == "recursion-control":
                found.append(("control", args))
            elif PY_RE.fullmatch(base):
                idx = 0
                while idx < len(args) and args[idx].startswith("-"):
                    tok = args[idx]
                    if tok == "-m" or (tok.startswith("-m") and len(tok) > 2):
                        mod = args[idx + 1] if tok == "-m" and idx + 1 < len(args) else tok[2:]
                        rest = args[idx + 2 :] if tok == "-m" else args[idx + 1 :]
                        if mod.startswith("recursion_core"):
                            found.append((MOD_MAP.get(mod, "unknown_module"),
                                          rest if mod in MOD_MAP else [mod, *rest]))
                        break
                    if tok == "-c":
                        break
                    idx += 2 if tok in ("-X", "-W") else 1
    return found


def _build_parsers() -> dict[str, _StrictParser]:
    mk = lambda prog: _StrictParser(prog=prog, allow_abbrev=False, add_help=False)  # noqa: E731
    p: dict[str, _StrictParser] = {n: mk(f"recursiond {n}") for n, _ in entry._SETUP_SPECS}
    for name, cfg in (*((n, c) for n, _, c, _ in entry.SUBCOMMANDS),
                      ("local-doctor", crossos_cli.configure_local_doctor_parser),
                      ("local-serve", crossos_cli.configure_local_serve_parser)):
        p[name] = mk(f"recursiond {name}")
        cfg(p[name])
    for key, rel, fn_name in (("serve", "recursion_core/daemon/__main__.py", "cli"),
                              ("replay", "recursion_core/workspace/replay.py", "main")):
        p[key] = mk(key)
        tree = ast.parse((CORE / rel).read_text(encoding="utf-8"), filename=rel)
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fn_name)
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "add_argument":
                kw = {k.arg: ast.literal_eval(k.value)
                      for k in node.keywords if k.arg in {"action", "required", "choices"}}
                for k in node.keywords:
                    if k.arg == "type" and isinstance(k.value, ast.Name) and k.value.id in ("int", "float"):
                        kw["type"] = int if k.value.id == "int" else float
                p[key].add_argument(*(ast.literal_eval(a) for a in node.args), **kw)
    tui = mk("recursiond tui")
    t_ast = ast.parse((CORE / "recursion_core/tui/term.py").read_text(encoding="utf-8"))
    flags = next(n.value for n in t_ast.body if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "FLAGS" for t in n.targets))
    for flag in ast.literal_eval(flags):
        tui.add_argument(flag, action="store_true")
    tui.add_argument("--resident", action="store_true")
    tui.add_argument("--keys")
    tui.add_argument("--frame-hz", type=int, choices=(0, 120))
    p["tui"] = tui
    return p


def validate_doc_cli_commands(markdown: str) -> list[tuple[str, list[str]]]:
    """Validate every extracted Recursion CLI command against live shipped parsers."""
    dp = _build_parsers()
    cp = {"local-doctor": dp["local-doctor"], "doctor": dp["local-doctor"],
          "local-serve": dp["local-serve"], "serve": dp["local-serve"]}
    ctrl = control_cli._parser(control_cli.shipped_commands())
    cmds = extract_doc_cli_commands(markdown)
    for surface, argv in cmds:
        if surface == "unknown_module" or not argv:
            raise AssertionError(f"Invalid CLI entry {surface!r}: {argv!r}")
        if argv in (["--help"], ["-h"], ["--version"]):
            continue
        if surface in ("daemon", "crossos"):
            table = dp if surface == "daemon" else cp
            head, rest = (argv[1], argv[2:]) if (surface == "daemon" and argv[0] == "--human"
                                                 and len(argv) > 1) else (argv[0], argv[1:])
            if head not in table:
                raise AssertionError(f"Unknown {surface} subcommand: {head!r}")
            if rest not in (["--help"], ["-h"], ["--version"]):
                table[head].parse_args(rest)
        elif surface in ("daemon_main", "replay", "tui"):
            dp["serve" if surface == "daemon_main" else surface].parse_args(argv)
        elif surface == "control" and argv != ["ping"]:
            try:
                ctrl.parse_args(argv)
            except (control_cli._Usage, SystemExit) as exc:
                if not isinstance(exc, SystemExit) or exc.code != 0:
                    raise AssertionError(f"Invalid recursion-control argv {argv!r}: {exc}") from None
    return cmds


def validate_beta_install_runtime_truth(markdown: str) -> None:
    """Assert docs/BETA-INSTALL.md documents live SQLite WAL guard and GUI auth behavior."""
    norm = markdown.replace("\r\n", "\n")
    parts = norm.split("**Standard-GIL fallback.**", 1)
    if len(parts) != 2:
        raise AssertionError("Missing Standard-GIL fallback section")
    fallback, flat = " ".join(parts[1].split("\n## ", 1)[0].split()), " ".join(norm.split())
    for label, text, toks in (
        ("Standard-GIL fallback", fallback, (
            events_db.SQLITE_WAL_BUG, "3.49.1", "3.53.0+", "storage.sqlite: fail", '"wal_affected": true',
            "storage.event_store: fail", "alias for `recursiond`", "python -m recursion_core._entrypoints",
            "python -m recursion_core.control", "3.12+",
        )),
        ("GUI auth docs", flat, (
            "gui_url", "gui_token_path", "Authorization: Bearer", control_adapter.DEVICE_COOKIE,
            control_adapter.DEVICE_TOKEN_FILE, "HTTP `403`", "HTTP `401`", "device_not_authenticated",
            "host_not_allowed", "origin_required", "origin_not_allowed", "cross_site_request", "trailing newline",
        )),
    ):
        for tok in toks:
            if tok not in text:
                raise AssertionError(f"{label} missing {tok!r}")


class ReleaseDocsCliParityTests(unittest.TestCase):
    def test_documented_cli_commands_match_live_parsers_with_exact_coverage(self) -> None:
        scripts = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
        self.assertEqual(set(scripts), {"recursion", "recursiond", "recursion-control"})
        for rel, expected in (("README.md", 11), ("docs/BETA-INSTALL.md", 18), ("docs/BETA-DEMO-WALKTHROUGH.md", 7)):
            text = (ROOT / rel).read_text(encoding="ascii")
            self.assertEqual(len(validate_doc_cli_commands(text)), expected, rel)
            self.assertEqual(len(validate_doc_cli_commands(text.replace("\n", "\r\n"))), expected, rel)
        self.assertEqual(len(validate_doc_cli_commands(
            "```bash\nrecursiond local-doctor # ok\nrecursiond local-serve --once\n```\n")), 2)

    def test_runtime_behavior_matches_wal_guard_and_gui_auth_docs(self) -> None:
        for ver in ("3.45.1", "3.49.1", "3.50.4", "3.50.6", "3.51.2", "3.52.0"):
            self.assertTrue(events_db.sqlite_wal_affected(ver), ver)
        for ver in ("3.44.6", "3.50.7", "3.51.3", "3.53.0", "3.53.1"):
            self.assertFalse(events_db.sqlite_wal_affected(ver), ver)
        def _call(ok: bool, method: str, path: str, **hdrs: str) -> tuple[str, str]:
            app = gui_surface.Application(client=object(), door=lambda _e: ok,
                                          hosts=frozenset({"127.0.0.1:8765"}),
                                          origins=frozenset({"http://127.0.0.1:8765"}))
            seen: list[str] = []
            env = {"REQUEST_METHOD": method, "PATH_INFO": path, "HTTP_HOST": "127.0.0.1:8765", **hdrs}
            body = b"".join(app(env, lambda s, _h: seen.append(s))).decode()
            return seen[0], body
        st, body = _call(False, "GET", "/workspace", HTTP_SEC_FETCH_SITE="none")
        self.assertEqual((st, "Refused: device_not_authenticated" in body), ("401 Unauthorized", True))
        for hdrs, method, code in (({"HTTP_HOST": "localhost:8765"}, "GET", "host_not_allowed"),
                                   ({"HTTP_SEC_FETCH_SITE": "cross-site"}, "GET", "cross_site_request"),
                                   ({}, "POST", "origin_required"),
                                   ({"HTTP_ORIGIN": "http://evil.example"}, "POST", "origin_not_allowed")):
            st, body = _call(True, method, "/action" if method == "POST" else "/workspace", **hdrs)
            self.assertEqual((st, code in body), ("403 Forbidden", True))
        install = (ROOT / "docs/BETA-INSTALL.md").read_text(encoding="ascii")
        validate_beta_install_runtime_truth(install)
        validate_beta_install_runtime_truth(install.replace("\n", "\r\n"))
        demo_flat = " ".join((ROOT / "docs/BETA-DEMO-WALKTHROUGH.md").read_text(encoding="ascii").split())
        for tok in (events_db.SQLITE_WAL_BUG, "storage.sqlite: fail", '"wal_affected": true',
                    "storage.event_store: fail", "device_not_authenticated",
                    "Authorization: Bearer", control_adapter.DEVICE_COOKIE, "trailing newline"):
            self.assertIn(tok, demo_flat)

    def test_validators_reject_invalid_commands_prefixes_continuations_and_missing_docs(self) -> None:
        bad = (
            ("bash", "recursiond frobnicate"), ("bash", "recursiond local-serve --bogus-flag"),
            ("bash", "recursiond local-serve \\\n  --bogus-flag"), ("bash", "RUN_ID=x recursion-control status"),
            ("bash", "env FOO=1 recursiond explode"), ("bash", "sudo recursiond bogus"),
            ("bash", "uvx recursiond bogus"), ("bash", "uv run --python 3.14t recursiond bogus"),
            ("bash", "PYTHONPATH=core python3.14 -m recursion_core.workspace.replay --prety"),
            ("bash", "recursion start --tenant me"), ("bash", "out=$(recursion-control bogus)"),
            ("bash", "recursion-control start --tenant me --engine codex --prompt hi --not-a-flag"),
            ("bash", "recursiond tui --frame-hz 60"), ("bash", "recursiond tui --frame-hz notanumber"),
            ("bash", "~/venv/bin/recursiond bogus"), ("console", "$ recursiond bogus"),
            ("zsh", "recursiond bogus"), ("cmd", r".\Scripts\recursiond.exe bogus"),
            ("powershell", "py -V:3.14t -m recursion_core._entrypoint --help"),
            ("powershell", "python.exe -mrecursion_core.contrl --help"),
            ("ps1", "python3.12 -m recursion_core.workspace.replay --demo-wrong-nod"),
            ("text", "recursiond bogus"), ("text", "py -V:3.14t -m recursion_core._entrypoints --help"),
        )
        for lang, cmd in bad:
            with self.subTest(lang=lang, cmd=cmd), self.assertRaises(AssertionError):
                validate_doc_cli_commands(f"```{lang}\n{cmd}\n```\n")
        install = (ROOT / "docs/BETA-INSTALL.md").read_text(encoding="ascii")
        for needle in (events_db.SQLITE_WAL_BUG, "storage.sqlite: fail", "HTTP `403`",
                       "Authorization: Bearer", "device_not_authenticated"):
            with self.subTest(removed=needle), self.assertRaises(AssertionError):
                validate_beta_install_runtime_truth(install.replace(needle, "REDACTED"))


if __name__ == "__main__":
    unittest.main()
