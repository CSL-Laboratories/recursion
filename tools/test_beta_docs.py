"""Check the public beta examples against the checkout without importing Recursion."""

from __future__ import annotations

import argparse
import ast
import os
import re
import shlex
import shutil
import subprocess
import tomllib
import unittest
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "core/recursion_core"
INSTALL = "docs/BETA-INSTALL.md"
DEMO = "docs/BETA-DEMO-WALKTHROUGH.md"
PIN = "csl-recursion==0.1.0b1"
PLUGINS = "csl-recursion[plugins]==0.1.0b1"
PRE = re.compile(r"--pre(?:release)?\b|\b(?:PIP_PRE|UV_PRERELEASE)\s*=", re.I)
INSTALL_LINE = re.compile(r"\b(?:pip\s+(?:install|download)|uv\s+(?:tool|pip)\s+install)\b", re.I)
REPO = "CSL-Laboratories/recursion"
WHEEL = "csl_recursion-0.1.0b1-py3-none-any.whl"


def _git(*args):
    return subprocess.run(
        ["git", "--no-optional-locks", "-c", "core.longpaths=true", *args],
        cwd=ROOT, capture_output=True, check=True, timeout=15,
    ).stdout


def _blocks(doc, language=None):
    if isinstance(language, str):
        language = (language,)
    languages = None if language is None else {name.lower() for name in language}
    fence = None
    lines = []
    for line in doc.splitlines():
        if fence is None:
            match = re.match(r"^\s*(```+|~~~+)", line)
            if match:
                fence = match[1]
                info = line[match.end():].strip()
                lang = info.split()[0].lower() if info else ""
        elif re.fullmatch(re.escape(fence[0]) + "{%d,}" % len(fence), line.strip()):
            if languages is None or lang in languages:
                yield "\n".join(lines)
            lines.clear()
            fence = None
        else:
            lines.append(line)
    if fence:
        raise AssertionError("Unclosed code fence")


def _commands(block):
    # Keep newlines inside quoted Python programs, split shell commands outside them.
    separators = "\n;&|"
    lexer = shlex.shlex(block, posix=True, punctuation_chars=separators)
    lexer.whitespace = " \t"
    lexer.whitespace_split = True
    words = []
    for word in lexer:
        if word and all(ch in separators for ch in word):
            if words:
                yield words
                words = []
        else:
            words.append(word)
    if words:
        yield words


@cache
def _tree(path):
    return ast.parse((PACKAGE / path).read_text(encoding="utf-8"), filename=str(path))


def _function(tree, name):
    return next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)


def _assigned(tree, name):
    return next(node.value for node in tree.body if isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == name for t in node.targets))


def _calls(scope, method):
    return [n for n in ast.walk(scope) if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute) and n.func.attr == method]


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise AssertionError(f"{self.prog}: {message}")


def _check_args(label, arguments, words, tree):
    # Rebuild just the declared CLI grammar. Never evaluate code from the package.
    parser = _Parser(prog=label, allow_abbrev=False, add_help=False)
    for call in arguments:
        options = {}
        for keyword in call.keywords:
            value = keyword.value
            if keyword.arg == "type" and isinstance(value, ast.Name) and value.id == "int":
                options["type"] = int
            elif keyword.arg in {"required", "action", "choices"}:
                if isinstance(value, ast.Name):
                    value = _assigned(tree, value.id)
                options[keyword.arg] = ast.literal_eval(value)
        parser.add_argument(*(ast.literal_eval(arg) for arg in call.args), **options)
    if words not in (["--help"], ["-h"]):  # argparse supplies these automatically
        parser.parse_args(words)


def _local_parsers(tree):
    """Read the dispatch aliases and parser functions from the cross-OS CLI."""
    commands = {}
    for branch in _function(tree, "cli_main").body:
        if not isinstance(branch, ast.If) or not isinstance(branch.test, ast.Compare):
            continue
        if not isinstance(branch.test.left, ast.Name) or branch.test.left.id != "cmd":
            continue
        target = branch.body[0].value.func.id  # e.g. run_local_serve_cli
        configure = target.removeprefix("run_").removesuffix("_cli")
        arguments = _calls(_function(tree, f"configure_{configure}_parser"), "add_argument")
        for alias in ast.literal_eval(branch.test.comparators[0]):
            commands[alias] = arguments
    return commands


def _daemon_parsers(tree):
    setup = _tree("control/commands/setup.py")
    commands = {name: [] for name in ast.literal_eval(_assigned(setup, "NAMES"))}
    for row in _assigned(tree, "SUBCOMMANDS").elts:
        name, _, configure, _ = row.elts
        commands[name.value] = _calls(_function(tree, configure.id), "add_argument")
    for call in _calls(_function(tree, "main"), "add_parser"):
        if isinstance(call.args[0], ast.Constant):
            commands[call.args[0].value] = []  # forwarded commands have their own parsers
    return commands


def _control_parsers(tree, function):
    """Associate each option with its parser, including chained add_parser calls."""
    scope = _function(tree, function)
    parsers = _calls(scope, "add_parser")
    commands = {call.args[0].value: [] for call in parsers}
    owners = {node.targets[0].id: node.value.args[0].value for node in ast.walk(scope)
              if isinstance(node, ast.Assign) and node.value in parsers}
    for arg in _calls(scope, "add_argument"):
        receiver = arg.func.value
        if receiver in parsers:
            commands[receiver.args[0].value].append(arg)
        elif isinstance(receiver, ast.Name) and receiver.id in owners:
            commands[owners[receiver.id]].append(arg)
    return commands


class BetaDocsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = {rel: (ROOT / rel).read_text(encoding="ascii") for rel in (INSTALL, DEMO)}
        cls.scripts = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]

    def test_bytes_and_git_checkout(self):
        have_git = (ROOT / ".git").exists() and shutil.which("git") is not None
        for rel in self.docs:
            with self.subTest(path=rel):
                raw = (ROOT / rel).read_bytes()
                self.assertTrue(raw.strip() and raw.isascii())
                self.assertNotIn(b"\t", raw)
                blob = None
                if have_git and _git("ls-tree", "--name-only", "HEAD", "--", rel):
                    blob = _git("show", f"HEAD:{rel}")
                    self.assertNotIn(b"\r", blob, f"CR in committed {rel}")
                if (os.name == "nt" and blob is not None and b"\r" in raw
                        and raw == blob.replace(b"\n", b"\r\n")
                        and not _git("status", "--porcelain", "--", rel)
                        and _git("config", "--default", "false", "--get", "core.autocrlf").strip().lower() == b"true"):
                    continue
                self.assertNotIn(b"\r", raw, f"CR in working copy of {rel}")

    def test_exact_pins_and_no_global_prerelease_flags(self):
        install = self.docs[INSTALL]
        for pin in (PIN, PLUGINS):
            self.assertRegex(install, rf'(?m)^pip install "{re.escape(pin)}"$')
            self.assertRegex(install, rf'(?m)^uv (?:tool|pip) install "{re.escape(pin)}"$')
        self.assertIn(f'uv tool install --python 3.14t "{PLUGINS}"', install.splitlines())
        self.assertRegex(install, r"(?i)\bnever (?:use|pass) `?--pre\b")
        self.assertIn("--prerelease=allow", install)
        for rel, doc in self.docs.items():
            self.assertIn(PIN, doc, rel)
            for block in _blocks(doc):
                self.assertNotRegex(block, PRE, rel)
            for line in doc.splitlines():
                if INSTALL_LINE.search(line):
                    self.assertNotRegex(line, PRE, rel)

    def test_windows_module_path(self):
        self.assertIn("Windows 11 Smart App Control (SAC)", self.docs[INSTALL])
        daemon = "python3.14t -X gil=0 -m recursion_core._entrypoints"
        for rel, doc in self.docs.items():
            for term in ("python3.14t.exe", "py -V:3.14t", "py install 3.14t",
                         r"`%APPDATA%\Python\Python314`", r"`%APPDATA%\Python\Python314t`",
                         r"Lib\site-packages", "python -m recursion_core._entrypoints"):
                self.assertIn(term, doc, rel)
            lines = [line for block in _blocks(doc, ("powershell", "pwsh"))
                     for line in block.splitlines()]
            self.assertIn(f"{daemon} local-doctor --json", lines, rel)
            self.assertIn(f"{daemon} local-serve --with-gui --once", lines, rel)
            for line in lines:
                self.assertNotRegex(line, r"^\s*python\s+.*\bgil=0\b", rel)
            if rel == INSTALL:
                for term in ("python-freethreaded", "Include_freethreaded=1", "plugin_verification_unavailable"):
                    self.assertIn(term, doc, rel)
                self.assertIn(f'python3.14t -m pip install "{PLUGINS}"', lines)
                self.assertIn(f'python -m pip install "{PIN}"', lines)
                self.assertIn("python -m recursion_core._entrypoints local-doctor", lines)
            else:
                self.assertIn(f"{daemon} local-serve --with-gui --gui-port 8765", lines)
                self.assertIn("python3.14t -X gil=0 -X utf8 -B tests/test_ext.py", lines)

    def test_runtime_requirements(self):
        self.assertIn("3.52.x", self.docs[INSTALL])
        self.assertRegex(self.docs[DEMO], r"\bNode(?:\.js)? 22\+")

    def _check_module(self, module, args):
        self.assertRegex(module, r"^recursion_core(?:\.\w+)+$")
        base = ROOT / "core" / Path(*module.split("."))
        path = base.with_suffix(".py") if base.with_suffix(".py").is_file() else base / "__main__.py"
        self.assertTrue(path.is_file(), module)
        tree = _tree(path)
        self.assertTrue(any(isinstance(node, ast.If) and ast.unparse(node.test) == "__name__ == '__main__'"
                            for node in tree.body), f"Missing main guard in {module}")
        self.assertTrue(args, module)
        if module == "recursion_core.workspace.replay":
            _check_args(module, _calls(_function(tree, "main"), "add_argument"), args, tree)
            if "--help" not in args:
                self.assertIn("--demo-wrong-node", args)
            return

        first, *rest = args
        if module == "recursion_core.daemon.crossos_runtime":
            tree = _tree("daemon/_crossos_cli.py")
            commands = _local_parsers(tree)
            if args == ["--help"]:
                self.assertIn("--help", {n.value for n in ast.walk(_function(tree, "cli_main"))
                                         if isinstance(n, ast.Constant)})
                return
        elif module == "recursion_core._entrypoints":
            if first.startswith("-"):
                return _check_args(module, _calls(_function(tree, "main"), "add_argument"), args, tree)
            commands = _daemon_parsers(tree)
            if first.startswith("local-"):
                local = _tree("daemon/_crossos_cli.py")
                aliases = _local_parsers(local)
                self.assertIn(first, aliases)
                _check_args(first, aliases[first], rest, local)
        else:
            self.assertEqual(module, "recursion_core.control")
            tree = _tree("control/cli.py")
            if first.startswith("-"):
                root = [c for c in _calls(_function(tree, "_parser"), "add_argument")
                        if isinstance(c.func.value, ast.Name) and c.func.value.id == "p"]
                return _check_args(module, root, args, tree)
            commands = _control_parsers(tree, "_parser")
            family = _tree("control/commands/approval.py")
            if first in ast.literal_eval(_assigned(family, "NAMES")):
                tree = family
                commands = _control_parsers(tree, "parser")
                self.assertIn(first, commands)
                del commands[first]
                if rest == ["--help"]:
                    return
                self.assertTrue(rest, first)
                first, *rest = rest
        self.assertIn(first, commands, module)
        _check_args(first, commands[first], rest, tree)

    def _check_command(self, words):
        program, *args = words
        if program in self.scripts:
            module = self.scripts[program].split(":")[0].removesuffix(".__main__")
            return self._check_module(module, args)
        if program in ("python", "python3.14t"):
            while args and args[0] in ("-B", "-X"):
                if args.pop(0) == "-X":
                    self.assertTrue(args, words)
                    self.assertIn(args.pop(0), ("utf8", "gil=0"))
            if args[:1] == ["-c"]:
                self.assertEqual(len(args), 2)
                compile(args[1], "<documented -c command>", "exec", dont_inherit=True)
                return
            if args[:1] == ["-m"]:
                self.assertGreaterEqual(len(args), 2, words)
                if args[1] == "pip":
                    return self._check_command(args[1:])
                return self._check_module(args[1], args[2:])
            self.assertEqual(len(args), 1)
            self.assertRegex(args[0], r"^tests/test_\w+\.py$")
            self.assertTrue((ROOT / args[0]).is_file())
            return
        if program == "node":
            self.assertEqual(args, ["desktop/tests/measure_surface_fps.mjs"])
            self.assertTrue((ROOT / args[0]).is_file())
            return
        # The external tools have no parser in this repository. Pin their exact invocations.
        installs = ("pip install", "uv tool install", "uv pip install", "uv tool install --python 3.14t")
        allowed = [prefix.split() + [pin] for prefix in installs for pin in (PIN, PLUGINS)]
        allowed.extend([
            ["pip", "download", "--no-deps", "--only-binary=:all:", PIN],
            ["pypi-attestations", "verify", "pypi", "--repository", f"https://github.com/{REPO}", WHEEL],
            ["gh", "attestation", "verify", WHEEL, "--repo", REPO],
        ])
        self.assertIn(words, allowed)

    def test_every_fenced_command_matches_the_source(self):
        self.assertEqual(self.scripts, {
            "recursion": "recursion_core._entrypoints:main",
            "recursiond": "recursion_core._entrypoints:main",
            "recursion-control": "recursion_core.control.__main__:main",
        })
        for rel, doc in self.docs.items():
            commands = [words for block in _blocks(doc) for words in _commands(block)]
            self.assertTrue(commands, rel)
            for words in commands:
                with self.subTest(path=rel, command=words):
                    self.assertNotEqual(words[0], "recursion")
                    self._check_command(words)

    def test_repository_paths_and_links(self):
        for rel, doc in self.docs.items():
            for link in re.findall(r"\]\(([^)]+)\)", doc):
                target = link.partition("#")[0]
                if target and "://" not in target:
                    path = ((ROOT / rel).parent / target).resolve()
                    self.assertTrue(path.is_relative_to(ROOT) and path.exists(), (rel, link))
            # Match whole path tokens, not substrings of OS defaults or prose like HTTP/1.1.
            spans = re.findall(r"`([^`\n]+)`", doc)
            names = {s for s in spans if re.fullmatch(r"(?:[.\w-]+/)+[.\w-]*|[\w-]+\.(?:py|md|toml|mjs|yml)", s)}
            names.update(re.findall(r"(?<![\w/.$~-])((?:\.github|[a-z][\w-]*)/[.\w/-]+)", doc))
            for name in names:
                if name == REPO:  # GitHub owner/repository, not a local directory
                    continue
                if name == "sbom/csl-recursion.cdx.json":
                    # A release output exists only in the build job.
                    workflow = (ROOT / ".github/workflows/release-build.yml").read_text(encoding="utf-8")
                    self.assertIn(f"sbom-path: {name}", workflow)
                    continue
                path = (ROOT / name).resolve()
                self.assertTrue(path.is_relative_to(ROOT) and path.exists(), (rel, name))

    def test_readme_links(self):
        readme = (ROOT / "README.md").read_text(encoding="ascii")
        prefix = f"https://github.com/{REPO}/blob/master/"
        found = re.findall(rf"\]\(({re.escape(prefix)}[^)\s]+)\)", readme)
        self.assertLessEqual({prefix + rel for rel in self.docs}, set(found))
        for url in found:
            target = (ROOT / url.removeprefix(prefix).partition("#")[0]).resolve()
            self.assertTrue(target.is_relative_to(ROOT) and target.is_file(), url)
        non_master = re.findall(rf"\]\((https://github\.com/{re.escape(REPO)}/blob/(?!master/)[^)\s]+)\)", readme)
        self.assertEqual(non_master, [], f"non-master blob links in README.md: {non_master}")
        self.assertNotIn("still a draft", readme.lower())


if __name__ == "__main__":
    unittest.main()
