"""The top-level README gives install, first-run and removal steps that match this tree (CSL-878).

Every ``recursiond`` and ``recursion-control`` command a shell block of the README runs is a command
of this build, read from the source with ``ast``: nothing of the product is imported, so this runs on
Windows and macOS as well. The install line names the ``plugins`` extra and no package index, the
routes example has the daemon's route fields, the unit is the installer's, and every repository path
and relative link it names exists.
"""

from __future__ import annotations

import ast
import json
import os
import re
import tomllib
import unittest

import recursion_core

PACKAGE_DIR = os.path.dirname(os.path.abspath(recursion_core.__file__))
REPO = os.path.dirname(os.path.dirname(PACKAGE_DIR))
# The fields core/recursion_core/daemon/README.md ("Routes.") names for one route.
ROUTE_FIELDS = {"model", "connection", "api_key_helper", "deadline_s", "binary"}
TOP_FOLDERS = ("core/", "contract/", "schemas/", "scripts/", "state/", "tools/", "docs/", "experiments/")


def _read_bytes(rel: str) -> bytes:
    with open(os.path.join(REPO, *rel.split("/")), "rb") as handle:
        return handle.read()


def _read(rel: str) -> str:
    return _read_bytes(rel).decode("utf-8").replace("\r\n", "\n")


def _exists(rel: str) -> bool:
    return os.path.exists(os.path.join(REPO, *rel.rstrip("/").split("/")))


def _assigned(rel: str, name: str):
    for node in ast.walk(ast.parse(_read(rel))):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node.value
    raise AssertionError(f"{rel} assigns no {name}")


def _strings(rel: str, name: str) -> set:
    value = ast.literal_eval(_assigned(rel, name))
    return {value} if isinstance(value, str) else set(value)


def _first_strings(rel: str, name: str) -> set:
    return {row.elts[0].value for row in _assigned(rel, name).elts}


def _parser_names(rel: str) -> set:
    return {node.args[0].value for node in ast.walk(ast.parse(_read(rel)))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_parser" and node.args and isinstance(node.args[0], ast.Constant)}


def _option_names(rel: str) -> set:
    return {node.args[0].value for node in ast.walk(ast.parse(_read(rel)))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_argument" and node.args and isinstance(node.args[0], ast.Constant)
            and str(node.args[0].value).startswith("--")}


def _blocks(text: str, language: str) -> list:
    return re.findall(r"^```" + language + r"\n(.*?)^```$", text, flags=re.M | re.S)


def _commands(text: str, program: str) -> list:
    return [words[1] for block in _blocks(text, "bash") for words in map(str.split, block.splitlines())
            if len(words) >= 2 and words[0] == program]


class ReadmeInstallTests(unittest.TestCase):
    def setUp(self):
        self.raw = _read_bytes("README.md")
        self.text = self.raw.decode("utf-8").replace("\r\n", "\n")

    def test_the_readme_is_ascii(self):
        self.assertEqual(sum(1 for byte in self.raw if byte > 127), 0)

    def test_every_recursiond_command_it_runs_exists_and_the_first_run_is_covered(self):
        said = set(_commands(self.text, "recursiond"))
        known = (_strings("core/recursion_core/control/commands/setup.py", "NAMES")
                 | _first_strings("core/recursion_core/_entrypoints.py", "SUBCOMMANDS") | {"serve"})
        self.assertEqual(sorted(said - known), [])
        self.assertEqual(sorted({"install", "doctor", "up", "uninstall"} - said), [])

    def test_every_recursion_control_command_it_runs_exists_and_a_session_is_covered(self):
        said = set(_commands(self.text, "recursion-control"))
        self.assertEqual(sorted(said - _parser_names("core/recursion_core/control/cli.py")), [])
        self.assertEqual(sorted({"start", "status", "stop", "list"} - said), [])

    def test_every_option_of_a_recursion_control_command_it_runs_exists(self):
        used = {word for block in _blocks(self.text, "bash") for words in map(str.split, block.splitlines())
                if words[:1] == ["recursion-control"] for word in words if word.startswith("--")}
        self.assertTrue(used)
        self.assertEqual(sorted(used - _option_names("core/recursion_core/control/cli.py")), [])

    def test_it_names_the_installer_folder_refusal(self):
        self.assertIn('"folder_untrusted"', _read("core/recursion_core/daemon_install/layout.py"))
        self.assertIn("`folder_untrusted`", self.text)

    def test_the_install_line_names_the_plugins_extra_and_no_package_index(self):
        extras = tomllib.loads(_read("pyproject.toml"))["project"]["optional-dependencies"]
        self.assertIn("plugins", extras)
        installs = [line for block in _blocks(self.text, "bash") for line in block.splitlines() if "pip install" in line]
        self.assertTrue(any('".[plugins]"' in line for line in installs), installs)
        self.assertEqual([line for line in installs if re.search(r"pip install\s+[\"']?csl-recursion", line)], [])

    def test_the_routes_example_has_the_daemon_route_fields(self):
        engines = _strings("core/recursion_core/daemon/control_adapter.py", "WIRED_ENGINES")
        examples = [json.loads(block) for block in _blocks(self.text, "json") if '"routes"' in block]
        self.assertEqual(len(examples), 1)
        self.assertLessEqual(set(examples[0]["routes"]), engines)
        for route in examples[0]["routes"].values():
            self.assertEqual(set(route), ROUTE_FIELDS)

    def test_the_unit_it_names_is_the_installer_unit(self):
        (unit,) = _strings("core/recursion_core/daemon_install/unit.py", "UNIT_NAME")
        self.assertIn(f"systemctl --user disable --now {unit}", self.text)
        self.assertEqual(set(re.findall(r"recursion-[a-z-]+\.service", self.text)), {unit})

    def test_it_says_linux_only_with_the_refusal_code(self):
        self.assertIn('"platform_unsupported"', _read("core/recursion_core/_entrypoints.py"))
        self.assertIn("`platform_unsupported`", self.text)

    def test_every_repository_path_and_relative_link_it_names_exists(self):
        named = [p for p in re.findall(r"`([^`\s]+)`", self.text) if p.startswith(TOP_FOLDERS)]
        links = [p for p in re.findall(r"\]\(([^)\s]+)\)", self.text) if "://" not in p and not p.startswith("#")]
        self.assertTrue(named)
        self.assertEqual([p for p in named + links if not _exists(p)], [])

    def test_no_line_can_be_read_as_a_wheel_metadata_field(self):
        # pyproject.toml:17 puts this file in the wheel's METADATA, which test_packaging.py:145-150 reads by line.
        self.assertEqual([line for line in self.text.splitlines()
                          if line.startswith(("License", "Classifier: License", "Requires-Dist:"))], [])

    def test_it_documents_the_engine_private_home_signin(self):
        self.assertIn("/ 'homes' / self.engine", _read("core/recursion_core/daemon/launcher.py"))
        self.assertIn("recursion/homes/", self.text)
        self.assertIn("CLAUDE_CONFIG_DIR", self.text)
        self.assertIn("CODEX_HOME", self.text)


if __name__ == "__main__":
    unittest.main()
