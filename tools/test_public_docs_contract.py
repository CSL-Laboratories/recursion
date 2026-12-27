"""Offline contracts for the public examples, schema inventories and workflow notes."""

import ast
import json
import re
import shlex
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = "core/recursion_core"
CONTROL = "schemas/control/v1"
SCHEDULE = "docs/scheduled-runs.md"
MACHINES = "docs/several-machines.md"
CI = "docs/ci-event-contract.md"


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def constant(path, name):
    for node in ast.parse(read(path)).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{path} does not declare {name}")


def paragraph(path):
    return " ".join(read(path).split())


def commands(module):
    """Read the CLI's literal parser declarations without loading the product."""
    tree = ast.parse(read(f"{CORE}/control/{module}.py"))
    return [call.args[0].value for call in ast.walk(tree)
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
            and call.func.attr == "add_parser" and isinstance(call.args[0], ast.Constant)]


class PublicExamples(unittest.TestCase):
    def test_both_routine_commands_keep_leading_dashes_in_values(self):
        blocks = re.findall(r"^```sh\n(.*?)\n```$", read(SCHEDULE), re.M | re.S)
        self.assertEqual(len(blocks), 1)
        commands = re.findall(r'out=\$\((.*?)\) \|\| rc=\$\?', blocks[0], re.S)
        self.assertEqual(len(commands), 2)
        for command in commands:
            with self.subTest(command=command):
                # Expand sample values after tokenizing, without executing shell text from a doc.
                words = shlex.split(command.replace("\\\n", " "))
                args = [word.replace("$ROUTINE_PROMPT", "--list").replace("$name", "-daily")
                        .replace("$slot", "20260101") for word in words[words.index("start") + 1:]]
                self.assertIn('--prompt="$ROUTINE_PROMPT"', command)
                self.assertIn('--client-key="$name-$slot"', command)
                self.assertIn("--prompt=--list", args)
                self.assertIn("--client-key=-daily-20260101", args)

    def test_control_socket_and_native_runtime(self):
        for path in (SCHEDULE, MACHINES):
            with self.subTest(path=path):
                doc = paragraph(path)
                for key in ("local-serve", "Linux", "macOS", "Windows", "POSIX", "loopback_auth",
                            "control.sock", "platform_unsupported"):
                    self.assertIn(key, doc)
                self.assertNotRegex(doc, r"(?i)(?:daemon|socket) (?:are |is |\()?linux only")
        mac = read(SCHEDULE).split("## macOS")[1].split("## Windows")[0]
        self.assertIn("Unix socket", mac)
        self.assertNotIn("daemon on a Linux machine", mac)
        for doc in (mac, read(MACHINES)):
            self.assertIn("$XDG_RUNTIME_DIR/recursion/control.sock", doc)

    def test_control_commands_match_shipped_parsers(self):
        approval, *actions = commands("commands/approval")
        expected = commands("cli") + [approval]
        machine = paragraph(MACHINES).split("The shipped ")[-1].split("Use ")[0]
        daemon = paragraph(f"{CORE}/daemon/README.md").split("**CLI.** ")[1].split(" uses ")[0]
        self.assertCountEqual(re.findall(r"`([a-z]+)(?: RUN)?`", machine), expected)
        self.assertCountEqual(daemon.split("recursion_core.control ")[1].strip("`").split("|"), expected)
        for name in actions:
            self.assertIn(f"`{approval} {name}`", paragraph(MACHINES))

    def test_linux_install_commands_and_portable_entry_points(self):
        install = paragraph(f"{CORE}/daemon_install/README.md")
        self.assertNotIn("refuses every command elsewhere", install)
        for path in (f"{CORE}/daemon/README.md", f"{CORE}/daemon_install/README.md"):
            with self.subTest(path=path):
                text = paragraph(path)
                for word in ("systemd", "Linux", "Windows", "macOS", "local-serve"):
                    self.assertIn(word, text)

    def test_tui_options_and_platform_boundary(self):
        text = paragraph(f"{CORE}/tui/README.md").split("## Running it against the daemon")[1]
        self.assertNotIn("like every other", text)
        self.assertIn("platform_unsupported", text)
        for flag in ("--resident", "--frame-hz 0|120", "--help", "--version"):
            self.assertIn(flag, text)
        self.assertIn("local-serve", text)

    def test_control_entry_points(self):
        doc = paragraph(f"{CORE}/control/README.md")
        self.assertNotRegex(doc, "No daemon serves|no packaged entry point|MCP transport is still not")
        self.assertIn("--client-key", doc)
        for path in (f"{CORE}/control/README.md", f"{CORE}/daemon/README.md"):
            with self.subTest(path=path):
                self.assertIn("python -m recursion_core.control.mcp", paragraph(path))
                self.assertNotIn("OpenCode, the Control MCP transport", paragraph(path))

    def test_mcp_startup_and_extensions(self):
        doc = paragraph(f"{CORE}/control/mcp/README.md")
        usage = constant(f"{CORE}/control/mcp/__main__.py", "_USAGE_DETAIL")
        self.assertIn(usage.removeprefix("usage: "), doc)
        for name in ("RECURSION_LOCAL_ENDPOINT", "control.endpoint.json",
                     "RECURSION_MCP_LINEAGE_FILE", "RECURSION_MCP_EXTENSIONS", "extension_tools.py"):
            self.assertIn(name, doc)
        self.assertNotRegex(doc, "process takes no arguments|2 for an argument")

    def test_dev_example_runs_only_the_available_arm(self):
        doc = read("eval/README.md")
        example = next(line for line in doc.splitlines() if "eval/run --suite" in line)
        argv = shlex.split(example)
        for key, value in (("--arms", "direct"), ("--engine", "standin"), ("--suite", "dev")):
            self.assertEqual(argv[argv.index(key) + 1], value)
        self.assertIn("preflight", doc)
        self.assertIn("eval/results/dev/RECORD_ID.json", doc)
        self.assertIn("exit 3", doc)
        self.assertNotIn("<record>.json", doc)

    def test_settings_default_invocation_and_options(self):
        doc = paragraph("schemas/settings/v1/README.md")
        self.assertNotIn("it takes no argument", doc)
        self.assertIn("With no arguments", doc)
        for flag in constant(f"{CORE}/settings.py", "REQUESTS"):
            self.assertIn(flag, doc)


class SchemaContracts(unittest.TestCase):
    def test_mandatory_methods_match_rows_without_unsupported(self):
        rows = json.loads(read(f"{CONTROL}/methods.table.v1.json"))["methods"]
        names = {row["name"] for row in rows if "unsupported" not in row["codes"]}
        doc = paragraph(f"{CONTROL}/README.md")
        table = doc.split("## The method table")[1].split("## ")[0]
        self.assertNotRegex(doc, r"six methods|answers six of|thirty-two methods")
        declaration = re.search(r"Seven of the 38 methods are mandatory\. (.*?)\.(?: |$)", table)
        self.assertIsNotNone(declaration)
        self.assertEqual(len(rows), 38)
        self.assertEqual(len(names), 7)
        self.assertEqual(set(re.findall(r"`([a-z]+\.[a-z]+)`", declaration[1])), names)
        example = "h14-methods-list.json"
        self.assertIn(example, table)
        self.assertEqual(json.loads(read(f"{CONTROL}/fixtures/good/methods.v1/{example}"))["method"],
                         "methods.list")

    def test_stored_stop_proofs_match_the_schema_and_receipt(self):
        schema = json.loads(read(f"{CONTROL}/run.record.v1.json"))
        proofs = schema["$defs"]["stop_attestation"]["properties"]["proof"]["enum"]
        fixture = "h11-a-stored-removed-proof.json"
        receipt = json.loads(read(f"{CONTROL}/fixtures/good/run.record.v1/{fixture}"))
        self.assertIn(receipt["stop_attestation"]["proof"], proofs)
        doc = paragraph(f"{CONTROL}/README.md")
        self.assertIn(fixture, doc)
        self.assertIn("refuses `launch_manifest`", doc)
        self.assertEqual(set(proofs), {"empty", "removed"})
        self.assertNotIn("and a stored `stop_attestation` whose proof is `removed`", doc)
        for path in (f"{CONTROL}/README.md", f"{CORE}/control/README.md"):
            with self.subTest(path=path):
                for proof in proofs:
                    self.assertIn(f"`proof: {proof}`", paragraph(path))

    def test_conformance_gate_and_schema_folders(self):
        doc = paragraph(f"{CONTROL}/README.md")
        self.assertNotRegex(doc, "no hosted conformance result|gate does not run it|have run only where")
        self.assertIn("tools/test_wire_conformance.py", doc.split("## Checking the fixtures")[1])
        client = paragraph("conformance/README.md")
        self.assertNotIn("once it exists", client)
        for name in constant("conformance/wire_client.py", "SCHEMA_FOLDERS"):
            self.assertTrue((ROOT / name).is_dir())
            self.assertIn(f"`{name}`", client)

    def test_plugin_inventory_matches_all_schema_files(self):
        folder = ROOT / "schemas/plugin/v1"
        inventory = read(folder / "README.md").split("\n## ", 1)[0]
        rows = re.findall(r"^\| `([^`]+\.json)` \|", inventory, re.M)
        self.assertCountEqual(rows, [path.name for path in folder.glob("*.json")])

    def test_plugin_package_and_installed_stores(self):
        daemon = paragraph(f"{CORE}/daemon/README.md")
        security = paragraph(f"{CORE}/plugin_security/README.md")
        self.assertNotIn("only that file's bytes", daemon)
        self.assertIn("every listed file", daemon)
        for doc in (daemon, security):
            self.assertIn("recursiond install", doc)
            self.assertNotIn("no installer yet", doc)
        self.assertIn("core/**/test_*.py", constant("tools/ci_gate.py", "TEST_GLOBS"))
        self.assertIn("core/**/test_*.py", security)
        self.assertIn("installed profile is missing", security)
        self.assertIn("`recursion-control approval answer`", security)
        self.assertNotIn("No surface can approve", security)


class RepositoryContracts(unittest.TestCase):
    def test_writer_jobs_follow_the_two_workflows(self):
        doc = read(CI)
        self.assertNotIn("devin-review-fix", doc)
        self.assertNotIn("both fixer paths", doc)
        for filename in ("claude.yml", "claude-conflict-writer.yml"):
            with self.subTest(workflow=filename):
                workflow = read(f".github/workflows/{filename}")
                jobs = re.findall(r"^  ([a-z-]+):\n((?:    .*\n|\n)*)", workflow, re.M)
                locked = [name for name, body in jobs if "group: claude-" in body]
                self.assertEqual(len(locked), 3)
                row = next(line for line in doc.splitlines()
                           if line.startswith(f"| `{filename}`") and "`claude-<PR>`" in line)
                for job in locked:
                    self.assertIn(f"`{job}`", row)
                self.assertIn("`queue: max`", row)
        self.assertIn("mention-publish", doc.split("## 7.")[1])
        self.assertNotIn("the fixer jobs check out", doc)

    def test_project_metadata_is_present(self):
        self.assertTrue((ROOT / "pyproject.toml").is_file())
        section = paragraph("CONTROL_PLANE.md").split("## Protected paths")[1].split("## ")[0]
        self.assertNotIn("has no `pytest.ini`, `pyproject.toml`", section)
        self.assertIn("`pyproject.toml`", section)
        self.assertNotIn("`AGENTS.md` rules 1 and 4", read("PUBLIC-RELEASE.md"))

    def test_owned_docs_are_printable_ascii(self):
        paths = [
            "CONTROL_PLANE.md", "PUBLIC-RELEASE.md", CI, SCHEDULE, MACHINES,
            "CONTRIBUTING.md", "conformance/README.md",
            "desktop/README.md", "eval/README.md", "verification/README.md",
        ]
        for family in ("control", "plugin", "settings"):
            paths.extend(f"schemas/{family}/v1/{name}.md" for name in ("README", "CHANGES"))
        for directory in (CORE, "scripts/v3"):
            paths.extend(sorted((ROOT / directory).rglob("README.md")))
        for path in paths:
            with self.subTest(path=path):
                # Text mode normalizes a Windows checkout's CRLF conversion.
                text = read(path)
                invalid = re.search(r"[^\n -~]| +$", text, re.M)
                if invalid:
                    line = text.count("\n", 0, invalid.start()) + 1
                    self.fail(f"{path}:{line} contains {ascii(invalid[0])}")


if __name__ == "__main__":
    unittest.main()
