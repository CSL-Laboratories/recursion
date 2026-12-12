"""control/recovery.py: every typed code has a plain-English row, no row can run or loosen anything, and the rows
that speak about Python hold on both runtimes of the daemon (before and after W4c-1, A53)."""

from __future__ import annotations

import ast
import json
import pathlib
import re
import unittest

from recursion_core.control import operator_reads, recovery
from recursion_core.routes import contract as route_contract

CORE = pathlib.Path(recovery.__file__).resolve().parents[1]
REPO = CORE.parents[1]
PACKAGES = ("setup", "daemon_install", "control", "daemon", "plugin_security", "approvals", "events", "routes",
            "subscription_routes", "child_env", "tui")
MODULES = ("_entrypoints.py",)
CTORS = frozenset({"InstallRefused", "Refused", "StartRefused", "PluginRefused", "ImportRefused", "ObserveRefused",
                   "GateRefused", "HookRefused", "CredentialRefused", "_Refused", "ChannelRefusal", "_refuse",
                   "refusal", "NotAccepted", "SessionLaunchRefused", "StoreError", "CommitUnknown", "ReceiptExists",
                   "ApprovalRefused", "EffectRefused", "WrapperPinRefused"})
CODE = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
REASONS = frozenset({"success", "request_detail", "open_guard", "approval_reason", "wrapper_pin_cause",
                     "engine_stream"})
# The rows that may name the free-threaded build: the two refusals that judge a build (their detail says which
# builds the running version accepts) and the checks that belong to the free-threaded profile.
FREE_THREADED_ROWS = frozenset({"build_not_free_threaded", "interpreter_not_free_threaded",
                                "runtime_requires_cpython_314t", "runtime_gil_build_refused",
                                "runtime_requires_X_gil_0", "runtime_gil_enabled", "core_poisoned_gil_enabled",
                                "host_gil_enabled", "GIL_REENABLED_FAULT"})


def _sources():
    for package in PACKAGES:
        for path in sorted((CORE / package).rglob("*.py")):
            if "tests" not in path.relative_to(CORE).parts:
                yield path
    for name in MODULES:
        yield CORE / name


def _scan() -> set:
    found = set()
    for path in _sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        consts = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
                pairs = (zip(target.elts, value.elts) if isinstance(target, ast.Tuple) and isinstance(value, ast.Tuple)
                         else [(target, value)])
                for name, constant in pairs:
                    if isinstance(name, ast.Name) and isinstance(constant, ast.Constant) \
                            and isinstance(constant.value, str):
                        if name.id.isupper():
                            consts[name.id] = constant.value
                        elif name.id == "code" and CODE.fullmatch(constant.value):
                            found.add(constant.value)  # a class-level code = "..."

        def val(node):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return node.value
            return consts.get(node.id) if isinstance(node, ast.Name) else None

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", getattr(node.func, "attr", None))
                args = list(node.args)
                if name == "_refuse" and len(args) >= 2 and val(args[0]) is None:
                    args = args[1:]
                if name in CTORS and args and val(args[0]) and CODE.fullmatch(val(args[0])):
                    found.add(val(args[0]))
                found.update(val(k.value) for k in node.keywords
                             if k.arg == "code" and val(k.value) and CODE.fullmatch(val(k.value)))
            if isinstance(node, ast.Dict):
                found.update(val(v) for k, v in zip(node.keys, node.values)
                             if isinstance(k, ast.Constant) and k.value == "code" and val(v) and CODE.fullmatch(val(v)))
    return found


SCANNED = _scan()


class CoverageTests(unittest.TestCase):
    def test_every_emitted_code_has_a_row_or_a_reasoned_exclusion(self):
        missing = sorted(SCANNED - set(recovery.CATALOGUE) - set(recovery.EXCLUDED))
        self.assertEqual(missing, [], "add a row (or a reasoned exclusion) to control/recovery.py")

    def test_route_and_operator_read_codes_have_rows(self):
        self.assertEqual(sorted(route_contract.CODES - set(recovery.CATALOGUE)), [])
        self.assertEqual(sorted(set(operator_reads._ERRORS) - set(recovery.CATALOGUE)), [])

    def test_no_row_is_an_orphan(self):
        known = (SCANNED | set(recovery.INDIRECT) | set(recovery.PENDING) | set(route_contract.CODES)
                 | set(operator_reads._ERRORS) | set(recovery.NEW))
        self.assertEqual(sorted(set(recovery.CATALOGUE) - known), [])

    def test_each_indirect_code_is_spelled_in_its_file(self):
        for code, rel in recovery.INDIRECT.items():
            with self.subTest(code=code):
                text = (CORE / rel).read_text(encoding="utf-8")
                self.assertRegex(text, "[\"']%s[\"']" % re.escape(code))

    def test_every_listed_code_has_a_row(self):
        listed = set(recovery.INDIRECT) | set(recovery.PENDING) | set(recovery.NEW)
        self.assertEqual(sorted(listed - set(recovery.CATALOGUE)), [])

    def test_exclusions_are_reasoned_still_emitted_and_never_rows(self):
        self.assertEqual(set(recovery.EXCLUDED) & set(recovery.CATALOGUE), set())
        self.assertLessEqual(set(recovery.EXCLUDED.values()), REASONS)
        self.assertEqual(sorted(set(recovery.EXCLUDED) - SCANNED), [])

    def test_the_engine_allow_list_is_the_route_contract_one(self):
        self.assertEqual(recovery._ENGINES, frozenset(route_contract.ENGINES))


class NeverRunsTests(unittest.TestCase):
    TREE = ast.parse(pathlib.Path(recovery.__file__).read_text(encoding="utf-8"))

    def test_imports_are_json_and_re_only(self):
        names = {a.name for n in ast.walk(self.TREE) if isinstance(n, ast.Import) for a in n.names}
        names |= {n.module for n in ast.walk(self.TREE) if isinstance(n, ast.ImportFrom)}
        self.assertEqual(names, {"__future__", "json", "re"})

    def test_no_call_can_reach_a_process_a_file_or_an_importer(self):
        builtins = {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "delattr", "input",
                    "breakpoint", "globals", "vars"}
        attributes = {"system", "popen", "Popen", "run", "call", "check_call", "check_output", "execv", "execve",
                      "execvp", "spawnv", "fork", "startfile", "remove", "unlink", "rmdir", "rename", "chmod",
                      "import_module"}
        names = {n.func.id for n in ast.walk(self.TREE) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        attrs = {n.func.attr for n in ast.walk(self.TREE)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertEqual((names & builtins, attrs & attributes), (set(), set()))


class NoRiskPathTests(unittest.TestCase):
    BANNED = [re.compile(p) for p in (r"\bsudo\b", r"\bsu -", r"yolo", r"accept_risk", r"accept-risk", r"person_only",
                                      r"billing_ack", r"settings\.toml", r"\bcurl\b", r"\bwget\b", r"\|\s*sh\b",
                                      r"\brm\s", r"PYTHON_GIL", r"gil=1", r"danger-full-access", r"\b777\b",
                                      r"\b666\b", r"\bchown\b", r"\bsetfacl\b")]
    CHMOD = re.compile(r"chmod (?!go-w |700 |600 )")

    def _texts(self):
        for code, (_, summary, steps) in recovery.CATALOGUE.items():
            yield code, summary
            for step in steps:
                yield code, recovery._K.get(step, step)

    def test_no_step_or_summary_loosens_anything(self):
        for code, text in self._texts():
            with self.subTest(code=code, text=text):
                self.assertEqual([p.pattern for p in self.BANNED if p.search(text)], [])
                self.assertIsNone(self.CHMOD.search(text + " "))

    def test_every_step_key_exists_and_every_placeholder_is_known(self):
        for code, (_, _, steps) in recovery.CATALOGUE.items():
            for step in steps:
                self.assertTrue(step in recovery._K or step.startswith("say:"), (code, step))
        for key, command in recovery._K.items():
            names = set(re.findall(r"\b[A-Z][A-Z_]{2,}\b", command))
            self.assertEqual(names - {"USER", "EDITOR", "XDG_CONFIG_HOME", "XDG_STATE_HOME"}
                             - {"RUN_ID", "ACTION", "ENGINE", "THE_PATH"}, set(), key)


class BothRuntimesTests(unittest.TestCase):
    WORDS = ("3.14t", "free-threaded", "gil=0")

    def test_only_the_free_threaded_rows_name_that_build(self):
        for code, (_, summary, steps) in recovery.CATALOGUE.items():
            texts = [summary] + [recovery._K.get(step, step) for step in steps]
            if any(word in text for text in texts for word in self.WORDS):
                self.assertIn(code, FREE_THREADED_ROWS)

    def test_the_build_refusals_defer_to_the_detail_the_running_version_writes(self):
        for code in ("build_not_free_threaded", "interpreter_not_free_threaded"):
            with self.subTest(code=code):
                summary = recovery.CATALOGUE[code][1]
                self.assertIn("detail", summary)
                self.assertNotIn("needs", summary)

    def test_no_row_says_the_daemon_needs_a_free_threaded_build(self):
        for code, (_, summary, steps) in recovery.CATALOGUE.items():
            for text in [summary] + list(steps):
                self.assertNotRegex(text, r"(?i)daemon (needs|requires) free-threaded", code)

    def test_the_install_step_is_the_readmes_own(self):
        readme = REPO / "README.md"
        if not readme.is_file():
            self.skipTest("no README.md beside an installed package")
        self.assertIn(recovery._K["K21"], readme.read_text(encoding="utf-8"))


class RenderingTests(unittest.TestCase):
    def test_a_placeholder_is_filled_only_from_an_allow_list(self):
        hostile = {"code": "start_failed", "run_id": "run-1",
                   "start_error": {"code": "route_not_configured", "detail": "codex; rm -rf ~"}}
        text = recovery.render_answer(hostile)
        self.assertIn("engine ENGINE", text)
        self.assertNotIn("rm -rf", text.split("Detail:")[0])
        good = dict(hostile, start_error={"code": "route_not_configured", "detail": "codex"})
        self.assertIn("engine codex", recovery.render_answer(good))
        self.assertIn("recursion-control status run-1", recovery.render_answer({"code": "start_unconfirmed",
                                                                                "run_id": "run-1"}))
        self.assertIn("RUN_ID", recovery.render_answer({"code": "start_unconfirmed", "run_id": "a b"}))

    def test_a_detail_cannot_drive_the_terminal(self):
        hostile = "\x1b[2J\x07" + chr(0x202E) + "evil" + chr(0xE9) + chr(0xD800)
        text = recovery.render_answer({"code": "filesystem_error", "detail": hostile})
        self.assertTrue(text.isascii())
        self.assertNotIn("\x1b", text)
        colored = recovery.render_answer({"code": "filesystem_error", "detail": "\x1b[2J"}, color=True)
        self.assertEqual(colored.count("\x1b"), 2)

    def test_a_start_error_that_is_not_a_dict_does_not_crash(self):
        self.assertTrue(recovery.render_answer({"code": "start_failed", "start_error": "x"}).startswith("Refused"))

    def test_start_failed_explains_the_start_error(self):
        self.assertEqual(recovery.most_specific({"code": "start_failed",
                                                 "start_error": {"code": "route_not_configured"}}),
                         "route_not_configured")

    def test_a_doctor_report_renders_its_own_fix(self):
        report = {"checks": [{"id": "systemd.linger", "subject": None, "state": "fail", "detail": "no",
                              "fix": "run `loginctl enable-linger u`"}]}
        self.assertIn("next: run `loginctl enable-linger u`", recovery.render_answer(report))

    def test_a_text_line_is_kept_as_it_was(self):
        self.assertEqual(recovery.render_output('platform.linux: ok  "linux"\n'), 'platform.linux: ok  "linux"\n')

    def test_the_daemon_down_answer_names_recursiond_up(self):
        text = recovery.render_answer({"code": "control_api_unavailable"})
        self.assertIn("1. recursiond up", text)
        self.assertFalse(any(line.startswith("{") for line in text.splitlines()))

    def test_structured_success_answers_preserve_all_import_folders_and_observe_sources(self):
        folders = [{"path": f"/home/operator/workspace/project-folder-{index:02d}", "kind": "project",
                    "reason": "has a codex session history entry"} for index in range(10)]
        import_payload = {"code": "ok", "proposal": {"source": "codex", "folders": folders, "dry_run": True}}
        self.assertGreater(len(json.dumps(import_payload)), 700)
        sources = []
        for name in ("claude", "codex", "cursor", "git", "instructions"):
            files = [{"path": f"/home/operator/workspace/project-folder-00/.{name}/workspace-agent-settings-{row}.json",
                      "bytes": 1024 + row, "state": "present",
                      "note": "read only; no content is copied and nothing is written back to this source"}
                     for row in range(2)]
            sources.append({"id": name, "files": files, "summary": f"{name} settings were found in this folder"})
        observe_payload = {"code": "ok", "sources": sources}
        self.assertGreater(len(json.dumps(observe_payload)), 2500)
        observe_no_code = {"sources": sources}
        text = recovery.render_answer(import_payload)
        for index in range(10):
            self.assertIn(f"/home/operator/workspace/project-folder-{index:02d}", text)
        self.assertTrue(text.isascii())
        self.assertFalse(any(line.startswith("{") for line in text.splitlines()))
        for payload in (observe_payload, observe_no_code):
            text = recovery.render_answer(payload)
            for source in sources:
                self.assertIn(source["id"], text)
                for row in source["files"]:
                    self.assertIn(row["path"], text)
            self.assertTrue(text.isascii())
            self.assertFalse(any(line.startswith("{") for line in text.splitlines()))

    def test_structured_values_escape_terminal_controls_and_scalar_detail_stays_capped(self):
        hostile = "\x1b[2J\x07\u202eevil\u00e9\ud800\r\n"
        nested = {"code": "ok", "outer": {hostile: [hostile, {hostile: {"inner": hostile}}, [hostile]]},
                  "rows": [{"name": hostile, "items": [hostile]}]}
        text = recovery.render_answer(nested)
        self.assertTrue(text.isascii())
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
        refusal = recovery.render_answer({"code": "filesystem_error", "detail": "A" * 600})
        detail_line = next(line for line in refusal.splitlines() if line.startswith("  Detail: "))
        self.assertEqual(detail_line.count("A"), recovery._DETAIL_MAX)
        success = recovery.render_answer({"code": "ok", "detail": "B" * 600})
        detail_line = next(line for line in success.splitlines() if line.startswith("  detail: "))
        self.assertEqual(detail_line.count("B"), recovery._DETAIL_MAX)
        deep = {"leaf": "deepest-leaf-value"}
        for level in range(45):
            deep = {f"level{level}": deep}
        text = recovery.render_answer(dict(deep, code="ok"))
        self.assertIn("deepest-leaf-value", text)
        self.assertTrue(text.isascii())


class ParityTests(unittest.TestCase):
    def test_operator_reads_rows_are_its_own_words(self):
        for code, (message, step) in operator_reads._ERRORS.items():
            if code == "request_invalid":  # the generic row serves every emitter; envelopes carry their own
                continue
            with self.subTest(code=code):
                _, summary, steps = recovery.CATALOGUE[code]
                self.assertEqual((summary, steps), (message, ("say:" + step,)))


class ShapeTests(unittest.TestCase):
    def test_rows_are_short_ascii_typed_and_actionable(self):
        for code, (audience, summary, steps) in recovery.CATALOGUE.items():
            with self.subTest(code=code):
                self.assertTrue(recovery._CODE_SHAPE.fullmatch(code))
                self.assertIn(audience, (recovery.CONSUMER, recovery.OPERATOR))
                self.assertTrue(summary.isascii() and summary.endswith(".") and len(summary) <= 160)
                self.assertTrue(steps and all(isinstance(s, str) and s.isascii() for s in steps))

    def test_explain_json_is_one_sorted_object(self):
        import io
        out = io.StringIO()
        self.assertEqual(recovery.explain_command("run_unknown", io.StringIO(), out, human=False, environ={}), 0)
        answer = json.loads(out.getvalue())
        self.assertEqual(out.getvalue(), json.dumps(answer, sort_keys=True) + "\n")
        self.assertEqual((answer["code"], answer["explained"]), ("ok", "run_unknown"))
