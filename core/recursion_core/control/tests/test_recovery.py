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


class TrustAndCapabilityRowsTests(unittest.TestCase):
    """The refusals plugin_security/capability_diff.py and plugin_security/hybrid_trust.py raise each have an
    operator row; the wrapper pin cause that arrived with them stays a reasoned exclusion."""

    SOURCES = {
        "plugin_security/capability_diff.py": ("AMBIGUOUS_RULE", "INVALID_HOST_RING", "INVALID_RULE",
                                               "INVALID_TIMESTAMP", "MALFORMED_RECORD", "UNKNOWN_CAPABILITY"),
        "plugin_security/hybrid_trust.py": (
            "artifact_mismatch", "checkpoint_duplicate_witness", "checkpoint_from_future", "checkpoint_inconsistent",
            "checkpoint_invalid", "checkpoint_missing", "checkpoint_quorum", "checkpoint_quorum_revoked",
            "checkpoint_rollback", "checkpoint_signature_invalid", "checkpoint_unknown_witness",
            "hybrid_backend_refused", "hybrid_envelope_invalid", "hybrid_key_invalid", "hybrid_purpose_unknown",
            "inclusion_invalid", "manifest_publisher_unknown", "manifest_signature_invalid", "merkle_input_invalid",
            "revocations_equivocation", "revocations_invalid", "revocations_missing", "revocations_not_fresh",
            "revocations_rollback", "revocations_shrank", "revocations_signature_invalid", "revoked_artifact",
            "revoked_publisher", "timestamp_invalid", "trust_clock_invalid", "trust_policy_invalid"),
    }
    CLOCK = ("trust_clock_invalid", "revocations_not_fresh", "checkpoint_from_future")
    CALLER_BUGS = ("hybrid_purpose_unknown", "hybrid_backend_refused", "merkle_input_invalid")

    def _codes(self):
        return [code for codes in self.SOURCES.values() for code in codes]

    def test_each_code_is_raised_by_its_module_and_has_an_operator_row(self):
        self.assertEqual(len(set(self._codes())), 37)
        for rel, codes in self.SOURCES.items():
            text = (CORE / rel).read_text(encoding="utf-8")
            for code in codes:
                with self.subTest(code=code):
                    self.assertIn(code, SCANNED)
                    spelled = re.escape(code)
                    self.assertRegex(text, "(?:Refused|_refuse)\\(\\s*(?:%s|[\"']%s[\"'])" % (spelled, spelled))
                    self.assertNotIn(code, recovery.EXCLUDED)
                    self.assertEqual(recovery.CATALOGUE[code][0], recovery.OPERATOR)

    def test_each_row_renders_as_a_refusal_with_its_steps(self):
        for code in self._codes():
            with self.subTest(code=code):
                hint = recovery.lookup(code)
                text = recovery.render_answer({"code": code, "detail": "candidate.capabilities: a key"})
                self.assertTrue(text.startswith("Refused: %s\n" % code), text)
                self.assertIn("  What happened: " + hint["summary"] + "\n", text)
                self.assertIn("  Detail: candidate.capabilities: a key\n", text)
                for number, step in enumerate(hint["next_steps"], 1):
                    self.assertIn("    %d. %s\n" % (number, step), text)
                self.assertTrue(text.endswith("  For: operator\n"))
                self.assertTrue(text.isascii())

    def test_explain_answers_each_code(self):
        import io
        for code in self._codes():
            with self.subTest(code=code):
                out = io.StringIO()
                self.assertEqual(recovery.explain_command(code, io.StringIO(), out, human=False, environ={}), 0)
                answer = json.loads(out.getvalue())
                self.assertEqual((answer["code"], answer["explained"], answer["audience_hint"]),
                                 ("ok", code, recovery.OPERATOR))

    def test_a_clock_refusal_names_the_clock_check(self):
        for code in self.CLOCK:
            with self.subTest(code=code):
                self.assertIn("timedatectl status", recovery.lookup(code)["next_steps"])

    def test_a_caller_bug_asks_for_a_report_with_the_doctor_output(self):
        for code in self.CALLER_BUGS:
            with self.subTest(code=code):
                steps = recovery.lookup(code)["next_steps"]
                self.assertEqual(steps[0], "recursiond --human doctor")
                self.assertIn("doctor output", steps[-1])

    def test_the_host_ring_row_names_only_the_rings_a_plugin_may_hold(self):
        _, summary, steps = recovery.CATALOGUE["INVALID_HOST_RING"]
        self.assertIn("S0", summary)
        self.assertIn("S1, S2 or S3", " ".join(steps))
        self.assertNotIn("S0", " ".join(steps))

    def test_a_missing_wrapper_launcher_stays_a_wrapper_pin_cause(self):
        text = (CORE / "subscription_routes" / "wrapper_pin.py").read_text(encoding="utf-8")
        self.assertIn('WrapperPinRefused("wrapper_launcher_missing"', text)
        self.assertIn("wrapper_launcher_missing", SCANNED)
        self.assertEqual(recovery.EXCLUDED["wrapper_launcher_missing"], "wrapper_pin_cause")
        self.assertNotIn("wrapper_launcher_missing", recovery.CATALOGUE)


class DoctorSubjectAndRemediationTests(unittest.TestCase):
    """A doctor report rendered for a person names each check's subject and shows a requested remediation."""

    CHECKS = [{"id": "adapter.telemetry", "subject": "claude", "state": "warn", "detail": "posture default_enabled"},
              {"id": "adapter.telemetry", "subject": "codex", "state": "warn", "detail": "posture partial; analytics"},
              {"id": "adapter.telemetry", "subject": "gemini", "state": "ok", "detail": "posture hardened"},
              {"id": "platform.linux", "subject": None, "state": "ok", "detail": "linux"},
              {"id": "systemd.user", "subject": "", "state": "ok", "detail": "running"},
              {"id": "engine.binary", "state": "ok", "detail": "found"}]
    LINES = ["adapter.telemetry (claude): warn  posture default_enabled",
             "adapter.telemetry (codex): warn  posture partial; analytics",
             "adapter.telemetry (gemini): ok  posture hardened",
             "platform.linux: ok  linux",
             "systemd.user: ok  running",
             "engine.binary: ok  found"]

    def test_each_adapter_telemetry_check_names_its_subject(self):
        self.assertEqual(recovery.render_answer({"checks": self.CHECKS}).splitlines(), self.LINES)
        line = json.dumps({"checks": self.CHECKS}, sort_keys=True) + "\n"
        self.assertEqual(recovery.render_output(line).splitlines(), self.LINES)

    def test_a_subject_is_escaped_and_cannot_drive_the_terminal(self):
        hostile = "\x1b[2J\x07" + chr(0x202E) + "codex\r\n"
        text = recovery.render_answer({"checks": [dict(self.CHECKS[0], subject=hostile)]})
        self.assertEqual(text, "adapter.telemetry (\\u001b[2J\\u0007\\u202ecodex\\r\\n): warn  posture "
                               "default_enabled\n")
        self.assertTrue(text.isascii())
        for raw in ("\x1b", "\x07", "\r"):
            self.assertNotIn(raw, text)

    def test_a_check_without_a_usable_subject_keeps_its_line(self):
        absent = {key: value for key, value in self.CHECKS[3].items() if key != "subject"}
        self.assertEqual(recovery.render_answer({"checks": [absent]}), "platform.linux: ok  linux\n")
        for subject in (None, "", 7, ["codex"], {"name": "codex"}):
            with self.subTest(subject=subject):
                check = dict(self.CHECKS[3], subject=subject)
                self.assertEqual(recovery.render_answer({"checks": [check]}), "platform.linux: ok  linux\n")

    def test_a_requested_remediation_follows_the_checks_whole_and_escaped(self):
        snippet = "".join("export ADAPTER_SWITCH_%02d=0  # one more client-side report off\n" % n for n in range(12))
        hostile = "\x1b]0;title\x07" + chr(0x202E)
        remediation = {"note": "Recursion changes no adapter config." + hostile,
                       "adapters": [{"adapter": "codex", "status": "partial", "snippet": snippet,
                                     "note": "n" + hostile},
                                    {"adapter": "claude", "status": "default_enabled", "snippet": "x = 1\n",
                                     "note": "m"}],
                       "\x1bkey": "v"}
        self.assertGreater(len(snippet), recovery._DETAIL_MAX)
        text = recovery.render_answer({"checks": self.CHECKS[:2], "remediation": remediation})
        lines = text.splitlines()
        self.assertEqual(lines[:3], self.LINES[:2] + ["remediation:"])
        self.assertIn("      snippet: " + recovery.safe(snippet, None) + "\n", text)
        self.assertIn("      snippet: x = 1\\n\n", text)
        self.assertIn("  note: " + recovery.safe(remediation["note"], None) + "\n", text)
        self.assertIn("      note: n" + recovery.safe(hostile, None) + "\n", text)
        self.assertIn("  \\u001bkey: v\n", text)
        self.assertIn("    - adapter: codex\n", text)
        self.assertIn("    - adapter: claude\n", text)
        self.assertEqual(text.count("\\n"), snippet.count("\n") + 1)
        self.assertTrue(text.isascii())
        for raw in ("\x1b", "\x07"):
            self.assertNotIn(raw, text)
        line = json.dumps({"checks": self.CHECKS[:2], "remediation": remediation}, sort_keys=True) + "\n"
        self.assertEqual(recovery.render_output(line), text)

    def test_an_absent_or_empty_remediation_adds_nothing(self):
        plain = recovery.render_answer({"checks": self.CHECKS})
        self.assertEqual(plain.splitlines(), self.LINES)
        for empty in (None, "", {}, []):
            with self.subTest(remediation=empty):
                self.assertEqual(recovery.render_answer({"checks": self.CHECKS, "remediation": empty}), plain)

    def test_a_remediation_with_nothing_to_copy_still_shows_its_note(self):
        text = recovery.render_answer({"checks": self.CHECKS[:1], "remediation": {"note": "copy nothing",
                                                                                 "adapters": []}})
        self.assertEqual(text.splitlines(), self.LINES[:1] + ["remediation:", "  adapters: []",
                                                              "  note: copy nothing"])


class StdinValueShapeTests(unittest.TestCase):
    """An answer read by recursiond explain - may hold any JSON value in any field. A value that is not a string
    is never looked up: the answer is explained by its own code, a placeholder stays as it is, and nothing raises."""

    SHAPES = ([], {}, 123, True, False, None, 1.5, ["codex"], {"code": "route_not_configured"})

    def _explain(self, answer, human=False):
        import io
        out = io.StringIO()
        status = recovery.explain_command("-", io.StringIO(json.dumps(answer) + "\n"), out, human=human, environ={})
        return status, out.getvalue()

    def test_a_start_error_code_that_is_not_a_string_explains_start_failed(self):
        for shape in self.SHAPES:
            with self.subTest(shape=shape):
                answer = {"code": "start_failed", "start_error": {"code": shape, "detail": "codex"}}
                self.assertEqual(recovery.most_specific(answer), "start_failed")
                status, out = self._explain(answer)
                self.assertEqual((status, json.loads(out)["explained"]), (0, "start_failed"))
                self.assertEqual(json.loads(out)["next_steps"], recovery.lookup("start_failed")["next_steps"])
                status, text = self._explain(answer, human=True)
                self.assertEqual(status, 0)
                self.assertTrue(text.startswith("Refused: start_failed\n"), text)
                self.assertTrue(text.isascii())

    def test_a_start_error_that_is_not_an_object_explains_start_failed(self):
        for shape in ([], 123, True, False, None, 1.5, "route_not_configured", ["route_not_configured"]):
            with self.subTest(shape=shape):
                answer = {"code": "start_failed", "start_error": shape}
                self.assertEqual(recovery.most_specific(answer), "start_failed")
                status, out = self._explain(answer)
                self.assertEqual((status, json.loads(out)["explained"]), (0, "start_failed"))
                self.assertTrue(self._explain(answer, human=True)[1].startswith("Refused: start_failed\n"))

    def test_an_engine_detail_or_action_that_is_not_a_string_fills_nothing(self):
        for code, key in (("route_not_configured", "engine"), ("route_not_configured", "detail"),
                          ("config_home_elsewhere", "action")):
            for shape in self.SHAPES:
                with self.subTest(code=code, key=key, shape=shape):
                    answer = {"code": code, key: shape}
                    self.assertEqual(recovery.lookup(code, answer), recovery.lookup(code))
                    status, out = self._explain(answer)
                    steps = recovery.lookup(code)["next_steps"]
                    self.assertEqual((status, json.loads(out)["next_steps"]), (0, steps))
                    status, text = self._explain(answer, human=True)
                    self.assertEqual(status, 0)
                    self.assertTrue(text.startswith("Refused: %s\n" % code), text)
                    self.assertTrue(text.isascii())

    def test_an_unusable_engine_falls_back_to_a_usable_detail(self):
        self.assertIn("engine ENGINE", recovery.lookup("route_not_configured")["summary"])
        for shape in self.SHAPES:
            with self.subTest(shape=shape):
                answer = {"code": "route_not_configured", "engine": shape, "detail": "codex"}
                self.assertIn("engine codex", recovery.lookup("route_not_configured", answer)["summary"])
                run = {"code": "route_not_configured", "run": {"engine": shape}, "detail": "pi"}
                self.assertIn("engine pi", recovery.lookup("route_not_configured", run)["summary"])
                bare = {"code": "route_not_configured", "engine": shape}
                self.assertIn("engine ENGINE", recovery.lookup("route_not_configured", bare)["summary"])

    def test_a_nested_route_detail_that_is_not_a_string_fills_nothing(self):
        for shape in self.SHAPES:
            with self.subTest(shape=shape):
                answer = {"code": "start_failed", "start_error": {"code": "route_not_configured", "detail": shape}}
                self.assertEqual(recovery.lookup("route_not_configured", answer),
                                 recovery.lookup("route_not_configured"))
                status, out = self._explain(answer)
                self.assertEqual((status, json.loads(out)["explained"]), (0, "route_not_configured"))
                self.assertTrue(self._explain(answer, human=True)[1].startswith(
                    "Refused: start_failed (route_not_configured)\n"))

    def test_a_code_that_is_not_a_string_is_request_invalid(self):
        for shape in self.SHAPES:
            with self.subTest(shape=shape):
                status, out = self._explain({"code": shape, "engine": {}, "action": []})
                self.assertEqual((status, json.loads(out)), (1, {"code": "request_invalid", "detail": "code"}))
                status, text = self._explain({"code": shape}, human=True)
                self.assertEqual(status, 1)
                self.assertTrue(text.startswith("Refused: request_invalid\n"), text)

    def test_checks_that_are_not_a_list_add_no_check_line(self):
        remediation = {"note": "copy nothing", "adapters": []}
        for shape in self.SHAPES + ("platform.linux",):
            with self.subTest(shape=shape):
                self.assertEqual(recovery.render_answer({"checks": shape}), recovery.render_answer({"checks": []}))
                self.assertEqual(recovery.render_answer({"checks": shape, "remediation": remediation}),
                                 recovery.render_answer({"checks": [], "remediation": remediation}))
                line = json.dumps({"checks": shape}, sort_keys=True) + "\n"
                self.assertEqual(recovery.render_output(line), recovery.render_output('{"checks": []}\n'))

    def test_no_field_shape_raises_in_any_renderer(self):
        keys = ("engine", "detail", "action", "run_id", "run", "errors", "reason", "subject", "remediation",
                "checks")
        for code in ("start_failed", "route_not_configured", "config_home_elsewhere", "control_api_unavailable"):
            for shape in self.SHAPES:
                for answer in [{"code": code, key: shape} for key in keys] + [
                        {"code": code, "start_error": {"code": shape, "detail": shape}},
                        {"code": code, "run": {"engine": shape, "run_id": shape}},
                        {"code": code, "errors": [{"message": shape, "recovery": shape}]}]:
                    with self.subTest(answer=answer):
                        for human in (False, True):
                            status, out = self._explain(answer, human=human)
                            self.assertIn(status, (0, 1))
                            if not human:
                                self.assertEqual(json.loads(out)["code"], "ok")
                        self.assertTrue(recovery.render_answer(answer).isascii())
                        self.assertTrue(recovery.render_output(json.dumps(answer) + "\n").isascii())


class LaunchAgentRowsTests(unittest.TestCase):
    """The refusals daemon_install/launchd.py raises (the macOS LaunchAgent plist and its launchctl plan) each have a
    row: a plist row keeps its systemd unit twin's audience and names no systemd step, and the three argument checks
    share the internal argument row."""

    SOURCE = "daemon_install/launchd.py"
    TWINS = {"agent_loaded": "unit_enabled", "plist_differs": "unit_differs", "plist_missing": "unit_missing",
             "plist_not_ours": "unit_not_ours", "plist_state_elsewhere": "unit_state_elsewhere",
             "plist_untrusted": "unit_untrusted"}
    ARGUMENTS = ("label_invalid", "plist", "uid")
    COMMANDS = {"plist_differs": "K4", "plist_untrusted": "K4", "plist_missing": "K3"}
    SYSTEMD = re.compile(r"systemctl|journalctl|loginctl|systemd|\.service\b")

    def _codes(self):
        return sorted(set(self.TWINS) | set(self.ARGUMENTS))

    def test_each_code_is_raised_by_launchd_and_has_a_row(self):
        self.assertEqual(len(self._codes()), 9)
        text = (CORE / self.SOURCE).read_text(encoding="utf-8")
        for code in self._codes():
            with self.subTest(code=code):
                self.assertIn(code, SCANNED)
                self.assertRegex(text, "InstallRefused\\(\\s*\"%s\"" % re.escape(code))
                self.assertNotIn(code, recovery.EXCLUDED)
                self.assertIn(code, recovery.CATALOGUE)

    def test_a_plist_row_keeps_its_unit_twins_audience_and_names_no_systemd_step(self):
        for code, twin in self.TWINS.items():
            with self.subTest(code=code):
                hint = recovery.lookup(code)
                self.assertIsNotNone(hint)
                self.assertEqual(hint["audience_hint"], recovery.CATALOGUE[twin][0])
                shown = [hint["summary"]] + hint["next_steps"]
                self.assertEqual([text for text in shown if self.SYSTEMD.search(text)], [])

    def test_a_plist_row_names_the_command_its_detail_names(self):
        text = (CORE / self.SOURCE).read_text(encoding="utf-8")
        for code, key in self.COMMANDS.items():
            with self.subTest(code=code):
                spelled = (re.escape(code), re.escape(recovery._K[key]))
                self.assertRegex(text, "InstallRefused\\(\\s*\"%s\",\\s*f\"[^\"\\n]*`%s`" % spelled)
                self.assertIn(key, recovery.CATALOGUE.get(code, (None, None, ()))[2])

    def test_an_argument_check_shares_the_internal_argument_row(self):
        for code in self.ARGUMENTS:
            with self.subTest(code=code):
                self.assertEqual(recovery.CATALOGUE.get(code), recovery.CATALOGUE["action"])

    def test_the_refusals_launchd_raises_render_with_their_rows(self):
        from recursion_core.daemon_install import launchd
        from recursion_core.daemon_install.errors import InstallRefused

        def raises(argv):
            raise OSError(argv)

        calls = [(launchd._check_label, ("../x",)), (launchd._check_uid, (-1,)),
                 (launchd._check_plist_path, ("a\nb",)), (launchd._print_says_loaded, (None, 501, "recursiond")),
                 (launchd._print_says_loaded, (raises, 501, "recursiond")),
                 (launchd._print_says_loaded, (lambda argv: 5, 501, "recursiond")),
                 (launchd._print_says_loaded, (lambda argv: "0", 501, "recursiond"))]
        kinds = set()
        for function, args in calls:
            with self.subTest(function=function.__name__, args=args):
                with self.assertRaises(InstallRefused) as caught:
                    function(*args)
                kind = caught.exception.kind
                kinds.add(kind)
                answer = {"code": kind, "action": "uninstall", "detail": caught.exception.detail}
                hint = recovery.lookup(kind, answer)
                self.assertIsNotNone(hint, kind)
                text = recovery.render_answer(answer)
                self.assertTrue(text.startswith("Refused: %s\n" % kind), text)
                self.assertIn("  What happened: " + hint["summary"] + "\n", text)
                for number, step in enumerate(hint["next_steps"], 1):
                    self.assertIn("    %d. %s\n" % (number, step), text)
                self.assertTrue(text.endswith("  For: %s\n" % hint["audience_hint"]))
                self.assertTrue(text.isascii())
        self.assertEqual(kinds, {"agent_loaded", "label_invalid", "plist", "uid"})


class CleanroomDay1RecoveryRowsTests(unittest.TestCase):
    """The codes daemon/evidence_cleanroom_day1.py (the clean-room Day-1 harness) records or prints each have an
    operator row; each row points at the harness's own evidence files and names no daemon command."""

    SOURCE = "daemon/evidence_cleanroom_day1.py"
    SPELLED = {"verdict_unknown": 'verdict, code = "FAIL", "verdict_unknown"',
               "not_applicable_unlisted": 'verdict, code = "FAIL", "not_applicable_unlisted"',
               "code_not_a_snake_word": 'verdict, code = "FAIL", "code_not_a_snake_word"',
               "unparsed": '{"code": "unparsed", "rc": done.returncode}',
               "receipt_refused": '{"code": "receipt_refused", "detail": "the receipt does not fit its schema"}'}
    EVIDENCE = re.compile(r"steps\.jsonl|evidence\.md|daemon\.log")

    def test_each_code_is_emitted_by_the_harness_and_has_an_operator_row(self):
        self.assertEqual(len(self.SPELLED), 5)
        text = (CORE / self.SOURCE).read_text(encoding="utf-8")
        for code, spelled in self.SPELLED.items():
            with self.subTest(code=code):
                self.assertIn(spelled, text)
                self.assertIn(code, SCANNED)
                self.assertNotIn(code, recovery.EXCLUDED)
                self.assertIn(code, recovery.CATALOGUE)
                self.assertEqual(recovery.CATALOGUE.get(code, (None,))[0], recovery.OPERATOR)

    def test_without_its_row_each_code_is_uncovered(self):
        for code in self.SPELLED:
            with self.subTest(code=code):
                rows = set(recovery.CATALOGUE) - {code}
                self.assertIn(code, SCANNED - rows - set(recovery.EXCLUDED))

    def test_each_row_says_what_to_read_and_names_no_daemon_command(self):
        for code in self.SPELLED:
            with self.subTest(code=code):
                steps = recovery.CATALOGUE.get(code, (None, None, ()))[2]
                self.assertTrue(steps and all(step.startswith("say:") for step in steps), code)
                hint = recovery.lookup(code)
                self.assertIsNotNone(hint, code)
                self.assertRegex(" ".join(hint["next_steps"]), self.EVIDENCE)
                self.assertNotIn("recursiond", " ".join([hint["summary"]] + hint["next_steps"]))

    def test_each_row_renders_as_a_refusal_with_its_steps(self):
        for code in self.SPELLED:
            with self.subTest(code=code):
                hint = recovery.lookup(code)
                self.assertIsNotNone(hint, code)
                text = recovery.render_answer({"code": code, "detail": "check A1.3"})
                self.assertTrue(text.startswith("Refused: %s\n" % code), text)
                self.assertIn("  What happened: " + hint["summary"] + "\n", text)
                self.assertIn("  Detail: check A1.3\n", text)
                for number, step in enumerate(hint["next_steps"], 1):
                    self.assertIn("    %d. %s\n" % (number, step), text)
                self.assertTrue(text.endswith("  For: operator\n"))
                self.assertTrue(text.isascii())

    def test_explain_answers_each_code(self):
        import io
        for code in self.SPELLED:
            with self.subTest(code=code):
                out = io.StringIO()
                self.assertEqual(recovery.explain_command(code, io.StringIO(), out, human=False, environ={}), 0)
                answer = json.loads(out.getvalue())
                self.assertEqual((answer["code"], answer["explained"], answer["audience_hint"]),
                                 ("ok", code, recovery.OPERATOR))
                out = io.StringIO()
                self.assertEqual(recovery.explain_command(code, io.StringIO(), out, human=True, environ={}), 0)
                self.assertTrue(out.getvalue().startswith("Refused: %s\n" % code), out.getvalue())

    def test_explain_reads_the_answers_the_harness_writes(self):
        import io
        for answer in ({"code": "receipt_refused", "detail": "the receipt does not fit its schema"},
                       {"code": "unparsed", "rc": 1}):
            with self.subTest(code=answer["code"]):
                out = io.StringIO()
                stdin = io.StringIO(json.dumps(answer) + "\n")
                self.assertEqual(recovery.explain_command("-", stdin, out, human=False, environ={}), 0)
                self.assertEqual(json.loads(out.getvalue())["explained"], answer["code"])
