"""Offline regression tests for canonical data, plugin admission, release checks and CI."""

from __future__ import annotations

import importlib.util
import io
import itertools
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "core")]

from conformance import rules
from recursion_core.plugin_security import hybrid_trust, loader
from recursion_core.plugin_security.errors import Refused
from scripts.ci import claude_fixer_guard
from scripts.ci import fixer_failure_escalation as escalation
from scripts.v3.planning.validation import canonical
from tools.release import check_tag


class MisleadingInteger(int):
    def __str__(self):
        return "false"


class Text(str):
    pass


class Array(list):
    pass


class MappingSubclass(dict):
    pass


class TupleSubclass(tuple):
    pass


class CanonicalJsonTests(unittest.TestCase):
    def test_utf16_order_and_plain_scalar_encodings_agree(self):
        value = {"\ue000": "last", "\U00010000": [None, True, False, 7]}
        expected = '{"\U00010000":[null,true,false,7],"\ue000":"last"}'
        self.assertEqual(canonical.canonical_bytes(value), expected.encode())
        self.assertEqual(rules.text_of(value), expected)

    def test_reference_rules_reject_container_subclasses(self):
        for value in (Array(), MappingSubclass(), TupleSubclass()):
            for operation in (rules.check_value, rules.text_of):
                with self.subTest(value=value, operation=operation), self.assertRaisesRegex(
                    rules.Refused, "^not_a_json_value$"
                ):
                    operation([value])

    def test_reference_rules_keep_text_subclasses_and_tuple_rendering(self):
        value = {Text("key"): Text("text")}
        rules.check_value(value)
        self.assertEqual(rules.text_of((value,)), '[{"key":"text"}]')

    def test_nonfinite_numbers_cannot_be_rendered(self):
        for number in (float("nan"), float("inf"), float("-inf")):
            for operation in (rules.number_text, rules.text_of):
                with self.subTest(number=number, operation=operation), self.assertRaisesRegex(
                    rules.Refused, "^number_out_of_range$"
                ):
                    operation(number)

    def test_number_text_requires_builtin_numbers(self):
        for value in (True, "1", None, MisleadingInteger(1)):
            with self.subTest(value=value), self.assertRaisesRegex(rules.Refused, "^not_a_json_value$"):
                rules.number_text(value)
        self.assertEqual(rules.number_text(-0.0), "0")
        self.assertEqual(rules.number_text(42), "42")


class PluginAdmissionTests(unittest.TestCase):
    def test_manifest_names_exempt_only_root_files(self):
        for name in ("manifest.json", "manifest.sig"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / name).touch()
                loader._verify_package(root, ())
                (root / name).unlink()
                (root / name).mkdir()
                with self.assertRaises(Refused) as error:
                    loader._verify_package(root, ())
                self.assertEqual(error.exception.code, "package_file_unlisted")
                self.assertIn(name + "/", error.exception.detail)

    def test_descriptor_walk_checks_manifest_file_types(self):
        for name in ("manifest.json", "manifest.sig"):
            with self.subTest(name=name), patch.object(loader, "_FolderTree", autospec=True) as factory:
                tree = factory.return_value
                tree.names.return_value = [name]
                tree.is_folder.return_value = True
                with self.assertRaises(Refused) as error:
                    loader._verify_package(3, ())
                self.assertEqual(error.exception.code, "package_file_unlisted")
                tree.is_folder.assert_called_once_with(name)
                tree.close.assert_called_once_with()

    def test_maximum_policy_age_in_whole_days(self):
        keys = tuple(
            hybrid_trust.HybridKey(
                hybrid_trust._ed_encode(hybrid_trust._ed_multiply(i)),
                bytes([i]) * hybrid_trust.MLDSA65_PUBLIC_BYTES,
            )
            for i in range(1, 5)
        )
        limit = timedelta.max.days * 86_400
        policy = hybrid_trust.TrustPolicy("log", keys[:1], keys[1], keys[2:], 2, limit)
        with self.assertRaises(Refused) as error:
            replace(policy, max_age_s=limit + 1)
        self.assertEqual(error.exception.code, "trust_policy_invalid")
        self.assertEqual(error.exception.detail, "max_age_s")


class TokenRegistryTests(unittest.TestCase):
    def _registry(self):
        # The control package imports a schema validator that token issuance never uses.
        if importlib.util.find_spec("jsonschema") is None:
            with patch.dict(sys.modules, jsonschema=ModuleType("jsonschema")):
                from scripts.v3.control_api.auth import TokenRegistry
        else:
            from scripts.v3.control_api.auth import TokenRegistry
        return TokenRegistry()

    def test_non_string_and_subclass_identifiers_are_validation_errors(self):
        class ForgedText(str):
            def __eq__(self, other):
                return True

            def __hash__(self):
                return str.__hash__(self)

        registry = self._registry()
        for principal, tenant in (
            (1, "tenant"), ("user", ["tenant"]), (None, "tenant"), ("user", b"x"),
            (ForgedText("user"), "tenant"), ("user", ForgedText("tenant")),
        ):
            with self.subTest(principal=principal, tenant=tenant), self.assertRaisesRegex(
                ValueError, "principal_id and tenant must be short identifiers"
            ):
                registry.issue(principal, tenant, {"observe"})
        with self.assertRaisesRegex(ValueError, "scopes must be a non-empty subset"):
            registry.issue("user", "tenant", {ForgedText("observe")})

    def test_valid_issue_and_authenticate_roundtrip(self):
        registry = self._registry()
        token = registry.issue("operator-1", "tenant_a", {"observe"})
        principal = registry.authenticate(f"Bearer {token}")
        self.assertEqual((principal.principal_id, principal.tenant, principal.scopes),
                         ("operator-1", "tenant_a", frozenset({"observe"})))


class ReleaseTagTests(unittest.TestCase):
    def test_project_version_requires_a_table_and_a_nonempty_printable_string(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "pyproject.toml"
            for content in (
                "", "project = 1", "[project]", "project.version = 1",
                'project.version = ""', 'project.version = "  "',
                'project.version = " 1.2.3"', 'project.version = "1.2.3 "',
                'project.version = "1.2.3\\n"', 'project.version = "1.2.3\\u001b[31m"',
                'project.version = "1.2.3\\u0085"', 'project.version = "1.2.3\\u2028"',
            ):
                project.write_text(content, encoding="utf-8")
                with self.subTest(content=content), self.assertRaisesRegex(
                    ValueError, r"project\.version must be a non-empty printable string"
                ):
                    check_tag.project_version(root)
            project.write_text('project.version = "1.2.3"', encoding="utf-8")
            self.assertEqual(check_tag.project_version(root), "1.2.3")

    def test_tag_and_version_must_be_strings(self):
        class EqualAny:
            def __eq__(self, _other):
                return True

        self.assertFalse(check_tag.check("v1", 1))
        self.assertFalse(check_tag.check(EqualAny(), "1"))
        self.assertTrue(check_tag.check("v1", "1"))

    def test_project_read_failures_and_real_toml_errors_are_single_line(self):
        for error in (OSError("bad\r\npath\x1b[31m"), ValueError("bad\nversion\u2028")):
            output = io.StringIO()
            with self.subTest(error=error), patch.object(check_tag, "project_version", side_effect=error):
                with redirect_stdout(output):
                    self.assertEqual(check_tag.main(["v1"]), 1)
                line = output.getvalue()
                self.assertEqual(len(line.splitlines()), 1)
                self.assertNotIn("\x1b", line)
                self.assertNotIn("\u2028", line)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pyproject.toml").write_text("project = [\n", encoding="utf-8")
            output = io.StringIO()
            with patch.object(check_tag, "ROOT", root), redirect_stdout(output):
                self.assertEqual(check_tag.main(["v1.0.0"]), 1)
            self.assertEqual(len(output.getvalue().splitlines()), 1)
            self.assertIn("cannot read project.version", output.getvalue())

    def test_mismatch_escapes_control_and_ansi_sequences(self):
        output = io.StringIO()
        with patch.object(check_tag, "project_version", return_value="1\n2\x9b"), redirect_stdout(output):
            self.assertEqual(check_tag.main(["v2\r\n\x1b[31m3\u2028"]), 1)
        self.assertEqual(
            output.getvalue(),
            "tag v2\\r\\n\\x1b[31m3\\u2028 does not name version 1\\n2\\x9b\n",
        )


class PublicReleaseTests(unittest.TestCase):
    def test_release_guards_in_isolated_python(self):
        # The release program requires -I even when imported.
        if not sys.flags.isolated:
            result = subprocess.run(
                [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "PublicReleaseTests"],
                cwd=ROOT, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return

        from tools import public_release

        args = public_release.parser().parse_args(["prepare", "a" * 40])
        release = public_release.Release(args)
        with self.subTest("object length"):
            self.check_confirmation_length(release, public_release)
        with self.subTest("scope gate"):
            self.check_gate_errors(release, public_release)
        with self.subTest("ref rollback"):
            self.check_rollback(release, public_release)

    def check_confirmation_length(self, release, module):
        release.git_exe = "git"
        top = subprocess.CompletedProcess([], 0, stdout=os.fsencode(ROOT))
        with patch.object(Path, "cwd", return_value=ROOT), patch.object(subprocess, "run", return_value=top):
            for fmt, length in (("sha1", 40), ("sha256", 64)):
                release.text = Mock(return_value=fmt)
                release.args.confirm_length = length
                release.check_place()
                release.args.confirm_length += 1
                with self.assertRaisesRegex(module.Refusal, "confirmation length.*object id length"):
                    release.check_place()

    def check_gate_errors(self, release, module):
        release.source_blob = Mock(return_value=("blob", b""))
        release.text = Mock(return_value="git-dir")
        for owner, method in ((tempfile, "TemporaryDirectory"), (Path, "write_bytes"), (subprocess, "run")):
            with self.subTest(method=method), patch.object(
                owner, method, side_effect=OSError("unavailable")
            ) as mocked:
                with redirect_stdout(io.StringIO()), self.assertRaisesRegex(
                    module.Refusal, "the scope gate could not be started"
                ):
                    release.run_scope_gate("a" * 40)
                mocked.assert_called_once()
        commit = "a" * 40
        finding_proc = subprocess.CompletedProcess(
            [], 1, stdout=(module.GATE_FINDING + commit + "\n").encode("ascii")
        )
        with tempfile.TemporaryDirectory() as outer:
            prev_parent = release.args.temp_parent
            release.args.temp_parent = outer
            try:
                with (self.subTest("cleanup_error_preserves_finding"),
                      patch.object(subprocess, "run", return_value=finding_proc),
                      patch.object(tempfile.TemporaryDirectory, "__exit__", side_effect=PermissionError("locked")),
                      redirect_stdout(io.StringIO()),
                      self.assertRaisesRegex(module.Refusal, "found another project's name")):
                    release.run_scope_gate(commit)
            finally:
                release.args.temp_parent = prev_parent

    def check_rollback(self, release, module):
        release.check_place = Mock()
        release.check_source = Mock(return_value="tree")
        release.ref_id = Mock(return_value=None)
        release.check_no_tag = Mock()
        release.check_tools_are_the_sources = Mock()
        commit = "b" * release.id_length
        release.text = Mock(return_value=commit)
        ok = subprocess.CompletedProcess([], 0)
        fail = subprocess.CompletedProcess([], 1)

        # Refusal rollback: kept (rc=0), left (rc=1), and left when rollback itself raises.
        for outcome, expected_state in (
            ([ok, ok], "kept"),
            ([ok, fail], "left"),
            ([ok, module.Refusal("rollback git failed")], "left"),
        ):
            with self.subTest(refusal_outcome=expected_state):
                release.git = Mock(side_effect=outcome)
                release.check_release = Mock(side_effect=module.Refusal("gate refused"))
                with self.assertRaises(module.Refusal) as raised:
                    release.prepare()
                self.assertEqual(raised.exception.state, expected_state)
                self.assertIn("gate refused", str(raised.exception))

        # BaseException rollback: clean (rc=0), non-zero rc warning, and raising rollback never masks error.
        for error in (OSError("interrupted"), KeyboardInterrupt()):
            for outcome, expect_warning in (
                ([ok, ok], False),
                ([ok, fail], True),
                ([ok, OSError("rollback crashed")], True),
            ):
                with self.subTest(error=type(error).__name__, warn=expect_warning):
                    release.git = Mock(side_effect=outcome)
                    release.check_release = Mock(side_effect=error)
                    err_buf = io.StringIO()
                    with redirect_stderr(err_buf), self.assertRaises(type(error)) as raised:
                        release.prepare()
                    self.assertIs(raised.exception, error)
                    self.assertEqual(release.git.call_args_list, [
                        call("update-ref", "-m", "public_release prepare", release.ref, commit, "0" * len(commit)),
                        call("update-ref", "-d", release.ref, commit, ok=(0, 1, 128)),
                    ])
                    if expect_warning:
                        self.assertIn(f"git branch -D {release.branch}", err_buf.getvalue())
                    else:
                        self.assertEqual(err_buf.getvalue(), "")

        # Broken stderr during failed rollback must not mask KeyboardInterrupt.
        class BrokenStderr:
            def write(self, _text):
                raise BrokenPipeError("stderr broken")

            def flush(self):
                pass

        release.git = Mock(side_effect=[ok, fail])
        interrupt = KeyboardInterrupt("cancelled")
        release.check_release = Mock(side_effect=interrupt)
        with redirect_stderr(BrokenStderr()), self.assertRaises(KeyboardInterrupt) as raised:
            release.prepare()
        self.assertIs(raised.exception, interrupt)


class FailureEscalationTests(unittest.TestCase):
    def test_context_and_action_need_positive_ordered_step_numbers(self):
        repo = "owner/repo"
        key = {"head": "a" * 40, "fingerprint": "b" * 64}
        state = {"pr": {"head": {"ref": "topic"}}, "key": key}
        run = {
            "id": 4, "run_attempt": 1, "workflow_id": 5, "path": escalation.WORKFLOW,
            "event": "pull_request_review", "status": "completed", "conclusion": "failure",
            "repository": {"full_name": repo}, "head_repository": {"full_name": repo},
            "head_branch": "topic", "head_sha": key["head"], "pull_requests": [{"number": 3}],
        }
        context = {"name": escalation.CONTEXT_PREFIX + key["head"] + ":" + key["fingerprint"],
                   "conclusion": "success"}
        action = {"name": "Run " + escalation.ACTION_USES, "conclusion": "failure"}
        job = {
            "name": "devin-review-fix", "run_id": 4, "run_attempt": 1, "id": 6,
            "status": "completed", "conclusion": "failure", "steps": [context, action],
        }

        def evidence():
            read = Mock(side_effect=[run, {"total_count": 1, "jobs": [job]}])
            return escalation.failed_run(read, repo, 3, state, 4, 1, 5, "main", "")

        action["number"] = 2
        self.assertIsNone(evidence())
        for before, after in ((True, 2), (1, False), ("1", 2), (1, "2"), (1.0, 2), (1, 2.0),
                              (0, 1), (-1, 0), (2, 2), (2, 1), (None, 2), (1, None)):
            with self.subTest(before=before, after=after):
                context["number"], action["number"] = before, after
                self.assertIsNone(evidence())
        context["number"], action["number"] = 1, 2
        self.assertEqual(evidence(), f"https://github.com/{repo}/actions/runs/4/attempts/1#job-6")


class ExecutionReportTests(unittest.TestCase):
    def test_deeply_nested_json_recursion_errors_use_safe_fallbacks(self):
        depth = 2_000
        deep = None
        while depth <= 512_000:
            candidate = "[" * depth + "]" * depth
            try:
                json.loads(candidate)
            except RecursionError:
                deep = candidate
                break
            depth *= 2
        self.assertIsNotNone(deep, "expected json.loads to raise RecursionError")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "results.json"
            path.write_text(deep, encoding="ascii")
            self.assertEqual(claude_fixer_guard.execution_reason(path, "success"), "execution-result-unavailable")
            self.assertEqual(claude_fixer_guard.execution_reason(path, "failure"), "model-step-failed-or-timed-out")

    def test_reason_priority_is_independent_of_record_order(self):
        records = [
            {"type": "result", "num_turns": 31},
            {"type": "result", "num_turns": 1, "permission_denials": [{}]},
            {"type": "result", "num_turns": None},
            {"type": "result", "num_turns": 1, "is_error": True},
        ]
        priorities = ("turn-limit", "command-denied", "execution-result-unavailable", "model-error")
        for index, expected in enumerate(priorities):
            for order in itertools.permutations(records[index:]):
                with self.subTest(order=order), patch.object(Path, "read_text", return_value=json.dumps(order)):
                    self.assertEqual(claude_fixer_guard.execution_reason("results.json", "success"), expected)


if __name__ == "__main__":
    unittest.main()
