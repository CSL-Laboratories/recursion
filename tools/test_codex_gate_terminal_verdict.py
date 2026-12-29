#!/usr/bin/env python3
"""Terminal-line and CommonMark fence tests for scripts/ci/codex_gate.py.

    python -X utf8 -B tools/test_codex_gate_terminal_verdict.py
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
GATE_PATH = ROOT / "scripts" / "ci" / "codex_gate.py"
SHA = "a" * 40
REPO = "acme/example"
GENUINE = {"login": "chatgpt-codex-connector[bot]", "type": "Bot", "id": 199175422}


def _load_gate():
    spec = importlib.util.spec_from_file_location("codex_gate_terminal", GATE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load_gate()


def _review_event(body: str) -> dict:
    return {
        "action": "submitted",
        "review": {"user": dict(GENUINE), "body": body, "commit_id": SHA, "state": "commented"},
        "pull_request": {"number": 7, "draft": False, "head": {"sha": SHA, "repo": {"full_name": REPO}}},
        "sender": dict(GENUINE),
    }


class _RecordingGH:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], str]] = []

    def __call__(self, args, token, input_text=None):
        self.calls.append((list(args), input_text or ""))
        blob = " ".join(str(a) for a in args)
        if args[-1] == "user":
            return json.dumps({"login": "gate-writer", "id": 99, "type": "User"})
        if "/comments?" in blob or "/events?" in blob:
            return "[]"
        if args[-1] == f"repos/{REPO}/pulls/7":
            return json.dumps({"state": "open", "draft": False, "head": {"sha": SHA, "repo": {"full_name": REPO}}})
        return "{}"

    def writes(self) -> list[list[str]]:
        return [
            args for args, payload in self.calls
            if payload or args[:2] == ["workflow", "run"] or "DELETE" in args or args[-1] == "user"
        ]


def _helper_mock() -> mock.Mock:
    helper = mock.Mock()
    helper.pending_ci_intent.return_value = ""
    helper.label_event_id.return_value = 0
    helper.ci_label_decision.return_value = "allow"
    helper.readiness_blocked.return_value = False
    helper.begin_ci_intent.return_value = None
    return helper


class TerminalVerdictParserTests(unittest.TestCase):
    def test_request_comment_body_is_not_an_actionable_verdict(self) -> None:
        req = gate.request_comment_body(SHA)
        self.assertIsNone(gate.parse_verdict(req))
        self.assertEqual(
            gate.decide_verdict(login=GENUINE["login"], user=GENUINE, body=req, sha=SHA, comments=[]),
            {"action": "no-verdict", "verdict": ""},
        )
        self.assertFalse(gate.sha_has_verdict([{"user": dict(GENUINE), "commit_id": SHA, "body": req}], SHA))

    def test_valid_terminal_verdicts_across_line_endings_and_prior_blocks(self) -> None:
        cases = (
            ("bare ready", "CODEX-GATE: READY", "READY"),
            ("bare mediate", "CODEX-GATE: MEDIATE", "MEDIATE"),
            ("bare fix", "CODEX-GATE: FIX", "FIX"),
            ("no space after colon", "CODEX-GATE:READY", "READY"),
            ("horizontal spaces and tabs", "Looks good.\nCODEX-GATE:\t  READY  \t", "READY"),
            ("crlf with trailing blank lines", "All checks green.\r\nCODEX-GATE: READY\r\n  \t \r\n\r\n", "READY"),
            ("lone cr line endings", "Escalating.\rCODEX-GATE: MEDIATE\r\r", "MEDIATE"),
            ("after closed backtick fence", "Example:\n```markdown\nCODEX-GATE: MEDIATE\n```\n\nCODEX-GATE: READY\n", "READY"),
            ("after closed tilde fence", "~~~\nCODEX-GATE: READY\n~~~\nCODEX-GATE: MEDIATE", "MEDIATE"),
            ("after 4-backtick fence closed by 5 backticks", "````\n```\nCODEX-GATE: MEDIATE\n`````\nCODEX-GATE: READY", "READY"),
            ("after indented 4-space fake fence", "    ```\n    code\n\nCODEX-GATE: READY", "READY"),
            ("after tab-indented fake fence", "\t```\n\tcode\n\nCODEX-GATE: READY", "READY"),
            ("after inline backticks in backtick info string", "```CODEX-GATE: MEDIATE```\nCODEX-GATE: READY", "READY"),
            ("after closed html comment block", "<!--\n```\nCODEX-GATE: MEDIATE\n-->\nCODEX-GATE: READY", "READY"),
            ("after single-line html comment", "<!-- codex-gate:note -->\nCODEX-GATE: READY", "READY"),
            ("after html comment closed on first line with trailing opener", "<!-- a --> <!-- b\nCODEX-GATE: READY", "READY"),
            ("after inline html comment text in prose", "Markers start with `<!--`.\n\nCODEX-GATE: READY", "READY"),
            ("after blockquote containing unclosed fence", "> ```\n> example\n\nCODEX-GATE: READY", "READY"),
            ("after earlier verdict superseded by terminal verdict", "notes\nCODEX-GATE: MEDIATE\nmore\nCODEX-GATE: READY\n", "READY"),
        )
        for label, body, expected in cases:
            with self.subTest(label=label):
                self.assertEqual(gate.parse_verdict(body), expected)

    def test_fenced_and_html_comment_verdicts_are_rejected(self) -> None:
        cases = (
            ("closed backtick fence", "```\nCODEX-GATE: READY\n```"),
            ("closed tilde fence", "~~~\nCODEX-GATE: MEDIATE\n~~~"),
            ("fenced ready followed by prose", "```\nCODEX-GATE: READY\n```\nPending findings remain."),
            ("unclosed backtick fence at eof", "```\nCODEX-GATE: READY"),
            ("unclosed backtick fence with info string", "```markdown\nCODEX-GATE: READY\n"),
            ("unclosed backtick fence with 3-space indent", "   ```\nCODEX-GATE: READY"),
            ("unclosed tilde fence at eof", "~~~\nCODEX-GATE: MEDIATE"),
            ("unclosed tilde fence with tildes in info string", "~~~tilde~~~\nCODEX-GATE: READY"),
            ("mismatched tilde closed by backticks", "~~~\n```\nCODEX-GATE: READY"),
            ("mismatched backtick closed by tildes", "```\n~~~\nCODEX-GATE: READY"),
            ("4-backtick fence not closed by 3 backticks", "````\n```\nCODEX-GATE: READY"),
            ("4-tilde fence not closed by 3 tildes", "~~~~\n~~~\nCODEX-GATE: MEDIATE"),
            ("closing fence with trailing info text", "```\n``` text\nCODEX-GATE: READY"),
            ("closing fence indented 4 spaces", "```\n    ```\nCODEX-GATE: READY"),
            ("closing fence indented with tab", "```\n\t```\nCODEX-GATE: READY"),
            ("unclosed html comment block", "<!--\nCODEX-GATE: READY"),
            ("indented 3-space unclosed html comment", "   <!-- hidden\nCODEX-GATE: MEDIATE"),
            ("single-line html comment", "<!-- CODEX-GATE: READY -->"),
        )
        for label, body in cases:
            with self.subTest(label=label):
                self.assertIsNone(gate.parse_verdict(body))

    def test_nonterminal_split_whitespace_indented_and_nonstring_inputs_rejected(self) -> None:
        cases = (
            ("introductory example with trailing prose", "CODEX-GATE: READY\n\nPlease address the comments above."),
            ("trailing punctuation line", "CODEX-GATE: MEDIATE\n."),
            ("setext underline after verdict", "CODEX-GATE: READY\n---"),
            ("split across lf", "CODEX-GATE:\nREADY"),
            ("split across crlf", "CODEX-GATE:\r\nREADY"),
            ("split across lone cr", "CODEX-GATE:\rMEDIATE"),
            ("vertical tab between colon and verdict", "CODEX-GATE:\vREADY"),
            ("form feed between colon and verdict", "CODEX-GATE:\fREADY"),
            ("nbsp between colon and verdict", "CODEX-GATE:\u00a0READY"),
            ("unicode line separator in verdict", "CODEX-GATE:\u2028READY"),
            ("trailing vertical tab on verdict line", "CODEX-GATE: READY\v"),
            ("trailing nbsp on blank-looking line", "CODEX-GATE: READY\n\u00a0"),
            ("leading single space", " CODEX-GATE: READY"),
            ("indented 4-space code block", "    CODEX-GATE: READY"),
            ("tab-indented code block", "\tCODEX-GATE: READY"),
            ("blockquote line", "> CODEX-GATE: READY"),
            ("bullet list item", "- CODEX-GATE: READY"),
            ("inline code span", "`CODEX-GATE: READY`"),
            ("markdown heading", "# CODEX-GATE: READY"),
            ("trailing inline prose", "CODEX-GATE: READY (pending tests)"),
            ("empty string", ""),
            ("whitespace only", "  \t\r\n  "),
            ("none input", None),
            ("integer input", 123),
            ("list input", ["CODEX-GATE: READY"]),
        )
        for label, body in cases:
            with self.subTest(label=label):
                self.assertIsNone(gate.parse_verdict(body))

    def test_list_contained_fences_preserve_top_level_fence_state(self) -> None:
        # Closed list fence followed by an unclosed top-level fence must reject the fenced verdict.
        for label, body in (
            ("bullet tilde list fence then unclosed top fence", "- ~~~\n  ~~~\n~~~\nCODEX-GATE: READY"),
            ("bullet backtick list fence then unclosed top fence", "* ```\n  ```\n```\nCODEX-GATE: MEDIATE"),
            ("ordered list fence then unclosed top fence", "1. ~~~\n   ~~~\n~~~\nCODEX-GATE: READY"),
            ("nested quote+list fence then unclosed top fence", "> - ~~~\n>   ~~~\n~~~\nCODEX-GATE: READY"),
            ("list fence with 3-space content indent then unclosed top fence", "-   ~~~\n    ~~~\n~~~\nCODEX-GATE: READY"),
            ("1-space indented list fence then unclosed top fence", " - ~~~\n   ~~~\n~~~\nCODEX-GATE: READY"),
            ("3-space indented list fence then unclosed top fence", "   - ~~~\n     ~~~\n~~~\nCODEX-GATE: READY"),
        ):
            with self.subTest(rejected=label):
                self.assertIsNone(gate.parse_verdict(body))

        # Closed list fence followed by a genuine top-level verdict must accept it.
        for label, body, expected in (
            ("closed list fence then blank line then ready", "- ~~~\n  ~~~\n\nCODEX-GATE: READY", "READY"),
            ("closed list fence then immediate top-level ready", "- ~~~\n  ~~~\nCODEX-GATE: READY", "READY"),
            ("closed ordered list fence then blank line then mediate", "1. ```\n   ```\n\nCODEX-GATE: MEDIATE", "MEDIATE"),
            ("unclosed list fence terminated by non-indented ready", "- ~~~\n  code\nCODEX-GATE: READY", "READY"),
            ("closed quoted fence then immediate ready", "> ```\n> code\n> ```\nCODEX-GATE: READY", "READY"),
        ):
            with self.subTest(accepted=label):
                self.assertEqual(gate.parse_verdict(body), expected)

    def test_lazy_paragraph_continuations_inside_quotes_and_lists_are_rejected(self) -> None:
        for label, body in (
            ("blockquote lazy continuation", "> Example verdict\nCODEX-GATE: READY"),
            ("nested blockquote lazy continuation", "> > Example verdict\nCODEX-GATE: MEDIATE"),
            ("bullet list lazy continuation", "- Example verdict\nCODEX-GATE: READY"),
            ("plus bullet lazy continuation", "+ Example verdict\nCODEX-GATE: MEDIATE"),
            ("ordered list lazy continuation", "1. Example verdict\nCODEX-GATE: READY"),
            ("ordered non-one list lazy continuation", "2. Example verdict\nCODEX-GATE: READY"),
            ("quoted list lazy continuation", "> - Example verdict\nCODEX-GATE: READY"),
            ("1-space indented list lazy continuation", " - Example\nCODEX-GATE: MEDIATE"),
            ("3-space indented list lazy continuation", "   - Example\nCODEX-GATE: READY"),
        ):
            with self.subTest(rejected=label):
                self.assertIsNone(gate.parse_verdict(body))

        for label, body, expected in (
            ("after blockquote and blank line", "> Example verdict\n\nCODEX-GATE: READY", "READY"),
            ("after list item and blank line", "- Example verdict\n\nCODEX-GATE: MEDIATE", "MEDIATE"),
            ("after blockquote interrupted by thematic break", "> Example verdict\n---\nCODEX-GATE: READY", "READY"),
            ("after blockquote interrupted by heading", "> Example verdict\n# Summary\nCODEX-GATE: READY", "READY"),
            ("after terminated quoted fence", "> ```\n> CODEX-GATE: MEDIATE\n> ```\nCODEX-GATE: READY", "READY"),
            ("ordered sibling heading terminates paragraph", "1. text\n2. # Heading\nCODEX-GATE: READY", "READY"),
            ("ordered sibling fence terminates paragraph", "1. text\n2. ~~~\nCODEX-GATE: READY", "READY"),
        ):
            with self.subTest(accepted=label):
                self.assertEqual(gate.parse_verdict(body), expected)

    def test_raw_html_blocks_types_1_through_7_precede_fences(self) -> None:
        for label, body, expected in (
            ("type 1 pre containing tilde then blank ready", "<pre>\n~~~\n</pre>\n\nCODEX-GATE: READY", "READY"),
            ("type 1 script containing backticks then ready", "<script>\n```\n</script>\nCODEX-GATE: MEDIATE", "MEDIATE"),
            ("type 1 style single-line then ready", "<style>body{}</style>\nCODEX-GATE: READY", "READY"),
            ("type 1 textarea containing tilde then ready", "<textarea>\n~~~\n</textarea>\nCODEX-GATE: READY", "READY"),
            ("type 2 html comment containing tilde then ready", "<!--\n~~~\n-->\nCODEX-GATE: READY", "READY"),
            ("type 3 processing instruction containing tilde", "<?xml\n~~~\n?>\nCODEX-GATE: READY", "READY"),
            ("type 4 declaration containing tilde", "<!DOCTYPE html\n~~~\n>\nCODEX-GATE: READY", "READY"),
            ("type 5 cdata containing tilde", "<![CDATA[\n~~~\n]]>\nCODEX-GATE: READY", "READY"),
            ("type 6 div containing tilde then blank ready", "<div>\n~~~\n</div>\n\nCODEX-GATE: READY", "READY"),
            ("type 7 complete tag containing tilde then blank", "<span>\n~~~\n</span>\n\nCODEX-GATE: READY", "READY"),
            ("type 7 cannot interrupt paragraph", "Summary line\n<span>\nCODEX-GATE: READY", "READY"),
        ):
            with self.subTest(accepted=label):
                self.assertEqual(gate.parse_verdict(body), expected)

        for label, body in (
            ("type 1 unclosed pre", "<pre>\nCODEX-GATE: READY"),
            ("type 1 unclosed script", "<SCRIPT>\nCODEX-GATE: MEDIATE"),
            ("type 3 unclosed processing instruction", "<?xml version='1.0'\nCODEX-GATE: READY"),
            ("type 4 unclosed declaration", "<!DOCTYPE html\nCODEX-GATE: READY"),
            ("type 5 unclosed cdata", "<![CDATA[\nCODEX-GATE: READY"),
            ("type 6 div without blank line before verdict", "<div>\n~~~\n</div>\nCODEX-GATE: READY"),
            ("type 7 complete tag without blank line before verdict", "<span>\nCODEX-GATE: READY"),
            ("type 7 closing tag without blank line before verdict", "</span>\nCODEX-GATE: READY"),
            ("type 7 closing pre tag", "</pre>\nCODEX-GATE: READY"),
            ("type 7 closing script tag", "</script>\nCODEX-GATE: READY"),
            ("type 7 closing style tag", "</style>\nCODEX-GATE: READY"),
            ("type 7 closing textarea tag", "</textarea>\nCODEX-GATE: READY"),
            ("type 7 unquoted attr containing nbsp", "<span a=x\u00a0y>\nCODEX-GATE: READY"),
            ("type 1 pre not closed by unicode long-s script tag", "<pre>\n</\u017fcript>\nCODEX-GATE: READY"),
            ("type 1 pre not closed by unicode dotted-I script tag", "<pre>\n</scr\u0130pt>\nCODEX-GATE: READY"),
        ):
            with self.subTest(rejected=label):
                self.assertIsNone(gate.parse_verdict(body))

    def test_linear_scaling_on_large_adversarial_inputs(self) -> None:
        def count_work(payload: str, expected: str | None) -> int:
            calls = 0
            orig_indent = gate._cursor_indent
            orig_bq = gate._try_bq
            orig_list = gate._try_list

            def c_indent(*a, **kw):
                nonlocal calls
                calls += 1
                return orig_indent(*a, **kw)

            def c_bq(*a, **kw):
                nonlocal calls
                calls += 1
                return orig_bq(*a, **kw)

            def c_list(*a, **kw):
                nonlocal calls
                calls += 1
                return orig_list(*a, **kw)

            with (
                mock.patch.object(gate, "_cursor_indent", side_effect=c_indent),
                mock.patch.object(gate, "_try_bq", side_effect=c_bq),
                mock.patch.object(gate, "_try_list", side_effect=c_list),
            ):
                self.assertEqual(gate.parse_verdict(payload), expected)
            return calls

        deep_builders = (
            ("deep_quotes", 1_000, 8_000, lambda n: (">" * n, None)),
            ("deep_plus_lists", 1_000, 8_000, lambda n: ("+ " * (n // 2) + "x", None)),
            (
                "nested_lists_and_blanks",
                16_384,
                131_072,
                lambda n: ("- " * (n // 512) + "x" + "\n" * (n // 64) + "x" * (n - n // 256 - n // 64 - 1), None),
            ),
            ("nested_lists_indented_cont", 250, 2_000, lambda d: ("- " * d + "a\n" + "  " * d + "b\n", None)),
        )
        for name, small_n, large_n, build in deep_builders:
            with self.subTest(work=name):
                p_small, exp_small = build(small_n)
                p_large, exp_large = build(large_n)
                w_small = count_work(p_small, exp_small)
                w_large = count_work(p_large, exp_large)
                ratio = w_large / max(w_small, 1)
                self.assertLessEqual(ratio, 9.0, f"{name}: superlinear work {w_small} -> {w_large} ({ratio:.2f}x)")

        # Verify large 64 KiB deep-nesting and malformed inputs finish quickly without backtracking.
        for name, payload, expected in (
            ("spaces_64k", "CODEX-GATE:" + (" " * 65_536) + "X", None),
            ("backticks_64k", ("`" * 65_536) + "\nCODEX-GATE: READY", None),
            ("html7_attrs_64k", "<a" + (' x="1"' * 10_000) + ">\nCODEX-GATE: READY", None),
            ("deep_quotes_64k", ">" * 65_536, None),
            ("deep_plus_64k", "+ " * 32_768 + "x", None),
            ("nested_blanks_64k", "- " * 128 + "x" + "\n" * 1024 + "CODEX-GATE: READY", "READY"),
        ):
            with self.subTest(perf=name):
                t0 = time.perf_counter()
                self.assertEqual(gate.parse_verdict(payload), expected)
                self.assertLess(time.perf_counter() - t0, 1.0, f"{name} exceeded 1s")

    def test_changed_list_delimiters_and_html7_unquoted_vt_ff_attributes(self) -> None:
        # Changed list delimiters at an existing list level start a new list regardless of start number.
        for label, payload, expected in (
            ("dot_to_paren_heading", "1. text\n2) # Heading\nCODEX-GATE: READY", "READY"),
            ("dot_to_paren_fence", "1. text\n2) ~~~\nCODEX-GATE: READY", "READY"),
            ("bullet_to_ordered_heading", "- text\n2. # Heading\nCODEX-GATE: READY", "READY"),
            ("ordered_series_to_paren_heading", "1. foo\n2. bar\n3) # baz\nCODEX-GATE: READY", "READY"),
            ("changed_delim_lazy_para_still_suppressed", "1. text\n2) still para\nCODEX-GATE: READY", None),
            ("top_level_para_non_one_still_non_interrupting", "para\n2. text", None),
            ("blockquote_para_non_one_still_non_interrupting", "> para\n> 2. # Heading\nCODEX-GATE: READY", None),
            ("indented_para_non_one_still_non_interrupting", "1. text\n   2. # Heading\nCODEX-GATE: READY", None),
            ("html7_unquoted_vt_suppresses_verdict", "<span a=x\vy>\nCODEX-GATE: READY", None),
            ("html7_unquoted_ff_suppresses_verdict", "<span a=x\fy>\nCODEX-GATE: READY", None),
            ("html7_unquoted_vt_ends_on_blank_line", "<span a=x\vy>\n\nCODEX-GATE: READY", "READY"),
            ("html7_unquoted_ff_ends_on_blank_line", "<span a=x\fy>\n\nCODEX-GATE: READY", "READY"),
        ):
            with self.subTest(case=label):
                self.assertEqual(gate.parse_verdict(payload), expected)


class EndToEndGateRoutingTests(unittest.TestCase):
    def test_nonterminal_and_fenced_bodies_never_route_or_write(self) -> None:
        blocked_bodies = (
            gate.request_comment_body(SHA),
            "CODEX-GATE:\r\nREADY",
            "```\nCODEX-GATE: READY\n```\nStill has one finding.",
            "````\n```\nCODEX-GATE: MEDIATE",
            "CODEX-GATE: READY\nFollow-up note below.",
            "CODEX-GATE: FIX\nNot terminal.",
            "- ~~~\n  ~~~\n~~~\nCODEX-GATE: READY",
            "- ~~~\n  ~~~\n~~~\nCODEX-GATE: MEDIATE",
            "> Example verdict\nCODEX-GATE: READY",
            "- Example verdict\nCODEX-GATE: READY",
            "<pre>\nCODEX-GATE: READY",
        )
        for body in blocked_bodies:
            with self.subTest(body=body[:48]):
                self.assertEqual(
                    gate.decide_verdict(login=GENUINE["login"], user=GENUINE, body=body, sha=SHA, comments=[]),
                    {"action": "no-verdict", "verdict": ""},
                )
                self.assertFalse(gate.sha_has_verdict([{"user": dict(GENUINE), "commit_id": SHA, "body": body}], SHA))
                req = gate.decide_request(
                    pat="pat", same_repo=True, draft=False, sha=SHA,
                    comments=[gate.request_comment_body(SHA)],
                    reviews=[{"user": dict(GENUINE), "commit_id": SHA, "body": body}],
                )
                self.assertEqual(req["action"], "already")
                gh = _RecordingGH()
                helper = _helper_mock()
                with mock.patch.object(gate, "fixer_helpers", return_value=helper), mock.patch.object(gate, "emit"):
                    got = gate.run_verdict(_review_event(body), REPO, "pat", "read", "master", gh=gh)
                self.assertEqual(got, {"action": "no-verdict", "verdict": ""})
                self.assertEqual(gh.writes(), [])
                helper.begin_ci_intent.assert_not_called()
                helper.revoke_owned_ci.assert_not_called()

    def test_genuine_terminal_verdicts_still_route_end_to_end(self) -> None:
        for verdict, body in (
            ("READY", "Example:\r\n```\r\nCODEX-GATE: MEDIATE\r\n```\r\n\r\nLooks good.\r\nCODEX-GATE: READY\r\n\r\n"),
            ("MEDIATE", "Thread stuck after reply.\r\nCODEX-GATE: MEDIATE  \r\n"),
        ):
            with self.subTest(verdict=verdict):
                self.assertTrue(gate.sha_has_verdict([{"user": dict(GENUINE), "commit_id": SHA, "body": body}], SHA))
                gh = _RecordingGH()
                with mock.patch.object(gate, "fixer_helpers", return_value=_helper_mock()), mock.patch.object(gate, "emit"):
                    got = gate.run_verdict(_review_event(body), REPO, "pat", "read", "master", gh=gh)
                self.assertEqual(got, {"action": verdict.lower(), "verdict": verdict})
                if verdict == "READY":
                    self.assertTrue(any(f"repos/{REPO}/issues/7/labels" in args and "ci:full" in payload for args, payload in gh.calls))
                else:
                    self.assertTrue(any(args[:2] == ["workflow", "run"] and "stuck-thread-watch.yml" in args for args, _ in gh.calls))

        # Terminal legacy FIX still reports ignored-fix without writing.
        gh_fix = _RecordingGH()
        with mock.patch.object(gate, "fixer_helpers", return_value=_helper_mock()), mock.patch.object(gate, "emit"):
            got_fix = gate.run_verdict(_review_event("notes\r\nCODEX-GATE: FIX\r\n"), REPO, "pat", "read", "master", gh=gh_fix)
        self.assertEqual(got_fix, {"action": "ignored-fix", "verdict": "FIX"})
        self.assertEqual(gh_fix.writes(), [])


class HygieneAndBudgetTests(unittest.TestCase):
    def test_pure_ascii_lf_and_loc_budgets(self) -> None:
        in_git = (ROOT / ".git").exists()
        autocrlf = False
        if in_git:
            cfg = subprocess.run(["git", "config", "--bool", "core.autocrlf"], cwd=str(ROOT), capture_output=True, timeout=15)
            autocrlf = cfg.returncode == 0 and cfg.stdout.strip() == b"true"
        for rel, cap in (
            ("scripts/ci/codex_gate.py", 800),
            ("tools/test_codex_gate_terminal_verdict.py", 800),
        ):
            with self.subTest(file=rel):
                raw = (ROOT / rel).read_bytes()
                blobs = [raw.replace(b"\r\n", b"\n") if autocrlf else raw]
                if in_git:
                    probe = subprocess.run(["git", "show", f"HEAD:{rel}"], cwd=str(ROOT), capture_output=True, timeout=15)
                    if probe.returncode == 0:
                        blobs.append(probe.stdout)
                for blob in blobs:
                    self.assertNotIn(b"\r", blob)
                    self.assertFalse(blob.startswith(b"\xef\xbb\xbf"))
                    self.assertTrue(blob.endswith(b"\n"))
                    self.assertTrue(all(b == 10 or 32 <= b <= 126 for b in blob))
                    lines = blob.splitlines()
                    self.assertTrue(all(not line.endswith((b" ", b"\t")) for line in lines))
                    self.assertLessEqual(len(lines), cap, f"{rel}: {len(lines)} > {cap}")


if __name__ == "__main__":
    unittest.main()
