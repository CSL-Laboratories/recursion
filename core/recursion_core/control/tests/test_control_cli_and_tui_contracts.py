"""In-memory contracts for the control CLI and the line-oriented TUI."""

from __future__ import annotations

import io
import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import recursion_core
from recursion_core.control import cli, resident, tui


# Only the entry points need shared bindings (argparse prints help to sys.stdout).
# Keep their temporary replacements serialized even under parallel test runners.
_ENTRY_LOCK = threading.Lock()
_OPEN = ("open surface=cli: reads run.list; starts nothing\n"
         "request run.list\n"
         "answer run.list status=ok\n")
_CLOSE = "closed: no request sent; runs keep going and can be reattached\n"


class _API:
    """One script per invocation. Record even calls whose exceptions the TUI handles."""

    def __init__(self, *answers):
        self.calls = []
        self.answers = iter(answers)

    def call(self, method, params):
        self.calls.append((method, params.copy()))
        answer = next(self.answers)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def _cli(argv, api, commands=None):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, api, out=out, err=err, commands=commands)
    return code, out.getvalue(), err.getvalue()


def _run(argv, factory, commands=cli.shipped_commands):
    out, err = io.StringIO(), io.StringIO()
    with _ENTRY_LOCK, redirect_stdout(out), redirect_stderr(err):
        code = cli.run(argv, factory, commands=commands)
    return code, out.getvalue(), err.getvalue()


class CliContracts(unittest.TestCase):
    def test_commands_preserve_arguments_and_emit_one_sorted_json_line(self):
        params = {"tenant": "team", "engine": "local", "prompt": "  two words  "}
        start = ["start", "--prompt", params["prompt"], "--engine=local", "--tenant", "team"]
        for argv, method, expected, code in (
            (["list"], "run.list", {}, "ok"),
            (["status", "one two"], "run.status", {"run_id": "one two"}, "ok"),
            (["--", "stop", "--", "-r"], "run.stop", {"run_id": "-r"}, "stopped"),
            (start, "run.start", params, "started"),
            (start + ["--client-key", "key 1"], "run.start", {**params, "client_key": "key 1"}, "started"),
        ):
            with self.subTest(argv=argv):
                answer = {"detail": "caf\xe9\n\u2603", "code": code}
                api = _API(answer)
                self.assertEqual(_cli(argv, api), (0, json.dumps(answer, sort_keys=True) + "\n", ""))
                self.assertEqual(api.calls, [(method, expected)])

    def test_non_success_codes_keep_the_api_answer(self):
        for code, status in (("pending", 3), ("run_unknown", 4), ("control_api_unavailable", 1),
                             ("refused", 1), ("future_code", 1), (None, 1)):
            with self.subTest(code=code):
                answer = {"run_id": "r", "reason": "busy"}
                if code is not None:
                    answer["code"] = code
                api = _API(answer)
                self.assertEqual(_cli(["stop", "r"], api), (status, json.dumps(answer, sort_keys=True) + "\n", ""))
                self.assertEqual(api.calls, [("run.stop", {"run_id": "r"})])

    def test_list_and_conditions_follow_the_same_cursor(self):
        first = {"run_id": "a", "state": "running"}
        last = {"run_id": "b", "state": "stop_pending", "stop": {"reason": "busy"}}
        conditions = [
            {"label": "STALE", "text": "API marked this answer stale"},
            {"label": "UNRECONCILED",
             "text": "run=b state=stop_pending reason=busy: stop requested, cleanup not confirmed"},
        ]
        for command, expected in (
            ("list", {"code": "ok", "runs": [first, last], "stale": True}),
            ("conditions", {"code": "ok", "conditions": conditions}),
        ):
            with self.subTest(command=command):
                api = _API({"code": "ok", "runs": [first], "next_after": "a"},
                           {"code": "ok", "runs": [last], "stale": True})
                self.assertEqual(_cli([command], api), (0, json.dumps(expected, sort_keys=True) + "\n", ""))
                self.assertEqual(api.calls, [("run.list", {}), ("run.list", {"after": "a"})])

    def test_late_page_failure_never_prints_a_partial_list(self):
        api = _API({"code": "ok", "runs": [{"run_id": "a"}], "next_after": "a"},
                   {"code": "control_api_unavailable"})
        self.assertEqual(_cli(["list"], api), (1, '{"code": "control_api_unavailable"}\n', ""))
        self.assertEqual(api.calls, [("run.list", {}), ("run.list", {"after": "a"})])

    def assert_usage(self, argv, fragment, commands=None):
        api = _API()
        code, out, err = _cli(argv, api, commands)
        self.assertEqual((code, out, api.calls), (2, "", []))
        self.assertTrue(err.startswith("usage error: "), err)
        self.assertIn(fragment, err)
        self.assertTrue(err.endswith("\n"), err)
        self.assertNotIn("Traceback", err)

    def test_command_arity_unknown_options_and_misplaced_flags(self):
        for argv, fragment in (
            ([], "command"), (["unknown"], "unknown"), (["list", "extra"], "extra"),
            (["conditions", "--tenant", "t"], "--tenant"), (["status"], "run_id"),
            (["stop", "r", "extra"], "extra"), (["status", ""], "must not be empty"),
            (["stop", " \t"], "must not be empty"), (["list", "--version"], "--version"),
            (["approval", "list"], "approval"),
        ):
            with self.subTest(argv=argv):
                self.assert_usage(argv, fragment)

    def test_required_start_options_and_no_abbreviations(self):
        flags = ["--tenant", "--engine", "--prompt"]
        for flag in flags:
            with self.subTest(flag=flag):
                rest = ["start"] + [f"{other}=value" for other in flags if other != flag]
                self.assert_usage(rest, flag)
                self.assert_usage(rest + [flag], flag)
                self.assert_usage(rest + [flag, " \t "], "must not be empty")
                self.assert_usage(rest + [flag[:-1], "value"], flag)
        start = ["start", "--tenant=t", "--engine=e", "--prompt=p"]
        for invalid in ("--client=k", "--client-key", "--other"):
            with self.subTest(invalid=invalid):
                self.assert_usage(start + [invalid], invalid)

    def test_shipped_approval_routes_only_with_the_command_table(self):
        api = _API({"code": "ok", "items": []})
        factory = mock.Mock(return_value=api)
        argv = ["approval", "list", "--session", "run:a", "--state=pending", "--after", "b"]
        self.assertEqual(_run(argv, factory), (0, '{"code": "ok", "items": []}\n', ""))
        factory.assert_called_once_with()
        self.assertEqual(api.calls, [("approval.list", {"session_id": "run:a", "state": "pending", "after": "b"})])
        self.assert_usage(["approval", "list", "--state", "bogus"], "bogus", cli.shipped_commands())
        self.assert_usage(["approval", "answer", "a", "deny", "--revision", "0", "--digest", "d"],
                          "revision must be positive", cli.shipped_commands())

    def test_early_options_do_not_build_a_client(self):
        factory, commands = mock.Mock(), mock.Mock()
        self.assertEqual(_run(["--version"], factory, commands), (0, recursion_core.__version__ + "\n", ""))
        self.assertEqual(_run(["--version", "list"], factory, commands),
                         (2, "", "usage error: --version takes no other arguments\n"))
        commands.assert_not_called()
        for flag in ("--ver", "--unknown", "-x"):
            with self.subTest(flag=flag):
                self.assertEqual(_run([flag, "list"], factory),
                                 (2, "", f"usage error: unrecognized arguments: {flag}\n"))
        factory.assert_not_called()

    def test_help_usage_options_and_epilog_before_client_creation(self):
        factory = mock.Mock()
        for words, usage in (
            ([], "[-h] [--version] {list,status,stop,start,conditions,approval} ..."),
            (["status"], "status [-h] run_id"),
            (["start"], "start [-h] --tenant TENANT --engine ENGINE --prompt PROMPT [--client-key CLIENT_KEY]"),
            (["approval", "answer"],
             "approval answer [-h] --revision REVISION --digest DIGEST approval_id {approve,deny}"),
        ):
            with self.subTest(words=words):
                code, out, err = _run(words + ["--help"], factory)
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(_run(words + ["-h"], factory), (0, out, ""))
                self.assertTrue(out.endswith("\n"))
                # argparse wraps the synopsis differently across Python releases.
                synopsis, body = out.split("\n\n", 1)
                self.assertEqual(" ".join(synopsis.split()), "usage: recursion-control " + usage)
                # Narrow columns can also wrap csl-recursion and recursion-control at the hyphen.
                text = " ".join(body.split()).replace("- ", "-")
                self.assertIn("-h, --help", text)
                if not words:
                    self.assertIn("list all runs from the daemon", text)
                    self.assertIn("--version print the installed csl-recursion version and exit", text)
                    self.assertTrue(text.endswith("Lean health probe: recursion-control ping "
                                                  "(answers without loading argparse)."))
        factory.assert_not_called()

    def test_missing_and_failing_factory_are_json_errors(self):
        self.assertEqual(_run(["list"], None), (1, '{"code": "control_api_unavailable"}\n', ""))
        factory = mock.Mock(side_effect=OSError("private detail"))
        self.assertEqual(_run(["list"], factory),
                         (1, '{"code": "control_api_unavailable", "detail": "factory:OSError"}\n', ""))
        factory.assert_called_once_with()

    def test_interrupt_and_closed_output_exit_without_retrying(self):
        api = _API(KeyboardInterrupt())
        self.assertEqual(_cli(["list"], api), (130, "", ""))
        self.assertEqual(api.calls, [("run.list", {})])
        for operation, error in (("write", BrokenPipeError()), ("flush", OSError(22, "closed pipe"))):
            with self.subTest(operation=operation):
                out, err = io.StringIO(), io.StringIO()
                api = _API({"code": "stopped"})
                with mock.patch.object(out, operation, side_effect=error):
                    self.assertEqual(cli.main(["stop", "r"], api, out=out, err=err), 1)
                self.assertEqual(api.calls, [("run.stop", {"run_id": "r"})])
                self.assertEqual(err.getvalue(), "")
                self.assertFalse(out.closed)


class _TerminalStream(io.StringIO):
    """Exercise --plain even when both streams report a terminal."""

    def isatty(self):
        return True


def _tui(argv, source, factory, resident_factory=None):
    stdin, out, err = _TerminalStream(source), _TerminalStream(), io.StringIO()
    with (_ENTRY_LOCK, mock.patch.object(tui, "SocketAPI", factory),
          mock.patch.object(resident, "ResidentAPI", resident_factory)):
        code = tui.main(argv, stdin=stdin, stdout=out, stderr=err, environ={},
                        clock=lambda: 10.0, close_stop_wait_ms=0)
    return code, out.getvalue(), err.getvalue()


class PlainTuiContracts(unittest.TestCase):
    def plain(self, source, *answers, opening=None):
        if opening is None:
            opening = {"code": "ok", "runs": []}
        api = _API(opening, *answers)
        factory = mock.Mock(return_value=api)
        code, text, err = _tui(["--plain"], source, factory)
        factory.assert_called_once_with()
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(text.endswith(_CLOSE), text)
        self.assertEqual(text.count(_CLOSE), 1)
        self.assertNotIn("\x1b", text)
        return text, api.calls

    def test_help_and_version_precede_plain_option_parsing(self):
        factory = mock.Mock()
        code, out, err = _tui(["--help", "--plain"], "stop r\n", factory)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(_tui(["-h"], "", factory), (0, out, ""))
        self.assertTrue(out.startswith("usage: recursion-tui [--plain | --screen-reader]"))
        self.assertIn("\n\nThe terminal UI", out)
        self.assertIn("UNAVAILABLE (control_api_unavailable)", out)
        self.assertTrue(out.endswith("version.\n"))
        self.assertEqual(_tui(["--version"], "", factory), (0, recursion_core.__version__ + "\n", ""))
        factory.assert_not_called()

    def test_invalid_options_are_stderr_only_before_open(self):
        for args in (["--help"], ["--bogus"], ["--keys="], ["--frame-hz"], ["--frame-hz=60"],
                     ["--frame-hz", "--resident"]):
            with self.subTest(args=args):
                factory = mock.Mock()
                code, out, err = _tui(["--plain", *args], "list\n", factory)
                self.assertEqual((code, out), (2, ""))
                self.assertEqual(err, f"usage error: unrecognized arguments: {' '.join(args)}; {tui.term.USAGE}\n")
                factory.assert_not_called()

    def test_empty_input_and_blank_lines_only_read_the_initial_snapshot(self):
        for source in ("", "\n \t\r\n  "):
            with self.subTest(source=source):
                text, calls = self.plain(source)
                self.assertEqual(text, _OPEN + _CLOSE)
                self.assertEqual(calls, [("run.list", {})])

    def test_quit_aliases_ignore_everything_after_the_line(self):
        for word in ("q", "quit", "exit", "/q", "/quit", "/exit"):
            with self.subTest(word=word):
                text, calls = self.plain(f"  {word} \r\nstop r\n")
                self.assertEqual(text, _OPEN + _CLOSE)
                self.assertEqual(calls, [("run.list", {})])

    def test_quotes_escapes_tabs_slash_commands_and_unterminated_final_line(self):
        source = (
            "  /start\t--tenant 'team one' --engine=local "
            "--prompt \"say \\\"hello\\\" #1\" --client-key key\\ two  \r\n"
            "\t/status   'run one'\n\n"
            'stop "run one"'
        )
        text, calls = self.plain(source, {"code": "started", "run_id": "run one"},
                                 {"code": "ok"}, {"code": "stopped", "run_id": "run one"})
        self.assertEqual(calls, [
            ("run.list", {}),
            ("run.start", {"tenant": "team one", "engine": "local", "prompt": 'say "hello" #1',
                           "client_key": "key two"}),
            ("run.status", {"run_id": "run one"}),
            ("run.stop", {"run_id": "run one"}),
        ])
        self.assertEqual([line for line in text.splitlines() if line.startswith("answer ")], [
            "answer run.list status=ok",
            "answer run.start status=started run_id=run one",
            "answer run.status status=ok",
            "answer run.stop status=stopped run_id=run one",
        ])

    def test_unknown_and_malformed_commands_are_local_and_do_not_consume_next_line(self):
        source = "/fly away\nstatus 'unterminated\nstop\nstart --tenant t --engine e\nlist extra\n/runs\n"
        text, calls = self.plain(source, {"code": "ok", "runs": []})
        self.assertEqual(calls, [("run.list", {}), ("run.list", {})])
        self.assertTrue(text.startswith(_OPEN))
        errors = [line for line in text.splitlines() if line.startswith("error ")]
        self.assertEqual(len(errors), 5)
        for number, fragment in enumerate(("unknown command 'fly'; commands are list, status, stop, start, conditions",
                                           "No closing quotation", "run_id", "--prompt", "extra"), 1):
            line = errors[number - 1]
            self.assertTrue(line.startswith(f"error {number}: usage error: "), line)
            self.assertIn(fragment, line)
            self.assertTrue(line.endswith("; nothing sent"), line)
        self.assertTrue(text.endswith("request run.list\nanswer run.list status=ok\n" + _CLOSE))

    def test_conditions_replays_pending_stop_locally(self):
        text, calls = self.plain("stop r\nconditions\n", {"code": "pending", "run_id": "r", "reason": "busy"})
        self.assertEqual(calls, [("run.list", {}), ("run.stop", {"run_id": "r"})])
        warning = "UNCERTAIN: stop not confirmed for run=r: reason=busy; run may still be running\n"
        self.assertEqual(text, _OPEN + "request run.stop run_id=r\n"
                         "answer run.stop status=pending run_id=r reason=busy\n"
                         + warning + "conditions now: 1\n" + warning + _CLOSE)

    def test_missing_and_unconstructable_clients_fail_before_input(self):
        factory = mock.Mock(side_effect=OSError("private detail"))
        for client, reason in (
            (None, "no control API client was given"),
            (factory, "the control API client could not be built (factory:OSError)"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(_tui(["--plain"], "stop r\n", client),
                                 (1, "", f"status=control_api_unavailable: {reason}; nothing sent\n"))
        factory.assert_called_once_with()

    def test_unavailable_snapshot_disables_start_but_allows_stop_and_recovery(self):
        source = "start --tenant t --engine e --prompt p\nstop r\nlist\nstart --tenant t --engine e --prompt p\n"
        text, calls = self.plain(source, OSError("private detail"), {"code": "ok", "runs": []},
                                 {"code": "started", "run_id": "new"},
                                 opening={"code": "control_api_unavailable", "detail": "offline"})
        self.assertEqual(calls, [
            ("run.list", {}), ("run.stop", {"run_id": "r"}), ("run.list", {}),
            ("run.start", {"tenant": "t", "engine": "e", "prompt": "p"}),
        ])
        self.assertIn("answer run.list status=control_api_unavailable detail=offline\n", text)
        self.assertIn("\nUNAVAILABLE: control API unavailable: offline\n", text)
        self.assertIn("refused locally: start while watch_only", text)
        self.assertIn("answer run.stop status=control_api_unavailable detail=OSError\n", text)
        self.assertIn("UNAVAILABLE changed: control API unavailable: OSError\n", text)
        self.assertIn("UNAVAILABLE cleared, was: control API unavailable: OSError\n", text)
        self.assertIn("answer run.start status=started run_id=new\n", text)
        self.assertNotIn("private detail", text)
        self.assertNotIn("status=stopped", text)

    def test_unicode_round_trips_and_terminal_controls_are_visible_in_plain_text(self):
        run_id = "\u6771\u4eac \U0001f680"
        detail = "caf\xe9 \u2603"
        text, calls = self.plain(f'status "{run_id}"\n', {"code": "ok", "run_id": run_id,
                                                         "detail": detail + "\x1b[31m"})
        self.assertEqual(calls, [("run.list", {}), ("run.status", {"run_id": run_id})])
        self.assertEqual(text, _OPEN + f"request run.status run_id={run_id}\n"
                         f"answer run.status status=ok run_id={run_id} detail={detail}\u27e6CSI\u27e7\n" + _CLOSE)

    def test_resident_uses_distinct_clients_for_reads_and_stop_and_aborts_both_at_eof(self):
        ordinary = mock.Mock()
        ordinary.call.side_effect = [{"code": "ok", "runs": []}, {"code": "ok"}]
        stop = mock.Mock()
        stop.call.return_value = {"code": "stopped", "run_id": "r"}
        factory = mock.Mock()
        clients = mock.Mock(side_effect=[ordinary, stop])
        code, out, err = _tui(["--resident", "--plain", "--frame-hz", "120"], "status r\nstop r", factory, clients)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.endswith("answer run.stop status=stopped run_id=r\n" + _CLOSE))
        factory.assert_not_called()
        self.assertEqual(clients.call_args_list, [mock.call(), mock.call()])
        self.assertEqual(ordinary.call.call_args_list,
                         [mock.call("run.list", {}), mock.call("run.status", {"run_id": "r"})])
        stop.call.assert_called_once_with("run.stop", {"run_id": "r"})
        ordinary.abort.assert_called_once_with()
        stop.abort.assert_called_once_with()


class ConcurrentContracts(unittest.TestCase):
    def test_independent_cli_and_plain_sessions_keep_requests_and_output_separate(self):
        # Inject all streams and clients directly in workers. No global patches.
        def session(run_id):
            answer = {"code": "ok", "run_id": run_id}
            api = _API(answer, {"code": "ok", "runs": []}, answer)
            result = _cli(["status", run_id], api)
            out, err = io.StringIO(), io.StringIO()
            code = tui.term.main(["--plain"], lambda: api, stdin=io.StringIO(f'status "{run_id}"\n'),
                                 stdout=out, stderr=err, clock=lambda: 10.0, environ={})
            return result, code, out.getvalue(), err.getvalue(), api.calls

        ids = [f"run {i}" for i in range(8)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            for run_id, (result, code, text, err, calls) in zip(ids, pool.map(session, ids), strict=True):
                status = ("run.status", {"run_id": run_id})
                self.assertEqual(calls, [status, ("run.list", {}), status])
                self.assertEqual(result, (0, '{"code": "ok", "run_id": "' + run_id + '"}\n', ""))
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(text, _OPEN + f"request run.status run_id={run_id}\n"
                                 f"answer run.status status=ok run_id={run_id}\n" + _CLOSE)


if __name__ == "__main__":
    unittest.main()
