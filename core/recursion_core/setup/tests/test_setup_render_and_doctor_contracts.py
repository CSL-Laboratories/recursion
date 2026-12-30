"""In-memory contracts for setup plans, doctor reports and their CLI renderers."""

from __future__ import annotations

import io
import json
import ntpath
import os
import posixpath
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from recursion_core import _entrypoints as cli
from recursion_core.control import recovery
from recursion_core.control.commands import setup
from recursion_core.daemon_install import Plan, Roots, plan_commands
from recursion_core.setup import _observe_paths as paths
from recursion_core.setup import adapter_posture, doctor, import_, observe, up
from recursion_core.setup import config_introspect as config


STAMP = "2026-04-05T06:07:08.009Z"
CHECK_IDS = (
    "platform.linux", "interpreter.free_threaded", "systemd.user_manager", "systemd.linger",
    "daemon.unit", "daemon.socket", "store.ledger", "store.breaker", "engine.binary",
)
HOME = "C:/fixture" if os.name == "nt" else "/fixture"
PYTHON = HOME + "/bin/python3.14t"


def _row(name, state, detail, subject=None, fix=None):
    return {"id": name, "state": state, "detail": detail, "subject": subject, "fix": fix}


def _json_line(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True) + "\n"


def _cli(*args, encoding="ascii"):
    # A strict stream exercises narrow terminals even on hosts with a UTF-8 locale.
    data, errors = io.BytesIO(), io.StringIO()
    with io.TextIOWrapper(data, encoding=encoding, newline="\n", write_through=True) as out:
        with patch.object(cli, "_linux", return_value=True), redirect_stdout(out), redirect_stderr(errors):
            status = cli.main(list(args))
        return status, data.getvalue().decode(encoding), errors.getvalue()


class DoctorReportTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(doctor, "_now", return_value=STAMP))

    def test_collection_order_is_independent_of_probe_insertion_order(self):
        bodies = {name: {"state": "ok", "detail": "ready"} for name in CHECK_IDS}
        bodies["engine.binary"] = [
            {"state": "warn", "subject": "z", "detail": "old", "fix": "update"},
            {"state": "unknown", "subject": "a", "detail": "absent"},
        ]
        bodies["store.filesystem"] = {"state": "fail", "detail": "remote"}
        bodies["store.sqlite"] = {"state": "ok", "detail": "local"}
        bodies["plugin.config"] = {"state": "fail", "detail": "live only"}
        original = deepcopy(bodies)
        expected = [_row(name, "ok", "ready") for name in CHECK_IDS[:-1]] + [
            _row("engine.binary", "warn", "old", "z", "update"),
            _row("engine.binary", "unknown", "absent", "a"),
            _row("store.sqlite", "ok", "local"),
            _row("store.filesystem", "fail", "remote"),
        ]
        for order in (bodies, reversed(bodies)):
            with self.subTest(order=type(order).__name__):
                probes = {key: Mock(return_value=bodies[key]) for key in order}
                report = doctor.run(probes)
                self.assertEqual(report, {"generated_at": STAMP, "checks": expected})
                self.assertEqual(doctor.exit_code(report), 1)
                probes["plugin.config"].assert_not_called()
                for name in (*CHECK_IDS, "store.sqlite", "store.filesystem"):
                    probes[name].assert_called_once_with()
                report["checks"][0]["detail"] = "edited"
                self.assertEqual(bodies, original)

    def test_malformed_and_raising_probes_are_unknown_without_losing_other_rows(self):
        probes = dict.fromkeys(CHECK_IDS, list)
        probes["platform.linux"] = Mock(side_effect=ValueError("unavailable"))
        probes["daemon.unit"] = lambda: {"state": "ok", "detail": "installed"}
        probes["engine.binary"] = lambda: [
            None, {"state": "green", "detail": "unexpected"},
            {"state": "ok", "detail": 3, "subject": "a"},
            {"state": "ok", "detail": "bad subject", "subject": 0, "fix": "retry"},
            {"state": "ok", "detail": "bad fix", "subject": "b", "fix": []},
        ]
        report = doctor.run(probes)
        self.assertEqual(report["checks"], [
            _row("platform.linux", "unknown", "ValueError: unavailable"),
            _row("daemon.unit", "ok", "installed"),
            _row("engine.binary", "unknown", "the probe returned no check"),
            _row("engine.binary", "unknown", "unexpected"),
            _row("engine.binary", "unknown", "the probe returned no detail", "a"),
            _row("engine.binary", "unknown", "bad subject", fix="retry"),
            _row("engine.binary", "unknown", "bad fix", "b"),
        ])
        self.assertEqual(doctor.exit_code(report), 0)
        self.assertEqual(doctor.text(report).count("  next: retry\n"), 1)

    def test_empty_results_and_missing_checks_have_different_status(self):
        report = doctor.run(dict.fromkeys(CHECK_IDS, list))
        self.assertEqual(report, {"generated_at": STAMP, "checks": []})
        self.assertEqual(doctor.exit_code(report), 0)
        self.assertEqual(up.blocking_fails(report), [])
        for bad in (None, {}, {"checks": None}, {"checks": ()}):
            with self.subTest(bad=bad):
                self.assertEqual(doctor.text(bad), "")
                self.assertEqual(doctor.exit_code(bad), 1)
                self.assertIsNone(up.blocking_fails(bad))

    def test_interrupts_propagate_and_restore_the_context(self):
        for exception in (KeyboardInterrupt, SystemExit):
            before = doctor._ROOT.get()
            with self.subTest(exception=exception), self.assertRaises(exception):
                doctor.run({"platform.linux": Mock(side_effect=exception)}, root=HOME)
            self.assertEqual(doctor._ROOT.get(), before)

    def test_diagnostic_whitespace_is_collapsed_before_the_limit(self):
        self.assertEqual(doctor._one_line(" \t a  \r\n b \t c  ", 4), "a b ")
        self.assertEqual(doctor._one_line("\n" + "x" * 201), "x" * 200)
        self.assertEqual(doctor._one_line(" \r\n\t "), "")


class DoctorRenderingTests(unittest.TestCase):
    def assert_cli(self, report, args, status, output, encoding="ascii"):
        with patch.object(doctor, "run", return_value=report) as run:
            self.assertEqual(_cli(*args, encoding=encoding), (status, output, ""))
            run.assert_called_once_with(None)

    def test_exact_cli_bytes_and_status_for_each_severity(self):
        ready = _row("daemon.unit", "ok", "installed", "", "")
        warn = _row("engine.binary", "warn", "old", "alpha", "update alpha")
        unknown = _row("engine.binary", "unknown", "missing", "beta")
        fail = _row("store.ledger", "fail", "unreadable", fix="check permissions")
        first = "daemon.unit: ok  installed\n"
        second = "engine.binary (alpha): warn  old\n  next: update alpha\n"
        third = "engine.binary (beta): unknown  missing\n"
        last = "store.ledger: fail  unreadable\n  next: check permissions\n"
        cases = (
            ([], 0, ""),
            ([ready], 0, first),
            ([ready, warn], 0, first + second),
            ([unknown], 0, third),
            ([ready, warn, unknown, fail], 1, first + second + third + last),
            ([fail, ready], 1, last + first),
        )
        for rows, status, text in cases:
            with self.subTest(text=text):
                report = {"generated_at": STAMP, "checks": rows}
                original = deepcopy(report)
                self.assert_cli(report, ["doctor"], status, text)
                self.assert_cli(report, ["doctor", "--json"], status, _json_line(original))
                self.assert_cli(report, ["--human", "doctor"], status, text)
                self.assertEqual(report, original)

    def test_unicode_and_long_directories_in_raw_and_escaped_output(self):
        suffix = "/projects" * 100 + "/last"
        path = "/caf\u00e9/\u96ea" + suffix
        report = {"generated_at": STAMP, "checks": [_row("daemon.unit", "warn", path, "a\tb")]}
        self.assert_cli(report, ["doctor"], 0, f"daemon.unit (a\tb): warn  {path}\n", "utf-8")
        self.assert_cli(report, ["doctor", "--json"], 0, _json_line(report))
        escaped = r"/caf\u00e9/\u96ea" + suffix
        self.assert_cli(report, ["--human", "doctor"], 0, f"daemon.unit (a\\tb): warn  {escaped}\n")
        # Rendering a JSON row applies the 400-character detail cap after escaping.
        self.assert_cli(report, ["--human", "doctor", "--json"], 0,
                        f"daemon.unit (a\\tb): warn  {escaped[:400]}\n")

    def test_native_status_appends_to_the_report_without_changing_the_exit_code(self):
        report = {"checks": [_row("daemon.unit", "fail", "missing")], "generated_at": STAMP}
        for loaded, state, disabled in ((True, "ok", False), (False, "fallback", True)):
            native = {"module": "accelerator", "build_tag": "test", "free_threaded_build": True,
                      "loaded": loaded, "disabled": disabled}
            with self.subTest(state=state), patch.object(cli, "_native_status", return_value=native):
                expected = ("daemon.unit: fail  missing\n"
                            f"native.accelerator: {state}  module=accelerator build_tag=test "
                            f"disabled={str(disabled).lower()}\n")
                self.assert_cli(report, ["doctor", "--show-native"], 1, expected)
                self.assert_cli(report, ["doctor", "--show-native", "--json"], 1,
                                _json_line({**report, "native": native}))
                self.assertNotIn("native", report)

    def test_remediation_is_derived_once_per_detected_adapter_in_report_order(self):
        postures = [
            {"adapter": name, "status": status, "signals": ["setting=set"], "note": "local"}
            for name, status in (("claude", "hardened"), ("gemini", "partial"),
                                 ("codex", "unparseable"), ("opencode", "not_detected"))
        ]
        rows = [dict(body, id="adapter.telemetry") for body in adapter_posture.rows(postures)]
        self.assertEqual([row["state"] for row in rows], ["ok", "warn", "unknown", "unknown"])
        self.assertEqual(rows[1]["detail"], "posture partial; setting=set; local")
        self.assertEqual([bool(row["fix"]) for row in rows], [False, True, True, False])
        report = {"checks": rows + [rows[1], dict(rows[3], detail="posture invalid; local")]}
        original = deepcopy(report)
        with patch.object(doctor, "run", return_value=report):
            code, output, err = _cli("doctor", "--json", "--show-remediation")
        self.assertEqual((code, err), (0, ""))
        payload = json.loads(output)
        remedy = payload.pop("remediation")
        self.assertEqual(payload, original)
        entries = remedy["adapters"]
        self.assertEqual([(e["adapter"], e["status"]) for e in entries],
                         [("gemini", "partial"), ("codex", "unparseable")])
        self.assertIn("GEMINI_TELEMETRY_ENABLED=false", entries[0]["snippet"])
        self.assertIn("[analytics]\nenabled = false", entries[1]["snippet"])
        expected = doctor.text(original) + "\nremediation: " + remedy["note"] + "\n"
        for entry in entries:
            expected += "\n[{adapter}] posture {status}\n{snippet}note: {note}\n".format(**entry)
        self.assert_cli(report, ["doctor", "--show-remediation"], 0, expected)
        self.assertEqual(report, original)
        self.assert_cli({"checks": []}, ["doctor", "--show-remediation"], 0,
                        "remediation: nothing to copy; no detected adapter needs a change\n")


class SetupPlanTests(unittest.TestCase):
    def render_plan(self, plan):
        out, err = io.StringIO(), io.StringIO()
        # The probe and installed package agree without resolving any real links.
        package = HOME + "/pkg/__init__.py"
        path = SimpleNamespace(dirname=posixpath.dirname, realpath=posixpath.normpath)
        probe = Mock(return_value={"implementation": "cpython", "version": [3, 14],
                                   "free_threaded_build": True, "package": package})
        with patch.object(setup, "os", SimpleNamespace(path=path)), \
                patch.object(setup, plan.action, return_value=plan) as step:
            code = setup.run(plan.action, out=out, err=err, roots=Roots(HOME), interpreter=PYTHON,
                             package=package, probe=probe, environ={})
        step.assert_called_once()
        if plan.action == "uninstall":
            probe.assert_not_called()
        else:
            probe.assert_called_once_with(PYTHON)
        self.assertEqual((code, err.getvalue()), (0, ""))
        return out.getvalue()

    def test_install_reports_all_stores_and_warnings_without_exposing_anchor(self):
        state = "/caf\u00e9/" + "workspace/" * 50 + "recursion"
        breaker, revoked, ledger = (state + "/" + name for name in ("breaker", "revoked", "ledger"))
        plan = Plan("install", True, "/unit", plan_commands("install"),
                    stores=(("breaker", breaker, False), ("revocation", revoked, True)),
                    ledger=(ledger, False, "pending"), state=state, left="old stores retained",
                    anchor=("/private/anchor.key", True), filesystem=("disk unknown", "lock unavailable"))
        expected = {
            "code": "ok", "action": "install", "changed": True, "unit": "/unit", "interpreter": PYTHON,
            "next": [["systemctl", "--user", "daemon-reload"],
                     ["systemctl", "--user", "enable", "recursion-daemon.service"]],
            "stores": [{"kind": "breaker", "path": breaker, "created": False},
                       {"kind": "revocation", "path": revoked, "created": True}],
            "ledger": {"kind": "ledger", "path": ledger, "created": False, "detail": "pending"},
            "state": state, "stores_left": "old stores retained",
            "filesystem": ["disk unknown", "lock unavailable"],
        }
        output = self.render_plan(plan)
        self.assertEqual(output, _json_line(expected))
        self.assertEqual(self.render_plan(plan), output)
        human = recovery.render_output(output)
        self.assertTrue(human.isascii())
        self.assertIn("  filesystem:\n    - disk unknown\n    - lock unavailable\n", human)
        for path in (breaker, revoked, ledger):
            self.assertIn("path: " + path.replace("\u00e9", r"\u00e9") + "\n", human)

    def test_unchanged_upgrade_and_uninstall_omit_inapplicable_fields(self):
        reload_command = ["systemctl", "--user", "daemon-reload"]
        restart = ["systemctl", "--user", "try-restart", "recursion-daemon.service"]
        stop = ["systemctl", "--user", "stop", "recursion-daemon.service"]
        common = {"code": "ok", "changed": False, "unit": "/unit"}
        upgrade = Plan("upgrade", False, "/unit", plan_commands("upgrade"))
        self.assertEqual(self.render_plan(upgrade), _json_line({
            **common, "action": "upgrade", "next": [reload_command, restart], "interpreter": PYTHON, "stores": [],
        }))
        uninstall = Plan("uninstall", False, "/unit", plan_commands("uninstall"))
        output = self.render_plan(uninstall)
        self.assertEqual(output, _json_line({**common, "action": "uninstall", "next": [stop, reload_command]}))
        self.assertEqual(recovery.render_output(output), (
            "OK: ok\n  action: uninstall\n  changed: false\n  next:\n"
            "    -\n      - systemctl\n      - --user\n      - stop\n      - recursion-daemon.service\n"
            "    -\n      - systemctl\n      - --user\n      - daemon-reload\n  unit: /unit\n"
        ))

    def test_relative_state_refusal_precedes_the_probe_and_names_the_requested_action(self):
        value = "relative/\u96ea"
        default = os.path.join(HOME, ".local", "state")
        detail = (f"XDG_STATE_HOME is {value}, a relative path, which names no folder for sure. "
                  f"Set it to an absolute path, or unset it to keep the state in {default}")
        for action in ("install", "upgrade"):
            out = io.StringIO()
            with self.subTest(action=action), patch.object(setup, action) as step:
                probe = Mock(side_effect=AssertionError("unexpected probe"))
                status = setup.run(action, out=out, roots=Roots(HOME), interpreter=PYTHON, package="pkg",
                                   probe=probe, environ={"XDG_STATE_HOME": value})
                self.assertEqual(status, 1)
                step.assert_not_called()
                self.assertEqual(out.getvalue(), _json_line({
                    "action": action, "code": "state_home_relative", "detail": detail,
                }))
                human = recovery.render_output(out.getvalue())
                self.assertIn(r"relative/\u96ea", human)
                self.assertIn(f"    1. env -u XDG_STATE_HOME recursiond {action}\n", human)

    def test_import_proposal_sorts_folders_and_holds_the_path_length_boundary(self):
        limit = "/" + "a" * 4095
        names = ["/\u96ea", limit + "a", "/z", "relative", "/bad\nname", limit, r"C:\work"]
        projects = {name: {"trusted": True} for name in names}
        data = json.dumps({"projects": projects, "model": "sample"}, ensure_ascii=False).encode("utf-8")
        out = io.StringIO()
        with patch.object(import_, "_denied_ids", return_value=set()), \
                patch.object(import_, "_load", return_value=import_._parse(data, "json")):
            status = import_.command(out, home=HOME, source="claude", dry_run=True, environ={})
        self.assertEqual(status, 0)
        folders = [{"path": path, "trust": "user_choice"} for path in (limit, "/z", "/\u96ea")]
        self.assertEqual(out.getvalue(), _json_line({
            "action": "import", "code": "ok", "dry_run": True, "from": "claude", "wrote": False,
            "proposal": {"default_engine": "claude_code", "folder_trust": "user_choice",
                         "folders": folders, "model": "sample"},
        }))


class StartupStatusTests(unittest.TestCase):
    def run_up(self, rows, *, answered=True):
        out = io.StringIO()
        runner, wait = Mock(return_value=0), Mock(return_value=answered)
        with patch.object(up, "sys", SimpleNamespace(platform="linux")), \
                patch.object(up, "socket_path", return_value="/run/\u96ea/control.sock"):
            code = up.command(out=out, report={"checks": rows}, runner=runner,
                              socket_wait=wait, bound_s=0.25, environ={})
        return code, out.getvalue(), runner.call_args_list, wait.call_args_list

    def test_mixed_failures_keep_order_and_refuse_before_start(self):
        rows = [_row("store.ledger", "fail", "missing"), _row("daemon.socket", "fail", "offline"),
                _row("systemd.linger", "warn", "off"), _row("daemon.unit", "fail", "missing")]
        expected = {"code": "doctor_failed", "detail": "doctor has a fail",
                    "failed": ["store.ledger", "daemon.unit"]}
        result = self.run_up(rows)
        self.assertEqual(result, (1, _json_line(expected), [], []))
        self.assertEqual(recovery.render_output(result[1]), (
            "Refused: doctor_failed\n"
            "  What happened: up stopped before starting anything because a doctor check failed.\n"
            "  Detail: doctor has a fail\n  Try:\n    1. recursiond --human doctor\n  For: consumer\n"
        ))
        invalid = _json_line({"code": "doctor_failed", "detail": "doctor returned no report"})
        self.assertEqual(self.run_up([None]), (1, invalid, [], []))

    def test_socket_failure_allows_start_but_success_requires_confirmation(self):
        rows = [_row("daemon.socket", "fail", "offline"), _row("engine.binary", "unknown", "absent"),
                _row("systemd.linger", "warn", "off")]
        self.assertEqual(doctor.exit_code({"checks": rows}), 1)
        commands = [call(["--user", "daemon-reload"]),
                    call(["--user", "enable", "--now", "recursion-daemon.service"])]
        waits = [call("/run/\u96ea/control.sock", 0.25)]
        ok = _json_line({"code": "ok", "gui": "http://127.0.0.1:8765"})
        timeout = _json_line({"code": "unconfirmed", "socket": "/run/\u96ea/control.sock",
                              "detail": "the control socket did not answer within 0.25 seconds"})
        self.assertEqual(self.run_up(rows), (0, ok, commands, waits))
        self.assertEqual(self.run_up(rows, answered=False), (1, timeout, commands, waits))
        self.assertEqual(self.run_up([]), (0, ok, commands, waits))


class PathContracts(unittest.TestCase):
    def test_equivalence_and_containment_follow_the_selected_platform(self):
        cases = (
            (ntpath, "C:/Work", "c:\\WORK\\.\\", True, True),
            (ntpath, "C:/Work", r"C:\work\child/../state", False, True),
            (ntpath, "C:/Work", r"C:\work\..\other", False, False),
            (ntpath, "C:/Work", "C:/Workshop", False, False),
            (ntpath, "C:/Work", "D:/Work/state", False, False),
            (ntpath, r"\\server\share\Work", "//SERVER/share/work/\u96ea", False, True),
            (posixpath, "/Work", "/Work//child/../.", True, True),
            (posixpath, "/Work", "/work/state", False, False),
            (posixpath, "/Work", r"/Work\state", False, False),
            (posixpath, "/Work", "/Work/../Workshop", False, False),
            (posixpath, "/Work/", "/Work//\u96ea/state", False, True),
            (posixpath, "/", "/state", False, True),
        )
        for module, root, path, same, under in cases:
            host = SimpleNamespace(path=module, sep=module.sep)
            with self.subTest(root=root, path=path):
                self.assertIs(paths.same_norm_path(root, path, host), same)
                self.assertIs(paths.text_under(path, root, host), under)

    def test_dot_components_are_detected_before_normalization(self):
        for module in (ntpath, posixpath):
            host = SimpleNamespace(path=module, sep=module.sep)
            with self.subTest(platform=module.__name__):
                self.assertTrue(paths.has_dot_part("a/./b", host))
                self.assertTrue(paths.has_dot_part("a/b/..", host))
                self.assertIs(paths.has_dot_part(r"a\..\b", host), module is ntpath)
                self.assertFalse(paths.has_dot_part("a/.local/.../state", host))
                self.assertFalse(paths.text_under("state", "", host))

    def test_observe_refuses_dot_segments_before_inspecting_or_persisting(self):
        expected = {"code": "state_home_unknown",
                    "detail": "XDG_STATE_HOME holds a '.' or '..' part, so no record was written"}
        for module, home, state in ((ntpath, "C:/Work", r"C:\Work/cache/../state"),
                                    (posixpath, "/Work", "/Work/./state")):
            host = SimpleNamespace(path=module, sep=module.sep)
            out = io.StringIO()
            with self.subTest(state=state), patch.object(observe, "os", host), \
                    patch.object(observe, "run") as inspect, patch.object(observe, "_persist") as persist:
                code = observe.command(out, home=home, project=home, state_home=state, environ={})
                self.assertEqual((code, out.getvalue()), (1, _json_line(expected)))
                inspect.assert_not_called()
                persist.assert_not_called()

    def test_doctor_search_preserves_only_absolute_entries_in_input_order(self):
        cases = (
            (ntpath, "nt", ["C:/z", "C:bin", r"\bin", r"\\server\share\bin", "D:\\a"],
             "C:/z;" + r"\\server\share\bin;D:\a"),
            (posixpath, "posix", ["/z", "./bin", "a/b", "/\u96ea", "/a"], "/z:/\u96ea:/a"),
        )
        for module, name, entries, expected in cases:
            host = SimpleNamespace(name=name, path=module, sep=module.sep, pathsep=module.pathsep)
            with self.subTest(platform=name), patch.object(doctor, "os", host):
                value = module.pathsep.join(["", ".", "/bad\x00entry", *entries, ""])
                self.assertEqual(doctor._absolute_path(value), expected)


class ConfigurationRenderingTests(unittest.TestCase):
    def test_equivalent_layers_render_identically_with_distinct_operator_and_agent_views(self):
        alias = "vault:example"
        key = "permissions.credential_ref"
        json_layer = '{"network.egress":"allow","permissions.credential_ref":"vault:example"}'
        toml_layer = '"permissions.credential_ref" = "vault:example"\n"network.egress" = "allow"'
        layers = [config.load_layer_text(json_layer, "json"), config.load_layer_text(toml_layer, "toml")]
        policy = {"issued_at": STAMP, "floor": {"network.egress": "deny"}, "lock": {"approvals.mode": "always"}}
        first, second = [config.effective_config(policy=policy, user=layer) for layer in layers]
        for render in (config.agent_json, config.explain_for_operator):
            output = render(first)
            self.assertEqual(output, render(second))
            self.assertEqual(output, json.dumps(json.loads(output), sort_keys=True, separators=(",", ":")) + "\n")
        agent = json.loads(config.agent_json(first))
        self.assertNotIn(alias, config.agent_json(first))
        self.assertEqual(agent[key]["value"], "[REDACTED_SECRET_REF]")
        self.assertIs(agent[key]["configured"], True)
        self.assertIs(agent["approvals.mode"]["editable"], False)
        self.assertIs(agent["approvals.mode"]["can_propose"], False)
        self.assertEqual(agent["approvals.mode"]["locked_by"], "policy_lock")
        operator = json.loads(config.explain_for_operator(first))
        self.assertEqual(operator["policy_issued_at"], STAMP)
        self.assertEqual(operator["keys"][key]["value"], alias)
        self.assertEqual(operator["keys"]["network.egress"], {
            "value": "deny", "source": "policy_floor", "locked_by": None, "floor": "deny",
            "shadowed": [["user_override", "allow"], ["preset", "ask"], ["default", "deny"]],
            "suggested": "ask", "held_from": None,
        })

    def test_config_view_selects_the_requested_preset_and_visibility(self):
        args = ("config-view", "--preset", "power")
        effective = config.effective_config("power")
        self.assertEqual(_cli(*args), (0, config.agent_json(effective), ""))
        self.assertEqual(_cli(*args, "--operator"), (0, config.explain_for_operator(effective), ""))
        disabled = config.effective_config(user={"agent.introspection": False})
        with self.assertRaisesRegex(PermissionError, "INTROSPECTION_DISABLED"):
            config.agent_json(disabled)
        operator = json.loads(config.explain_for_operator(disabled))
        self.assertIs(operator["keys"]["agent.introspection"]["value"], False)

    def test_invalid_layers_are_rejected_before_rendering(self):
        cases = (
            ('{"approvals.expire_s":30,"approvals.expire_s":31}', "json", "a key is given twice"),
            ('{"approvals.expire_s":true}', "json", "wrong type"),
            ('{"approvals.expire_s":29}', "json", "outside its bounds"),
            ('"approvals.expire_s" = 86401', "toml", "outside its bounds"),
            ('"network.egress" = "sometimes"', "toml", "not one of its choices"),
            ('[network]\negress = "ask"', "toml", "unknown configuration key"),
            ('{"permissions.credential_ref":"plain"}', "json", "not a vault alias"),
        )
        for text, form, reason in cases:
            with self.subTest(text=text), self.assertRaisesRegex(config.ConfigError, reason):
                config.load_layer_text(text, form)
        for bound in (30, 86400):
            effective = config.effective_config(user={"approvals.expire_s": bound})
            self.assertEqual(json.loads(config.agent_json(effective))["approvals.expire_s"]["value"], bound)


if __name__ == "__main__":
    unittest.main()
