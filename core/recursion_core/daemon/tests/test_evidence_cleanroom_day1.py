"""Contract tests of the clean-room Day-1 runner (daemon/evidence_cleanroom_day1.py), with no daemon and no child
process but the refusal runs: its check table, capability table, A55 flags, receipt schema and the receipts the
schema refuses, the verdict rule, the outside-peer reader, the child environment, the double opt-in, and that
it never ships."""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[4]
RUNNER = REPO / "core" / "recursion_core" / "daemon" / "evidence_cleanroom_day1.py"
SCHEMA_SHA256 = "bd291823c02934c01a9ebd53a01c464f1870b20670fbb1812e6fa82d4de00c58"
SCHEMA_NAME = "day1_cleanroom_receipt.v1.json"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = _load("cleanroom_runner_under_test", RUNNER)
RULES = _load("cleanroom_rules_under_test", REPO / "conformance" / "rules.py")

STAGE_A = ["A1.1", "A1.2", "A1.3", "A1.4", "A1.5", "A1.6", "A1.7", "A2.1", "A2.2", "A2.3",
           "A3.1", "A3.2", "A3.3", "A3.4", "A3.5", "A3.6", "A3.7", "A3.8",
           "A4.1", "A4.2", "A4.3", "A4.4", "A4.5", "A4.6", "A5.1", "A5.2", "A5.3", "A5.4",
           "A6.1", "A6.2", "A6.3", "A6.4", "A6.5", "A6.6", "A7.1", "A7.2", "A7.3", "A7.4", "A7.5", "A7.6", "A7.7"]
OFF_LINUX = ("A2.1", "A2.2", "A3.1", "A3.2", "A3.3", "A3.4", "A3.5", "A3.6", "A3.7", "A3.8",
             "A4.1", "A4.2", "A4.3", "A4.4", "A4.5", "A4.6", "A5.2", "A5.3", "A5.4",
             "A6.1", "A6.2", "A6.3", "A6.4", "A6.5", "A6.6", "A7.1", "A7.2", "A7.3", "A7.4", "A7.7")


def check(cid, verdict, code="ok"):
    return {"id": cid, "verdict": verdict, "code": code, "ms": 12}


def receipt(**changes):
    value = {"schema": "day1_cleanroom_receipt.v1", "harness_version": "1.0.0", "recursion_commit": "a" * 40,
             "wheel_sha256": "b" * 64, "gate": "progress", "lane": "sandbox", "platform": "linux",
             "python": {"tag": "cp314t", "free_threaded": True, "gil_enabled": False},
             "started_at_utc": "2026-12-10T10:00:00.000Z", "ended_at_utc": "2026-12-10T10:04:00.000Z",
             "host_fact_stubs": ["loginctl.linger"],
             "checks": [check("A1.1", "PASS"), check("A6.1", "NOT_RUN", "systemd_user_unavailable")],
             "totals": {"pass": 1, "fail": 0, "not_run": 1, "not_applicable": 0}, "verdict": "incomplete"}
    value.update(changes)
    return value


def fits(value):
    return RULES.fits(SCHEMA_NAME, value, {SCHEMA_NAME: M.RECEIPT_SCHEMA})


def hex4(address):
    return "%08X" % struct.unpack("=I", socket.inet_aton(address))[0]


def hex6(address):
    raw = socket.inet_pton(socket.AF_INET6, address)
    return "".join("%08X" % struct.unpack("=I", raw[i:i + 4])[0] for i in range(0, 16, 4))


def row(local, remote, inode):
    return f"   0: {local} {remote} 01 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 20 4 -1"


HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"


class RunnerContractTests(unittest.TestCase):
    def test_schema_text_hash(self):
        canonical = json.dumps(json.loads(M.RECEIPT_SCHEMA_TEXT), sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True).encode("ascii")
        self.assertEqual(len(canonical), 3004)
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), SCHEMA_SHA256)

    def test_schema_fits_and_mutants(self):
        green = receipt(lane="disposable_host", host_fact_stubs=[], verdict="green",
                        checks=[check("A1.1", "PASS"), check("A1.2", "PASS")],
                        totals={"pass": 2, "fail": 0, "not_run": 0, "not_applicable": 0})
        self.assertTrue(fits(receipt()), "G-A1")
        self.assertTrue(fits(green), "G-A2")
        failed = [check("A1.1", "FAIL", "install_failed")]
        mutants = {
            "A-M1": dict(receipt(), note="/home/someone/secret"),
            "A-M2": dict(green, totals={"pass": 1, "fail": 0, "not_run": 1, "not_applicable": 0}),
            "A-M3": dict(green, checks=failed, totals={"pass": 0, "fail": 1, "not_run": 0, "not_applicable": 0}),
            "A-M4": receipt(checks=failed, totals={"pass": 0, "fail": 1, "not_run": 0, "not_applicable": 0}),
            "A-M5": dict(green, host_fact_stubs=["loginctl.linger"]),
            "A-M6": dict(green, lane="sandbox", host_fact_stubs=[]),
            "A-M7": receipt(ended_at_utc="2026-02-31T10:04:00.000Z"),
            "A-M8": receipt(checks=[check("A1.1", "FAIL", "Traceback (most recent")]),
            "A-M9": receipt(gate="ga"),
            "A-M10": receipt(checks=[dict(check("A1.1", "PASS"), ms=1.5)]),
            "A-M11": receipt(checks=[check("Z9.9", "PASS")]),
        }
        for name, value in mutants.items():
            with self.subTest(mutant=name):
                self.assertFalse(fits(value))

    def test_check_table_is_41_unique_ids_in_order(self):
        self.assertEqual(list(M.CHECK_IDS), STAGE_A)
        self.assertEqual(len(set(M.CHECK_IDS)), 41)
        hook_ids = [c for _, (_, cids) in M.HOOKS.items() for c in cids]
        self.assertEqual(len(set(hook_ids)), len(hook_ids))
        self.assertTrue(all(c.startswith("B") for c in hook_ids))
        self.assertLessEqual(len(STAGE_A) + len(hook_ids), 256)  # the schema's maxItems

    def test_platform_caps_pinned(self):
        expected = {(c, p): "platform_unsupported_by_design" for p in ("darwin", "win32") for c in OFF_LINUX}
        expected[("A2.3", "linux")] = "linux_host"
        expected[("A5.3", "win32")] = "no_pty_on_platform"
        self.assertEqual(M.PLATFORM_CAPS, expected)
        self.assertNotIn(("A5.1", "darwin"), M.PLATFORM_CAPS)
        self.assertNotIn(("A5.1", "win32"), M.PLATFORM_CAPS)

    def test_a55_flags_all_named(self):
        self.assertEqual(set(M.A55), {"R1_dual_runtime", "C4_macos_daemon", "C4_windows_daemon", "W3b_wheel_hygiene",
                                      "UX_init_human_explain", "EVRF_events_read_follow", "APPROVAL_producer",
                                      "D49_wal_reset", "D50_walled_plugins", "KEYS_BYOK_loop", "QUOTA_BILLING",
                                      "R7_nine_engines"})
        self.assertTrue(all(type(v) is bool for v in M.A55.values()))
        self.assertEqual({flag for flag, _ in M.HOOKS.values()} - set(M.A55), set())
        self.assertFalse(M.ga_ready())

    def test_verdict_of_cases(self):
        cases = [
            (["PASS", "NOT_RUN"], "sandbox", ["loginctl.linger"], "progress", "incomplete"),
            (["PASS", "NOT_RUN"], "disposable_host", [], "ga", "red"),
            (["PASS", "NOT_APPLICABLE"], "disposable_host", [], "ga", "green"),
            (["PASS", "FAIL"], "disposable_host", [], "progress", "red"),
            (["PASS"], "sandbox", [], "progress", "incomplete"),
        ]
        for verdicts, lane, stubs, gate, want in cases:
            with self.subTest(verdicts=verdicts, lane=lane, gate=gate):
                checks = [check(f"A1.{n + 1}", v) for n, v in enumerate(verdicts)]
                totals, got = M.verdict_of(checks, gate, lane, stubs)
                self.assertEqual(got, want)
                self.assertEqual(sum(totals.values()), len(verdicts))

    def test_outside_peers_cases(self):
        tables = {
            "tcp": "\n".join([HEADER,
                              row(hex4("127.0.0.1") + ":1F40", hex4("0.0.0.0") + ":0000", "100"),
                              row(hex4("127.0.0.1") + ":D431", hex4("127.0.0.1") + ":1F40", "101"),
                              row(hex4("10.0.0.5") + ":D432", hex4("192.0.2.1") + ":0009", "102"),
                              row(hex4("10.0.0.5") + ":D433", hex4("198.51.100.7") + ":0050", "999")]),
            "tcp6": "\n".join([HEADER,
                               row(hex6("::1") + ":D434", hex6("::1") + ":1F40", "103"),
                               row(hex6("::ffff:127.0.0.1") + ":D435", hex6("::ffff:127.0.0.1") + ":1F40", "104"),
                               row(hex6("2001:db8::1") + ":D436", hex6("2001:db8::2") + ":0050", "105")]),
        }
        found = M.outside_peers(tables, {"100", "101", "102", "103", "104", "105"})
        self.assertEqual(found, [("tcp", "192.0.2.1", 9), ("tcp6", "2001:db8::2", 80)])
        self.assertEqual(M.outside_peers({}, {"1"}), [])

    def test_sandbox_env_has_no_secret_names(self):
        root = "/tmp/cleanroom-contract"
        env = M.sandbox_env(root, root + "/venv/bin", "someone", root + "/exec/stub")
        for name in env:
            self.assertFalse(name.startswith(M.SECRET_PREFIXES), name)
            self.assertFalse(name.endswith(M.SECRET_SUFFIXES), name)
        for name in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
                     "XDG_RUNTIME_DIR"):
            self.assertTrue(env[name].startswith(root + "/"), name)
        self.assertEqual(env["PATH"].split(os.pathsep)[:2], [root + "/exec/stub", root + "/venv/bin"])
        self.assertEqual((env["TERM"], env["TZ"], env["LANG"]), ("dumb", "UTC", "C.UTF-8"))
        host = M.host_env({"HOME": "/h", "XDG_CONFIG_HOME": "/c", "XDG_STATE_HOME": "/s", "PYTHONPATH": "/p",
                           "OPENAI_API_KEY": "k", "XDG_RUNTIME_DIR": "/run/user/1"}, "/v/bin")
        self.assertEqual(set(host) & {"XDG_CONFIG_HOME", "XDG_STATE_HOME", "PYTHONPATH", "OPENAI_API_KEY"}, set())
        self.assertEqual(host["XDG_RUNTIME_DIR"], "/run/user/1")

    def test_record_turns_an_unlisted_not_applicable_or_a_free_text_code_into_a_fail(self):
        with tempfile.TemporaryDirectory() as top:
            harness = M.CleanroomHarness(top, None, sys.executable, "sandbox", "progress", False, "off", None)
            try:
                harness.step = lambda name, **observed: None
                harness.platform = "linux"
                harness.python_info = {"tag": "cp312", "free_threaded": False, "gil_enabled": True}
                harness.record("A2.3", "NOT_APPLICABLE", "linux_host")
                harness.record("A3.1", "NOT_APPLICABLE", "platform_unsupported_by_design")
                harness.record("A2.2", "NOT_APPLICABLE", "daemon_build_is_free_threaded")
                harness.record("A1.3", "FAIL", "Traceback (most recent")
                harness.record("A1.1", "PASS", "ok", 1.9)
            finally:
                M.shutil.rmtree(harness.root, ignore_errors=True)
        got = {cid: (row["verdict"], row["code"]) for cid, row in harness.results.items()}
        self.assertEqual(got, {"A2.3": ("NOT_APPLICABLE", "linux_host"),
                               "A3.1": ("FAIL", "not_applicable_unlisted"),
                               "A2.2": ("FAIL", "not_applicable_unlisted"),
                               "A1.3": ("FAIL", "code_not_a_snake_word"),
                               "A1.1": ("PASS", "ok")})
        self.assertEqual(harness.results["A1.1"]["ms"], 1)

    def test_codes_are_snake_words(self):
        tree = ast.parse(RUNNER.read_text(encoding="utf-8"))
        position = {"record": 2, "failed": 1, "not_run": 1}
        codes = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in position:
                args = node.args
                index = position[node.func.attr]
                if len(args) > index and isinstance(args[index], ast.Constant) and isinstance(args[index].value, str):
                    codes.append(args[index].value)
        self.assertGreater(len(codes), 60)
        for code in codes:
            with self.subTest(code=code):
                self.assertRegex(code, M.CODE_SHAPE)

    def _refusal(self, *argv):
        with tempfile.TemporaryDirectory() as top:
            out = os.path.join(top, "out")
            wheel = os.path.join(top, "nowhere.whl")
            argv = [out if a == "OUT" else (wheel if a == "WHEEL" else a) for a in argv]
            done = subprocess.run([sys.executable, "-B", "-I", str(RUNNER), *argv], capture_output=True, text=True,
                                  timeout=60, stdin=subprocess.DEVNULL, cwd=top)
            return done, os.path.exists(out)

    def test_refuses_disposable_lane_without_flag(self):
        done, made = self._refusal("--out", "OUT", "--python", sys.executable, "--wheel", "WHEEL",
                                   "--lane", "disposable_host")
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertEqual(json.loads(done.stdout)["code"], "disposable_host_required")
        self.assertFalse(made)

    def test_refuses_relative_paths(self):
        for flag, argv in (("--wheel", ("--out", "OUT", "--python", sys.executable, "--wheel", "x.whl")),
                           ("--python", ("--out", "OUT", "--python", "python3", "--wheel", "WHEEL")),
                           ("--out", ("--out", "out", "--python", sys.executable, "--wheel", "WHEEL"))):
            with self.subTest(argv=argv):
                done, made = self._refusal(*argv)
                self.assertEqual(done.returncode, 2, done.stderr)
                answer = json.loads(done.stdout)
                self.assertEqual(answer["code"], "usage")
                self.assertIn(flag, answer["detail"])
                self.assertFalse(made)

    @staticmethod
    def _harness(top, lane):
        harness = M.CleanroomHarness(os.path.join(top, "out"), None, sys.executable, lane, "progress", False, "off",
                                     None)
        harness.step = lambda name, **kw: None
        harness.platform = "linux"
        return harness

    def test_host_lane_writes_standin_route_before_daemon_start(self):
        with tempfile.TemporaryDirectory() as top:
            harness = self._harness(top, "disposable_host")
            try:
                harness.env = {"HOME": os.path.join(top, "home"), "XDG_RUNTIME_DIR": os.path.join(top, "run")}
                harness.engine = Path(top) / "claude"
                os.mkdir(harness.env["HOME"])  # a real host HOME exists; make_private makes only .config and below
                route_file = harness.config_dir / "routes.json"
                seen = []
                harness.rd = lambda *argv, **kw: (seen.append((argv, route_file.is_file()))
                                                  or SimpleNamespace(returncode=0))
                self.assertTrue(harness.daemon_start_h())
                self.assertEqual(seen, [(("install",), True), (("up",), True)])
                route = json.loads(route_file.read_text(encoding="utf-8"))
                self.assertEqual(route["routes"]["claude_code"]["binary"], str(harness.engine))
                if os.name != "nt":
                    self.assertEqual(route_file.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(harness.config_dir.stat().st_mode & 0o777, 0o700)
                route_file.write_text("{\"sentinel\": 1}", encoding="utf-8")
                harness.daemon_start_h()
                self.assertEqual(json.loads(route_file.read_text(encoding="utf-8")), {"sentinel": 1})
            finally:
                shutil.rmtree(harness.root, ignore_errors=True)

    def _a6(self, top, follow):
        harness = self._harness(top, "disposable_host")
        harness.env = {"HOME": os.path.join(top, "home"), "XDG_RUNTIME_DIR": os.path.join(top, "run")}
        harness.engine = Path(top) / "claude"
        stopped, count = set(), [0]

        def ctl(*argv, **kw):
            verb = argv[0]
            if verb == "start":
                rid = f"r{count[0]}"
                count[0] += 1
                out = {"code": "started", "run": {"run_id": rid, "state": "running",
                                                   "cgroup": f"/user.slice/recursion-run-{rid}.service"}}
            elif verb == "stop":
                rid = argv[1]
                repeat = rid in stopped
                stopped.add(rid)
                # the compact Stop answer carries no stop_attestation; the follow-up status does
                out = {"code": "stopped", "run_id": rid, "state": "stopped", "repeat": repeat}
            elif verb == "status":
                rid = argv[1]
                run = {"run_id": rid, "state": "stopped" if rid in stopped else "running", "output": {"bytes": 9}}
                if rid in stopped:
                    run.update(follow(rid))
                out = {"code": "ok", "run": run}
            else:
                out = {"code": "ok"}
            return SimpleNamespace(returncode=0, stdout=json.dumps(out), ms=1)

        harness.ctl = ctl
        harness.unit_props = lambda unit: {}
        harness.helper_pid = lambda rid: None
        # a run under load with a live helper that its Stop ends; A6LoadReadinessTests drives the real reads
        harness.engine_load = lambda run_id, base: ("ok", 4242)
        harness.pid_exists = lambda pid: False
        harness.wait_for = lambda pred, seconds: pred()
        harness.cgroup_pids = lambda group: []
        harness.cleanup_view = lambda *a: {}
        harness.is_clean = lambda view: True
        harness.systemctl = lambda *a: ""
        try:
            with mock.patch.object(M.os, "listdir", return_value=[]):
                harness.a6()
        finally:
            shutil.rmtree(harness.root, ignore_errors=True)
        return {k: (v["verdict"], v["code"]) for k, v in harness.results.items()}

    def test_a6_reads_stop_attestation_from_followup_status(self):
        with tempfile.TemporaryDirectory() as top:
            res = self._a6(top, lambda rid: {"stop_attestation": {
                "proof": "removed", "cgroup": f"/user.slice/recursion-run-{rid}.service"}})
        self.assertEqual({k: v[0] for k, v in res.items()}, {f"A6.{i}": "PASS" for i in range(1, 7)}, res)
        for name, bad in (("missing", lambda rid: {}),
                          ("wrong_cgroup", lambda rid: {"stop_attestation": {"proof": "removed", "cgroup": "/other"}}),
                          ("not_a_mapping", lambda rid: {"stop_attestation": "removed"})):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as top:
                self.assertEqual(self._a6(top, bad)["A6.3"], ("FAIL", "attestation_wrong"))

    def test_outside_inventory_excludes_host_lane_writes_only(self):
        for lane in ("disposable_host", "sandbox"):
            with self.subTest(lane=lane), tempfile.TemporaryDirectory() as top:
                harness = self._harness(top, lane)
                try:
                    home, run, tmp = Path(top) / "home", Path(top) / "run", Path(top) / "tmp"
                    cfg = home / ".config" / "recursion"
                    state = home / ".local" / "state" / "recursion"
                    cache = home / ".cache"
                    for folder in (cfg, state, cache, run, tmp):
                        folder.mkdir(parents=True)
                    harness.env = {"HOME": str(home), "XDG_RUNTIME_DIR": str(run)}
                    harness.outside = [str(tmp), str(cfg), str(state), str(cache), str(run)]
                    before = harness._outside_now()
                    for path in (cfg / "routes.json", state / "events.sqlite3", run / "recursion-daemon.lock"):
                        path.write_text("x", encoding="utf-8")
                    (run / "recursion").mkdir()
                    after = harness._outside_now()
                    changed = {p for p in set(after) | set(before) if after.get(p) != before.get(p)}
                    if lane == "disposable_host":
                        self.assertEqual(changed, set())
                    else:
                        self.assertEqual(len(changed), 4, changed)
                    for path in (cache / "rogue", run / "rogue", tmp / "rogue"):
                        path.write_text("x", encoding="utf-8")
                    after = harness._outside_now()
                    changed = {os.path.basename(p) for p in set(after) | set(before) if after.get(p) != before.get(p)}
                    self.assertIn("rogue", changed)
                    self.assertEqual(sum(1 for p in after if p.endswith("rogue")), 3)
                finally:
                    shutil.rmtree(harness.root, ignore_errors=True)

    def test_a4_unknown_checks_send_what_the_approval_gate_takes(self):
        from recursion_core.approvals import model
        hexdigits = set("0123456789abcdef")
        self.assertEqual((len(M.UNKNOWN_DIGEST), set(M.UNKNOWN_DIGEST) <= hexdigits), (64, True))
        sent, gate_answers = [], []

        def ctl(*argv, **kw):
            sent.append(argv)
            if argv[:2] == ("approval", "open"):
                method = "approval.open"
                params = {"command_id": "cli-" + "0" * 32, "approval_id": argv[2], "surface": "cli"}
            elif argv[:2] == ("approval", "answer"):
                method = "approval.answer"
                params = {"command_id": "cli-" + "0" * 32, "approval_id": argv[2], "surface": "cli",
                          "expected_revision": int(argv[argv.index("--revision") + 1]),
                          "digest": argv[argv.index("--digest") + 1], "answer": argv[3]}
            else:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"approvals": [], "code": "ok"}), stderr="",
                                       ms=1)
            # the daemon's gate: params_refusal() first, then the lookup of an approval that does not exist
            refusal = model.params_refusal(method, params)
            gate_answers.append((method, refusal, params))
            answer = refusal or {"code": "approval_unknown", "approval_id": params["approval_id"]}
            return SimpleNamespace(returncode=1, stdout="", stderr=json.dumps(answer, sort_keys=True) + "\n", ms=1)

        with tempfile.TemporaryDirectory() as top:
            harness = self._harness(top, "disposable_host")
            try:
                harness.env = {"HOME": os.path.join(top, "home"), "XDG_RUNTIME_DIR": os.path.join(top, "run")}
                harness.ctl = ctl
                harness.stage_a4()
            finally:
                shutil.rmtree(harness.root, ignore_errors=True)
        self.assertEqual(harness.results["A4.2"]["verdict"], "PASS", harness.results["A4.2"])
        self.assertEqual(harness.results["A4.3"]["verdict"], "PASS", harness.results["A4.3"])
        answered = [argv for argv in sent if argv[:2] == ("approval", "answer")]
        self.assertEqual(len(answered), 1)
        digest = answered[0][answered[0].index("--digest") + 1]
        self.assertEqual((len(digest), set(digest) <= hexdigits), (64, True), digest)
        self.assertEqual([(method, refusal) for method, refusal, _ in gate_answers],
                         [("approval.open", None), ("approval.answer", None)])
        params = gate_answers[1][2]
        # a one-character digest stops at the gate (request_invalid, detail digest): approval_unknown never comes
        self.assertEqual(model.params_refusal("approval.answer", dict(params, digest="0")),
                         {"code": "request_invalid", "detail": "digest"})

    def _a6_run(self, top, start=None, stream=True, stop=None, wait_for=None):
        """A6 against a stub control CLI. ``start(n, rc, answer)`` may change the n-th start's answer; ``stop(rid,
        k, rc, answer)`` the k-th Stop of a run's, or raise. Returns (results, events, stopped, error): ``events``
        is the timeline of check records, Stop calls and tear-down steps, ``stopped`` the runs a Stop stopped."""
        harness = self._harness(top, "disposable_host")
        harness.env = {"HOME": os.path.join(top, "home"), "XDG_RUNTIME_DIR": os.path.join(top, "run")}
        harness.engine = Path(top) / "claude"
        events, stopped, stops_of, count = [], [], {}, [0]
        harness.step = lambda name, **kw: events.append((name, kw.get("run_id"), kw.get("error")))

        def group(rid):
            return f"/user.slice/recursion-run-{rid}.service"

        def ctl(*argv, **kw):
            verb = argv[0]
            if verb == "start":
                n = count[0]
                count[0] += 1
                rid = f"r{n}"
                rc, out = 0, {"code": "started", "run": {"run_id": rid, "state": "running", "cgroup": group(rid)}}
                if start is not None:
                    rc, out = start(n, rc, out)
            elif verb == "stop":
                rid = argv[1]
                stops_of[rid] = stops_of.get(rid, 0) + 1
                events.append(("stop", rid, None))
                rc, out = 0, {"code": "stopped", "run_id": rid, "state": "stopped", "repeat": rid in stopped}
                if stop is not None:
                    rc, out = stop(rid, stops_of[rid], rc, out)
                if rc == 0 and out.get("code") == "stopped" and rid not in stopped:
                    stopped.append(rid)
            elif verb == "status":
                rid = argv[1]
                run = {"run_id": rid, "state": "stopped" if rid in stopped else "running",
                       "output": {"bytes": 9 if stream else 0}}
                if rid in stopped:
                    run["stop_attestation"] = {"proof": "removed", "cgroup": group(rid)}
                rc, out = 0, {"code": "ok", "run": run}
            else:
                rc, out = 0, {"code": "ok"}
            return SimpleNamespace(returncode=rc, stdout=json.dumps(out), ms=1)

        harness.ctl = ctl
        harness.unit_props = lambda unit: {}
        harness.helper_pid = lambda rid: None
        # a run under load with a live helper that its Stop ends; A6LoadReadinessTests drives the real reads
        harness.engine_load = lambda run_id, base: ("ok", 4242)
        harness.pid_exists = lambda pid: False
        harness.wait_for = wait_for or (lambda pred, seconds: pred())
        harness.cgroup_pids = lambda cgroup: []
        harness.cleanup_view = lambda *a: {}
        harness.is_clean = lambda view: True
        harness.systemctl = lambda *a: ""
        error = None
        try:
            with mock.patch.object(M.os, "listdir", return_value=[]):
                harness.a6()
        except Exception as exc:  # noqa: BLE001 - the caller judges what ended A6
            error = exc
        finally:
            shutil.rmtree(harness.root, ignore_errors=True)
        results = {k: (v["verdict"], v["code"]) for k, v in harness.results.items()}
        return results, events, stopped, error

    def test_a6_stops_the_started_runs_when_a_later_start_fails(self):
        def refused(n, rc, out):
            return (1, {"code": "launch_refused"}) if n == 1 else (rc, out)

        def not_running(n, rc, out):
            return (rc, dict(out, run=dict(out["run"], state="starting"))) if n == 1 else (rc, out)

        for name, start, started in (("refused", refused, ["r0"]), ("not_running", not_running, ["r0", "r1"])):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as top:
                results, events, stopped, error = self._a6_run(top, start=start)
                self.assertIsNone(error)
                self.assertEqual(results, {"A6.1": ("FAIL", "start_failed")})
                self.assertEqual([rid for kind, rid, _ in events if kind == "a6_tear_down"], started)
                self.assertEqual([rid for kind, rid, _ in events if kind == "stop"], started)
                self.assertEqual(stopped, started)

    def test_a6_stops_every_started_run_when_streaming_or_a_stop_check_fails(self):
        every = ["r0", "r1", "r2", "r3"]
        def unconfirmed(rid, k, rc, out):
            return (3, {"code": "stop_unconfirmed"}) if (rid, k) == ("r1", 1) else (rc, out)

        def pending(rid, k, rc, out):
            return (0, {"code": "stop_pending"}) if (rid, k) == ("r2", 1) else (rc, out)

        cases = (("not_streaming", {"stream": False}, {"A6.1": ("PASS", "ok"), "A6.2": ("FAIL", "not_streaming")}),
                 ("stop_not_confirmed", {"stop": unconfirmed},
                  {"A6.1": ("PASS", "ok"), "A6.2": ("PASS", "ok"), "A6.3": ("FAIL", "stop_not_confirmed")}),
                 ("attestation_wrong", {"stop": pending},
                  {"A6.1": ("PASS", "ok"), "A6.2": ("PASS", "ok"), "A6.3": ("FAIL", "attestation_wrong")}))
        for name, kwargs, want in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as top:
                results, events, stopped, error = self._a6_run(top, **kwargs)
                self.assertIsNone(error)
                self.assertEqual(results, want)
                self.assertEqual([rid for kind, rid, _ in events if kind == "a6_tear_down"], every)
                self.assertEqual(sorted(stopped), every)
                last_check = max(i for i, (kind, _, _) in enumerate(events) if kind.startswith("check "))
                first_tear_down = min(i for i, (kind, _, _) in enumerate(events) if kind == "a6_tear_down")
                self.assertLess(last_check, first_tear_down)

    def test_a6_tear_down_goes_on_past_a_failing_stop_and_keeps_the_first_error(self):
        every = ["r0", "r1", "r2", "r3"]

        def flaky(rid, k, rc, out):
            if rid == "r0":
                raise RuntimeError("socket gone")
            return (1, {"code": "unavailable"}) if rid == "r1" else (rc, out)

        with tempfile.TemporaryDirectory() as top:
            results, events, stopped, error = self._a6_run(top, stream=False, stop=flaky)
        self.assertIsNone(error)
        self.assertEqual(results, {"A6.1": ("PASS", "ok"), "A6.2": ("FAIL", "not_streaming")})
        self.assertEqual([rid for kind, rid, _ in events if kind == "stop"], every)
        torn = [(rid, err) for kind, rid, err in events if kind == "a6_tear_down"]
        self.assertEqual([rid for rid, _ in torn], every)
        self.assertEqual(torn[0][1], "RuntimeError: socket gone")
        self.assertEqual(stopped, ["r2", "r3"])

        def primary(pred, seconds):
            raise ValueError("primary")

        def down(rid, k, rc, out):
            raise OSError("control socket down")

        with tempfile.TemporaryDirectory() as top:
            results, events, stopped, error = self._a6_run(top, stop=down, wait_for=primary)
        self.assertIsInstance(error, ValueError)
        self.assertEqual(str(error), "primary")
        self.assertEqual(results, {"A6.1": ("PASS", "ok")})
        self.assertEqual([rid for kind, rid, _ in events if kind == "a6_tear_down"], every)
        self.assertEqual(stopped, [])

    def test_a6_green_tears_down_only_after_every_check(self):
        every = ["r0", "r1", "r2", "r3"]
        with tempfile.TemporaryDirectory() as top:
            results, events, stopped, error = self._a6_run(top)
        self.assertIsNone(error)
        self.assertEqual(results, {f"A6.{i}": ("PASS", "ok") for i in range(1, 7)})
        self.assertEqual(stopped, every)
        kinds = [kind for kind, _, _ in events]
        self.assertLess(kinds.index("check A6.6"), kinds.index("a6_tear_down"))
        self.assertEqual([rid for kind, rid, _ in events if kind == "a6_tear_down"], every)

    @staticmethod
    def _doctor():
        """The live recursion_core.setup.doctor, from this checkout when the package is not on the path."""
        try:
            return importlib.import_module("recursion_core.setup.doctor")
        except ImportError:
            pass
        core = str(REPO / "core")
        sys.path.insert(0, core)
        try:
            return importlib.import_module("recursion_core.setup.doctor")
        finally:
            sys.path.remove(core)

    @staticmethod
    def _live_report(doctor, rows=1):
        """doctor.run() on the live path (every _IDS and _LIVE_ONLY_IDS row), with stand-in probes only."""
        body = {"state": "warn", "detail": "stand-in"}
        probes = {name: (lambda: [dict(body) for _ in range(rows)]) for name in doctor._LIVE}
        with mock.patch.dict(doctor._LIVE, probes):
            return doctor.run()

    def test_doctor_ids_are_every_id_the_live_doctor_emits(self):
        doctor = self._doctor()
        declared = set(doctor._IDS) | set(doctor._LIVE_ONLY_IDS)
        self.assertEqual(set(doctor._LIVE), declared)
        self.assertEqual(set(M.DOCTOR_IDS), declared)
        self.assertLessEqual({"backend.cryptography", "adapter.telemetry"}, M.DOCTOR_IDS)
        emitted = {row["id"] for row in self._live_report(doctor, rows=2)["checks"]}
        self.assertEqual(emitted, declared)

    def test_a2_1_takes_a_live_doctor_report_and_refuses_an_unknown_id(self):
        report = self._live_report(self._doctor())
        drifted = report["checks"] + [dict(report["checks"][0], id="doctor.unlisted_row")]
        with tempfile.TemporaryDirectory() as top:
            harness = self._harness(top, "sandbox")
            try:
                for name, checks, want in (("live", report["checks"], ("PASS", "ok")),
                                           ("unknown_id", drifted, ("FAIL", "doctor_id_unknown"))):
                    with self.subTest(report=name):
                        harness.results = {}
                        text = json.dumps(dict(report, checks=checks))
                        harness.rd = lambda *argv, **kw: SimpleNamespace(returncode=1, stdout=text, stderr="", ms=40)
                        harness.a2_1()
                        got = harness.results["A2.1"]
                        self.assertEqual((got["verdict"], got["code"]), want)
            finally:
                shutil.rmtree(harness.root, ignore_errors=True)

    def _host_main(self, top, *, up, stop, rd_code=0):
        """CleanroomHarness.main() on the host lane, every stage but A3 stubbed, then main()'s stop_leftovers().

        ``up`` is whether the control socket answers; ``stop`` is what the systemctl stop of the unit gives
        (a bool, or an exception it raises); ``rd_code`` is the exit of `recursiond up`."""
        harness = self._harness(top, "disposable_host")
        harness.env = {"HOME": os.path.join(top, "home"), "XDG_RUNTIME_DIR": os.path.join(top, "run")}
        harness.engine = Path(top) / "claude"
        os.mkdir(harness.env["HOME"])
        events = []
        harness.step = lambda name, **kw: events.append((name, kw))
        harness.rd = lambda *argv, **kw: (events.append(("rd", argv))
                                          or SimpleNamespace(returncode=rd_code if argv == ("up",) else 0))

        def stop_h():
            events.append(("systemctl_stop", {}))
            if isinstance(stop, Exception):
                raise stop
            return stop

        harness.daemon_stop_h = stop_h
        real_take_down = harness.take_down

        def take_down():
            events.append(("take_down", {}))
            return real_take_down()

        harness.take_down = take_down
        harness.prepare = harness.stage_a2 = lambda: None
        harness.daemon_runs_here = lambda: None
        harness.stage_a1 = lambda: harness.passed("A1.2")
        harness.a3_1 = lambda: harness.passed("A3.1")
        for name in ("net_watch", "a3_3", "a3_4", "a3_5", "a3_6", "a3_7", "stage_a4", "stage_a5", "stage_b",
                     "stage_a6", "a3_8", "a4_6", "a5_2_down", "a5_1", "a7_4", "stage_a7_sandboxes", "a7_7", "a7_5",
                     "a7_6"):
            setattr(harness, name, (lambda label: lambda *a, **kw: events.append(("stage", label)))(name))
        if up:
            harness.wait_socket = lambda child=None, seconds=None: True

            def a3_2():
                harness.ran_daemon = True
                harness.daemon_ok = harness.bring_up()
                harness.passed("A3.2")

            harness.a3_2 = a3_2
        error = None
        try:
            with mock.patch.dict(M.BUDGET_MS, {"socket": 200}):
                harness.main()
            after_main = len(events)
            harness.stop_leftovers()
        except Exception as exc:  # noqa: BLE001 - the test asserts none escapes
            error, after_main = exc, len(events)
        finally:
            shutil.rmtree(harness.root, ignore_errors=True)
        results = {k: (v["verdict"], v["code"]) for k, v in harness.results.items()}
        return harness, results, events, after_main, error

    def test_host_lane_stops_the_unit_when_the_socket_never_answers(self):
        cases = (("stopped", True, 0, 1), ("stop_refused", False, 0, 2), ("stop_raises", OSError("bus gone"), 0, 2),
                 ("up_refused", True, 1, 1))
        for name, stop, rd_code, stops in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as top:
                harness, results, events, after_main, error = self._host_main(top, up=False, stop=stop,
                                                                              rd_code=rd_code)
                self.assertIsNone(error)
                self.assertEqual(results["A3.2"], ("FAIL", "daemon_no_socket"))
                self.assertNotIn("harness_exception", [kind for kind, _ in events])
                kinds = [kind for kind, _ in events]
                self.assertEqual([kw for kind, kw in events if kind == "rd"], [("install",), ("up",)])
                self.assertEqual(kinds[:after_main].count("take_down"), 1)
                self.assertLess(kinds.index("take_down"), events.index(("stage", "a5_1")))
                self.assertLess(kinds.index("take_down"), events.index(("stage", "a7_6")))
                self.assertEqual(kinds.count("systemctl_stop"), stops)
                self.assertEqual(harness.host_started, stop is not True)
                reports = [kw for kind, kw in events if kind == "host_take_down"]
                self.assertEqual(len(reports), stops)
                self.assertEqual(reports[0]["ok"], stop is True)
                if isinstance(stop, Exception):
                    self.assertEqual(reports[0]["error"], "OSError: bus gone")
                for cid, (verdict, code) in results.items():
                    if cid not in ("A1.2", "A3.1"):
                        self.assertNotEqual(verdict, "PASS", cid)

    def test_host_lane_green_run_stops_the_unit_once(self):
        with tempfile.TemporaryDirectory() as top:
            harness, results, events, after_main, error = self._host_main(top, up=True, stop=True)
        self.assertIsNone(error)
        self.assertEqual(results, {"A1.2": ("PASS", "ok"), "A3.1": ("PASS", "ok"), "A3.2": ("PASS", "ok")})
        kinds = [kind for kind, _ in events]
        self.assertEqual(kinds.count("take_down"), 1)
        self.assertEqual(kinds.count("systemctl_stop"), 1)
        self.assertEqual(len(kinds), after_main)
        self.assertLess(events.index(("stage", "stage_a6")), kinds.index("take_down"))
        self.assertLess(kinds.index("take_down"), events.index(("stage", "a5_2_down")))
        self.assertNotIn("host_take_down", kinds)
        self.assertNotIn("harness_exception", kinds)
        self.assertFalse(harness.host_started)

    def test_main_stops_the_host_unit_when_the_harness_raises_after_start(self):
        seen = {"stops": [], "steps": []}

        def crash(harness):
            seen["harness"] = harness
            harness.step = lambda name, **kw: seen["steps"].append(name)
            harness.daemon_stop_h = lambda: seen["stops"].append(1) or True
            harness.host_started = True
            raise RuntimeError("stage A4 went wrong")

        def finish(harness):
            shutil.rmtree(harness.root, ignore_errors=True)
            return 0

        with tempfile.TemporaryDirectory() as top, mock.patch.object(M.CleanroomHarness, "main", crash), \
                mock.patch.object(M.CleanroomHarness, "finish", finish), \
                mock.patch.object(M, "blank_home_problems", return_value=[]):
            code = M.main(["--out", os.path.join(top, "out"), "--python", sys.executable,
                           "--wheel", os.path.join(top, "w.whl"), "--lane", "disposable_host", "--disposable-host"])
        self.assertEqual(code, 0)
        self.assertEqual(seen["stops"], [1])
        self.assertFalse(seen["harness"].host_started)
        self.assertEqual(seen["harness"].results["A3.2"]["code"], "harness_exception")
        self.assertLess(seen["steps"].index("harness_exception"), seen["steps"].index("host_take_down"))

    def test_neither_the_wheel_nor_the_sdist_ships_it(self):
        build = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["uv"]["build-backend"]
        self.assertTrue(any(fnmatch.fnmatch("recursion_core/daemon/evidence_cleanroom_day1.py", p)
                            for p in build["wheel-exclude"]))
        self.assertTrue(any(fnmatch.fnmatch("core/recursion_core/daemon/evidence_cleanroom_day1.py", p)
                            for p in build["source-exclude"]))

    def test_imports_on_every_platform(self):
        posix_only = {"fcntl", "pty", "termios", "select"}
        for path in (RUNNER, RUNNER.with_name("evidence_e2e.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            top = set()
            for node in tree.body:
                if isinstance(node, ast.Import):
                    top |= {alias.name.split(".")[0] for alias in node.names}
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top.add(node.module.split(".")[0])
            with self.subTest(module=path.name):
                self.assertEqual(top & posix_only, set())
        probe = ("import importlib.util, json, sys\n"
                 "spec = importlib.util.spec_from_file_location('r', sys.argv[1])\n"
                 "before = set(sys.modules)\n"
                 "spec.loader.exec_module(importlib.util.module_from_spec(spec))\n"
                 "print(json.dumps(sorted({'pty', 'termios'} & (set(sys.modules) - before))))\n")
        done = subprocess.run([sys.executable, "-B", "-I", "-c", probe, str(RUNNER)], capture_output=True, text=True,
                              timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), [])


# The real recursiond entry point in a child process, with _linux() answering as argv[1] says ("0" or "1").
ENTRY_CHILD = ("import sys\n"
               "sys.path.insert(0, sys.argv[1])\n"
               "from unittest import mock\n"
               "import recursion_core._entrypoints as entry\n"
               "with mock.patch.object(entry, '_linux', return_value=sys.argv[2] == '1'):\n"
               "    code = entry.main(sys.argv[3:])\n"
               "sys.stdout.flush()\n"
               "sys.exit(code)\n")


class A5TuiHelpTests(unittest.TestCase):
    """A5.1 on every platform: `recursiond tui --help` and `tui --version` print and exit 0 on Linux, macOS and
    Windows alike (the entry point answers them before its platform refusal); off Linux a TUI session is then
    refused platform_unsupported, and A5.2-A5.4 are NOT_APPLICABLE as PLATFORM_CAPS lists."""

    VERSION = "9.9.9"
    HELP = "usage: recursion-tui [--plain] [--print-keys]\n\nThe terminal UI.\n"
    REFUSED = json.dumps({"code": "platform_unsupported", "detail": "stand-in"}) + "\n"

    def _harness(self, top, platform):
        harness = M.CleanroomHarness(os.path.join(top, "out"), None, sys.executable, "sandbox", "progress", False,
                                     "off", None)
        harness.step = lambda name, **kw: None
        harness.platform = platform
        harness.python_info = {"tag": "cp312", "free_threaded": False, "gil_enabled": True}
        self.addCleanup(shutil.rmtree, harness.root, True)
        return harness

    def _stubbed(self, platform, answers):
        """A5.1 with `recursiond` stood in by ``answers``: argv tuple -> (returncode, stdout, stderr)."""
        calls = []
        with tempfile.TemporaryDirectory() as top:
            harness = self._harness(top, platform)
            harness.version = self.VERSION

            def rd(*argv, **kw):
                calls.append(argv)
                code, out, err = answers[argv]
                return SimpleNamespace(returncode=code, stdout=out, stderr=err, ms=5)

            harness.rd = rd
            harness.a5_1()
        got = harness.results["A5.1"]
        return (got["verdict"], got["code"]), calls

    def _answers(self, **changes):
        answers = {("tui", "--help"): (0, self.HELP, ""),
                   ("tui", "--version"): (0, self.VERSION + "\n", ""),
                   ("tui", "--plain"): (1, self.REFUSED, "")}
        answers.update({tuple(k.split("_")): v for k, v in changes.items()})
        return answers

    def test_help_and_version_pass_off_linux_and_a_session_is_refused(self):
        for platform in ("darwin", "win32"):
            with self.subTest(platform=platform):
                got, calls = self._stubbed(platform, self._answers())
                self.assertEqual(got, ("PASS", "ok"))
                self.assertEqual(calls, [("tui", "--help"), ("tui", "--version"), ("tui", "--plain")])

    def test_linux_runs_no_session_inside_a5_1(self):
        got, calls = self._stubbed("linux", self._answers())
        self.assertEqual(got, ("PASS", "ok"))
        self.assertEqual(calls, [("tui", "--help"), ("tui", "--version")])

    def test_a_refused_help_fails_off_linux(self):
        for platform in ("darwin", "win32", "linux"):
            with self.subTest(platform=platform):
                got, _ = self._stubbed(platform, self._answers(**{"tui_--help": (1, self.REFUSED, "")}))
                self.assertEqual(got, ("FAIL", "tui_help_failed"))

    def test_help_and_version_mutants_fail_off_linux(self):
        mutants = {"help_text": {"tui_--help": (0, "Usage: something else\n", "")},
                   "version_exit": {"tui_--version": (1, self.REFUSED, "")},
                   "version_text": {"tui_--version": (0, "0.0.1\n", "")}}
        for name, change in mutants.items():
            for platform in ("darwin", "win32"):
                with self.subTest(mutant=name, platform=platform):
                    got, _ = self._stubbed(platform, self._answers(**change))
                    self.assertEqual(got, ("FAIL", "tui_help_failed"))

    def test_an_unrefused_session_fails_off_linux(self):
        mutants = {"opened": (0, "", ""),
                   "other_code": (1, json.dumps({"code": "control_api_unavailable"}), ""),
                   "unparsed": (1, "not json", ""),
                   "traceback": (1, self.REFUSED, "Traceback (most recent call last):\n")}
        for name, answer in mutants.items():
            for platform in ("darwin", "win32"):
                with self.subTest(mutant=name, platform=platform):
                    got, _ = self._stubbed(platform, self._answers(**{"tui_--plain": answer}))
                    self.assertEqual(got, ("FAIL", "platform_refusal_missing"))

    def test_stage_a5_off_linux_passes_a5_1_and_caps_the_rest(self):
        for platform in ("darwin", "win32"):
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as top:
                harness = self._harness(top, platform)
                harness.version = self.VERSION
                answers = self._answers()
                harness.rd = lambda *argv, **kw: SimpleNamespace(returncode=answers[argv][0],
                                                                 stdout=answers[argv][1], stderr=answers[argv][2],
                                                                 ms=5)
                harness.stage_a5()
                got = {cid: (row["verdict"], row["code"]) for cid, row in harness.results.items()}
                self.assertEqual(got["A5.1"], ("PASS", "ok"))
                for cid in ("A5.2", "A5.3", "A5.4"):
                    self.assertEqual(got[cid], ("NOT_APPLICABLE", M.PLATFORM_CAPS[(cid, platform)]))

    def test_the_real_entry_point_passes_a5_1_off_linux(self):
        """A5.1 through the harness's own run(), against recursion_core._entrypoints.main with _linux() False."""
        core = str(REPO / "core")
        for platform in ("darwin", "win32"):
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as top:
                harness = self._harness(top, platform)
                env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
                env.pop("PYTHONPATH", None)
                child = [sys.executable, "-B", "-c", ENTRY_CHILD, core, "0"]
                probe = subprocess.run([sys.executable, "-B", "-c",
                                        "import sys; sys.path.insert(0, sys.argv[1]); import recursion_core; "
                                        "print(recursion_core.__version__)", core],
                                       capture_output=True, text=True, timeout=60, env=env,
                                       stdin=subprocess.DEVNULL)
                self.assertEqual(probe.returncode, 0, probe.stderr)
                harness.version = probe.stdout.strip()
                seen = []

                def rd(*argv, **kw):
                    done = harness.run([*child, *argv], env=env, cwd=top, **kw)
                    seen.append((argv, done.returncode, done.stdout, done.stderr))
                    return done

                harness.rd = rd
                harness.a5_1()
                got = harness.results["A5.1"]
                self.assertEqual((got["verdict"], got["code"]), ("PASS", "ok"), seen)
                self.assertEqual([s[:2] for s in seen], [(("tui", "--help"), 0), (("tui", "--version"), 0),
                                                         (("tui", "--plain"), 1)])
                self.assertTrue(seen[0][2].startswith("usage: recursion-tui"), seen[0])
                self.assertEqual(json.loads(seen[2][2])["code"], "platform_unsupported")


class RunServiceWatchTests(unittest.TestCase):
    """A7.4's watch on the host lane samples the independent recursion-run-*.service units A6 starts outside the
    daemon's cgroup, with their helpers, as well as the daemon's own tree; a run unit that ends never stops it."""

    DAEMON_GROUP = "/user.slice/app.slice/recursion-daemon.service"
    APP = "/user.slice/app.slice/"

    @staticmethod
    def _harness(top, lane="disposable_host"):
        harness = M.CleanroomHarness(os.path.join(top, "out"), None, sys.executable, lane, "progress", False, "off",
                                     None)
        harness.step = lambda name, **kw: None
        harness.platform = "linux"
        return harness

    def _host(self, harness, units, show, groups, calls=None):
        """Host-lane systemctl and cgroup stand-ins: ``units`` is the list-units text (or an exception to raise),
        ``show`` the run units' show text, ``groups`` each run cgroup's pids (or an exception to raise)."""
        def systemctl(*argv):
            if calls is not None:
                calls.append(argv)
            if argv[0] == "show" and argv[-1] == "recursion-daemon.service":
                return f"ControlGroup={self.DAEMON_GROUP}\nMainPID=100"
            if argv[0] == "list-units":
                if isinstance(units, BaseException):
                    raise units
                return units
            if argv[0] == "show":
                return show
            return ""

        def cgroup_pids(group):
            value = groups.get(group)
            if isinstance(value, BaseException):
                raise value
            return value

        harness.systemctl = systemctl
        harness.cgroup_pids = cgroup_pids

    @staticmethod
    def _tree(pid):
        return {100: [100, 101], 200: [200, 201], 300: [300, 301]}.get(pid, [pid])

    def test_run_service_pids_and_helpers_are_in_the_monitored_set(self):
        units = ("recursion-run-r0.service loaded active running stand-in run\n"
                 "recursion-run-r1.service loaded active running stand-in run")
        show = (f"ControlGroup={self.APP}recursion-run-r0.service\nMainPID=200\n\n"
                f"ControlGroup={self.APP}recursion-run-r1.service\nMainPID=300")
        groups = {self.APP + "recursion-run-r0.service": [200, 201, 202],
                  self.APP + "recursion-run-r1.service": [300, 303]}
        with tempfile.TemporaryDirectory() as top:
            harness = self._harness(top)
            try:
                calls = []
                self._host(harness, units, show, groups, calls)
                with mock.patch.object(M, "descendants", self._tree):
                    self.assertEqual(harness.daemon_pids(), [100, 101])
                    self.assertEqual(harness.run_service_pids(), [200, 201, 202, 300, 301, 303])
                    watched = harness.monitored_pids()
                self.assertEqual(watched, [100, 101, 200, 201, 202, 300, 301, 303])
                for pid in (200, 201, 202, 300, 301, 303):
                    self.assertIn(pid, watched)
                shows = [argv for argv in calls if argv[0] == "show" and argv[-1] != "recursion-daemon.service"]
                self.assertEqual(shows[-1][-2:], ("recursion-run-r0.service", "recursion-run-r1.service"))
            finally:
                shutil.rmtree(harness.root, ignore_errors=True)

    def test_sandbox_lane_asks_systemd_for_no_run_units(self):
        with tempfile.TemporaryDirectory() as top:
            harness = self._harness(top, "sandbox")
            try:
                calls = []
                self._host(harness, "recursion-run-r0.service loaded active running x", "MainPID=200", {}, calls)
                self.assertEqual(harness.run_service_pids(), [])
                self.assertEqual(calls, [])
            finally:
                shutil.rmtree(harness.root, ignore_errors=True)

    def test_ended_and_vanishing_run_units_never_break_the_read(self):
        units = ("recursion-run-gone.service loaded inactive dead stand-in run\n"
                 "recursion-run-mid.service loaded active running stand-in run\n"
                 "recursion-run-r0.service loaded active running stand-in run")
        show = ("ControlGroup=\nMainPID=0\n\n"
                f"ControlGroup={self.APP}recursion-run-mid.service\nMainPID=0\n\n"
                f"ControlGroup={self.APP}recursion-run-r0.service\nMainPID=200")
        groups = {self.APP + "recursion-run-mid.service": FileNotFoundError("cgroup.procs"),
                  self.APP + "recursion-run-r0.service": None}
        with tempfile.TemporaryDirectory() as top:
            harness = self._harness(top)
            try:
                self._host(harness, units, show, groups)
                with mock.patch.object(M, "descendants", self._tree):
                    self.assertEqual(harness.run_service_pids(), [200, 201])
                    self.assertEqual(harness.monitored_pids(), [100, 101, 200, 201])
                for failure in (subprocess.TimeoutExpired(["systemctl"], 120), FileNotFoundError("systemctl")):
                    with self.subTest(failure=type(failure).__name__):
                        self._host(harness, failure, show, groups)
                        with mock.patch.object(M, "descendants", self._tree):
                            self.assertEqual(harness.run_service_pids(), [])
                            self.assertEqual(harness.monitored_pids(), [100, 101])
                self._host(harness, "", "", {})
                self.assertEqual(harness.run_service_pids(), [])
                gone = mock.Mock(side_effect=ProcessLookupError("exited"))
                self._host(harness, "recursion-run-r0.service loaded active running x", "MainPID=200", {})
                with mock.patch.object(M, "descendants", gone):
                    self.assertEqual(harness.run_service_pids(), [])
            finally:
                shutil.rmtree(harness.root, ignore_errors=True)

    def _watch(self, top, run_peer, flaky=False):
        """Run the real net_watch sampler over fake /proc tables, then A7.4. The daemon child (101) holds a
        loopback socket; the run service's helper (201), outside the daemon's cgroup, connects to ``run_peer``.
        With ``flaky``, polls cycle through a failing run unit list, a run unit already gone, and a cgroup that
        vanishes mid-read."""
        import time
        harness = self._harness(top)
        polls = [0]
        group = self.APP + "recursion-run-r0.service"
        units = "recursion-run-r0.service loaded active running stand-in run"

        def systemctl(*argv):
            if argv[0] == "show" and argv[-1] == "recursion-daemon.service":
                polls[0] += 1
                return f"ControlGroup={self.DAEMON_GROUP}\nMainPID=100"
            if argv[0] == "list-units":
                if flaky and polls[0] % 3 == 1:
                    raise subprocess.TimeoutExpired(["systemctl"], 120)
                return units
            if argv[0] == "show":
                if flaky and polls[0] % 3 == 2:
                    return "ControlGroup=\nMainPID=0"
                return f"ControlGroup={group}\nMainPID=200"
            return ""

        def cgroup_pids(name):
            if flaky and polls[0] % 3 == 0:
                raise FileNotFoundError(name)
            return [200, 201] if name == group else None

        fds = {101: {"3": "socket:[500]"}, 201: {"4": "socket:[700]", "5": "pipe:[9]"}}
        tcp = {101: "\n".join([HEADER, row(hex4("127.0.0.1") + ":D431", hex4("127.0.0.1") + ":1F40", "500")]),
               201: "\n".join([HEADER, row(hex4("10.0.0.5") + ":D432", hex4(run_peer) + ":01BB", "700")])}

        class FakeOs:
            def __getattr__(self, name):
                return getattr(os, name)

            @staticmethod
            def listdir(path):
                pid = int(str(path).split("/")[2])
                if pid not in fds:
                    raise FileNotFoundError(path)
                return list(fds[pid])

            @staticmethod
            def readlink(path):
                parts = str(path).split("/")
                return fds[int(parts[2])][parts[4]]

        class FakePath:
            def __init__(self, path):
                self.path = str(path)

            def read_text(self, *a, **kw):
                parts = self.path.split("/")
                pid, table = int(parts[2]), parts[4]
                if pid not in fds:
                    raise FileNotFoundError(self.path)
                return tcp[pid] if table == "tcp" else HEADER

        harness.systemctl = systemctl
        harness.cgroup_pids = cgroup_pids
        harness.ran_daemon = True
        try:
            with mock.patch.object(M, "descendants", self._tree), mock.patch.object(M, "os", FakeOs()), \
                    mock.patch.object(M, "Path", FakePath):
                harness.net_watch()
                deadline = time.monotonic() + 30
                while polls[0] < 7 and time.monotonic() < deadline:
                    time.sleep(0.05)
                harness.watching = False
                harness.watcher.join(timeout=30)
            self.assertFalse(harness.watcher.is_alive())
            self.assertGreaterEqual(polls[0], 7)
            harness.a7_4()
        finally:
            harness.watching = False
            shutil.rmtree(harness.root, ignore_errors=True)
        return harness

    def test_a7_4_fails_on_an_outside_peer_of_a_run_service_helper(self):
        for flaky in (False, True):
            with self.subTest(flaky=flaky), tempfile.TemporaryDirectory() as top:
                harness = self._watch(top, "192.0.2.9", flaky=flaky)
                self.assertEqual(harness.peers, {("tcp", "192.0.2.9", 443)})
                self.assertEqual((harness.results["A7.4"]["verdict"], harness.results["A7.4"]["code"]),
                                 ("FAIL", "outside_peer"))

    def test_a7_4_passes_when_run_service_sockets_stay_on_loopback(self):
        for flaky in (False, True):
            with self.subTest(flaky=flaky), tempfile.TemporaryDirectory() as top:
                harness = self._watch(top, "127.0.0.1", flaky=flaky)
                self.assertEqual(harness.peers, set())
                self.assertEqual((harness.results["A7.4"]["verdict"], harness.results["A7.4"]["code"]),
                                 ("PASS", "ok"))


class A6LoadReadinessTests(unittest.TestCase):
    """A6.2 asks for a run under load before any Stop: stand-in tick lines that keep coming after stdin EOF (the
    engine prints its init line before it reads stdin, so output bytes alone show nothing) and a live stand-in
    helper. A run stuck at its init line, a stalled stream, or a stream with no helper fails A6.2, issues no
    Stop check, and is still stopped on the way out."""

    EVERY = ["r0", "r1", "r2", "r3"]

    @staticmethod
    def _line(**fields):
        return json.dumps({"stand_in_engine": True, **fields}) + "\n"

    def _a6(self, top, mode, survive=False):
        """A6 against a stub control CLI and a fake engine that writes each run's real stdout.jsonl. ``mode``:
        ``init_only`` (the init line and nothing more), ``pre_eof`` (lines grow but stdin never ends), ``stalled``
        (EOF, a live helper and three ticks at start, then nothing), ``no_helper`` (ticks, never a helper) or
        ``loaded`` (ticks and a live helper; ``survive`` keeps the helper alive past its Stop). Every poll of
        ``wait_for`` lets the engine run one step. Returns (results, events, stopped, at_stop, live): ``at_stop``
        maps a run to (ticks, helper alive) when its first Stop came, ``live`` the helper pids left alive."""
        harness = RunnerContractTests._harness(top, "disposable_host")
        harness.env = {"HOME": os.path.join(top, "home"), "XDG_RUNTIME_DIR": os.path.join(top, "run")}
        harness.engine = Path(top) / "claude"
        events, stopped, live, helper_of, ticks_of, at_stop, count = [], [], set(), {}, {}, {}, [0]
        harness.step = lambda name, **kw: events.append((name, kw.get("run_id")))
        line = self._line

        def output(rid):
            return harness.state_dir / "runs" / rid / "stdout.jsonl"

        def write(rid, text):
            with open(output(rid), "a", encoding="utf-8", newline="\n") as handle:
                handle.write(text)

        def group(rid):
            return f"/user.slice/recursion-run-{rid}.service"

        def stdin_ends(rid, helper):
            write(rid, line(type="system", subtype="stand_in_stdin_eof"))
            if helper:
                helper_of[rid] = 7000 + int(rid[1:])
                live.add(helper_of[rid])
                write(rid, line(type="system", subtype="stand_in_helper", helper_pid=helper_of[rid]))

        def tick(rid):
            ticks_of[rid] = ticks_of.get(rid, 0) + 1
            text = f"stand-in engine tick {ticks_of[rid]}"
            write(rid, line(type="assistant", message={"content": [{"type": "text", "text": text}]}))

        def advance():
            for rid in [f"r{n}" for n in range(count[0])]:
                if rid in stopped or mode in ("init_only", "stalled"):
                    continue
                if mode == "pre_eof":
                    write(rid, line(type="system", subtype="stand_in_bad_input"))
                    continue
                if rid not in ticks_of:
                    stdin_ends(rid, mode != "no_helper")
                tick(rid)

        def ctl(*argv, **kw):
            verb = argv[0]
            if verb == "start":
                rid = f"r{count[0]}"
                count[0] += 1
                output(rid).parent.mkdir(parents=True)
                write(rid, line(type="system", subtype="init", note="stand-in engine"))
                if mode == "stalled":
                    stdin_ends(rid, True)
                    for _ in range(3):
                        tick(rid)
                out = {"code": "started", "run": {"run_id": rid, "state": "running", "cgroup": group(rid)}}
            elif verb == "stop":
                rid = argv[1]
                events.append(("stop", rid))
                at_stop.setdefault(rid, (ticks_of.get(rid, 0), helper_of.get(rid) in live))
                if not survive:
                    live.discard(helper_of.get(rid))
                out = {"code": "stopped", "run_id": rid, "state": "stopped", "repeat": rid in stopped}
                if rid not in stopped:
                    stopped.append(rid)
            elif verb == "status":
                rid = argv[1]
                run = {"run_id": rid, "state": "stopped" if rid in stopped else "running",
                       "output": {"bytes": output(rid).stat().st_size}}
                if rid in stopped:
                    run["stop_attestation"] = {"proof": "removed", "cgroup": group(rid)}
                out = {"code": "ok", "run": run}
            else:
                out = {"code": "ok"}
            return SimpleNamespace(returncode=0, stdout=json.dumps(out), ms=1)

        def wait_for(pred, seconds):
            for _ in range(6):
                value = pred()
                if value:
                    return value
                advance()
            return pred()

        harness.ctl = ctl
        harness.wait_for = wait_for
        harness.pid_exists = lambda pid: pid in live
        harness.unit_props = lambda unit: {}
        harness.cgroup_pids = lambda cgroup: []
        harness.cleanup_view = lambda *a: {}
        harness.is_clean = lambda view: True
        harness.systemctl = lambda *a: ""
        try:
            with mock.patch.object(M.os, "listdir", return_value=[]):
                harness.a6()
        finally:
            shutil.rmtree(harness.root, ignore_errors=True)
        results = {k: (v["verdict"], v["code"]) for k, v in harness.results.items()}
        return results, events, stopped, at_stop, live

    def _failed_a6_2(self, mode, code):
        with tempfile.TemporaryDirectory() as top:
            results, events, stopped, at_stop, live = self._a6(top, mode)
        self.assertEqual(results, {"A6.1": ("PASS", "ok"), "A6.2": ("FAIL", code)})
        kinds = [kind for kind, _ in events]
        # no Stop check ran: the only Stops are the tear-down's, after the A6.2 verdict, and they end every run
        self.assertLess(kinds.index("check A6.2"), kinds.index("stop"))
        self.assertNotIn("check A6.3", kinds)
        self.assertEqual([rid for kind, rid in events if kind == "a6_tear_down"], self.EVERY)
        self.assertEqual(stopped, self.EVERY)
        self.assertEqual(live, set())
        return at_stop

    def test_a6_2_fails_a_run_stuck_at_its_init_line(self):
        for mode in ("init_only", "pre_eof"):
            with self.subTest(mode=mode):
                at_stop = self._failed_a6_2(mode, "output_not_growing")
                self.assertEqual(at_stop, {rid: (0, False) for rid in self.EVERY})

    def test_a6_2_fails_a_stalled_stream_with_a_live_helper(self):
        at_stop = self._failed_a6_2("stalled", "output_not_growing")
        self.assertEqual(at_stop, {rid: (3, True) for rid in self.EVERY})

    def test_a6_2_fails_a_growing_stream_with_no_helper(self):
        at_stop = self._failed_a6_2("no_helper", "helper_not_live")
        self.assertEqual(sorted(at_stop), self.EVERY)
        self.assertTrue(all(ticks >= 1 and not alive for ticks, alive in at_stop.values()), at_stop)

    def test_a6_passes_with_growing_output_and_a_live_helper_its_stop_ends(self):
        with tempfile.TemporaryDirectory() as top:
            results, events, stopped, at_stop, live = self._a6(top, "loaded")
        self.assertEqual(results, {f"A6.{i}": ("PASS", "ok") for i in range(1, 7)})
        kinds = [kind for kind, _ in events]
        self.assertLess(kinds.index("check A6.2"), kinds.index("stop"))
        self.assertLess(kinds.index("stop"), kinds.index("check A6.3"))
        self.assertEqual(sorted(at_stop), self.EVERY)
        self.assertTrue(all(ticks >= 1 and alive for ticks, alive in at_stop.values()), at_stop)
        self.assertEqual(stopped, self.EVERY)
        self.assertEqual(live, set())

    def test_a6_3_fails_when_the_helper_outlives_its_stop(self):
        with tempfile.TemporaryDirectory() as top:
            results, events, stopped, at_stop, live = self._a6(top, "loaded", survive=True)
        self.assertEqual(results, {"A6.1": ("PASS", "ok"), "A6.2": ("PASS", "ok"),
                                   "A6.3": ("FAIL", "helper_survived")})
        self.assertEqual(stopped, self.EVERY)
        self.assertEqual(len(live), 4)

    def test_stream_ticks_counts_only_lines_after_stdin_eof_and_engine_load_wants_a_live_int_pid(self):
        line = self._line
        tick = line(type="assistant", message={"content": [{"type": "text", "text": "stand-in engine tick 1"}]})
        with tempfile.TemporaryDirectory() as top:
            harness = RunnerContractTests._harness(top, "disposable_host")
            try:
                harness.env = {"HOME": os.path.join(top, "home"), "XDG_RUNTIME_DIR": os.path.join(top, "run")}
                path = harness.state_dir / "runs" / "r0" / "stdout.jsonl"
                self.assertEqual(harness.stream_ticks("r0"), 0)
                path.parent.mkdir(parents=True)
                live = {7000}
                harness.pid_exists = lambda pid: pid in live
                seen = []
                eof = "\n" + line(type="system", subtype="stand_in_stdin_eof")
                for text in (line(type="system", subtype="init"), tick, "{\"type\": \"assis", eof, tick,
                             tick + "not json\n" + tick):
                    with open(path, "a", encoding="utf-8", newline="\n") as handle:
                        handle.write(text)
                    seen.append(harness.stream_ticks("r0"))
                self.assertEqual(seen, [0, 0, 0, 0, 1, 3])
                self.assertEqual(harness.engine_load("r0", 3), ("output_not_growing", None))
                self.assertEqual(harness.engine_load("r0", 2), ("helper_not_live", None))
                for pid, want in ((True, ("helper_not_live", None)), (0, ("helper_not_live", None)),
                                  (7001, ("helper_not_live", None)), (7000, ("ok", 7000))):
                    with self.subTest(pid=pid):
                        harness.helper_pid = lambda rid, pid=pid: pid
                        self.assertEqual(harness.engine_load("r0", 2), want)
            finally:
                shutil.rmtree(harness.root, ignore_errors=True)


class DaemonRestartNetTraceTests(unittest.TestCase):
    """A4.6 starts the sandbox daemon a second time under strace. A7.4 reads what both launches traced: an outside
    connect attempt in either launch fails it, the restart never truncates the first launch's trace, and a trace
    file an earlier run left in the output directory is never read."""

    OUTSIDE = 'connect(7, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.7")}, 16) = -1\n'
    LOOPBACK = ('connect(7, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n'
                'connect(8, {sa_family=AF_INET6, sin6_port=htons(8080), sin6_flowinfo=htonl(0), '
                'inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = 0\n')

    def _run(self, top, launches, stale=None):
        """Bring the sandbox daemon up once per entry of ``launches`` (the text its strace writes), as A3.2 and A4.6
        do, through a strace stand-in that opens its -o file as strace does (truncating, or appending under -A);
        then run A7.4. ``stale`` maps file names to text an earlier run left in the output directory."""
        harness = RunnerContractTests._harness(top, "sandbox")
        os.makedirs(harness.out)
        for name, text in (stale or {}).items():
            (harness.out / name).write_text(text, encoding="utf-8")
        harness.use_strace = True
        harness.wait_socket = lambda child=None, seconds=None: True
        texts, outputs = list(launches), []

        def popen(argv, **kw):
            self.assertEqual(argv[0], "strace")
            head = argv[:argv.index(harness.recursiond)]
            target = head[head.index("-o") + 1]
            outputs.append(target)
            with open(target, "a" if "-A" in head else "w", encoding="utf-8", newline="\n") as handle:
                handle.write(texts.pop(0))
            return SimpleNamespace(pid=4000 + len(outputs), poll=lambda: None)

        try:
            with mock.patch.object(M.subprocess, "Popen", popen):
                for _ in launches:
                    self.assertTrue(harness.bring_up())
            harness.ran_daemon = True
            harness.a7_4()
            files = {path.name: path.read_text(encoding="utf-8") for path in harness.out.iterdir()
                     if path.name.endswith(".trace")}
        finally:
            shutil.rmtree(harness.root, ignore_errors=True)
        verdict = (harness.results["A7.4"]["verdict"], harness.results["A7.4"]["code"])
        return verdict, harness.connects, outputs, files

    def test_restart_keeps_the_first_launch_trace_beside_the_second(self):
        first, second = "launch one\n" + self.LOOPBACK, "launch two\n" + self.LOOPBACK
        with tempfile.TemporaryDirectory() as top:
            verdict, connects, outputs, files = self._run(top, [first, second])
        self.assertEqual(len(outputs), 2)
        self.assertNotEqual(os.path.normcase(outputs[0]), os.path.normcase(outputs[1]))
        self.assertEqual(sorted(files.values()), sorted([first, second]))
        self.assertEqual(files[os.path.basename(outputs[0])], first)
        self.assertEqual(files[os.path.basename(outputs[1])], second)
        self.assertEqual((verdict, connects), (("PASS", "ok"), []))

    def test_outside_connect_only_before_the_restart_fails_a7_4(self):
        for after in ("", self.LOOPBACK):
            with self.subTest(after=bool(after)), tempfile.TemporaryDirectory() as top:
                verdict, connects, _, _ = self._run(top, [self.LOOPBACK + self.OUTSIDE, after])
                self.assertEqual(verdict, ("FAIL", "outside_connect_attempt"))
                self.assertEqual(connects, ["192.0.2.7"])

    def test_outside_connect_only_after_the_restart_fails_a7_4(self):
        for before in ("", self.LOOPBACK):
            with self.subTest(before=bool(before)), tempfile.TemporaryDirectory() as top:
                verdict, connects, _, _ = self._run(top, [before, self.LOOPBACK + self.OUTSIDE])
                self.assertEqual(verdict, ("FAIL", "outside_connect_attempt"))
                self.assertEqual(connects, ["192.0.2.7"])

    def test_outside_connects_in_both_launches_are_all_reported(self):
        with tempfile.TemporaryDirectory() as top:
            verdict, connects, _, _ = self._run(top, [self.OUTSIDE, self.OUTSIDE.replace("192.0.2.7", "198.51.100.4")])
        self.assertEqual(verdict, ("FAIL", "outside_connect_attempt"))
        self.assertEqual(connects, ["192.0.2.7", "198.51.100.4"])

    def test_loopback_only_in_both_launches_passes_a7_4(self):
        with tempfile.TemporaryDirectory() as top:
            verdict, connects, outputs, files = self._run(top, [self.LOOPBACK, self.LOOPBACK])
        self.assertEqual((verdict, connects), (("PASS", "ok"), []))
        self.assertEqual(len(outputs), 2)
        self.assertEqual(len(files), 2)

    def test_trace_files_an_earlier_run_left_are_never_read(self):
        stale = {name: self.OUTSIDE for name in ("net.trace", "net.2.trace", "net.3.trace", "net.1.trace")}
        for count in (1, 2):
            with self.subTest(launches=count), tempfile.TemporaryDirectory() as top:
                verdict, connects, outputs, files = self._run(top, [self.LOOPBACK] * count, stale=stale)
                self.assertEqual((verdict, connects), (("PASS", "ok"), []))
                self.assertEqual(len({os.path.normcase(path) for path in outputs}), count)
                for path in outputs:
                    self.assertEqual(files[os.path.basename(path)], self.LOOPBACK)


class HostRuntimeDirectoryTests(unittest.TestCase):
    def _check_runtime(self, runtime_env, expected):
        hooks = _load("cleanroom_hostos_under_test", REPO / "core" / "recursion_core" / "hostos" / "__init__.py")
        with tempfile.TemporaryDirectory() as top:
            harness = RunnerContractTests._harness(top, "disposable_host")
            self.addCleanup(shutil.rmtree, harness.root, ignore_errors=True)
            harness.env = M.host_env({"HOME": top, "DBUS_SESSION_BUS_ADDRESS": "unix:path=/test/bus",
                                      **runtime_env}, "/test/bin")
            with mock.patch.object(M.os, "getuid", return_value=1234, create=True):
                self.assertEqual(harness.runtime, expected)
                self.assertEqual(harness.runtime, Path(hooks.LinuxHooks().runtime_dir(harness.env)))
                self.assertEqual(harness.sock_path, expected / "recursion" / "control.sock")
                self.assertIn(os.path.normpath(str(expected / "recursion")), harness._allowed_outside())
                self.assertIn(os.path.normpath(str(expected / "recursion-daemon.lock")),
                              harness._allowed_outside())
                with mock.patch.object(M.os.path, "lexists", return_value=False) as exists:
                    self.assertEqual(M.blank_home_problems(harness.env), [])
                self.assertIn(mock.call(expected / "recursion"), exists.call_args_list)

    def test_host_runtime_unset_uses_linux_fallback(self):
        self._check_runtime({}, Path("/run/user/1234"))

    def test_host_runtime_empty_uses_linux_fallback(self):
        self._check_runtime({"XDG_RUNTIME_DIR": ""}, Path("/run/user/1234"))

    def test_host_runtime_explicit_path_is_preserved(self):
        self._check_runtime({"XDG_RUNTIME_DIR": "/custom/runtime"}, Path("/custom/runtime"))

    def test_runtime_without_posix_user_id_apis_is_safe(self):
        with mock.patch.object(M, "os", SimpleNamespace()):
            for env in ({}, {"XDG_RUNTIME_DIR": ""}):
                with self.subTest(env=env):
                    self.assertEqual(M.runtime_dir(env), Path("/run/user/0"))
            self.assertEqual(M.runtime_dir({"XDG_RUNTIME_DIR": "/custom/runtime"}), Path("/custom/runtime"))


if __name__ == "__main__":
    unittest.main()
