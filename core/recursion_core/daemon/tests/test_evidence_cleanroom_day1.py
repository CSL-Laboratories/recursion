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


if __name__ == "__main__":
    unittest.main()
