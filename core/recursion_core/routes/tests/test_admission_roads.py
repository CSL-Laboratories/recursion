"""Every road that can start a metered run passes the one admission function, and nothing else starts one.

The roads: the route service (each attempt and each fallback, which the daemon's launcher serves), the
evaluation harness's direct arm, the own-loop spawns and the route process. The structure test reads the
product files and finds every call that starts a process on those roads; each must come after the
admission gate in its own function, and none may be added without a row here.

Stand-ins only: a fake launcher, a patched process start, a stand-in check. No engine runs, nothing is
sent anywhere, and the settings file read is one in a temporary folder of the test's own.
"""

from __future__ import annotations

import ast
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.routes import contract as c
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.service import RouteService
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, claude_limit, claude_ok, request

REPO = Path(__file__).resolve().parents[4]
if str(REPO) not in sys.path:
    sys.path.append(str(REPO))

POSIX = os.name != "nt" and hasattr(os, "geteuid")
COPILOT = {"engine": "copilot", "auth": "subscription", "method": "copilot_cli_sign_in"}


class LocalStandin(ClaudeCodeAdapter):
    """A stand-in engine that cannot spend: the admission function starts it without a quota check."""

    metered = False


def gate(**rows):
    from recursion_core import admission as adm
    return adm, adm.Admission(rows or None)


def refusing():
    """An admission that says so: paid routes refused while no quota plugin answers (the row, passed)."""
    from recursion_core import admission as adm
    return adm.Admission({adm.ROW_WITHOUT_QUOTA: adm.REFUSE_METERED})


def recorder(adm, seen, *, quota=True):
    gate_ = adm.Admission({adm.ROW_QUOTA_CHECK: "recorder"})
    gate_.add_check("recorder", lambda a: seen.append((a.road, a.attempt)) or True, quota=quota)
    return gate_


class Folder(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="admission-roads-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        os.chmod(self.root, 0o700)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.bin = self.root / "bin"
        self.bin.mkdir(mode=0o700)
        self.fake = self.bin / "fake-engine"
        self.fake.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        self.fake.chmod(0o755)
        # The person's settings are read from here only: no settings file, so every shipped default holds.
        env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.root / "config")})
        env.start()
        self.addCleanup(env.stop)


class RouteServiceRoadTest(Folder):
    def service(self, launcher, clock, cls=ClaudeCodeAdapter, **kw):
        return RouteService({"claude_code": cls(launcher, clock, lambda *a: "x", {"PATH": "/usr/bin"})},
                            ConnectionBreaker(clock), clock, **kw)

    def test_a_paid_route_with_no_quota_plugin_is_refused_with_words_and_nothing_starts(self) -> None:
        clock = FakeClock()
        launcher = FakeLauncher([claude_ok()], clock)
        res = self.service(launcher, clock, admission=refusing()).handle(request())
        self.assertEqual(launcher.calls, [], "nothing may start")
        self.assertEqual(res["code"], c.LAUNCH_REFUSED)
        self.assertTrue(res["detail"].startswith("admission_no_quota_check: This run would be charged to "),
                        res["detail"])
        self.assertIn("no quota plugin answered, so a paid route was not started; unmetered routes still run",
                      res["detail"])

    def test_an_unmetered_route_runs(self) -> None:
        clock = FakeClock()
        launcher = FakeLauncher([claude_ok()], clock)
        res = self.service(launcher, clock, cls=LocalStandin).handle(request())
        self.assertEqual(res["status"], "ok")
        self.assertEqual(len(launcher.calls), 1)

    def test_a_plugin_refusal_reaches_the_person_with_its_name(self) -> None:
        adm, gate_ = gate(**{"admission.without_quota_check": "admit_metered"})
        gate_.add_check("budget", lambda a: "the month's budget is spent")
        clock = FakeClock()
        launcher = FakeLauncher([claude_ok()], clock)
        res = self.service(launcher, clock, admission=gate_).handle(request())
        self.assertEqual(launcher.calls, [])
        self.assertEqual((res["code"], res["detail"]),
                         (c.LAUNCH_REFUSED, "admission_refused_by_check: budget: the month's budget is spent"))

    def test_each_fallback_asks_again(self) -> None:
        adm, _ = gate()
        seen = []
        clock = FakeClock()
        launcher = FakeLauncher([claude_limit(), claude_ok()], clock)
        fallback = [{"engine": "claude_code", "model": "m2", "connection": {"kind": "subscription", "id": "login-B"},
                     "api_key_helper": "absent"}]
        res = self.service(launcher, clock, admission=recorder(adm, seen)).handle(
            request(limits={"on_limit": "fallback", "fallback": fallback}))
        self.assertEqual(res["status"], "ok")
        self.assertEqual(seen, [("route_service", 0), ("route_service", 1)])
        self.assertEqual(len(launcher.calls), 2)

    def test_a_refusal_leaves_the_breaker_untouched(self) -> None:
        clock = FakeClock()
        breaker = ConnectionBreaker(clock)
        breaker.admit = mock.Mock(wraps=breaker.admit)
        service = RouteService({"claude_code": ClaudeCodeAdapter(FakeLauncher([], clock), clock, lambda *a: "x", {})},
                               breaker, clock, admission=refusing())
        service.handle(request())
        breaker.admit.assert_not_called()


class EvalDirectArmRoadTest(Folder):
    def run_arm(self, arm):
        from eval import arms
        started = []

        def fake(argv, **kwargs):
            started.append(argv)
            return {"stdout": b"", "stderr": b"", "exit": 0, "signal": None, "timed_out": False, "seconds": 0.0}
        env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin"}
        task = SimpleNamespace(id="t", prompt="p", timeout_s=5.0, standin_plan=lambda: {})
        with mock.patch.object(arms.scratch_mod, "environment", return_value=env), \
                mock.patch.object(arms, "settings_in_effect", return_value=[]), \
                mock.patch.object(arms, "run_process", fake):
            try:
                arm.run(task, self.root, SimpleNamespace(tmpdir=self.root), 1)
            except arms.ArmRefused as exc:
                return started, str(exc)
        return started, None

    def test_the_direct_arm_is_refused_without_a_quota_plugin_and_nothing_starts(self) -> None:
        from eval import arms
        started, refused = self.run_arm(arms.DirectArm("claude_code", model="m", admission=refusing()))
        self.assertEqual(started, [], "nothing may start")
        self.assertIsNotNone(refused)
        self.assertIn("no quota plugin answered, so a paid route was not started", refused)

    def test_the_stand_in_engine_is_unmetered_and_runs(self) -> None:
        from eval import arms
        started, refused = self.run_arm(arms.DirectArm("standin"))
        self.assertIsNone(refused)
        self.assertEqual(len(started), 1)


@unittest.skipUnless(POSIX, "POSIX home and spawn checks")
class SpawnRoadsTest(Folder):
    def parent(self):
        return {"PATH": "/usr/bin:/bin", "HOME": str(self.home)}

    def assert_nothing_started(self, call):
        with mock.patch("subprocess.Popen") as popen:
            with self.assertRaises(Exception) as caught:
                call()
        popen.assert_not_called()
        self.assertEqual(type(caught.exception).__name__, "AdmissionRefused")
        self.assertEqual(caught.exception.code, "admission_missing")

    def test_an_own_loop_child_is_not_started_without_admission(self) -> None:
        from recursion_core.subscription_routes import spawn_copilot_own_loop
        self.assert_nothing_started(lambda: spawn_copilot_own_loop(
            COPILOT, self.parent(), [str(self.fake)], home=str(self.home), has_copilot_login=lambda: True))

    def test_a_route_process_is_not_started_without_admission(self) -> None:
        from recursion_core.subscription_routes import spawn_route_process
        self.assert_nothing_started(lambda: spawn_route_process(
            [str(self.fake)], self.parent(), route_home=str(self.home)))

    def test_a_refused_admission_starts_nothing_on_either_spawn(self) -> None:
        from recursion_core.subscription_routes import spawn_copilot_own_loop, spawn_route_process
        adm, gate_ = gate()
        gate_.add_check("budget", lambda a: "spent")
        for road, call in (
                ("own_loop", lambda launch: spawn_copilot_own_loop(
                    COPILOT, self.parent(), [str(self.fake)], home=str(self.home), has_copilot_login=lambda: True,
                    launcher=launch)),
                ("route_process", lambda launch: spawn_route_process(
                    [str(self.fake)], self.parent(), route_home=str(self.home), launcher=launch))):
            with self.subTest(road=road):
                launch = mock.Mock()
                answer = gate_.admit(adm.Ask(run_id="run-1", road=road, engine="copilot", model="m", connection="c",
                                             tenant="t", metered=True))
                self.assertFalse(answer["admitted"])
                with adm.scope(answer), self.assertRaises(adm.AdmissionRefused):
                    call(launch)
                launch.assert_not_called()

    def test_without_a_launcher_handed_in_nothing_starts(self) -> None:
        from recursion_core.subscription_routes import spawn_route_process
        adm, gate_ = gate(**{"admission.without_quota_check": "admit_metered"})
        answer = gate_.admit(adm.Ask(run_id="run-1", road="route_process", engine="pi", model="m", connection="c",
                                     tenant="t", metered=True))
        with mock.patch("subprocess.Popen") as popen, adm.scope(answer), self.assertRaises(TypeError):
            spawn_route_process([str(self.fake)], self.parent(), route_home=str(self.home))
        popen.assert_not_called()


@unittest.skipUnless(POSIX, "POSIX home and spawn checks")
class CheckOnEveryRoadTest(Folder):
    def test_a_registered_check_is_asked_on_every_road(self) -> None:
        adm, _ = gate()
        from eval import arms
        from recursion_core.subscription_routes import spawn_copilot_own_loop, spawn_route_process
        seen = []
        gate_ = recorder(adm, seen)
        clock = FakeClock()
        launcher = FakeLauncher([claude_ok()], clock)
        RouteService({"claude_code": ClaudeCodeAdapter(launcher, clock, lambda *a: "x", {})}, ConnectionBreaker(clock),
                     clock, admission=gate_).handle(request())
        self.assertEqual(len(launcher.calls), 1)
        started = EvalDirectArmRoadTest.run_arm(self, arms.DirectArm("claude_code", model="m", admission=gate_))
        self.assertEqual(len(started[0]), 1)
        parent = {"PATH": "/usr/bin:/bin", "HOME": str(self.home)}
        for road, call in (
                ("own_loop", lambda launch: spawn_copilot_own_loop(
                    COPILOT, parent, [str(self.fake)], home=str(self.home), has_copilot_login=lambda: True,
                    launcher=launch)),
                ("route_process", lambda launch: spawn_route_process(
                    [str(self.fake)], parent, route_home=str(self.home), launcher=launch))):
            launch = mock.Mock()
            answer = gate_.admit(adm.Ask(run_id="run-1", road=road, engine="copilot", model="m", connection="c",
                                         tenant="t", metered=True))
            with adm.scope(answer):
                call(launch)
            launch.assert_called_once()
        self.assertEqual([road for road, _ in seen], list(adm.ROADS))


# -- the structure test ------------------------------------------------------------------------------
# A call that starts a process: an attribute of ``subprocess`` or ``os`` that starts one, ``child_env.spawn``,
# the eval harness's ``run_process`` and the daemon's ``self._daemon.start``.
_STARTS_SUBPROCESS = {"Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
_STARTS_OS = {"system", "popen", "posix_spawn", "posix_spawnp", "fork", "forkpty"} | {
    name for name in dir(os) if name.startswith(("exec", "spawn"))}

# The road files, and in each the function where a metered process starts; each must call the gate first.
ROADS = {
    "core/recursion_core/daemon/launcher.py": {"ProductionLauncher.__call__"},
    "core/recursion_core/subscription_routes/own_loop.py": {"_spawn_checked"},
    "core/recursion_core/subscription_routes/validated_launch.py": {"spawn_route_process"},
    "eval/arms.py": {"DirectArm.run"},
}
# Starts on those files that are not a metered run, each with why.
NOT_METERED = {
    ("eval/arms.py", "run_process"): "the one primitive; its only caller is DirectArm.run, checked below",
    ("eval/arms.py", "DirectArm.engine_version"): "asks the engine its --version; no sign-in is used",
}


def _starts(node: ast.Call) -> bool:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id in ("spawn", "run_process")
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
        if f.value.id == "subprocess":
            return f.attr in _STARTS_SUBPROCESS
        if f.value.id == "os":
            return f.attr in _STARTS_OS
    if isinstance(f, ast.Attribute) and f.attr == "start" and isinstance(f.value, ast.Attribute):
        return f.value.attr == "_daemon"
    return False


def _calls_named(node, name):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            f = sub.func
            if (isinstance(f, ast.Name) and f.id == name) or (isinstance(f, ast.Attribute) and f.attr == name):
                yield sub


def _functions(tree):
    """(qualified name, node) of every function, methods as Class.method; nested functions as outer."""
    out = []

    def visit(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                visit(child, f"{prefix}{child.name}.")
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append((f"{prefix}{child.name}", child))
    visit(tree, "")
    return out


def structure_findings(root: Path = REPO) -> list[str]:
    found = []
    for rel, gated in ROADS.items():
        tree = ast.parse((root / rel).read_text(encoding="utf-8"))
        for qual, fn in _functions(tree):
            starts = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and _starts(n)]
            if not starts:
                continue
            if (rel, qual) in NOT_METERED:
                continue
            if qual not in gated:
                found.append(f"{rel}: {qual} starts a process at line {starts[0].lineno} and is not a road row")
                continue
            gates = [n.lineno for n in _calls_named(fn, "require_admitted")]
            for start in starts:
                if not any(line < start.lineno for line in gates):
                    found.append(f"{rel}: {qual} line {start.lineno} starts a process before require_admitted")
        if rel.startswith("core/recursion_core/subscription_routes/"):
            for node in ast.walk(tree):
                if (isinstance(node, ast.keyword) and node.arg == "popen" and isinstance(node.value, ast.Attribute)
                        and node.value.attr == "Popen"):
                    found.append(f"{rel}: line {node.value.lineno} hands spawn the module's own Popen, not the "
                                 "injected launcher")
    arms_tree = ast.parse((root / "eval/arms.py").read_text(encoding="utf-8"))
    for qual, fn in _functions(arms_tree):
        if qual not in ("DirectArm.run", "run_process") and any(True for _ in _calls_named(fn, "run_process")):
            found.append(f"eval/arms.py: {qual} calls run_process without the admission")
    service = ast.parse((root / "core/recursion_core/routes/service.py").read_text(encoding="utf-8"))
    run = dict(_functions(service)).get("RouteService._run")
    admits = [n.lineno for n in _calls_named(run, "admit")
              if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Attribute)
              and n.func.value.attr == "_admission"] if run else []
    launches = [n for n in _calls_named(run, "run") if isinstance(n.func.value, ast.Name)
                and n.func.value.id == "adapter"] if run else []
    scoped = set()
    for node in ast.walk(run) if run else ():
        if isinstance(node, ast.With) and any(isinstance(i.context_expr, ast.Call) and getattr(
                i.context_expr.func, "id", None) == "scope" for i in node.items):
            scoped |= {id(n) for n in ast.walk(node)}
    if not launches:
        found.append("routes/service.py: RouteService._run has no adapter.run")
    for launch in launches:
        if not any(line < launch.lineno for line in admits):
            found.append(f"routes/service.py: adapter.run at line {launch.lineno} is not after self._admission.admit")
        if id(launch) not in scoped:
            found.append(f"routes/service.py: adapter.run at line {launch.lineno} is not inside scope(answer)")
    launcher_src = (root / "core/recursion_core/daemon/launcher.py").read_text(encoding="utf-8")
    if "ctx.breaker is not None and ctx.admitted is None" in launcher_src and "require_admitted('route_service'" \
            not in launcher_src:
        found.append("daemon/launcher.py: a run context with no breaker launches with no admission")
    return found


class StructureTest(unittest.TestCase):
    def test_every_metered_start_is_reachable_only_through_admission(self) -> None:
        self.assertEqual(structure_findings(), [])

    def test_the_structure_test_sees_a_cut_road(self) -> None:
        """Each road with its gate line removed, in a copy: the test names it."""
        for rel in (*ROADS, "core/recursion_core/routes/service.py"):
            with self.subTest(rel=rel), tempfile.TemporaryDirectory(prefix="admission-cut-") as tmp:
                copy = Path(tmp)
                for name in (*ROADS, "core/recursion_core/routes/service.py"):
                    target = copy / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    text = (REPO / name).read_text(encoding="utf-8")
                    if name == rel and rel.endswith("service.py"):
                        text = text.replace("self._admission.admit(", "dict(")
                    elif name == rel:
                        text = "".join(line if "import" in line else line.replace("require_admitted(", "str(")
                                       for line in text.splitlines(keepends=True))
                    target.write_text(text, encoding="utf-8")
                findings = structure_findings(copy)
                self.assertTrue(any(rel.split("/")[-1] in f for f in findings), (rel, findings))


if __name__ == "__main__":
    unittest.main()
