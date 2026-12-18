"""The composed daemon answers the approval methods over its socket (W1b), end to end with the packaged CLI.

``compose_control`` composes every installed registrant (``control.hooks.compose()``), opens the event store in the
state folder (``events.sqlite3``) and starts the services before the socket serves. A request a stand-in driver
asks (``approvals/tests/test_first_proof.FakeDriver``) is listed, opened and answered through
``recursion-control approval ...`` against the real socket; the tool runs once on approve and never on deny.
"""
import io
import json
import logging
import os
import sqlite3
import stat
import sys
import threading
import unittest
from unittest import mock, skipUnless

from recursion_core.approvals.hooks import queue_of
from recursion_core.approvals.tests.test_first_proof import V1, FakeDriver
from recursion_core.control import __main__ as control_entry
from recursion_core.control_transport import UnixControlClient
from recursion_core.daemon.tests.adv1_support import ComposedBase
from recursion_core.events.db import EventStore

VECTOR = V1 / "vectors" / "approval.binding" / "g01-a-tool-call.json"
EFFECT = json.loads(VECTOR.read_text(encoding="utf-8"))["record"]["effect"] if VECTOR.is_file() else None
PLUGIN_VECTOR = V1 / "vectors" / "approval.binding" / "g03-a-plugin-effect.json"
PLUGIN_EFFECT = (json.loads(PLUGIN_VECTOR.read_text(encoding="utf-8"))["record"]["effect"]
                 if PLUGIN_VECTOR.is_file() else None)
REGISTERED = ("approval.list", "approval.open", "approval.answer", "doctor")


def other_digest(digest):
    """A well-formed digest that is not ``digest``: its first hex digit changed."""
    return ("1" if digest[0] == "0" else "0") + digest[1:]


@skipUnless(sys.platform.startswith("linux") and EFFECT is not None and PLUGIN_EFFECT is not None,
            "Linux-only: the composed daemon and its owner-only socket")
class ComposedApprovalsTest(ComposedBase):
    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(self.runtime)}), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = control_entry.main(list(argv))  # control/cli.py reads sys.stdout at call time
        return code, out.getvalue(), err.getvalue()

    def ask(self, composed):
        driver = FakeDriver(queue_of(composed.hooks), EFFECT)
        started = threading.Event()
        call = threading.Thread(target=driver.tool_call, args=(started,))
        call.start()
        self.addCleanup(call.join, 30)
        self.assertTrue(started.wait(30))
        return driver, call

    def opened(self, approval_id):
        code, out, err = self.cli("approval", "open", approval_id)
        self.assertEqual(code, 0, err)
        return dict(line.split(": ", 1) for line in out.splitlines()[-3:])  # revision, digest, state

    def raw(self, composed, method, params=None, **extra):
        client = UnixControlClient(composed.server.path, timeout_s=30)
        try:
            return client.request({"op": "control", "method": method, "params": params or {}, **extra})
        finally:
            client.close()

    def test_methods_list_names_what_the_composition_answers(self):  # T-W1b-1
        _, composed = self.boot()
        answer = self.api(composed).call("methods.list")
        self.assertEqual((answer["code"], answer["table_version"]), ("ok", "1.0-draft.10"))
        rows = {row["name"]: row["implemented"] for row in answer["methods"]}
        for name in (*REGISTERED, "methods.list", "run.list", "run.start", "run.status", "run.stop"):
            self.assertIs(rows[name], True, name)
        self.assertIs(rows["session.start"], False)

    def test_approval_list_answers_from_the_event_store(self):  # T-W1b-2
        _, composed = self.boot()
        self.assertEqual(self.api(composed).call("approval.list", {}), {"code": "ok", "approvals": []})

    def test_list_open_answer_approve_runs_the_tool_once_and_is_recorded(self):  # T-W1b-3
        _, composed = self.boot()
        driver, call = self.ask(composed)
        code, out, err = self.cli("approval", "list", "--state", "pending")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual([a["approval_id"] for a in json.loads(out)["approvals"]], [driver.approval_id])
        shown = self.opened(driver.approval_id)
        self.assertEqual(shown["state"], "pending")
        code, out, err = self.cli("approval", "answer", driver.approval_id, "approve",
                                  "--revision", shown["revision"], "--digest", shown["digest"])
        self.assertEqual((code, json.loads(out)["state"]), (0, "approved"), err)
        call.join(30)
        self.assertFalse(call.is_alive())
        self.assertEqual(driver.ran, [EFFECT["input"]["command"]])
        self.shutdown()  # composed.close(): the store closes and its lock is released
        db = sqlite3.connect("file:%s?mode=ro" % (self.state / "events.sqlite3"), uri=True)
        self.addCleanup(db.close)
        kinds = [json.loads(row[0])["type"] for row in db.execute("SELECT event FROM event_log ORDER BY position")]
        self.assertEqual(kinds, ["approval.requested", "approval.answered"])
        methods = sorted(row[0] for row in db.execute("SELECT method FROM receipts"))
        self.assertEqual(methods, ["approval.answer", "approval.open"])

    def test_deny_runs_no_tool(self):  # T-W1b-4
        _, composed = self.boot()
        driver, call = self.ask(composed)
        shown = self.opened(driver.approval_id)
        code, out, err = self.cli("approval", "answer", driver.approval_id, "deny",
                                  "--revision", shown["revision"], "--digest", shown["digest"])
        self.assertEqual((code, json.loads(out)["state"]), (0, "denied"), err)
        call.join(30)
        self.assertFalse(call.is_alive())
        self.assertEqual(driver.ran, [])
        self.assertEqual(queue_of(composed.hooks).wait(driver.approval_id, timeout=5)["state"], "denied")

    def test_every_wrong_answer_is_refused_typed_and_the_tool_runs_at_most_once(self):  # T-W1b-5
        _, composed = self.boot()
        driver, call = self.ask(composed)
        approval_id = driver.approval_id
        code, out, err = self.cli("approval", "answer", approval_id, "approve", "--revision", "1", "--digest", "0" * 64)
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(json.loads(err)["code"], "prompt_not_shown")
        shown = self.opened(approval_id)
        code, out, err = self.cli("approval", "answer", approval_id, "approve",
                                  "--revision", shown["revision"], "--digest", other_digest(shown["digest"]))
        self.assertEqual((code, out), (1, ""))
        self.assertEqual({k: json.loads(err)[k] for k in ("code", "detail")},
                         {"code": "conflict", "detail": "digest_mismatch"})
        code, out, err = self.cli("approval", "answer", approval_id, "approve",
                                  "--revision", str(int(shown["revision"]) + 1), "--digest", shown["digest"])
        refusal = json.loads(err)
        self.assertEqual((code, refusal["code"], refusal["detail"]), (1, "conflict", "stale_revision"))
        self.assertEqual(refusal["current_revision"], int(shown["revision"]))
        code, out, err = self.cli("approval", "answer", approval_id, "approve",
                                  "--revision", shown["revision"], "--digest", shown["digest"])
        self.assertEqual(code, 0, err)
        code, out, err = self.cli("approval", "answer", approval_id, "approve",
                                  "--revision", shown["revision"], "--digest", shown["digest"])
        refusal = json.loads(err)
        self.assertEqual((code, refusal["code"], refusal["detail"]), (1, "conflict", "already_resolved"))
        call.join(30)
        self.assertEqual(driver.ran, [EFFECT["input"]["command"]])

    def test_a_replayed_answer_returns_the_kept_answer_and_writes_nothing(self):  # T-W1b-6
        _, composed = self.boot()
        driver, call = self.ask(composed)
        shown = self.opened(driver.approval_id)
        api = self.api(composed)
        params = {"command_id": "cli-" + "a" * 32, "approval_id": driver.approval_id, "surface": "cli",
                  "expected_revision": int(shown["revision"]), "digest": shown["digest"], "answer": "deny"}
        first = api.call("approval.answer", dict(params))
        self.assertEqual(first["code"], "ok", first)
        call.join(30)
        again = api.call("approval.answer", dict(params))
        self.assertEqual(json.dumps(again, sort_keys=True), json.dumps(first, sort_keys=True))
        self.shutdown()
        db = sqlite3.connect("file:%s?mode=ro" % (self.state / "events.sqlite3"), uri=True)
        self.addCleanup(db.close)
        kinds = [json.loads(row[0])["type"] for row in db.execute("SELECT event FROM event_log ORDER BY position")]
        self.assertEqual(kinds, ["approval.requested", "approval.answered"])

    def test_a_pending_request_outlives_a_restart_in_an_owner_only_store(self):  # T-W1b-7
        _, composed = self.boot()
        queue = queue_of(composed.hooks)
        kept = queue.request("plugin_effect", PLUGIN_EFFECT, run_id=PLUGIN_EFFECT["run_id"])
        # An engine's request belongs to a driver that dies with the daemon: recovery ends it expired, never approved.
        ended = queue.request("engine_tool", EFFECT, session_id=EFFECT["session_id"], run_id=EFFECT["run_id"],
                              turn_id="turn-0001", engine_request_id="toolu_proof")
        self.shutdown()
        self.assertEqual(stat.S_IMODE(os.stat(self.state / "events.sqlite3").st_mode) & 0o077, 0)
        self.boot()
        code, out, err = self.cli("approval", "list", "--state", "pending")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual([a["approval_id"] for a in json.loads(out)["approvals"]], [kept])
        code, out, err = self.cli("approval", "list", "--state", "expired")
        self.assertEqual([a["approval_id"] for a in json.loads(out)["approvals"]], [ended])

    def test_a_relayed_request_reaches_no_table_method(self):  # T-W1b-8
        _, composed = self.boot()
        for method in ("approval.list", "methods.list"):
            with self.subTest(method=method):
                reply = self.raw(composed, method, relayed_for="device-a1")
                self.assertEqual(reply["result"], {"code": "scope_refused", "detail": "relayed"})
        reply = self.raw(composed, "run.list", relayed_for="device-a1")
        self.assertEqual(reply["result"]["code"], "ok")

    def test_close_stops_the_queue_and_releases_the_store(self):  # T-W1b-9
        _, composed = self.boot()
        self.assertTrue((self.state / "events.sqlite3").is_file())
        self.assertIn("approvals-deadlines", [thread.name for thread in threading.enumerate()])
        self.shutdown()
        self.assertNotIn("approvals-deadlines", [t.name for t in threading.enumerate() if t.is_alive()])
        store = EventStore(str(self.state / "events.sqlite3"))  # the lock was released
        store.close()

    def test_a_store_that_cannot_be_opened_leaves_reads_working_and_approvals_refused(self):  # T-W1b-10
        self.state.mkdir(mode=0o700)
        (self.state / "events.sqlite3").mkdir(mode=0o700)
        with self.assertLogs("recursion_core.daemon.control_adapter", logging.ERROR) as logs:
            _, composed = self.boot()
        self.assertEqual(len([line for line in logs.output if "event store cannot be opened" in line]), 1, logs.output)
        api = self.api(composed)
        self.assertEqual(api.call("run.list")["code"], "ok")
        self.assertEqual(api.call("approval.list", {}), {"code": "unavailable", "detail": "store_absent"})

    def test_doctor_answers_over_the_socket(self):  # T-W1b-11
        _, composed = self.boot()
        answer = self.api(composed, timeout_s=120).call("doctor", {})
        self.assertEqual(answer["code"], "ok", answer)
        self.assertIn("report", answer)



class NestedTableAdmissionTests(unittest.TestCase):
    """A table handler's nested ctx.call inherits the outer admission during shutdown."""

    def _control(self, handler, *, authorize=None):
        import shutil
        import tempfile
        from recursion_core.control import hooks as control_hooks
        from recursion_core.daemon.control_adapter import DaemonControl

        tmp = tempfile.mkdtemp(prefix="nested-admission-")
        self.addCleanup(shutil.rmtree, tmp, True)
        hooks = control_hooks.Hooks()
        if authorize is not None:
            hooks.set("authorize", authorize)
        hooks.methods.register("doctor", handler)
        hooks.freeze()
        hooks.gate.enabled = True
        return hooks, DaemonControl(api=None, registry=None, daemon=None, starter=None, state_dir=tmp, hooks=hooks)

    def test_nested_ctx_call_to_table_method_succeeds_during_shutdown(self):
        entered = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)
        authorized = []

        def auth(principal, method, params):
            authorized.append(method)
            return None

        def doctor(ctx, params):
            entered.set()
            release.wait(10)
            return {"code": "ok", "nested": ctx.call("methods.list", {})}

        hooks, control = self._control(doctor, authorize=auth)
        result = {}
        worker = threading.Thread(target=lambda: result.setdefault("ans", control.call("doctor", {})))
        worker.start()
        self.addCleanup(worker.join, 10)
        self.assertTrue(entered.wait(10))

        hooks.begin_close()
        self.assertEqual(control.call("methods.list", {}), {"code": "unavailable", "detail": "daemon_closing"})

        release.set()
        worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result["ans"]["code"], "ok", result)
        self.assertEqual(result["ans"]["nested"]["code"], "ok", result)
        self.assertIn("methods", result["ans"]["nested"])
        self.assertEqual(authorized, ["doctor", "methods.list"])

    def test_nested_ctx_call_still_enforces_authorizer_refusal_during_shutdown(self):
        entered = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)

        def auth(principal, method, params):
            if method == "methods.list":
                return ("scope_refused", "nested_denied")
            return None

        def doctor(ctx, params):
            entered.set()
            release.wait(10)
            return {"code": "ok", "nested": ctx.call("methods.list", {})}

        hooks, control = self._control(doctor, authorize=auth)
        result = {}
        worker = threading.Thread(target=lambda: result.setdefault("ans", control.call("doctor", {})))
        worker.start()
        self.addCleanup(worker.join, 10)
        self.assertTrue(entered.wait(10))

        hooks.begin_close()
        release.set()
        worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result["ans"]["nested"], {"code": "scope_refused", "detail": "nested_denied"})


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
