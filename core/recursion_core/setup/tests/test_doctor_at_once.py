"""doctor: the child-process probes run at once, each in a copy of the caller's context (Rex-4).

Red first on CPython 3.12 and 3.13: a worker thread there starts with an empty context, so without
``contextvars.copy_context().run`` it reads ``_ROOT`` as None and a confined run asks this account through
systemctl and loginctl. A free-threaded 3.14 thread inherits the context, so only the first test pins the
copy on that interpreter. Injected probes keep running one after another on the caller's thread.
"""

from __future__ import annotations

import contextvars
import os
import tempfile
import threading
import unittest
from unittest import mock

import recursion_core.setup.doctor as doctor
from recursion_core.routes.contract import ENGINES
from recursion_core.setup.tests.test_doctor import account_untouched

_PROBE = contextvars.ContextVar("rex4_doctor_probe", default="unset")


class AtOnceTest(unittest.TestCase):
    def test_every_call_reads_the_callers_context(self):
        token = _PROBE.set("caller")
        try:
            self.assertEqual(doctor._at_once([_PROBE.get] * 4), ["caller"] * 4)
        finally:
            _PROBE.reset(token)

    def test_a_confined_live_run_asks_no_account(self):
        with tempfile.TemporaryDirectory() as home:
            env = {"HOME": home, "XDG_CONFIG_HOME": os.path.join(home, ".config"),
                   "XDG_STATE_HOME": os.path.join(home, ".local", "state"), "XDG_RUNTIME_DIR": os.path.join(home, "run"),
                   "PATH": os.path.join(home, "bin")}
            asked = []
            with mock.patch.dict(os.environ, env, clear=False), account_untouched(asked):
                report = doctor.run(None, root=home)
        self.assertEqual(asked, [])
        detail = {row["id"]: row["detail"] for row in report["checks"]}
        self.assertEqual(detail["systemd.linger"], "linger was not asked; the doctor root is set")
        self.assertEqual(detail["systemd.user_manager"], "systemd user manager is not in the doctor root")

    def test_the_child_process_probes_run_at_once_and_rows_keep_order(self):
        barrier = threading.Barrier(len(doctor._AT_ONCE), timeout=10)
        caller, where = threading.get_ident(), {}

        def probe(check_id):
            def run():
                where[check_id] = threading.get_ident()
                if check_id in doctor._AT_ONCE:
                    barrier.wait()  # passes only when all of them run at the same time
                return doctor._body("ok", check_id)
            return run

        live = {check_id: probe(check_id) for check_id in doctor._IDS}
        live.update({check_id: list for check_id in doctor._LIVE_ONLY_IDS})
        with mock.patch.dict(doctor._LIVE, live):
            report = doctor.run(None)
        self.assertEqual([row["id"] for row in report["checks"]], list(doctor._IDS))
        self.assertEqual([row["detail"] for row in report["checks"]], list(doctor._IDS))
        self.assertTrue(all(where[c] != caller for c in doctor._AT_ONCE))
        self.assertTrue(all(where[c] == caller for c in doctor._IDS if c not in doctor._AT_ONCE))

    def test_the_live_only_rows_follow_in_turn_on_the_callers_thread(self):
        caller, where = threading.get_ident(), {}

        def probe(check_id):
            def run():
                where[check_id] = threading.get_ident()
                return doctor._body("ok", check_id)
            return run

        ids = tuple(doctor._IDS) + tuple(doctor._LIVE_ONLY_IDS)
        with mock.patch.dict(doctor._LIVE, {check_id: probe(check_id) for check_id in ids}):
            report = doctor.run(None)
        self.assertEqual([row["id"] for row in report["checks"]], list(ids))
        self.assertEqual([row["detail"] for row in report["checks"]], list(ids))
        self.assertIn("backend.cryptography", doctor._LIVE_ONLY_IDS)
        self.assertIn("adapter.telemetry", doctor._LIVE_ONLY_IDS)
        self.assertEqual(set(doctor._AT_ONCE) & set(doctor._LIVE_ONLY_IDS), set())
        self.assertTrue(all(where[c] == caller for c in doctor._LIVE_ONLY_IDS))
        self.assertTrue(all(where[c] != caller for c in doctor._AT_ONCE))

    def test_injected_probes_run_in_turn_on_the_callers_thread(self):
        order, caller = [], threading.get_ident()
        probes = {c: (lambda c=c: order.append((c, threading.get_ident() == caller)) or doctor._body("ok", c))
                  for c in doctor._IDS}
        doctor.run(probes)
        self.assertEqual(order, [(c, True) for c in doctor._IDS])

    def test_engine_versions_run_at_once_in_engine_order(self):
        barrier = threading.Barrier(len(ENGINES), timeout=10)

        def version(engine, binary):
            barrier.wait()
            return doctor._body("ok", binary, None, engine)

        searched = []
        # Built with os.path and os.pathsep, so the folder is absolute and the PATH splits on every OS.
        abs_dir = os.path.abspath("opt-bin")

        def which(name, search):  # the doctor passes the PATH with its absolute folders only
            searched.append(search)
            return os.path.join(abs_dir, name)

        path_value = os.pathsep.join([abs_dir, os.path.join("relative", "bin"), ""])
        with mock.patch.dict(os.environ, {"PATH": path_value}), \
                mock.patch.object(doctor, "_which_no_cwd", which), \
                mock.patch.object(doctor, "_version", version):
            rows = doctor._probe_engines()
        self.assertEqual([row["subject"] for row in rows], list(ENGINES))
        self.assertEqual(searched, [abs_dir] * len(ENGINES))

    def test_the_first_raise_in_order_wins(self):
        gate = threading.Event()

        def first():
            gate.wait(5)
            return "first"

        def second():
            raise KeyboardInterrupt

        def third():
            gate.set()
            raise SystemExit(3)

        with self.assertRaises(KeyboardInterrupt):
            doctor._at_once([first, second, third])
        with self.assertRaises(RuntimeError):
            doctor._at_once([lambda: 1, lambda: (_ for _ in ()).throw(RuntimeError("x"))])
        self.assertEqual(doctor._at_once([]), [])
        self.assertEqual(doctor._at_once([lambda: 1]), [1])

    def test_no_thread_to_be_had_runs_the_rest_here(self):
        real_start, started = threading.Thread.start, []

        def start(thread):
            if started:
                raise RuntimeError("can't start new thread")
            started.append(thread)
            real_start(thread)

        token = _PROBE.set("caller")
        try:
            with mock.patch.object(threading.Thread, "start", start):
                self.assertEqual(doctor._at_once([_PROBE.get] * 3), ["caller"] * 3)
        finally:
            _PROBE.reset(token)


if __name__ == "__main__":
    unittest.main()
