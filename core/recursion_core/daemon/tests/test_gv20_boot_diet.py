"""GV-20 Track 2: local-serve cold boot imports no install planners, plistlib, socketserver or wsgiref.

``hostos.persistence`` loads ``daemon_install`` and ``plistlib`` only inside ``plan_service`` (or on
first PEP 562 attribute access), and ``daemon.gui`` builds its HTTP server classes only at the first
bind (``_ensure_wsgi``), double-checked under a lock so free-threaded cold starts race safely.
"""
from http.client import HTTPConnection
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import unittest
from unittest import mock

CORE = Path(__file__).resolve().parents[3]


def _run(code):
    """Run ``code`` in a fresh interpreter (``-X gil=0`` forwarded when free-threaded) and parse its JSON."""
    cmd = [sys.executable, "-X", "utf8", "-B"]
    if sysconfig.get_config_var("Py_GIL_DISABLED") and not getattr(sys, "_is_gil_enabled", lambda: True)():
        cmd += ["-X", "gil=0"]
    env = dict(os.environ, PYTHONPATH=str(CORE), PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(cmd + ["-c", code], capture_output=True, text=True, timeout=120, env=env, cwd=str(CORE))
    if proc.returncode != 0:
        raise AssertionError(f"child failed ({proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


PERSISTENCE_COLD = r"""
import inspect, json, sys
import recursion_core.hostos.persistence as p
heavy = ["plistlib", "recursion_core.daemon_install", "recursion_core.daemon_install.launchd",
         "recursion_core.daemon_install.unit", "recursion_core.daemon_install.install",
         "recursion_core.daemon_install.errors"]
lazy = ["plistlib", "daemon_launchd", "daemon_unit", "InstallRefused", "plan_commands_linux"]
listed = [n for n in lazy if n in dir(p)]
loaded = [m for m in heavy if m in sys.modules]
try:
    p.no_such_attribute
    unknown = "no error"
except AttributeError:
    unknown = "AttributeError"
from recursion_core.daemon_install import launchd, unit
label = inspect.signature(p.DarwinPersistence.plan_service).parameters["label"].default
print(json.dumps({"loaded": loaded, "listed": listed, "unknown": unknown, "exec_ok": p.DEFAULT_POSIX_EXEC[-1] == unit.DAEMON_MODULE,
                  "label_ok": label == launchd.LABEL, "all": sorted(p.__all__)}))
"""

GUI_COLD = r"""
import json, sys
from recursion_core.daemon.gui import _snapshot
heavy = ["socketserver", "wsgiref", "wsgiref.simple_server", "http.server", "http.client", "ssl"]
loaded = [m for m in heavy if m in sys.modules]
snap = _snapshot({"panels": (dict(id=i) for i in ("a", "b")), "required": {"venue_use": (s for s in ["x:y"])}})
import recursion_core.daemon.gui as gui
try:
    gui.no_such_attribute
    unknown = "no error"
except AttributeError:
    unknown = "AttributeError"
print(json.dumps({"loaded": loaded, "unknown": unknown, "panels": [p["id"] for p in snap["panels"]],
                  "required": {k: list(v) for k, v in snap["required"].items()},
                  "still_lazy": "socketserver" not in sys.modules and "_Server" not in vars(gui)}))
"""

GUI_MOCK_COLD = r"""
import json
from unittest import mock
import recursion_core.daemon.gui as gui
with mock.patch("recursion_core.daemon.gui._Server", create=True) as fake:
    inside = gui._Server is fake
real = vars(gui)["_WSGI_CACHE"]["_Server"]
gone = "_Server" not in vars(gui)
with gui.LoopbackGUI(port=0) as g1:  # enter right after teardown, without touching gui._Server first
    first_ok = type(g1.server) is real
with mock.patch("recursion_core.daemon.gui._Server", create=True):
    pass
restored = gui._Server is real and vars(gui)["_Server"] is real
real_tcp = gui.TCPServer
with mock.patch("recursion_core.daemon.gui.TCPServer") as fake_tcp:
    fake_tcp.server_bind.side_effect = real_tcp.server_bind
    with gui.LoopbackGUI(port=0) as g2:
        tcp_ok = fake_tcp.server_bind.call_count == 1 and g2.address[1] > 0
print(json.dumps({"inside": inside, "gone": gone, "first_ok": first_ok, "restored": restored,
                  "tcp_ok": tcp_ok, "tcp_back": gui.TCPServer is real_tcp}))
"""

CONCURRENT_COLD = r"""
import json, sys, threading
import recursion_core.daemon.gui as gui
from recursion_core.hostos.persistence import DarwinPersistence, LinuxPersistence
assert "_Server" not in vars(gui) and "socketserver" not in sys.modules
barrier, lock, seen, errors = threading.Barrier(8), threading.Lock(), [], []

def work():
    try:
        barrier.wait(timeout=30)
        server, handler = gui._Server, gui._Handler
        lin = LinuxPersistence().plan_service("install", state_home="/var/lib/state")
        mac = DarwinPersistence().plan_service("upgrade", uid=501, state_home="/opt/state", log_dir="/opt/logs")
        with lock:
            seen.append((id(server), id(handler), lin.unit_name, mac.unit_name))
    except BaseException as exc:  # noqa: BLE001 - reported to the parent
        with lock:
            errors.append(f"{type(exc).__name__}: {exc}")

threads = [threading.Thread(target=work) for _ in range(8)]
for t in threads:
    t.start()
for t in threads:
    t.join(60)
print(json.dumps({"errors": errors, "count": len(seen), "distinct": len(set(seen)),
                  "server_is_global": all(s[0] == id(vars(gui)["_Server"]) for s in seen),
                  "handler_is_global": all(s[1] == id(vars(gui)["_Handler"]) for s in seen),
                  "ready": gui._WSGI_READY, "gil": getattr(sys, "_is_gil_enabled", lambda: True)()}))
"""


class ColdImportIsolationTests(unittest.TestCase):
    def test_persistence_import_loads_no_install_planners_or_plistlib(self):
        out = _run(PERSISTENCE_COLD)
        self.assertEqual(out["loaded"], [])
        self.assertEqual(out["listed"], ["plistlib", "daemon_launchd", "daemon_unit", "InstallRefused",
                                         "plan_commands_linux"], "dir() must list every PEP 562 lazy name")
        self.assertEqual(out["unknown"], "AttributeError")
        self.assertTrue(out["exec_ok"], "DEFAULT_POSIX_EXEC must end with daemon_unit.DAEMON_MODULE")
        self.assertTrue(out["label_ok"], "DarwinPersistence.plan_service label must default to launchd.LABEL")
        self.assertIn("DEFAULT_POSIX_EXEC", out["all"])

    def test_gui_snapshot_import_loads_no_http_stack(self):
        out = _run(GUI_COLD)
        self.assertEqual(out["loaded"], [])
        self.assertEqual(out["unknown"], "AttributeError")
        self.assertEqual(out["panels"], ["a", "b"])
        self.assertEqual(out["required"], {"venue_use": ["x:y"]})
        self.assertTrue(out["still_lazy"])

    def test_cold_mock_patch_create_teardown_restores_server_and_honors_tcpserver_patch(self):
        out = _run(GUI_MOCK_COLD)
        self.assertEqual(out, {"inside": True, "gone": True, "first_ok": True, "restored": True,
                               "tcp_ok": True, "tcp_back": True})

    def test_concurrent_cold_start_builds_one_server_and_handler(self):
        out = _run(CONCURRENT_COLD)
        self.assertEqual(out["errors"], [])
        self.assertEqual(out["count"], 8)
        self.assertEqual(out["distinct"], 1, "every thread must see the same _Server/_Handler singletons")
        self.assertTrue(out["server_is_global"])
        self.assertTrue(out["handler_is_global"])
        self.assertTrue(out["ready"])


class LazyAttributeTests(unittest.TestCase):
    def test_persistence_lazy_names_resolve_and_monkeypatch_wins(self):
        from recursion_core.daemon_install import launchd, unit
        from recursion_core.daemon_install.errors import InstallRefused
        from recursion_core.daemon_install.install import plan_commands
        from recursion_core.hostos import persistence
        import plistlib
        self.assertIs(persistence.daemon_unit, unit)
        self.assertIs(persistence.daemon_launchd, launchd)
        self.assertIs(persistence.InstallRefused, InstallRefused)
        self.assertIs(persistence.plan_commands_linux, plan_commands)
        self.assertIs(persistence.plistlib, plistlib)
        with self.assertRaises(AttributeError):
            persistence.not_a_lazy_name  # noqa: B018
        with mock.patch.object(persistence, "plan_commands_linux", return_value=(("fake",),)):
            plan = persistence.LinuxPersistence().plan_service("install", state_home="/var/lib/state")
        self.assertEqual(plan.commands, (("fake",),))
        self.assertIs(persistence.plan_commands_linux, plan_commands)
        self.assertEqual(inspect.signature(persistence.DarwinPersistence.plan_service).parameters["label"].default,
                         launchd.LABEL)

    def test_gui_lazy_names_resolve_and_mock_patch_restores(self):
        from socketserver import TCPServer
        from wsgiref.simple_server import WSGIServer
        from recursion_core.daemon import gui
        self.assertTrue(issubclass(gui._Server, WSGIServer))
        self.assertTrue(issubclass(gui._Handler, gui.WSGIRequestHandler))
        self.assertTrue(issubclass(gui._WsgiHandler, gui.ServerHandler))
        self.assertIs(gui.TCPServer, TCPServer)
        self.assertIn("_Server", dir(gui))
        self.assertEqual(gui._Server.__qualname__, "_Server")
        with self.assertRaises(AttributeError):
            gui.not_a_lazy_name  # noqa: B018
        with mock.patch("recursion_core.daemon.gui.WSGIServer") as fake:
            self.assertIs(gui.WSGIServer, fake)
        self.assertIs(gui.WSGIServer, WSGIServer)
        real_setup = gui._Handler.setup
        with mock.patch.object(gui._Handler, "setup", real_setup):
            self.assertIs(gui._Handler.setup, real_setup)
        self.assertIs(gui._Handler.setup, real_setup)


class FunctionalRoundtripTests(unittest.TestCase):
    def test_linux_and_darwin_plans(self):
        from recursion_core.hostos.persistence import DarwinPersistence, LinuxPersistence
        lin = LinuxPersistence().plan_service("install", state_home="/var/lib/state")
        self.assertEqual((lin.artifact_kind, lin.state_dir), ("systemd_unit", "/var/lib/state/recursion"))
        self.assertTrue(lin.commands)
        self.assertIn("recursion_core.daemon", lin.artifact_text)
        mac = DarwinPersistence().plan_service("upgrade", uid=501, state_home="/opt/state", log_dir="/opt/logs")
        self.assertEqual((mac.unit_name, mac.artifact_kind), ("recursiond.plist", "launchd_plist"))
        self.assertEqual(mac.state_dir, "/opt/state/recursion")
        self.assertIn("/opt/logs/daemon.log", mac.artifact_text)
        self.assertIn("/opt/state", mac.artifact_text)

    def test_loopback_gui_serves_a_get_and_shuts_down(self):
        from recursion_core.daemon.gui import LoopbackGUI
        from recursion_core.gui.client import ControlClient
        from recursion_core.gui.tests.fakes import FakeControlAPI, wsgi_transport
        client = ControlClient(wsgi_transport(FakeControlAPI()))
        with LoopbackGUI(client, lambda _: True, port=0) as gui:
            conn = HTTPConnection(*gui.address, timeout=5)
            try:
                conn.request("GET", "/")
                resp = conn.getresponse()
                status, body = resp.status, resp.read().decode()
            finally:
                conn.close()
        self.assertEqual(status, 200)
        self.assertIn("<h1>Recursion operator</h1>", body)
        self.assertFalse(gui.thread.is_alive())


if __name__ == "__main__":
    unittest.main()
