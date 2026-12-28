"""Contract tests for the modular AF_UNIX split and PEP 562 lazy package exports."""

from __future__ import annotations

import ast, json, os, pathlib, socket, subprocess, sys, sysconfig, threading, typing, unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core import control_transport as ct
from recursion_core.control_transport import _unix_address, _unix_client, _unix_serve, unix
from recursion_core.control_transport.errors import PlatformNotSupported, RemoteBindRefused, TransportBusy
from recursion_core.control_transport.handlers import Connection
from recursion_core.control_transport.peercred import PeerCred

PACKAGE_DIR = pathlib.Path(ct.__file__).resolve().parent
CORE_DIR = PACKAGE_DIR.parents[1]
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))


def _run_fresh(code: str) -> dict:
    flags = ["-X", "utf8", "-B", *(["-X", "gil=0"] if FREE_THREADED else [])]
    script = f"import json, sys\nsys.path.insert(0, {str(CORE_DIR)!r})\n{code}\n"
    done = subprocess.run(
        [sys.executable, *flags, "-c", script], capture_output=True, text=True,
        cwd=str(CORE_DIR), timeout=120, check=False,
    )
    if done.returncode != 0:
        raise AssertionError(done.stderr or done.stdout)
    return json.loads(done.stdout.strip().splitlines()[-1])


class LazyInitExportTests(unittest.TestCase):
    def test_importing_errors_does_not_eagerly_load_unix_handlers_or_peercred(self) -> None:
        got = _run_fresh(
            "import recursion_core.control_transport.errors as errors\n"
            "ct_mods = sorted(m for m in sys.modules if m.startswith('recursion_core.control_transport'))\n"
            "print(json.dumps({'ct_mods': ct_mods, 'has_exc': hasattr(errors, 'TransportBusy')}))"
        )
        self.assertTrue(got["has_exc"])
        self.assertEqual(
            got["ct_mods"],
            ["recursion_core.control_transport", "recursion_core.control_transport.errors"],
        )

    def test_importing_package_defers_lazy_exports_and_exposes_dir_and_all(self) -> None:
        got = _run_fresh(
            "import recursion_core.control_transport as ct\n"
            "lazy = ['Connection', 'with_ping_health', 'PeerCred', 'get_peer_cred',\n"
            "        'TransportClient', 'TransportServer', 'UnixControlClient',\n"
            "        'UnixControlServer', 'refuse_remote_bind',\n"
            "        'WindowsControlClient', 'WindowsControlServer']\n"
            "submods = ['_unix_server_lifecycle', 'framing', 'handlers', 'peercred', 'unix']\n"
            "ct_mods = sorted(m for m in sys.modules if m.startswith('recursion_core.control_transport'))\n"
            "print(json.dumps({\n"
            "    'ct_mods': ct_mods,\n"
            "    'in_all': all(name in ct.__all__ for name in lazy),\n"
            "    'in_dir': all(name in dir(ct) for name in (*lazy, *submods)),\n"
            "    'in_vars': [name for name in (*lazy, *submods) if name in vars(ct)],\n"
            "}))"
        )
        self.assertEqual(
            got["ct_mods"],
            ["recursion_core.control_transport", "recursion_core.control_transport.errors"],
        )
        self.assertTrue(got["in_all"])
        self.assertTrue(got["in_dir"])
        self.assertEqual(got["in_vars"], [])

    def test_cold_submodule_patch_restoration_and_no_stale_export_cache(self) -> None:
        got = _run_fresh(
            "from unittest.mock import patch\n"
            "import recursion_core.control_transport as ct\n"
            "for name in ('unix', 'handlers', 'peercred'):\n"
            "    with patch.object(ct, name, object()):\n"
            "        pass\n"
            "    assert getattr(ct, name).__name__.endswith('.' + name)\n"
            "header_size = ct.framing.HEADER.size\n"
            "has_lifecycle = hasattr(ct._unix_server_lifecycle, 'close_server')\n"
            "from recursion_core.control_transport import unix\n"
            "with patch.object(unix, 'refuse_remote_bind', return_value='mocked'):\n"
            "    inside = ct.refuse_remote_bind('localhost:22')\n"
            "try:\n"
            "    ct.refuse_remote_bind('localhost:22')\n"
            "    after = 'no_raise'\n"
            "except ct.RemoteBindRefused:\n"
            "    after = 'refused'\n"
            "print(json.dumps({'header': header_size, 'lifecycle': has_lifecycle, 'inside': inside, 'after': after}))"
        )
        self.assertEqual(got, {"header": 4, "lifecycle": True, "inside": "mocked", "after": "refused"})

    def test_all_exports_and_legacy_submodules_resolve_cleanly(self) -> None:
        got = _run_fresh(
            "import recursion_core.control_transport as ct\n"
            "unknown_reply = ct.handlers.unknown_op({'op': 'probe'})\n"
            "resolved = {name: getattr(ct, name) for name in ct.__all__}\n"
            "from recursion_core.control_transport import errors, handlers, peercred, unix, windows\n"
            "expected = {\n"
            "    'Connection': handlers.Connection, 'with_ping_health': handlers.with_ping_health,\n"
            "    'PeerCred': peercred.PeerCred, 'get_peer_cred': peercred.get_peer_cred,\n"
            "    'TransportClient': unix.TransportClient, 'TransportServer': unix.TransportServer,\n"
            "    'UnixControlClient': unix.UnixControlClient, 'UnixControlServer': unix.UnixControlServer,\n"
            "    'refuse_remote_bind': unix.refuse_remote_bind,\n"
            "    'WindowsControlClient': windows.WindowsControlClient, 'WindowsControlServer': windows.WindowsControlServer,\n"
            "    'FrameError': errors.FrameError, 'InsecureSocketPath': errors.InsecureSocketPath,\n"
            "    'PeerNotAdmitted': errors.PeerNotAdmitted, 'PeerRefused': errors.PeerRefused,\n"
            "    'PlatformNotSupported': errors.PlatformNotSupported, 'RemoteBindRefused': errors.RemoteBindRefused,\n"
            "    'TransportBusy': errors.TransportBusy, 'TransportRefused': errors.TransportRefused,\n"
            "    'create_client': ct.create_client, 'create_server': ct.create_server,\n"
            "}\n"
            "mismatches = [k for k, v in expected.items() if resolved.get(k) is not v]\n"
            "print(json.dumps({'unknown': unknown_reply['error']['code'], 'mismatches': mismatches,\n"
            "                  'same_submods': [ct.handlers is handlers, ct.peercred is peercred, ct.unix is unix]}))"
        )
        self.assertEqual((got["unknown"], got["mismatches"], got["same_submods"]), ("unknown_op", [], [True, True, True]))

    def test_windows_factory_never_loads_unix_and_linux_factory_uses_transport_exports(self) -> None:
        got = _run_fresh(
            "import recursion_core.control_transport as ct\n"
            "caught = []\n"
            "for fn in (lambda: ct.create_server('C:\\\\run', None, platform='win32'),\n"
            "           lambda: ct.create_client('C:\\\\run\\\\c.sock', platform='win32')):\n"
            "    try:\n"
            "        fn()\n"
            "    except ct.PlatformNotSupported:\n"
            "        caught.append(True)\n"
            "print(json.dumps({'caught': caught,\n"
            "                  'unix_loaded': 'recursion_core.control_transport.unix' in sys.modules}))"
        )
        self.assertEqual(got["caught"], [True, True])
        self.assertFalse(got["unix_loaded"])

        srv_stub = mock.Mock(return_value="SRV")
        cli_stub = mock.Mock(return_value="CLI")
        with (
            mock.patch.object(ct, "UnixControlServer", srv_stub),
            mock.patch.object(ct, "UnixControlClient", cli_stub),
        ):
            self.assertEqual(ct.create_server("/tmp/d", "h", platform="linux", max_connections=2), "SRV")
            self.assertEqual(ct.create_client("/tmp/d/c.sock", platform="linux", timeout_s=1.0), "CLI")
        srv_stub.assert_called_once_with("/tmp/d", "h", max_connections=2)
        cli_stub.assert_called_once_with("/tmp/d/c.sock", timeout_s=1.0)

    def test_concurrent_lazy_resolution_is_thread_safe(self) -> None:
        got = _run_fresh(
            "import threading, recursion_core.control_transport as ct\n"
            "names, barrier, errors, seen, lock = list(ct.__all__), threading.Barrier(6), [], [], threading.Lock()\n"
            "def worker():\n"
            "    try:\n"
            "        barrier.wait()\n"
            "        got_map = {n: getattr(ct, n) for n in names}\n"
            "        with lock: seen.append(got_map)\n"
            "    except BaseException as exc:\n"
            "        with lock: errors.append(repr(exc))\n"
            "threads = [threading.Thread(target=worker) for _ in range(6)]\n"
            "for t in threads: t.start()\n"
            "for t in threads: t.join(10)\n"
            "ok = bool(seen) and all(all(m[n] is seen[0][n] for n in names) for m in seen[1:])\n"
            "print(json.dumps({'errors': errors, 'workers': len(seen), 'consistent': ok}))"
        )
        self.assertEqual((got["errors"], got["workers"], got["consistent"]), ([], 6, True))

    def test_unknown_package_attribute_raises_attribute_and_import_error(self) -> None:
        with self.assertRaises(AttributeError) as err:
            getattr(ct, "does_not_exist")
        self.assertEqual(err.exception.args, ("does_not_exist",))
        with self.assertRaises(ImportError):
            exec("from recursion_core.control_transport import does_not_exist", {})


class UnixFacadeAndDagTests(unittest.TestCase):
    def test_all_public_and_private_symbols_exposed_on_unix_facade(self) -> None:
        required = (
            "BUSY_FRAME", "DEFAULT_SOCKET_NAME", "IDLE_TIMEOUT_S", "LISTEN_BACKLOG",
            "MAX_CONNECTIONS", "NOT_ADMITTED_FRAME", "PeerCredGetter", "Protocol",
            "READING_FRAME_BYTES", "READING_MAX", "READING_REASONS", "RESERVED_NAMES",
            "RESERVED_TIMEOUT_S", "SHARE_REASONS", "TransportClient", "TransportServer",
            "UNNAMED_PEER", "UnixControlClient", "UnixControlServer", "_ACCEPT_POLL_S",
            "_BUSY_MESSAGE", "_MAX_SUN_PATH", "_NOT_ADMITTED_MESSAGE", "_Prefix", "_Staged",
            "_TRUNCATED_FRAME", "_acquire_lock", "_check_socket_ancestors",
            "_clear_stale_socket", "_close_quietly", "_first_request", "_handler_reply",
            "_is_bare_ipv6", "_is_busy", "_is_host", "_network_address", "_open_private_dir",
            "_pending_refusal", "_seconds", "_send_nowait", "_send_quietly",
            "_share_refusal", "_transport_refusal", "check_peer", "check_reserved_shares",
            "ensure_private_dir", "fcntl", "refuse_remote_bind", "require_unix_transport",
            "HEADER", "MAX_FRAME_BYTES", "encode_frame", "decode_body", "read_frame",
            "write_frame", "_recv_exact", "FrameError", "InsecureSocketPath",
            "PeerNotAdmitted", "PeerRefused", "PlatformNotSupported", "RemoteBindRefused",
            "TransportBusy", "Connection", "PeerCred", "get_peer_cred",
        )
        for name in required:
            self.assertTrue(hasattr(unix, name), f"missing unix.{name}")
        self.assertIs(unix.Protocol, _unix_address.Protocol)
        self.assertIs(unix.UnixControlClient, _unix_client.UnixControlClient)
        self.assertTrue(issubclass(unix.UnixControlServer, _unix_serve._UnixServeMixin))
        for fn in (
            unix.TransportClient.request, unix.UnixControlClient.request,
            unix._first_request, unix._handler_reply, unix._is_busy,
            unix._send_quietly, unix._transport_refusal, unix._share_refusal,
        ):
            self.assertTrue(typing.get_type_hints(fn), fn.__qualname__)

    def test_module_loc_caps_and_bind_listen_invariant(self) -> None:
        caps = {
            "_unix_address.py": 420,
            "_unix_client.py": 300,
            "_unix_serve.py": 420,
            "unix.py": 450,
        }
        for filename, limit in caps.items():
            raw = (PACKAGE_DIR / filename).read_bytes()
            self.assertTrue(all(b < 128 for b in raw), f"{filename} must be 7-bit ASCII")
            loc = len(raw.decode("ascii").splitlines())
            self.assertLessEqual(loc, limit, f"{filename}: {loc} > {limit}")

        banned = {"AF_INET", "AF_INET6", "AF_VSOCK", "AF_PACKET", "create_server", "create_connection"}
        sources = [p for p in PACKAGE_DIR.rglob("*.py") if "tests" not in p.relative_to(PACKAGE_DIR).parts]
        bind_sites: list[tuple[str, str]] = []
        for path in sources:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Name):
                    self.assertNotIn(node.id, banned, f"{path.name}:{node.lineno}")
                if isinstance(node, ast.Attribute) and node.attr in {"bind", "listen"}:
                    bind_sites.append((path.name, node.attr))
        self.assertEqual(sorted(bind_sites), [("unix.py", "bind"), ("unix.py", "listen")])

    def test_internal_module_import_graph_is_strictly_acyclic(self) -> None:
        modules = {
            p.stem: p
            for p in PACKAGE_DIR.glob("*.py")
            if p.name != "__init__.py"
        }
        edges: dict[str, set[str]] = {name: set() for name in modules}
        for name, path in modules.items():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
                    target = node.module.split(".")[0]
                    if target in modules:
                        edges[name].add(target)

        # Verify strict DAG using 3-color DFS.
        color: dict[str, int] = {}

        def dfs(node: str) -> None:
            color[node] = 1
            for nxt in sorted(edges[node]):
                state = color.get(nxt, 0)
                self.assertNotEqual(state, 1, f"import cycle detected involving {node} -> {nxt}")
                if state == 0:
                    dfs(nxt)
            color[node] = 2

        for mod in sorted(modules):
            if color.get(mod, 0) == 0:
                dfs(mod)

        self.assertDisjoint(edges["_unix_address"], {"_unix_client", "_unix_serve", "unix"})
        self.assertDisjoint(edges["_unix_client"], {"_unix_serve", "unix"})
        self.assertNotIn("unix", edges["_unix_serve"])
        self.assertTrue({"_unix_address", "_unix_client", "_unix_serve"}.issubset(edges["unix"]))

        # Importing internal modules directly never imports the unix facade.
        got = _run_fresh(
            "import recursion_core.control_transport._unix_address\n"
            "import recursion_core.control_transport._unix_client\n"
            "import recursion_core.control_transport._unix_serve\n"
            "print(json.dumps({'unix_loaded': 'recursion_core.control_transport.unix' in sys.modules}))"
        )
        self.assertFalse(got["unix_loaded"])

    def assertDisjoint(self, left: set[str], right: set[str]) -> None:
        self.assertEqual(left & right, set())


class FacadeMonkeypatchPropagationTests(unittest.TestCase):
    def test_shown_address_patch_propagates_through_unix_and_package_refuse_remote_bind(self) -> None:
        with mock.patch.object(unix, "shown_address", return_value="MASKED") as stand_in:
            with self.assertRaises(RemoteBindRefused) as err_unix:
                unix.refuse_remote_bind("example.invalid:22")
            with self.assertRaises(RemoteBindRefused) as err_pkg:
                ct.refuse_remote_bind("example.invalid:22")
        self.assertIn("MASKED", str(err_unix.exception))
        self.assertIn("MASKED", str(err_pkg.exception))
        self.assertEqual(stand_in.call_count, 2)

    def test_server_init_and_lock_honor_unix_facade_patches(self) -> None:
        with (
            mock.patch.object(unix, "refuse_remote_bind", side_effect=lambda p: str(p)) as refuse_fn,
            mock.patch.object(unix, "require_unix_transport") as req_fn,
            mock.patch.object(unix, "check_reserved_shares") as shares_fn,
            mock.patch.object(unix.os, "geteuid", return_value=1000, create=True),
            mock.patch.object(unix, "ensure_private_dir") as ensure_fn,
            mock.patch.object(unix, "_acquire_lock", return_value=44) as lock_fn,
        ):
            srv = unix.UnixControlServer("/tmp/fake", lambda req, conn: {"ok": True})
            srv.acquire_lock()
            self.assertEqual(srv._lock_fd, 44)
        self.assertGreaterEqual(refuse_fn.call_count, 2)
        req_fn.assert_called_once_with()
        shares_fn.assert_called_once_with(0, 0, None)
        ensure_fn.assert_called_once_with("/tmp/fake")
        lock_fn.assert_called_once_with(os.path.join("/tmp/fake", unix.DEFAULT_SOCKET_NAME) + ".lock")

    def test_client_honors_patched_refuse_remote_bind_and_pending_refusal(self) -> None:
        with (
            mock.patch.object(unix, "refuse_remote_bind", side_effect=RemoteBindRefused("patched")),
            self.assertRaisesRegex(RemoteBindRefused, "patched"),
        ):
            unix.UnixControlClient("/tmp/ignored.sock")

        sock = mock.Mock()
        sock.sendall.side_effect = ConnectionResetError("reset")
        client = object.__new__(unix.UnixControlClient)
        client._timeout_s = 1.0
        client._max_frame_bytes = 65536
        client._lock = threading.Lock()
        client._sock = sock
        injected = TransportBusy("injected_busy")
        with (
            mock.patch.object(unix, "_pending_refusal", return_value=injected) as pending_fn,
            self.assertRaises(TransportBusy) as caught,
        ):
            client.request({"op": "ping"})
        self.assertIs(caught.exception, injected)
        pending_fn.assert_called_once()
        sock.close.assert_called_once_with()

    def test_serve_mixin_honors_patched_time_and_read_frame(self) -> None:
        srv = object.__new__(unix.UnixControlServer)
        conn = mock.Mock()
        staged = unix._Staged(1, conn, PeerCred(pid=7, uid=1000, gid=1000), 10.0)
        srv._stage = {1: staged}
        srv._holders = {7: {1: staged}}
        clock = SimpleNamespace(monotonic=lambda: 12.0)
        with mock.patch.object(unix, "time", clock):
            srv._expire(mock.Mock())
        self.assertEqual(srv._stage, {})
        conn.close.assert_called_once_with()

        client_s, server_s = socket.socketpair()
        self.addCleanup(client_s.close)
        self.addCleanup(server_s.close)
        srv2 = object.__new__(unix.UnixControlServer)
        srv2._slots = threading.BoundedSemaphore(1)
        srv2._slots.acquire()
        srv2._stop = threading.Event()
        srv2._lock = threading.Lock()
        srv2._cleanup_lock = threading.Lock()
        srv2._sock = srv2._bound = srv2._lock_fd = srv2._thread = srv2._close_on_retire = None
        srv2._workers = {threading.current_thread()}
        srv2._worker_conns = {threading.current_thread(): server_s}
        srv2._conns = {server_s}
        srv2._idle_timeout_s = srv2._reserved_timeout_s = 1.0
        srv2._max_frame_bytes = 65536
        seen_requests: list[dict] = []
        srv2._handler = lambda req, _c: (seen_requests.append(req), {"ok": True})[1]
        srv2.refused = []
        peer_conn = Connection(conn_id=1, peer=PeerCred(pid=1, uid=1000, gid=1000))
        with mock.patch.object(unix, "read_frame", side_effect=[{"op": "ping"}, None]) as rf:
            srv2._serve(server_s, peer_conn, srv2._slots)
        self.assertEqual(rf.call_count, 2)
        self.assertEqual(seen_requests, [{"op": "ping"}])

    def test_mid_call_patches_helper_overrides_and_fault_cleanup(self) -> None:
        # Whole-module and helper overrides on unix propagate across extracted helpers.
        with mock.patch.object(unix, "_MAX_SUN_PATH", 2), self.assertRaises(unix.InsecureSocketPath):
            unix.refuse_remote_bind("/abc")
        fake_os = SimpleNamespace(
            PathLike=os.PathLike, fspath=os.fspath, fsencode=lambda p: b"x" * 200,
            path=SimpleNamespace(isabs=lambda p: True),
        )
        with mock.patch.object(unix, "os", fake_os), self.assertRaises(unix.InsecureSocketPath):
            unix.refuse_remote_bind("/ok")
        with mock.patch.object(unix, "_is_busy", return_value=True) as busy_fn:
            self.assertIsInstance(unix._transport_refusal({"ok": True}), TransportBusy)
        busy_fn.assert_called_once()
        fake_sock_mod = SimpleNamespace(AF_UNIX=1, SOCK_STREAM=2, socket=mock.Mock(side_effect=OSError("sock_mod")))
        with (
            mock.patch.object(unix, "require_unix_transport"),
            mock.patch.object(unix, "refuse_remote_bind", return_value="/tmp/x.sock"),
            mock.patch.object(unix, "socket", fake_sock_mod),
            self.assertRaisesRegex(OSError, "sock_mod"),
        ):
            unix.UnixControlClient("/tmp/x.sock")
        fake_sock_mod.socket.assert_called_once_with(1, 2)

        # Client mid-call read_frame patch and MemoryError cleanup on lookup failure.
        sock = mock.Mock()
        client = object.__new__(unix.UnixControlClient)
        client._timeout_s, client._max_frame_bytes, client._lock, client._sock = 1.0, 65536, threading.Lock(), sock
        patched_read = mock.Mock(return_value={"ok": True, "id": 1})
        orig_read = unix.read_frame
        try:
            with mock.patch.object(unix, "write_frame", side_effect=lambda *_a, **_kw: setattr(unix, "read_frame", patched_read)):
                self.assertEqual(client.request({"op": "ping", "id": 1}), {"ok": True, "id": 1})
        finally:
            unix.read_frame = orig_read
        patched_read.assert_called_once()

        real_attr = _unix_client._unix_attr
        def fail_time(name, default):
            if name == "time":
                raise MemoryError("boom")
            return real_attr(name, default)
        with mock.patch.object(_unix_client, "_unix_attr", side_effect=fail_time), self.assertRaises(MemoryError):
            client.request({"op": "ping"})
        self.assertIsNone(client._sock)
        sock.close.assert_called_once_with()

        # Server _serve fault cleanup releases reserved slot, peer share, tracking, and socket.
        srv = object.__new__(unix.UnixControlServer)
        srv._slots, srv._reserved = threading.BoundedSemaphore(1), threading.BoundedSemaphore(1)
        srv._reserved.acquire()
        srv._stop, srv._lock, srv._cleanup_lock = threading.Event(), threading.Lock(), threading.Lock()
        srv._sock = srv._bound = srv._lock_fd = srv._thread = srv._close_on_retire = None
        wconn = mock.Mock()
        srv._workers, srv._worker_conns, srv._conns = {threading.current_thread()}, {threading.current_thread(): wconn}, {wconn}
        srv._peer_held, srv._idle_timeout_s, srv._reserved_timeout_s, srv._max_frame_bytes = {"A": 1}, 1.0, 1.0, 65536
        srv.refused = []
        pconn = Connection(conn_id=1, peer=PeerCred(pid=1, uid=1000, gid=1000))
        with mock.patch.object(_unix_serve, "_unix_attr", side_effect=fail_time), self.assertRaises(MemoryError):
            srv._serve(wconn, pconn, srv._reserved, share="A")
        self.assertTrue(srv._reserved.acquire(blocking=False))
        self.assertEqual((srv._peer_held, srv._workers, srv._worker_conns, srv._conns), ({}, set(), {}, set()))
        wconn.close.assert_called_once_with()

        # Mid-call handler patching unix.write_frame & unix._handler_reply applies to current reply.
        wconn2, written, orig_write = mock.Mock(), [], unix.write_frame
        srv._workers, srv._worker_conns, srv._conns = {threading.current_thread()}, {threading.current_thread(): wconn2}, {wconn2}
        srv._slots.acquire()
        srv._handler = lambda req, _c: (setattr(unix, "write_frame", lambda c, r, **_kw: written.append(r)), {"ok": True})[1]
        try:
            with (
                mock.patch.object(unix, "read_frame", side_effect=[{"op": "ping"}, None]),
                mock.patch.object(unix, "_handler_reply", return_value={"ok": True, "rewritten": 1}) as hr,
            ):
                srv._serve(wconn2, pconn, srv._slots)
        finally:
            unix.write_frame = orig_write
        hr.assert_called_once()
        self.assertEqual(written, [{"ok": True, "rewritten": 1}])


if __name__ == "__main__":
    unittest.main()
