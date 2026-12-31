"""Framing, endpoint, bound, deadline and shutdown contracts of the control transport, the same on every host.

The production code runs unchanged over an in-memory POSIX: files, sockets, selector and clock are stand-ins, so
no case needs AF_UNIX, a real uid, a real wait or a skip. Worker threads are real, and each case joins its own.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import errno
import io
import json
import os
import posixpath
import stat
import struct
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from recursion_core import control_transport as ct
from recursion_core.control_transport import _unix_server_lifecycle as lifecycle, framing, peercred, unix

OURS, THEIRS, WAIT = 501, 502, 10.0
HOME, SOCK, LOCK = "/run/ct", "/run/ct/control.sock", "/run/ct/control.sock.lock"
PING, PONG = {"op": "ping"}, {"ok": True, "op": "pong"}
BUSY = {"code": "busy", "layer": "transport", "delivered": False, "retryable": True}
DIR, FILE, SOCKET, LINK = stat.S_IFDIR, stat.S_IFREG, stat.S_IFSOCK, stat.S_IFLNK
LARGE, CUT, LATE = "FrameError: frame_too_large", "FrameError: frame_truncated", "TimeoutError: frame_deadline"


def wire(message) -> bytes:
    """One frame, made without the code under test."""
    body = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def outcome(call, *args, **kwargs):
    """What a call returns, or its refusal as text, so that a wrong refusal is a failed comparison."""
    try:
        return call(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"


def together(*calls) -> list:
    """Release every call at one instant, each on its own thread; the outcomes, in order."""
    gate = threading.Barrier(len(calls))
    with ThreadPoolExecutor(len(calls)) as pool:
        return list(pool.map(lambda call: (gate.wait(WAIT), outcome(call))[1], calls))


class _Meeting(threading.Barrier):
    """Counts the times two threads were inside one critical section together (each waits for the other to come)."""
    overlaps = 0
    def enter(self) -> None:
        try:
            self.wait(0.15)
            self.overlaps += 1
        except threading.BrokenBarrierError:
            self.reset()


class _Sock:
    """A scripted peer: recv plays ``script`` (bytes, or b"" for a close), then has nothing to read."""
    closed = property(lambda self: self.log.count(("close",)))
    def __init__(self, *script, pid=7, uid=OURS, clock=None, fail=None) -> None:
        self.script, self.cred, self.fail = list(script), ct.PeerCred(pid=pid, uid=uid, gid=OURS), fail
        self.asked, self.modes, self.log, self.out = [], [], [], bytearray()
        self.clock = clock or SimpleNamespace(now=0.0)  # each read takes a second of it

    def recv(self, size: int) -> bytes:
        self.asked.append(size)
        self.clock.now += 1.0
        if not self.script:
            raise BlockingIOError(errno.EAGAIN, "nothing to read")
        head, rest = self.script[0][:size], self.script.pop(0)[size:]
        self.script[:0] = [rest] if rest else []
        return head

    def send(self, data: bytes) -> None:
        if self.fail is not None:
            raise self.fail
        self.out += data
    sendall = send
    def settimeout(self, value) -> None: self.modes.append(value)
    setblocking = settimeout
    def close(self) -> None: self.log.append(("close",))
    def shutdown(self, _how) -> None: self.log.append(("shutdown",))
    def connect(self, _path) -> None: self.log.append(("connect",))
    def listen(self, backlog) -> None: self.log.append(("listen", backlog))

    def frames(self) -> list:
        """Every frame sent to this peer; a refusal's error stands for the whole frame."""
        sent = io.BytesIO(bytes(self.out))
        found = [json.loads(sent.read(struct.unpack(">I", head)[0])) for head in iter(lambda: sent.read(4), b"")]
        return [frame["error"] if set(frame) == {"ok", "error"} and not frame["ok"] else frame for frame in found]


class _Selector:
    def __init__(self) -> None: self.live, self.waits, self.turns, self.closed = {}, [], [], 0
    def register(self, sock, _event, data) -> None: self.live[sock] = data
    def unregister(self, sock) -> None: del self.live[sock]
    def select(self, wait) -> list: return (self.waits.append(wait), self.turns.pop(0)())[1]
    def close(self) -> None: self.closed += 1


class _Posix:
    """The part of ``os`` the transport uses, over a dict of path to node; every open descriptor is in ``fds``."""
    name, path, PathLike = "posix", posixpath, os.PathLike
    fspath, fsencode, geteuid = staticmethod(os.fspath), staticmethod(os.fsencode), staticmethod(lambda: OURS)
    O_RDONLY, O_RDWR, O_CREAT, O_DIRECTORY, O_NOFOLLOW, O_CLOEXEC = 0, 2, 64, 65536, 131072, 524288
    def __init__(self) -> None:
        self.nodes, self.fds, self.log, self.serial = {}, {}, [], 100
        self.supports_dir_fd = self.supports_follow_symlinks = (self.stat, self.unlink)
        self.add("/", DIR | 0o755, 0)
        self.add("/run", DIR | 0o755, 0)

    def add(self, path, mode, uid=OURS) -> None:
        self.serial += 1
        self.nodes[path] = SimpleNamespace(st_mode=mode, st_uid=uid, st_dev=1, st_ino=self.serial)

    def lstat(self, path, *, dir_fd=None, follow_symlinks=False):
        if self.at(path, dir_fd) not in self.nodes:
            raise FileNotFoundError(errno.ENOENT, path)
        return self.nodes[self.at(path, dir_fd)]
    stat = lstat
    def at(self, path, dir_fd) -> str: return path if dir_fd is None else posixpath.join(self.fds[dir_fd], path)
    def flock(self, _fd, how) -> None: self.log.append(("flock", how))
    def fstat(self, fd): return self.lstat(self.fds[fd])
    def close(self, fd) -> None: self.log.append(("release", self.fds.pop(fd, "a descriptor that was not open")))
    def chmod(self, path, mode, *, dir_fd=None) -> None: self.log.append(("chmod", self.at(path, dir_fd), mode))
    def mkdir(self, path, mode) -> None:
        if path in self.nodes:
            raise FileExistsError(errno.EEXIST, path)
        self.add(path, DIR | mode)

    def open(self, path, flags, mode=0o777) -> int:
        if flags & self.O_CREAT:
            self.add(path, FILE | mode)
        self.serial += 1
        self.fds[self.serial] = path
        return self.serial

    def unlink(self, path, *, dir_fd=None) -> None:
        self.log.append(("unlink", self.at(path, dir_fd)))
        del self.nodes[self.at(path, dir_fd)]


class _Case(unittest.TestCase):
    def setUp(self) -> None:
        self.posix, self.selector, self.next_sock = _Posix(), _Selector(), _Sock()
        self.clock = SimpleNamespace(now=100.0, monotonic=lambda: self.clock.now)
        self.gate, self.entered, self.seen = threading.Event(), threading.Semaphore(0), []
        self.guard, self.started = threading.Lock(), []  # each thread a server made, and the socket it serves
        threads = SimpleNamespace(**{**vars(threading), "Thread": self.thread})
        net = SimpleNamespace(AF_UNIX=1, SOCK_STREAM=1, SHUT_RDWR=2, timeout=TimeoutError, socket=lambda *_: self.next_sock)
        locks, chooser = mock.Mock(LOCK_EX=2, LOCK_NB=4, flock=self.posix.flock), mock.Mock(DefaultSelector=lambda: self.selector)
        for module, names in (
            (unix, {"os": self.posix, "fcntl": locks, "socket": net, "time": self.clock, "selectors": chooser}),
            (unix, {"threading": threads}), (lifecycle, {"os": self.posix, "socket": net}), (framing, {"time": self.clock}),
        ):
            self.enterContext(mock.patch.multiple(module, **names))

    def handler(self, message, _conn):
        self.seen.append(message)
        if message.get("op") == "hold":
            self.entered.release()
            self.gate.wait(WAIT)
        return dict(PONG)

    def server(self, handler=None, **options) -> unix.UnixControlServer:
        srv = unix.UnixControlServer(HOME, handler or self.handler, peer_cred=lambda sock: sock.cred, **options)
        self.addCleanup(lambda: (self.gate.set(), self.settle(srv)))
        return srv

    def thread(self, *, args, **options) -> threading.Thread:
        """Keep a server's thread: it leaves the server's own registry before the cleanup it does last."""
        with self.guard:
            self.started.append((threading.Thread(args=args, **options), args[0]))
            return self.started[-1][0]

    def settle(self, srv, only=None) -> None:
        with srv._lock, self.guard:
            known = dict([(srv._thread, None), *srv._worker_conns.items(), *self.started])
        threads = [thread for thread, sock in known.items() if thread is not None and only in (None, sock)]
        self.assertEqual([], [thread for thread in threads if thread.join(WAIT) or thread.is_alive()], "a thread is still running")

    def take(self, srv, *socks) -> _Sock:
        for sock in socks:
            srv._accept_one(SimpleNamespace(accept=lambda sock=sock: (sock, "")), self.selector)
        return socks[-1]

    def hold(self, srv, **extra) -> None:
        """A connection whose handler is running, so it keeps the slot it took until ``self.gate`` opens."""
        self.take(srv, _Sock(wire({"op": "hold", **extra}), b""))
        self.assertTrue(self.entered.acquire(timeout=WAIT), "the held request never reached the handler")

    def refuses(self, want, call, *args, **kwargs) -> None:
        self.assertRegex(str(outcome(call, *args, **kwargs)), want, repr((args, kwargs)))


class FramingContracts(_Case):
    READERS = (framing.read_frame, lambda sock, **kw: framing.read_frame_buffered(sock, bytearray(), **kw))
    def test_the_wire_is_a_big_endian_byte_count_then_one_strict_json_object(self) -> None:
        self.assertEqual(b'\x00\x00\x00\x0a{"k":"\xc3\xa9"}', outcome(framing.encode_frame, {"k": "\u00e9"}))
        self.refuses("^FrameError: frame_not_object$", framing.encode_frame, [1])
        self.refuses("^ValueError", framing.encode_frame, {"n": float("nan")})
        for body in (b"", b'{"a":NaN}', b'{"a":"\xff"}', b'{"a":1e999}', b'{"a":1,"a":2}', b'{"a":"\\udC00"}'):
            self.refuses("^FrameError: frame_not_json$", framing.decode_body, body)
        for body in (b"[]", b"null"):
            self.refuses("^FrameError: frame_not_object$", framing.decode_body, body)
        self.assertEqual({"a": "\U0001f600"}, outcome(framing.decode_body, b'{"a":"\\ud83d\\ude00"}'))
        deep = mock.Mock(side_effect=RecursionError)
        with mock.patch.multiple(framing, json=mock.Mock(dumps=deep), _strict_loads=deep):
            self.refuses("^FrameError: frame_too_deep$", framing.encode_frame, PING)
            self.refuses("^FrameError: frame_too_deep$", framing.decode_body, b"{}")

    def test_the_limit_is_the_last_length_served_and_one_more_is_refused_on_its_header_alone(self) -> None:
        frame, size = wire(PING), len(wire(PING)) - 4
        self.assertEqual((1 << 20, frame), (framing.MAX_FRAME_BYTES, outcome(framing.encode_frame, PING, max_bytes=size)))
        self.assertEqual(LARGE, outcome(framing.encode_frame, PING, max_bytes=size - 1))
        sock = _Sock(wire({"p": "x" * 70000})[:4], b"xx", b"")
        outcome(framing.read_frame_buffered, sock, bytearray())
        self.assertEqual([65536] * 3, sock.asked)  # what one read may ask for, however long the frame says it is
        for chunks in ((frame,), (frame[:2], frame[2:])):
            for read in self.READERS:
                self.assertEqual(PING, outcome(read, _Sock(*chunks), max_bytes=size))
                self.assertEqual(LARGE, outcome(read, _Sock(*chunks), max_bytes=size - 1))
            buf, sock = bytearray(), _Sock(*chunks)
            outcome(framing.read_frame_buffered, _Sock(*chunks), buf, max_bytes=size - 1)
            outcome(framing.read_frame, sock, max_bytes=size - 1)
            self.assertEqual((b"", 4), (bytes(buf), len(frame) - len(b"".join(sock.script))), "a refused body was taken")

    def test_two_frames_cut_anywhere_are_read_as_two_and_every_early_end_is_named(self) -> None:
        one, two = {"id": 1, "t": "\u00e9"}, {"id": 2}
        stream = wire(one) + wire(two)
        for cut in range(1, len(stream)):
            buf, chunks = bytearray(), (stream[:cut], stream[cut:], b"")
            for read in (framing.read_frame, lambda sock, buf=buf: framing.read_frame_buffered(sock, buf)):
                sock = _Sock(*chunks)
                self.assertEqual([one, two, None], [outcome(read, sock) for _ in range(3)], f"cut at {cut}")
        for read in self.READERS:
            for cut in range(1, len(wire(one))):
                self.assertEqual(CUT, outcome(read, _Sock(stream[:cut], b"")), f"ended at {cut}")

    def test_one_deadline_covers_the_frame_and_each_wait_is_what_is_left_of_it(self) -> None:
        frame = wire(PING)
        for read in self.READERS:
            for deadline, want in ((103.5, PING), (103.0, LATE)):
                self.clock.now, sock = 100.0, _Sock(frame[:4], frame[4:9], frame[9:], clock=self.clock)
                self.assertEqual(want, outcome(read, sock, deadline=deadline))
                self.assertEqual([deadline - 100, deadline - 101, deadline - 102], sock.modes)
            sock = _Sock(frame)
            self.assertEqual((LATE, []), (outcome(read, sock, deadline=self.clock.now), sock.asked), "a spent deadline read")


class EndpointContracts(_Case):
    def test_only_an_absolute_filesystem_path_is_an_endpoint(self) -> None:
        for good, want in ((SOCK, SOCK), ("unix://" + SOCK, SOCK), (SOCK.encode(), SOCK), ("/" + "a" * 106, "/" + "a" * 106)):
            self.assertEqual(want, outcome(unix.refuse_remote_bind, good))
        for remote in (("h", 1), ["h", 1], 9000, True, None, 1.5, "tcp://h:1", "https://h/x", "h:80", "[::1]:80", "::1",
                       "127.0.0.1", "localhost", "*", "unix://h:80", b"h:80"):
            self.refuses("^RemoteBindRefused: remote_bind_refused", unix.refuse_remote_bind, remote)
        for bad, why in (("", "abstract or empty"), ("\0x", "abstract or empty"), ("/a\0b", "NUL"), ("run/x", "absolute"),
                         (b"/\xff", "not UTF-8"), ("/" + "a" * 107, "sun_path"), ("/" + "\u00e9" * 54, "sun_path")):
            self.refuses(f"^InsecureSocketPath: .*{why}", unix.refuse_remote_bind, bad)

    def test_a_server_is_not_made_with_a_bound_that_does_not_hold(self) -> None:
        stop, nan, inf = {"priority": bool, "reserved_connections": 2}, float("nan"), float("inf")
        for why, *cases in (
            ("single path", {"name": ".."}, {"name": "a/b"}), ("max_conn", {"max_connections": 0}, {"max_connections": True}),
            ("priority test", {"reserved_connections": 1}, {**stop, "reserved_connections": -1}),
            ("reserved_local must", {**stop, "reserved_local": -1}), ("reading_frame_bytes", {"reading_frame_bytes": -1}),
            ("more than reserved_connections", {**stop, "reserved_local": 2, "reserved_per_peer": 1}),
            ("idle_timeout_s", *({"idle_timeout_s": value} for value in (inf, nan, True, "5", 0))),
            ("first_request_timeout_s", {"first_request_timeout_s": -1}), ("reading_max", {"reading_max": 0}),
            ("reserved_timeout_s must", {**stop, "reserved_timeout_s": 0}), ("listen_backlog", {"listen_backlog": 0}),
        ):
            for options in cases:
                self.refuses(f"^(ValueError|InsecureSocketPath): .*{why}", unix.UnixControlServer, HOME, None, **options)
        least = {**stop, "reserved_local": 1, "reserved_per_peer": 1, "reading_frame_bytes": 0, "reading_max": 1}
        self.refuses("^<.*UnixControlServer object", unix.UnixControlServer, HOME, None, **least)  # it is made

    def test_a_host_without_an_owner_check_refuses_and_the_factories_follow_the_platform(self) -> None:
        for name, value in (("os", SimpleNamespace(name="posix")), ("os", SimpleNamespace(name="nt", geteuid=int)),
                            ("fcntl", None), ("socket", SimpleNamespace())):
            with mock.patch.object(unix, name, value):
                self.refuses("^PlatformNotSupported: platform_unsupported", unix.require_unix_transport)
        with mock.patch.multiple(ct, UnixControlServer=lambda *a, **k: (a, k), UnixControlClient=lambda *a, **k: (a, k)):
            for make, *args in ((ct.create_server, HOME, None), (ct.create_client, SOCK)):
                for platform in ("linux", "darwin"):
                    self.assertEqual((tuple(args), {"n": 1}), outcome(make, *args, platform=platform, n=1))
                for platform in ("win32", "cygwin"):
                    self.refuses("^PlatformNotSupported: .*F40", make, *args, platform=platform)

    def test_a_peer_is_who_the_kernel_says_or_it_is_refused(self) -> None:
        def kernel(platform, answer, family=1):
            asked = {(1, 17, 12): answer, (0, 1, 76): answer}
            net = SimpleNamespace(AF_UNIX=1, SOL_SOCKET=1, SO_PEERCRED=17)
            with mock.patch.multiple(peercred, socket=net, sys=SimpleNamespace(platform=platform)):
                return peercred.get_peer_cred(SimpleNamespace(family=family, getsockopt=lambda *option: asked[option]))

        ucred, xucred = struct.pack("=iII", 7, OURS, 20), struct.pack("=II", 0, OURS).ljust(76, b"\0")
        self.assertEqual(ct.PeerCred(7, OURS, 20), outcome(kernel, "linux", ucred))
        self.assertEqual(ct.PeerCred(None, OURS, None), outcome(kernel, "darwin", xucred))
        for why, *args in (("AF_UNIX", "linux", ucred, 2), ("shorter", "darwin", xucred[:-1]),
                           ("cr_version", "darwin", b"\1" + xucred[1:]), ("no peer", "sunos5", ucred)):
            self.refuses(f"^OSError: .*{why}", kernel, *args)
        for cred, uid in ((ct.PeerCred(1, THEIRS, 1), OURS), (ct.PeerCred(1, True, 1), 1), (SimpleNamespace(uid=OURS), OURS)):
            self.refuses("^PeerRefused: ", unix.check_peer, None, lambda _sock, cred=cred: cred, uid)
        self.refuses("^PeerRefused: .*unreadable", unix.check_peer, None, mock.Mock(side_effect=KeyError("x")), OURS)

    def test_a_socket_folder_and_the_folders_above_it_are_ours_or_roots_and_closed_to_others(self) -> None:
        for path, mode, uid, want in (
            (HOME, DIR | 0o700, OURS, "None"), ("/run", DIR | 0o1777, 0, "None"), ("/run", DIR | 0o755, OURS, "None"),
            (HOME, DIR | 0o740, OURS, "has mode 0740"), (HOME, DIR | 0o701, OURS, "has mode 0701"),
            (HOME, DIR | 0o700, THEIRS, "owned by uid 502"), (HOME, LINK | 0o700, OURS, "not a real directory"),
            ("/run", DIR | 0o777, 0, "not sticky"), ("/run", DIR | 0o775, OURS, "not sticky"),
            ("/run", DIR | 0o755, THEIRS, "/run is owned by uid 502"), ("/run", LINK | 0o777, THEIRS, "link another user"),
        ):
            with mock.patch.object(unix, "os", _Posix()) as posix:
                posix.add(path, mode, uid)
                self.refuses(want, unix.ensure_private_dir, HOME)
            if want == "None":
                self.assertEqual(DIR | 0o700, posix.nodes[HOME].st_mode)

    def test_a_start_locks_binds_narrows_then_listens_and_a_close_undoes_all_of_it_once(self) -> None:
        self.next_sock = sock = _Sock()
        sock.log = self.posix.log
        sock.bind = lambda path: (sock.log.append(("bind",)), self.posix.add(path, SOCKET | 0o755))
        srv = self.server(listen_backlog=33)
        srv._accept_loop = lambda _selector: None
        got, want = outcome(srv.start), [("flock", 6), ("bind",), ("chmod", SOCK, 0o600), ("listen", 33), ("release", HOME)]
        self.assertEqual((None, want, [LOCK]), (got, self.posix.log, list(self.posix.fds.values())))
        self.refuses("^RuntimeError: server already started", srv.start)
        self.posix.log.clear()
        srv.close(release_lock=False)
        self.assertEqual([("close",), ("unlink", SOCK), ("release", HOME)], self.posix.log)
        together(*[srv.release_lock] * 4)
        srv.close()
        self.assertEqual([("release", LOCK)], self.posix.log[3:])
        self.refuses("^RuntimeError: server already closed", srv.start)


class StageContracts(_Case):
    def stops(self, total, **options):
        return self.server(max_connections=1, priority=lambda m: m.get("stop"), reserved_connections=total,
                           peer_of=lambda m: m.get("peer"), **options)

    def test_a_peer_not_admitted_is_never_read_and_only_our_uid_is_answered(self) -> None:
        sock = self.take(self.server(), _Sock(wire(PING), uid=THEIRS))
        self.assertEqual((b"", [], 1), (bytes(sock.out), sock.asked, sock.closed))
        for admit in (lambda _cred: False, lambda _cred: 1, mock.Mock(side_effect=KeyError)):
            srv = self.server(admit=admit)
            sock = self.take(srv, _Sock(wire(PING)))
            self.assertEqual([{**BUSY, "code": "scope_refused", "retryable": False}], sock.frames())
            self.assertEqual(([], 1, 0, ["not_admitted"]), (sock.asked, sock.closed, srv.accepted, srv.refused))

    def test_a_part_of_a_request_waits_without_a_slot_and_the_next_request_is_not_read_with_it(self) -> None:
        srv = self.server(max_connections=1, idle_timeout_s=9.0, first_request_timeout_s=2.0)
        frame = wire({"op": "ping", "id": 1})
        sock = self.take(srv, _Sock(frame[:9]))
        self.assertEqual((1, [sock]), (srv.reading, list(self.selector.live)))
        self.hold(srv)  # the one slot is free for another connection
        self.gate.set()
        self.settle(srv)
        sock.script = [frame[9:] + wire({"op": "ping", "id": 2}), b""]
        srv._read_staged(srv._stage[1], self.selector)
        self.settle(srv)
        self.assertEqual([{**PONG, "id": 1}, {**PONG, "id": 2}], sock.frames())
        self.assertEqual([4, len(frame) - 4, len(frame) - 9, 4], sock.asked[:4])
        self.assertEqual([False, True] + [9.0] * 5, sock.modes)  # every later read and write has the idle time
        self.assertEqual((0, {}, {}, 1, 2), (srv.reading, srv._holders, self.selector.live, sock.closed, srv.accepted))

    def test_a_first_request_has_one_deadline_and_a_peer_that_left_midway_is_told(self) -> None:
        srv = self.server(first_request_timeout_s=2.0, idle_timeout_s=9.0)
        early, later = _Sock(b"\0"), _Sock(b"\0")
        for now, sock, closed in ((100.0, early, 0), (101.9, later, 0), (102.0, _Sock(b""), 1)):
            self.clock.now = now
            self.take(srv, sock)
            srv._expire(self.selector)
            self.assertEqual((closed, 0, b"", b""), (early.closed, later.closed, bytes(early.out), bytes(sock.out)))
        cut = self.take(srv, _Sock(b"\0\0\0\2", b""))
        self.assertEqual([{"code": "bad_frame", "detail": "frame_truncated"}], cut.frames())
        self.assertEqual((1, [later]), (cut.closed, list(self.selector.live)))

    def test_a_request_larger_than_the_stage_reads_takes_a_slot_and_one_over_the_limit_is_not_read(self) -> None:
        srv = self.server(max_connections=1, reading_frame_bytes=16, max_frame_bytes=64, first_request_timeout_s=2.0)
        big, over = _Sock(wire({"pad": "x" * 30}), b""), _Sock(wire({"pad": "x" * 64}))
        for sock, want, asked in ((big, PONG, [4, 40, 4]), (over, {"code": "bad_frame", "detail": "frame_too_large"}, [4])):
            self.take(srv, sock)
            self.settle(srv)
            self.assertEqual(([want], asked, 1), (sock.frames(), sock.asked, sock.closed))
        self.assertEqual(2.0, big.modes[2])  # the rest is read within the first request's deadline
        self.hold(srv)
        self.assertEqual([BUSY], self.take(srv, _Sock(wire({"pad": "x" * 30}))).frames())

    def test_a_full_stage_lets_go_the_oldest_of_whoever_holds_the_most(self) -> None:
        srv = self.server(reading_max=3, reading_max_name="row.name")
        one, many, more = (_Sock(b"\0", pid=pid) for pid in (1, 2, 2))
        self.take(srv, one, many, more, _Sock(b"\0", pid=3))
        self.assertEqual([{**BUSY, "reason": "reading_full", "limit": 3, "setting": "row.name", "detail": mock.ANY}], many.frames())
        self.assertEqual((0, 3, 3, ["reading_full"]), (one.closed, srv.reading, srv.accepted, srv.refused))
        self.take(srv, _Sock(b"\0", pid=4))  # each holds one now: the oldest of all goes
        self.assertEqual((1, 0), (one.closed, more.closed))

    def test_over_the_cap_only_a_stop_is_served_once_and_the_rest_are_told_busy(self) -> None:
        srv = self.stops(1)
        self.hold(srv)
        for message in (PING, {"op": "ping", "stop": 1}):
            sock = self.take(srv, _Sock(wire(message)))
            self.assertEqual(([BUSY], 1), (sock.frames(), sock.closed))
        self.assertEqual((1, 1, ["max_connections"] * 2), (len(self.seen), srv.accepted, srv.refused))
        for _ in range(2):  # the reserved slot comes back each time
            sock = self.take(srv, _Sock(wire({"op": "x", "stop": True}) * 2))
            self.settle(srv, sock)
            self.assertEqual(([PONG], 1), (sock.frames(), sock.closed))

    def test_paired_peers_never_hold_more_than_their_shares_nor_the_slot_kept_for_this_machine(self) -> None:
        def told(**extra):
            return self.take(srv, _Sock(wire({"op": "hold", "stop": True, **extra}))).frames()

        srv, share = self.stops(4, reserved_local=1, reserved_per_peer=2), {**BUSY, "detail": mock.ANY}
        for extra in ({}, {"stop": True, "peer": "a"}, {"stop": True, "peer": "a"}):
            self.hold(srv, **extra)
        want = {**share, "reason": "peer_share_in_use", "peer": "a", "held": 2, "limit": 2, "setting": "reserved_per_peer"}
        self.assertEqual([want], told(peer="a"))
        self.hold(srv, stop=True, peer=5)  # a name that is no text is still a peer
        want = {**share, "reason": "peer_shares_in_use", "peer": "b", "held": 0, "limit": 3, "setting": "reserved_local"}
        self.assertEqual([want], told(peer="b"))
        self.assertEqual({"a": 2, unix.UNNAMED_PEER: 1}, srv.peer_shares)
        self.hold(srv, stop=True)  # this machine's own Stop
        self.assertEqual([BUSY], told())
        self.gate.set()
        self.settle(srv)
        self.assertEqual({}, srv.peer_shares)

    def test_the_loop_waits_no_longer_than_the_oldest_deadline_and_closes_what_it_staged(self) -> None:
        srv, sock = self.server(first_request_timeout_s=0.03), _Sock(b"\0")
        srv._sock, srv._thread = SimpleNamespace(accept=lambda: (sock, "")), threading.current_thread()
        failing = mock.Mock(side_effect=OSError(errno.EINTR, "select"))
        self.selector.turns = [lambda: [(SimpleNamespace(data=None), 1)], failing, lambda: srv._stop.set() or []]
        self.assertIsNone(outcome(srv._accept_loop, self.selector))
        self.assertEqual([0.1, 0.03, 0.03], [round(wait, 6) for wait in self.selector.waits])
        self.assertEqual((1, b"", 0, 1, None), (sock.closed, bytes(sock.out), srv.reading, self.selector.closed, srv._thread))

    def test_a_reply_is_one_object_with_the_requests_id_and_never_speaks_for_the_transport(self) -> None:
        broken = {"ok": False, "error": {"code": "internal_error"}, "id": 9}
        for reply, want in (
            ({"ok": True}, {"ok": True, "id": 9}), ({"ok": True, "id": 3}, {"ok": True, "id": 3}), ([1], broken),
            ({"error": BUSY}, {"error": {**BUSY, "layer": "handler", "delivered": True}, "id": 9}),
            ({"n": float("inf")}, broken), ({"n": object()}, broken), (KeyError("secret"), broken),
            ({"p": "x" * 200}, {"ok": False, "error": {"code": "response_too_large"}, "id": 9}),
        ):
            srv = self.server(mock.Mock(side_effect=[reply]), max_frame_bytes=120)
            sock = self.take(srv, _Sock(wire({"id": 9}), b""))
            self.settle(srv)
            self.assertEqual(([want], 1), (sock.frames(), sock.closed), str(reply)[:40])


class ClientContracts(_Case):
    def client(self, *script, **peer) -> unix.UnixControlClient:
        self.next_sock = _Sock(*script, **peer)
        return unix.UnixControlClient(SOCK, peer_cred=lambda sock: sock.cred, timeout_s=5.0)

    def test_any_reply_that_is_not_this_requests_ends_the_client(self) -> None:
        share = {"ok": False, "error": {**BUSY, "reason": "reading_full", "detail": "words"}}
        self.assertEqual({**PONG, "id": 1}, outcome(self.client(wire({**PONG, "id": 1})).request, {"id": 1}))
        for reply, want in (
            (wire({"id": 2}), "FrameError: reply_id_mismatch"), (wire(PONG), "FrameError: reply_id_mismatch"),
            (wire({"id": True}), "FrameError: reply_id_mismatch"), (b"", "ConnectionError: server closed"),
            (wire({"ok": False, "error": BUSY}), "TransportBusy: busy"), (unix.NOT_ADMITTED_FRAME, "PeerNotAdmitted: "),
            (wire(share), "TransportBusy: words"), (wire({**share, "id": 2}), "FrameError: reply_id_mismatch"),
        ):
            client = self.client(reply)
            self.refuses(f"^{want}", client.request, {"id": 1})
            self.refuses("^ConnectionError: client closed", client.request, {"id": 1})
            self.assertEqual((1, wire({"id": 1})), (self.next_sock.closed, bytes(self.next_sock.out)))
        self.refuses("^PeerRefused: peer uid 502 is not 501", self.client, uid=THEIRS)
        self.assertEqual((b"", 1), (bytes(self.next_sock.out), self.next_sock.closed))

    def test_the_reply_is_bounded_whole_and_a_refusal_sent_before_the_write_is_found(self) -> None:
        client = self.client(*(bytes([byte]) for byte in wire(PONG)), clock=self.clock)
        self.assertEqual(LATE, outcome(client.request, PING))
        self.assertEqual([5.0, 5.0, 5.0, 4.0, 3.0, 2.0, 1.0], self.next_sock.modes)
        for error, want, reads in ((BrokenPipeError("gone"), "TransportBusy", 2), (TimeoutError("full"), "TimeoutError", 0)):
            self.refuses(f"^{want}", self.client(unix.BUSY_FRAME, fail=error).request, PING)
            self.assertEqual((reads, 1), (len(self.next_sock.asked), self.next_sock.closed))


class ContentionContracts(_Case):
    def test_requests_from_many_threads_on_one_client_never_cross(self) -> None:
        meeting, self.next_sock = _Meeting(2), _Sock()
        self.next_sock.sendall = lambda data: (meeting.enter(), self.next_sock.script.append(bytes(data)))
        client = unix.UnixControlClient(SOCK, peer_cred=lambda peer: peer.cred)
        got = together(*(lambda n=n: client.request({"id": n}) for n in range(4)))
        self.assertEqual(([{"id": n} for n in range(4)], 0), (got, meeting.overlaps))

    def test_the_share_count_is_taken_and_given_by_one_thread_at_a_time(self) -> None:
        class Held(dict):
            def get(self, *args): return (super().get(*args), meeting.enter())[0]

        meeting, srv = _Meeting(2), self.server(priority=bool, reserved_connections=3, reserved_local=1, reserved_per_peer=1)
        srv._peer_held = Held()
        got = together(*(lambda peer=peer: srv._take_share(peer) for peer in "aabb"))
        self.assertEqual((2, 0, {"a": 1, "b": 1}), (got.count(None), meeting.overlaps, srv.peer_shares))
        together(*(lambda peer=peer: srv._give_share(peer) for peer in "ab"))
        self.assertEqual((0, {}), (meeting.overlaps, srv.peer_shares))

    def test_the_last_worker_out_closes_the_listener_once_and_only_then_lets_go_the_lock(self) -> None:
        def handler(_message, conn):
            inside.wait(WAIT)
            if early:
                srv.release_lock()
            srv.close()  # every worker asks at once, from inside its own request
            inside.wait(WAIT)
            if conn.conn_id == 4:  # the last one out: the others have retired, and nothing is closed
                for sock in socks[:3]:
                    self.settle(srv, sock)
                self.seen.append(list(self.posix.log))
            return dict(PONG)

        for early in (False, True):  # early: and another server's socket is at our path by now, which is left alone
            self.posix.add(HOME, DIR | 0o700)
            self.posix.add(SOCK, SOCKET | 0o600)
            self.posix.log, self.seen, inside, listener = [], [], threading.Barrier(4), _Sock()
            srv, socks = self.server(handler, max_connections=4), [_Sock(wire(PING)) for _ in range(4)]
            srv._sock, srv._bound, listener.log = listener, (1, self.posix.nodes[SOCK].st_ino - early), self.posix.log
            srv._lock_fd = self.posix.open(LOCK, self.posix.O_CREAT)
            self.take(srv, *socks)
            self.settle(srv)
            want = [("close",), *[("unlink", SOCK)] * (not early), ("release", HOME), ("release", LOCK)]
            self.assertEqual(([[]], want), (self.seen, self.posix.log))
            self.assertEqual(([1] * 4, set(), {}), ([sock.closed for sock in socks], srv._workers, srv._worker_conns))


if __name__ == "__main__":
    unittest.main()
