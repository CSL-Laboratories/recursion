"""Test helpers for the MCP client: a scripted stub server and a call run on a thread, both in the test's own
process. Nothing here starts a process or opens a socket; the streams are pipes made with ``os.pipe``.

Hang guard: every wait gives up after ``HANG_GUARD_S`` so that a client that never answers fails the test
instead of hanging the suite. No test passes or fails by timing; ``SHORT`` waits only show that something
has NOT happened.
"""

from __future__ import annotations

import json
import os
import queue
import threading
import time
from typing import Any, Callable

from recursion_core.control.mcp.client import LEGACY_PROTOCOL, McpClient

# A cut run may shorten it (MCP_CLIENT_TEST_HANG_GUARD_S); a broken cut then fails sooner, never a correct run.
HANG_GUARD_S = float(os.environ.get("MCP_CLIENT_TEST_HANG_GUARD_S", "30"))
SHORT = 0.3


class StubServer:
    """The server's side of two pipes: ``next`` is the client's next message, ``send`` writes one line."""

    def __init__(self) -> None:
        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        self.client_in = os.fdopen(s2c_r, "rb")   # the client reads the server's output here
        self.client_out = os.fdopen(c2s_w, "wb")  # the client writes the server's input here
        self._from_client = os.fdopen(c2s_r, "rb")
        self._to_client = os.fdopen(s2c_w, "wb")
        self._lines: queue.Queue = queue.Queue()
        self._stalled = threading.Event()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        for line in self._from_client:
            self._lines.put(json.loads(line))
            if self._stalled.is_set():
                return  # a server that stops reading its input (the pipe fills)
        self._lines.put(None)  # end of input: the client shut the server's input

    def stall(self) -> None:
        self._stalled.set()

    def shut_input(self) -> None:
        """After ``stall`` and one more line: shut the server's input, so the client's next write fails."""

        self._reader.join(HANG_GUARD_S)
        self._from_client.close()

    def next(self, timeout: float = HANG_GUARD_S) -> Any:
        return self._lines.get(timeout=timeout)

    def expect(self, test, method: str) -> dict:
        message = self.next()
        test.assertIsInstance(message, dict, f"waiting for {method}")
        test.assertEqual(method, message.get("method"), message)
        return message

    def send(self, message: dict) -> None:
        self.send_bytes((json.dumps(message) + "\n").encode())

    def send_bytes(self, data: bytes) -> None:
        self._to_client.write(data)
        self._to_client.flush()

    def answer(self, request: dict, result: dict) -> None:
        self.send({"jsonrpc": "2.0", "id": request["id"], "result": result})

    def end_output(self) -> None:
        self._to_client.close()

    def close(self) -> None:
        """Shut every stream without waiting on a lock another thread holds: while the stub still reads, the
        client's output is shut first (the stub reads end of input); once the stub has stopped reading, its
        input is shut first (a client writer blocked on the full pipe then fails)."""

        reading = self._reader.is_alive()
        order = ((self._to_client, self.client_out, "join", self._from_client, self.client_in) if reading
                 else (self._to_client, self._from_client, self.client_out, self.client_in))
        for stream in order:
            if stream == "join":
                self._reader.join(HANG_GUARD_S)
                continue
            try:
                stream.close()
            except Exception:  # noqa: BLE001 - already shut by the client or the test
                pass



class JamStub(StubServer):
    """A stub server that can pause reading after a chosen line count so the client's writer stays inside one write.

    Instead of clearing an event while the reader thread is looping back from ``_lines.put`` to ``readline``,
    ``jam`` caps the cumulative number of lines the reader may start reading at ``_reads_done + 1``. Whether the
    reader has already entered ``readline`` for ``"first"`` or has not yet reached the gate, it reads ``"first"``
    and then parks deterministically before reading ``"jam"``.
    """

    def __init__(self) -> None:
        self._gate = threading.Condition()
        self._reads_started = 0
        self._reads_done = 0
        self._allow_up_to: int | None = None
        super().__init__()

    def _read(self) -> None:
        while True:
            with self._gate:
                if not self._gate.wait_for(
                    lambda: self._allow_up_to is None or self._reads_started < self._allow_up_to,
                    HANG_GUARD_S,
                ):
                    return
                self._reads_started += 1
            line = self._from_client.readline()
            if not line:
                self._lines.put(None)
                return
            message = json.loads(line)
            with self._gate:
                self._reads_done += 1
            self._lines.put(message)

    def _unblock(self) -> None:
        with self._gate:
            self._allow_up_to = None
            self._gate.notify_all()

    def close(self) -> None:
        self._unblock()
        super().close()

    def jam(self, test, client, *, blob_bytes: int = 1024 * 1024, wait_writer: bool = False) -> None:
        """Allow exactly one more call (``"first"``), then park before reading the 1 MiB ``"jam"`` call."""

        with self._gate:
            self._allow_up_to = self._reads_done + 1
            self._gate.notify_all()
        test.addCleanup(self._unblock)
        client.begin_call("first")
        test.assertEqual("first", self.expect(test, "tools/call")["params"]["name"])
        client.begin_call("jam", {"blob": "x" * blob_bytes})
        if wait_writer:
            ends = time.monotonic() + HANG_GUARD_S
            while True:
                with client._cond:
                    taken = not client._outbox
                if taken:
                    return
                if time.monotonic() > ends:
                    test.fail("the writer did not take the jam")
                time.sleep(0.01)

    def resume(self, test) -> None:
        """Read again: the rest of the write under way comes first."""

        self._unblock()
        test.assertEqual("jam", self.expect(test, "tools/call")["params"]["name"])

class InThread:
    """``fn()`` run on a thread of its own; ``get`` gives its value or raises what it raised."""

    def __init__(self, fn: Callable[[], Any]) -> None:
        self._done = threading.Event()
        self._value: Any = None
        self._error: BaseException | None = None
        threading.Thread(target=self._run, args=(fn,), daemon=True).start()

    def _run(self, fn: Callable[[], Any]) -> None:
        try:
            self._value = fn()
        except BaseException as exc:  # noqa: BLE001 - handed to get()
            self._error = exc
        finally:
            self._done.set()

    def finished(self, timeout: float = SHORT) -> bool:
        return self._done.wait(timeout)

    def get(self, timeout: float = HANG_GUARD_S) -> Any:
        if not self._done.wait(timeout):
            raise AssertionError("the call did not finish within the hang guard")
        if self._error is not None:
            raise self._error
        return self._value



class Records:
    """An ``on_record`` collector that lets a test wait for records handed over after a caller is woken."""

    def __init__(self) -> None:
        self._records: list = []
        self._cond = threading.Condition()

    def __call__(self, record: dict) -> None:
        with self._cond:
            self._records.append(record)
            self._cond.notify_all()

    def named(self, code: str) -> list:
        with self._cond:
            return [r for r in self._records if r.get("record") == code]

    def wait(self, code: str, count: int = 1, timeout: float = HANG_GUARD_S) -> bool:
        with self._cond:
            return self._cond.wait_for(
                lambda: sum(1 for r in self._records if r.get("record") == code) >= count,
                timeout,
            )

    def wait_any(self, count: int = 1, timeout: float = HANG_GUARD_S) -> bool:
        with self._cond:
            return self._cond.wait_for(lambda: len(self._records) >= count, timeout)

    def all(self) -> list:
        with self._cond:
            return list(self._records)


def send_all(test, stub: StubServer, messages, guard_s: float = HANG_GUARD_S) -> None:
    """Write ``messages`` to the client from a thread of their own, held to the hang guard.

    A flood sent on the test's own thread blocks in the full pipe when the client has stopped reading, and the
    hang guard never starts. Here a client that does not take every line within ``guard_s`` fails the test; its
    end of the pipe is then shut, so the blocked write fails and the sending thread ends (no stream lock is left
    held for the cleanups)."""

    def send() -> None:
        for message in messages:
            stub.send(message)

    sending = InThread(send)
    if sending.finished(guard_s):
        sending.get(0)
        return
    stub.client_in.close()  # the client stopped reading: the write under way fails and the sender ends
    sending.finished(guard_s)
    test.fail(f"the client did not read the messages within the hang guard ({guard_s} s)")


def make_client(test, **kwargs: Any) -> tuple[McpClient, StubServer]:
    stub = StubServer()
    client = McpClient(stub.client_in, stub.client_out, **kwargs)
    test.addCleanup(stub.close)
    test.addCleanup(stub.end_output)
    test.addCleanup(client.close)
    return client, stub


def open_session(test, client: McpClient, stub: StubServer, version: str = LEGACY_PROTOCOL,
                 capabilities: dict | None = None) -> dict:
    """``open`` answered with ``version``; checks that ``notifications/initialized`` follows."""

    opening = InThread(client.open)
    request = stub.expect(test, "initialize")
    stub.answer(request, {"protocolVersion": version, "capabilities": capabilities or {"tools": {}},
                          "serverInfo": {"name": "stub", "version": "1"}})
    stub.expect(test, "notifications/initialized")
    return opening.get()
