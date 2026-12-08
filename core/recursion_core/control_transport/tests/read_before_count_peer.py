"""A client process of test_read_before_count: one role, its own connections to the control socket, one JSON line.

Run by that module only, as ``python read_before_count_peer.py <role> <socket> <ready file> <end file> <params>``
(params: a JSON object). It starts nothing, imports nothing of the product and stops by itself: when the end file
exists or its own ``seconds`` have passed, whichever is first. Roles:

* ``silent``: opens ``held`` connections and keeps them; opens ``reopen`` more and opens them again every
  ``every`` seconds; sends nothing on any of them. At the end it reports, for each connection it opened, in the
  order opened, how it ended: ``open``, ``closed`` (no frame), or the reason of the frame it was sent.
* ``half``: ``n`` connections each send a header announcing ``announce`` bytes and ``send`` of them, and hold.
* ``drip``: ``n`` connections each send one byte of a frame every ``every`` seconds, round by round.
* ``probe``: one Stop (``run.stop``, ``relayed_for`` = ``key`` unless null) on a connection of its own every
  ``every`` seconds; reports each outcome and its milliseconds.
* ``burst``: opens ``n`` connections at once from one thread, each connect not waiting; reports how many were
  refused at connect, then sends a Stop on each one that connected and reports what came back.
"""
import json
import os
import select
import socket
import struct
import sys
import time

HEADER = struct.Struct(">I")


def frame(message):
    body = json.dumps(message, separators=(",", ":")).encode("utf-8")
    return HEADER.pack(len(body)) + body


def stop_frame(i, key):
    message = {"op": "control", "method": "run.stop", "params": {"run_id": f"run-{i}"}, "id": f"q{i}"}
    if key is not None:
        message["relayed_for"] = key
    return frame(message)


def read_reply(sock, deadline):
    data = b""
    while True:
        need = HEADER.size if len(data) < HEADER.size else HEADER.size + HEADER.unpack_from(data)[0]
        if len(data) >= need and len(data) >= HEADER.size:
            return json.loads(data[HEADER.size:need])
        left = deadline - time.monotonic()
        if left <= 0:
            return "timeout"
        sock.settimeout(left)
        try:
            chunk = sock.recv(need - len(data))
        except (TimeoutError, socket.timeout):
            return "timeout"
        except OSError as exc:
            return f"io:{type(exc).__name__}"
        if not chunk:
            return "closed"
        data += chunk


def outcome(reply):
    if isinstance(reply, str):
        return reply
    if reply.get("ok"):
        return "ok"
    error = reply.get("error") or {}
    return f"{error.get('code')}:{error.get('reason', '-')}"


def connect(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)
    return sock


def ended(sock):
    """How a held connection ended, without waiting: open, closed, or the frame's reason."""
    ready, _, _ = select.select([sock], [], [], 0)
    if not ready:
        return "open"
    reply = read_reply(sock, time.monotonic() + 0.5)
    return outcome(reply) if not isinstance(reply, str) else reply


def main():
    role, path, ready_file, end_file = sys.argv[1:5]
    params = json.loads(sys.argv[5])
    end = time.monotonic() + min(float(params.get("seconds", 10)), 60.0)

    def going():
        return time.monotonic() < end and not os.path.exists(end_file)

    def ready():
        with open(ready_file, "w") as f:
            f.write("ready")

    result = {"role": role, "pid": os.getpid()}
    if role == "silent":
        opened = []
        for _ in range(params.get("held", 0)):
            opened.append(connect(path))
            time.sleep(params.get("gap", 0))
        extra = [connect(path) for _ in range(params.get("reopen", 0))]
        opened += extra
        ready()
        renewed = time.monotonic()
        while going():
            if extra and time.monotonic() - renewed >= params["every"]:
                for sock in extra:
                    sock.close()
                extra = [connect(path) for _ in range(params["reopen"])]
                opened += extra
                renewed = time.monotonic()
            time.sleep(0.01)
        result["ends"] = [ended(sock) if sock.fileno() >= 0 else "closed_by_us" for sock in opened]
        result["opened"] = len(opened)
    elif role in ("half", "drip"):
        socks = [connect(path) for _ in range(params["n"])]
        if role == "half":
            for sock in socks:
                sock.sendall(HEADER.pack(params["announce"]) + b"x" * params["send"])
            ready()
            while going():
                time.sleep(0.01)
        else:
            body = frame({"op": "control", "method": "run.status", "params": {}, "pad": "x" * params["pad"]})
            ready()
            at = 0
            while going() and at < len(body):
                for sock in socks:
                    try:
                        sock.send(body[at:at + 1])
                    except OSError:
                        pass
                at += 1
                time.sleep(params["every"])
        result["ends"] = [ended(sock) for sock in socks]
    elif role == "probe":
        key = params.get("key")
        outcomes = []
        ready()
        i = 0
        while going():
            began = time.perf_counter()
            i += 1
            try:
                sock = connect(path)
            except OSError as exc:
                outcomes.append([f"connect:{type(exc).__name__}", 0.0])
            else:
                with sock:
                    try:
                        sock.sendall(stop_frame(i, key))
                        reply = read_reply(sock, time.monotonic() + params.get("wait", 5.0))
                    except OSError as exc:
                        reply = f"io:{type(exc).__name__}"
                outcomes.append([outcome(reply), round((time.perf_counter() - began) * 1000, 2)])
            rest = params["every"] - (time.perf_counter() - began)
            if rest > 0:
                time.sleep(rest)
        result["outcomes"] = outcomes
    elif role == "burst":
        socks, refused = [], 0
        for _ in range(params["n"]):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.setblocking(False)
            try:
                sock.connect(path)
            except BlockingIOError:
                refused += 1
                sock.close()
                continue
            socks.append(sock)
        result["refused_at_connect"] = refused
        result["connected"] = len(socks)
        ready()
        answers = {}
        for i, sock in enumerate(socks):
            sock.setblocking(True)
            try:
                sock.sendall(stop_frame(i, None))
            except OSError:
                pass
        deadline = time.monotonic() + params.get("wait", 10.0)
        for sock in socks:
            reply = read_reply(sock, deadline)
            key = outcome(reply)
            answers[key] = answers.get(key, 0) + 1
            sock.close()
        result["answers"] = answers
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
