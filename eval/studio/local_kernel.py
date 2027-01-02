"""Run a sealed suite against a model served on this machine's loopback interface.

The client speaks the streaming chat-completions protocol that local servers share, over plain HTTP to
a loopback address and nothing else. Before any prompt is sent, ``routes.local_serving_guard`` must
accept the address (and the serving runtime, when the caller names one), and
``routing.privacy_cost_router`` must choose the local lane for every sample while it refuses every lane
that would leave the machine. After connecting, the peer address itself must be loopback.

``run_suite`` uses a bounded worker pool. Samples are planned, routed and reported in one canonical
order, and the report holds no time, port, worker count or completion order. Against an endpoint that
answers a given prompt and seed the same way each time, 1 worker and 16 workers therefore write the
same bytes. ``StubModelServer`` is such an endpoint: a real HTTP server on an ephemeral loopback port
with scripted answers.
"""
from __future__ import annotations

import hashlib
import http.client
import importlib
import ipaddress
import json
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from fractions import Fraction
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from urllib.parse import urlsplit

from eval import REPO_ROOT
from eval.competition.receipt import canonical_json
from eval.record import loads
from eval.studio import grader_bridge as bridge
from eval.studio.propositions import ERROR, TIMEOUT, Sample, SystemProposition, score

RUN_SCHEMA = "csl-studio-run/1"
SUITE_SCHEMA = "csl-studio-suite/1"
E_STUDIO_ENDPOINT = "E_STUDIO_ENDPOINT"
E_STUDIO_ROUTE = "E_STUDIO_ROUTE"
E_STUDIO_SUITE = "E_STUDIO_SUITE"
LOCAL_LANE = "local-loopback"
MAX_WORKERS, MAX_SAMPLES = 64, 65_536
MAX_PROMPT_BYTES, MAX_REPLY_BYTES, MAX_OUTPUT_TOKENS = 500_000, 8 << 20, 4096
# The files that decide a grade. A run during which one of them changes is quarantined whole.
HARNESS_FILES = ("eval/competition/receipt.py", "eval/passk.py", "eval/record.py",
                 "eval/studio/grader_bridge.py", "eval/studio/local_kernel.py", "eval/studio/propositions.py")


class KernelError(RuntimeError):
    """A typed refusal; ``code`` is stable."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


class _ReplyError(Exception):
    """One sample's endpoint failure, named by a word that is the same on every run."""


def _core(name: str):
    """A ``recursion_core`` module, from this checkout's ``core/`` when the package is not installed."""
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError as exc:
        if exc.name != "recursion_core":
            raise
    sys.path.insert(0, str(REPO_ROOT / "core"))
    return importlib.import_module(name)


@dataclass(frozen=True, slots=True)
class StudioTask:
    task_id: str
    prompt: str
    grader: bridge.GraderSpec

    def to_dict(self) -> dict:
        return {"task_id": self.task_id, "prompt": self.prompt, "grader": self.grader.to_dict()}


def _ordered(tasks: Iterable[StudioTask]) -> tuple[StudioTask, ...]:
    rows = tuple(sorted(tasks, key=lambda task: task.task_id))
    if not rows or len({task.task_id for task in rows}) != len(rows):
        raise KernelError(E_STUDIO_SUITE, "expected at least one task and unique task ids")
    if any(len(task.prompt.encode("utf-8", "surrogatepass")) > MAX_PROMPT_BYTES for task in rows):
        raise KernelError(E_STUDIO_SUITE, "a prompt is too long")
    return rows


def suite_sha256(tasks: Iterable[StudioTask]) -> str:
    """One digest over every prompt and grader, so a sealed proposition fixes both."""
    return hashlib.sha256(canonical_json([task.to_dict() for task in _ordered(tasks)])).hexdigest()


def load_suite(raw: bytes) -> tuple[StudioTask, ...]:
    try:
        data = loads(raw)
        if set(data) != {"schema", "tasks"} or data["schema"] != SUITE_SCHEMA:
            raise ValueError("expected schema and tasks")
        tasks = []
        for row in data["tasks"]:
            if set(row) != {"task_id", "prompt", "grader"} or type(row["prompt"]) is not str:
                raise ValueError("expected task_id, prompt and grader")
            tasks.append(StudioTask(row["task_id"], row["prompt"], bridge.GraderSpec(**row["grader"])))
        return _ordered(tasks)
    except (ValueError, TypeError, bridge.GraderError) as exc:
        raise KernelError(E_STUDIO_SUITE, f"unreadable suite ({exc})") from None


def propose(tasks: Iterable[StudioTask], *, proposition_id: str, claim: str, model_id: str, attempts: int,
            k: int, threshold: Fraction, metric: str = "pass_hat_k") -> SystemProposition:
    rows = _ordered(tasks)
    return SystemProposition(proposition_id, claim, model_id, suite_sha256(rows),
                             tuple(task.task_id for task in rows), attempts, k, threshold, metric)


@dataclass(frozen=True, slots=True)
class Endpoint:
    host: str
    port: int
    path: str

    @classmethod
    def admit(cls, base_url: str, *, runtime: str | None = None, runtime_version: str = "") -> Endpoint:
        """Accept a plain HTTP loopback address, asking the serving guard, or refuse it with the guard's code."""
        try:
            parts = urlsplit(base_url)
            host, port = parts.hostname or "", parts.port or 80
        except ValueError:
            raise KernelError(E_STUDIO_ENDPOINT, "unreadable URL") from None
        if parts.scheme != "http" or "@" in parts.netloc or parts.query or parts.fragment:
            raise KernelError(E_STUDIO_ENDPOINT, "expected http://LOOPBACK:PORT/PATH")
        guard = _core("recursion_core.routes.local_serving_guard")
        if runtime is None:
            decision = guard.validate_bind_and_host(host, parts.netloc)
        else:
            decision = guard.check(guard.ServingConfig(runtime=runtime, runtime_version=runtime_version,
                                                       bind_host=host, host_header=parts.netloc))
        if not decision.ok:
            raise KernelError(decision.code, decision.detail)
        return cls(host, port, parts.path.rstrip("/") + "/chat/completions")


class _DeadlineSocket(socket.socket):
    """A socket whose blocking calls share one deadline, so a peer that trickles bytes gains no time.

    ``makefile`` is inherited: the reader it returns fills its buffer through this ``recv_into``.
    """

    deadline = 0.0  # until the owner sets it, every call is already too late

    def _armed(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self.settimeout(left)
        return super()

    def connect(self, *args):
        return self._armed().connect(*args)

    def recv(self, *args):
        return self._armed().recv(*args)

    def recv_into(self, *args):
        return self._armed().recv_into(*args)

    def send(self, *args):
        return self._armed().send(*args)

    def sendall(self, *args):
        return self._armed().sendall(*args)


def _dial(endpoint: Endpoint, deadline: float) -> _DeadlineSocket:
    """Connect within the deadline. ``http.client`` would give each address of ``localhost`` the full time."""
    failure = OSError("no address")
    for family, kind, proto, _, where in socket.getaddrinfo(endpoint.host, endpoint.port, type=socket.SOCK_STREAM):
        sock = _DeadlineSocket(family, kind, proto)
        sock.deadline = deadline
        try:
            sock.connect(where)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # as http.client does
            return sock
        except OSError as exc:
            sock.close()
            failure = exc
    raise failure


def _deltas(response, deadline: float):
    """Each event's JSON until ``[DONE]``. A stream that ends without it was cut, whatever it held."""
    pending, total = b"", 0
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError
        chunk = response.read1(65_536)
        total += len(chunk)
        if not chunk:
            raise _ReplyError("truncated_stream")
        if total > MAX_REPLY_BYTES:
            raise _ReplyError("oversized_stream")
        *lines, pending = (pending + chunk).split(b"\n")
        for line in lines:
            if line.startswith(b"data:"):
                data = line[5:].strip()
                if data == b"[DONE]":
                    return
                yield loads(data)


def ask(endpoint: Endpoint, model_id: str, prompt: str, seed: int, timeout_s: float) -> tuple[str, int]:
    """One streamed completion: its content, and how many bytes came in a separate reasoning field."""
    deadline = time.monotonic() + timeout_s
    body = json.dumps({"model": model_id, "messages": [{"role": "user", "content": prompt}], "seed": seed,
                       "max_tokens": MAX_OUTPUT_TOKENS, "stream": True}).encode("ascii")
    connection = http.client.HTTPConnection(endpoint.host, endpoint.port)
    try:
        connection.sock = _dial(endpoint, deadline)
        if not ipaddress.ip_address(connection.sock.getpeername()[0]).is_loopback:
            raise _ReplyError("peer_not_loopback")  # the name resolved elsewhere, and nothing was sent
        connection.request("POST", endpoint.path, body, {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise _ReplyError(f"http_{response.status}")
        text, chars, reasoning = [], 0, 0
        for event in _deltas(response, deadline):
            for choice in event.get("choices") or ():
                delta = choice.get("delta") or {}
                text.append(delta.get("content") or "")
                chars += len(text[-1])
                if chars > bridge.MAX_ANSWER_CHARS:  # the grader would refuse it and end the whole run
                    raise _ReplyError("oversized_answer")
                hidden = delta.get("reasoning_content") or delta.get("reasoning") or ""
                reasoning += len(hidden.encode("utf-8", "surrogatepass"))
        return "".join(text), reasoning
    except (ValueError, AttributeError, TypeError):
        raise _ReplyError("malformed_reply") from None
    finally:
        connection.close()


def route_samples(model_id: str, tasks: Iterable[StudioTask], attempts: int, sensitivity: str) -> tuple:
    """Reserve the local lane for every sample, in canonical order, before any worker starts.

    Routing from the workers would let one failed sample open the lane's breaker for whichever sample came
    next. The two other lanes stand for the classes an air-gapped run must never reach. They have no address.
    """
    routing = _core("recursion_core.routing.privacy_cost_router")
    privacy, free, paid = routing.LanePrivacy, routing.Rates("0", "0", "0"), routing.Rates("1", "1", "1")
    name = "model-" + hashlib.sha256(model_id.encode("utf-8")).hexdigest()[:16]
    lanes = (routing.Lane(LOCAL_LANE, privacy.LOCAL_ZERO_EGRESS, name, free, context_window=1_000_000),
             routing.Lane("remote-subscription", privacy.SUBSCRIPTION_PUBLIC_ONLY, name, paid),
             routing.Lane("remote-zdr", privacy.BYOK_ZDR_CONTRACT, name, paid))
    router = routing.PrivacyCostRouter(lanes, air_gapped=True, session_budget_usd="0", max_in_flight=MAX_SAMPLES,
                                       reservation_ttl_ns=7 * 86_400 * 10 ** 9)
    receipts, decisions = [], set()
    try:
        level = routing.parse_sensitivity(sensitivity)
        for task in tasks:
            size = len(task.prompt.encode("utf-8", "surrogatepass"))  # a token is at least one byte
            for _ in range(attempts):
                receipts.append(router.route(routing.Request(f"sample-{len(receipts)}", level, size, MAX_OUTPUT_TOKENS)))
                row = receipts[-1].to_dict()
                del row["request_id"], row["decided_at"]  # the only fields that differ between samples
                decisions.add(canonical_json(row))
    except (ValueError, routing.NoCompliantLaneError, routing.PrivacyBoundaryError) as exc:
        raise KernelError(E_STUDIO_ROUTE, str(exc)) from None
    decision = loads(decisions.pop())
    if decisions or decision["selected_lane"] != LOCAL_LANE:
        raise KernelError(E_STUDIO_ROUTE, "a sample was not routed to the local lane")
    return router, receipts, decision


def run_suite(proposition: SystemProposition, tasks: Iterable[StudioTask], base_url: str, *, workers: int = 1,
              timeout_s: float = 60.0, runtime: str | None = None, runtime_version: str = "",
              sensitivity: str = "PRIVATE_REPO",
              judge: Callable[[StudioTask, str], bridge.AdvisoryJudgeResult] | None = None,
              harness: bridge.HarnessSeal | None = None) -> dict:
    """Run every planned attempt once and return the canonical report. No attempt is retried or left out."""
    if type(workers) is not int or not 1 <= workers <= MAX_WORKERS:
        raise KernelError(E_STUDIO_SUITE, f"workers must be from 1 to {MAX_WORKERS}")
    proposition.verify()
    tasks, model_id = _ordered(tasks), proposition.model_id
    if suite_sha256(tasks) != proposition.suite_sha256 or tuple(t.task_id for t in tasks) != proposition.task_ids:
        raise KernelError(bridge.E_GRADER_TAMPER_QUARANTINE, "the prompts or graders are not the sealed ones")
    if len(tasks) * proposition.attempts > MAX_SAMPLES:
        raise KernelError(E_STUDIO_SUITE, "too many samples")
    harness = bridge.HarnessSeal.capture(REPO_ROOT, HARNESS_FILES) if harness is None else harness
    sealed = {task.task_id: task.grader.sha256() for task in tasks}
    endpoint = Endpoint.admit(base_url, runtime=runtime, runtime_version=runtime_version)
    router, receipts, decision = route_samples(model_id, tasks, proposition.attempts, sensitivity)

    def attempt(job: tuple[StudioTask, int]) -> tuple[bridge.FinalVerdict | None, str, int]:
        task, seed = job
        try:
            text, reasoning = ask(endpoint, model_id, task.prompt, seed, timeout_s)
        except TimeoutError:
            return None, "timeout", 0
        except _ReplyError as exc:
            return None, str(exc), 0
        except (OSError, http.client.HTTPException):
            return None, "connection", 0
        grade = bridge.grade_answer(text, task.grader, sealed_sha256=sealed[task.task_id])
        opinion = None if judge is None else judge(task, bridge.strip_reasoning(text)[0])
        return bridge.apply_advisory(grade, opinion, subject_model=model_id), "", reasoning

    jobs = [(task, seed) for task in tasks for seed in range(proposition.attempts)]
    with ThreadPoolExecutor(workers, thread_name_prefix="studio") as pool:
        results = list(pool.map(attempt, jobs))
    changed = ", ".join(harness.changed())
    samples, rows = [], []
    for (task, seed), receipt, (final, failure, reasoning) in zip(jobs, receipts, results, strict=True):
        router.complete(receipt, success=final is not None)
        if final is not None and changed:
            grade = replace(final.grade, status=bridge.QUARANTINED, code=bridge.E_GRADER_TAMPER_QUARANTINE,
                            detail="harness files were written: " + changed)
            final = bridge.FinalVerdict(grade, grade.status, True, final.advisory)
        outcome = final.outcome if final is not None else TIMEOUT if failure == "timeout" else ERROR
        samples.append(Sample(task.task_id, seed, outcome))
        rows.append({"task_id": task.task_id, "attempt": seed, "outcome": outcome, "endpoint_failure": failure or None,
                     "reasoning_field_bytes": reasoning, "verdict": None if final is None else final.to_dict()})
    report = {"schema": RUN_SCHEMA, "proposition": proposition.to_dict(), "runtime": runtime, "route": decision,
              "samples": rows, "score": score(proposition, samples)}
    return {**report, "report_sha256": hashlib.sha256(canonical_json(report)).hexdigest()}


@dataclass(frozen=True, slots=True)
class ScriptedReply:
    """What the stub server sends. ``complete`` False cuts the stream before its end marker."""

    text: str = ""
    reasoning: str = ""
    status: int = 200
    complete: bool = True
    delay_s: float = 0.0


class _StubHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        pass

    def do_POST(self) -> None:
        size = self.headers.get("Content-Length", "")
        guard = _core("recursion_core.routes.local_serving_guard")
        if not guard.validate_bind_and_host(self.server.server_address[0], self.headers.get("Host", "")).ok:
            return self.send_error(403)  # a page in a browser can reach loopback, but not with a loopback Host
        if self.path != "/v1/chat/completions" or not size.isdecimal() or int(size) > 4 * MAX_PROMPT_BYTES:
            return self.send_error(404)
        reply = self.server.respond(json.loads(self.rfile.read(int(size))))
        if self.server.closing.wait(reply.delay_s) or reply.status != 200:
            return self.send_error(reply.status if reply.status != 200 else 503)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        middle = len(reply.text) // 2  # two events, so a tag can be split between them
        for delta in ({"reasoning_content": reply.reasoning}, {"content": reply.text[:middle]},
                      {"content": reply.text[middle:]}):
            self.wfile.write(b"data: " + json.dumps({"choices": [{"index": 0, "delta": delta}]}).encode() + b"\n\n")
        if reply.complete:
            self.wfile.write(b"data: [DONE]\n\n")


class StubModelServer(ThreadingHTTPServer):
    """A real HTTP server on ``127.0.0.1`` and an ephemeral port. Use it as a context manager."""

    daemon_threads = True
    request_queue_size = 128

    def __init__(self, respond: Callable[[dict], ScriptedReply]) -> None:
        self.respond, self.closing = respond, threading.Event()
        super().__init__(("127.0.0.1", 0), _StubHandler)
        self.base_url = f"http://127.0.0.1:{self.server_port}/v1"
        self._thread = threading.Thread(target=self.serve_forever, args=(0.02,), name="studio-stub", daemon=True)

    def server_bind(self) -> None:
        TCPServer.server_bind(self)  # HTTPServer's own version looks the address up in DNS
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address) -> None:
        pass  # a client that timed out has closed its end

    def __enter__(self) -> StubModelServer:
        _core("recursion_core.routes.local_serving_guard")  # imported before the handler threads need it
        self._thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.closing.set()
        self.shutdown()
        self._thread.join()
        self.server_close()
