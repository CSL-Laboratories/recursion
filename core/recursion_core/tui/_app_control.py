"""Control requests, run snapshots, condition edges and shutdown of the TUI client."""

from __future__ import annotations

import time
from collections.abc import Mapping
from functools import partial

from recursion_core.tui import protocol as p
from recursion_core.tui import sessions as s
from recursion_core.tui.sanitize import field


def _fmt(params: Mapping) -> str:
    return " ".join(f"{k}={field(v)}" for k, v in sorted(params.items()))


class _Control:
    # -- lifecycle: opening and attaching are reads; closing sends nothing ----------------------
    def open(self) -> None:
        self._emit("open", "operator", f"open surface={p.SURFACE}: reads run.list; starts nothing")
        for note in self.keymap.notes:  # a binding file that was not used, or a binding it skipped
            self._error(f"key bindings: {field(note)}")
        self.request("run.list", {})

    def attach(self, run_id: str) -> None:
        self._attach_view(run_id)
        self._emit("attach", "operator", f"attach run={field(run_id)}: reads run.status; starts nothing")
        self.request("run.status", {"run_id": run_id})

    def _attach_view(self, run_id: str) -> None:
        """The run the output pane shows. Another run starts at its newest rows with no search: an offset or
        a search kept from the last run would show rows that are not there (reviews 1 of #404, M2 and R4)."""

        if run_id != self.attached or self.pane is not None:  # a transcript's view is not the run's
            self.scroll, self.search = 0, ""
        self.attached = self.selected = run_id
        self.pane = None  # the output pane goes back to the run's output

    def refresh(self) -> None:
        self.request("run.list", {})
        if self.attached:
            self.request("run.status", {"run_id": self.attached})

    @property
    def pending_stops(self) -> tuple[str, ...]:
        """Unique run ids of ``run.stop`` requests sent and not yet answered, in send order."""

        with self._lock:
            return tuple(dict.fromkeys(str(r) for r in self._in_flight_stops))

    def _pending_stop_label(self) -> str:
        pending = tuple(dict.fromkeys(self._in_flight_stops))
        return ", ".join(f"run={field(r)}" for r in pending)

    def _clear_in_flight_stop(self, run_id) -> None:
        try:
            self._in_flight_stops.remove(run_id)
        except ValueError:
            if self._in_flight_stops:
                self._in_flight_stops.pop(0)

    def close(self) -> None:
        """Seal the log, naming any unconfirmed Stops. No further input or answers are accepted."""

        with self._lock:  # a state change already under way finishes first; none starts after this
            if self.closed:
                return
            self.closed = True  # a second call changes nothing: the sealed log refuses its event
            self.closing = False
            self._close_deadline = None
            if self._in_flight_stops:
                text = (f"closed: stop unconfirmed (still in flight for {self._pending_stop_label()}); "
                        f"closing sent nothing; check status to verify")
                self.close_warning = text
            else:
                text = "closed: no request sent; runs keep going and can be reattached"
            self._emit("close", "operator", text)

    def request_close(self, *, now: float | None = None) -> None:
        """Wait up to ``close_stop_wait_ms`` for in-flight Stops. A second quit closes immediately."""

        with self._lock:
            if self.closed:
                return
            if not self._in_flight_stops or self.close_stop_wait_ms == 0 or self.closing:
                self.close()
                return
            self.closing = True
            self.mode, self.stop_target, self.line, self.cursor = "keys", None, "", 0
            self.keymap.pending = ()
            base = time.monotonic() if now is None else now
            self._close_deadline = base + self.close_stop_wait_ms / 1000.0
            self._notice(f"closing: waiting up to {self.close_stop_wait_ms}ms for stop answer "
                         f"({self._pending_stop_label()}); press q or Ctrl+C again to exit now")

    def finish_close_if_due(self, *, now: float | None = None) -> bool:
        """Seal ``close()`` once a deferred quit has settled all Stops or reached its deadline."""

        with self._lock:
            if self.closed or not self.closing:
                return self.closed
            current = time.monotonic() if now is None else now
            if not self._in_flight_stops or (self._close_deadline is not None and current >= self._close_deadline):
                self.close()
                return True
            return False

    def close_wait_remaining(self, *, now: float | None = None) -> float | None:
        """Seconds remaining before a deferred quit deadline, or None when not waiting."""

        with self._lock:
            if self.closed or not self.closing or self._close_deadline is None:
                return None
            current = time.monotonic() if now is None else now
            return max(0.0, self._close_deadline - current)

    # -- requests -------------------------------------------------------------------------------
    def request(self, method: str, params: dict) -> None:
        # Defensive: nothing outside the CLI's method set, and the session reads, leaves the TUI.
        if method not in p.ALLOWED_METHODS and method not in s.SESSION_METHODS:
            raise ValueError(method)
        with self._lock:
            if self.closed or self.closing:
                return
            if method == "run.start" and self.watch_only:
                self._error(f"refused locally: start while watch_only ({self._stale_text()}); refresh first")
                return
            self.in_flight[method] += 1
            done = self.on_answer
            if method == "run.stop":
                self._in_flight_stops.append(params.get("run_id"))
            elif method in ("run.list", "run.status"):
                self._list_seq += 1
                done = partial(done, list_seq=self._list_seq)
            self._emit("request", "operator", f"request {method} {_fmt(params)}".rstrip())
            self.dispatch(method, params, done)

    def on_answer(self, method: str, params: dict, answer: dict, *, list_seq: int | None = None) -> None:
        if not isinstance(answer, Mapping):  # as call_api says of it (review 2 of #405, DeepSeek L1)
            answer = {"code": p.UNAVAILABLE, "detail": "answer_not_object"}
        try:
            code = answer.get("code")  # read before taking the lock: the answer is the caller's object
        except Exception:  # noqa: BLE001 - one that cannot be read is answered as call_api answers it (#405 r3, F2)
            answer = {"code": p.UNAVAILABLE, "detail": "answer_not_object"}
            code = answer["code"]
        try:  # what every frame reads again: a plain copy, made before the lock is taken (#405 r3 F2, r4 R4)
            kept = dict(answer)
        except Exception:  # noqa: BLE001
            kept = {"code": p.UNAVAILABLE, "detail": "answer_not_object"}
        with self._lock:
            if self.closed:  # the TUI ended while the answer was read: it changes nothing
                return
            try:
                self._apply_answer(method, params, answer, code, kept, list_seq)
            except Exception as exc:  # noqa: BLE001 - one answer that cannot be read must not end the loop
                self._error(f"the answer to {method} could not be read ({type(exc).__name__}); it was not taken")
            if method in ("run.list", "run.status") and not (self.in_flight["run.list"] or self.in_flight["run.status"]):
                self._confirmed_stops.clear()
            if self.closing and not self._in_flight_stops:
                self.close()

    def _overlay_stop(self, run: dict, list_seq: int | None) -> dict:
        if (list_seq is not None and isinstance(run.get("run_id"), str)
                and (stop := self._confirmed_stops.get(run["run_id"])) and list_seq <= stop[0]):
            return {**run, "state": "stopped", "stop": {**(prev if isinstance(prev := run.get("stop"), dict) else {}), "reason": stop[1]}}
        return run

    def _apply_answer(self, method: str, params: dict, answer: dict, code, kept: dict, list_seq: int | None) -> None:
        self.in_flight[method] = max(0, self.in_flight[method] - 1)
        if method == "run.stop":
            self._clear_in_flight_stop(params.get("run_id"))
        self.last, self.last_method = kept, method
        # A Stop answer confirms only the run it was sent for.
        mismatch = (method == "run.stop" and code in ("stopped", "pending")
                    and answer.get("run_id") != params.get("run_id"))
        if mismatch:
            pass
        elif method == "run.list":
            if code == "ok" and isinstance(answer.get("runs"), list):
                self.runs = [self._overlay_stop(r, list_seq) for r in answer["runs"] if isinstance(r, dict)]
                answer = self.last = {**kept, "runs": self.runs}
                self.snapshot_at, self.refresh_failed = self._clock(), None
                # Only a fresh list can clear a stale list.
                self.list_stale = answer.get("stale") is True
                ids = [str(r.get("run_id")) for r in self.runs]
                if self.selected not in ids:
                    self.selected = ids[0] if ids else None
            else:
                self.refresh_failed = f"run.list answered {field(code)}"
        elif method == "run.status":
            # An unavailable status stays failed until a later status succeeds. A refusal is an answer,
            # not a failed read, and a successful list must not clear it (bot review 4503920903).
            if code == "ok":
                self.status_refresh_failed = None
                if isinstance(answer.get("run"), dict):
                    run = self._overlay_stop(answer["run"], list_seq)
                    if run is not answer["run"]:
                        answer = self.last = {**kept, "run": run}
                    self._merge(run)
            elif code == p.UNAVAILABLE:
                self.status_refresh_failed = f"run.status answered {field(code)}"
        elif code in ("ok", "started") and isinstance(answer.get("run"), dict):
            self._merge(answer["run"])
        elif code in ("stopped", "pending") and isinstance(answer.get("run_id"), str):
            for run in self.runs:
                if run.get("run_id") == answer["run_id"]:
                    run["state"] = "stopped" if code == "stopped" else "stop_pending"
                    run["stop"] = {**(run.get("stop") or {}), "reason": answer.get("reason")}
        self._answer_keyed = p.keyed_conditions(answer)
        self.answer_conditions = [(label, text) for label, _, text in self._answer_keyed]
        self._uncertain.update({subject: text for label, subject, text in self._answer_keyed if label == p.UNCERTAIN})
        # Only an attested stop clears uncertainty. A failed registry write can leave a run
        # listed as running without a stop record, even after a pending Stop.
        attested = {f"run={r.get('run_id')}" for r in self.runs if r.get("state") == "stopped"}
        for subject in list(self._uncertain):
            if subject in attested:
                del self._uncertain[subject]
        # Confirmation also counts for a run absent from this snapshot.
        if method == "run.stop" and code == "stopped" and not mismatch and isinstance(answer.get("run_id"), str):
            self._uncertain.pop(f"run={answer['run_id']}", None)
            if self.in_flight.get("run.list") or self.in_flight.get("run.status"):
                self._confirmed_stops[answer["run_id"]] = self._list_seq, answer.get("reason")
        labels = ",".join(sorted({label for label, _ in self.answer_conditions})) or "none"
        said = " ".join(x for x in (f"answer {method} status={field(code)}", self._answer_fields(answer)) if x)
        # The full line keeps the view state for the transcript; speech leaves it to the condition edges.
        self._emit("answer", "recursion", f"{said} surface={p.SURFACE} watch_only={str(self.watch_only).lower()} "
                                         f"conditions={labels}", speech=said)
        for label, text in self.answer_conditions:
            if label in (p.REFUSED, p.UNAVAILABLE_LABEL):
                self._error(f"{label}: {method} status={field(code)} {field(text)}")
        if mismatch:
            self._error(f"stop run={field(params.get('run_id'))}: stop_answer_run_mismatch: the control API "
                        f"answered {field(code)} for run={field(answer.get('run_id'))}; this Stop is not confirmed")
        elif method == "run.stop":  # the answer line above already said it
            self._notice(f"stop run={field(params.get('run_id'))}: control API answered {field(code)}", speech="")
        self.sync_conditions()
        if method == s.LIST:
            self._session_list(answer, code)
        elif method == s.READ:
            self._transcript_page(params, answer, code)

    def _merge(self, run: dict) -> None:
        for i, known in enumerate(self.runs):
            if known.get("run_id") == run.get("run_id"):
                self.runs[i] = run
                return
        self.runs.append(run)

    @staticmethod
    def _answer_fields(answer: Mapping) -> str:
        keys = [k for k in ("run_id", "state", "reason", "detail", "repeat", "duplicate") if k in answer]
        return " ".join(f"{k}={field(answer[k])}" for k in keys)

    # -- derived state --------------------------------------------------------------------------
    @property
    def stale(self) -> bool:
        if (self.refresh_failed or self.status_refresh_failed or self.list_stale
                or any(label == p.STALE for label, _ in self.answer_conditions)):
            return True
        return self.snapshot_at is not None and self._clock() - self.snapshot_at > self.stale_after_s

    @property
    def watch_only(self) -> bool:
        """Stale forces watch_only: start is refused locally; reads and stop stay available."""

        return self.stale

    def _stale_text(self) -> str:
        # No running numbers here: the text names the condition, so it is logged once, not every tick.
        reasons = []
        if self.refresh_failed:
            reasons.append(f"refresh failed: {self.refresh_failed}")
        if self.status_refresh_failed:
            reasons.append(f"refresh failed: {self.status_refresh_failed}")
        if self.list_stale:
            reasons.append("run.list answer was stale")
        if any(label == p.STALE for label, _ in self.answer_conditions):
            reasons.append("API marked its answer stale")
        if self.snapshot_at is not None and self._clock() - self.snapshot_at > self.stale_after_s:
            reasons.append(f"snapshot older than {self.stale_after_s:.1f}s")
        return "; ".join(reasons)

    def _current(self) -> dict[tuple[str, str], tuple[str, str]]:
        found: dict[tuple[str, str], tuple[str, str]] = {}
        for label, subject, text in self._answer_keyed:
            if label not in (p.STALE, p.UNCERTAIN):
                found.setdefault((label, subject), (label, text))
        for subject, text in self._uncertain.items():
            found[(p.UNCERTAIN, subject)] = (p.UNCERTAIN, text)
        if self.stale:
            found[(p.STALE, "view")] = (p.STALE, f"watch_only (start disabled; stop and reads work): "
                                                 f"{self._stale_text()}")
        for label, subject, text in p.keyed_conditions({"code": "ok", "runs": self.runs}):  # the snapshot's own
            found.setdefault((label, subject), (label, text))
        return dict(sorted(found.items(), key=lambda kv: p.LABELS.index(kv[0][0])))

    def conditions(self) -> list[tuple[str, str]]:
        with self._lock:
            return list(self._current().values())

    def sync_conditions(self) -> None:
        """Log each condition that appeared, changed or cleared since the last sync; nothing else."""

        with self._lock:
            if not self.closed:
                self._sync_conditions()

    def _sync_conditions(self) -> None:
        now = self._current()
        for key, (label, text) in self.shown.items():
            if key not in now:
                self._emit("condition", "recursion", f"{label} cleared, was: {text}")
        for key, (label, text) in now.items():
            old = self.shown.get(key)
            if old is None:
                self._emit("condition", "recursion", f"{label}: {text}")
            elif old[1] != text:
                self._emit("condition", "recursion", f"{label} changed: {text}")
        self.shown = now
        self._view_state()
