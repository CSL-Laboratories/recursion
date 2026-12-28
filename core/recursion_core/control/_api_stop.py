"""Stop orchestration, CAS persistence helpers, and stale-write reconciliation for ``ControlAPI``.

Internal helper module composed into ``recursion_core.control.api.ControlAPI``.
No imports from ``recursion_core.control.api`` or ``recursion_core.control._api_cgroup``.
"""

from __future__ import annotations

import sys as _sys

from recursion_core.control.registry import (
    EMPTY, POPULATED, REMOVED, TIMEOUT, StaleGeneration, StopUnattested,
)

STOPPED, PENDING, RUN_UNKNOWN = "stopped", "pending", "run_unknown"
_STOPPED, _PENDING, _RUN_UNKNOWN = STOPPED, PENDING, RUN_UNKNOWN
_PENDING_REASON = {POPULATED: "cgroup_populated", TIMEOUT: "confirm_timeout"}
# How many times a Stop decision whose write came back stale is applied to a fresh read of the record.
# An empty result that has not landed after the last one answers pending, never stopped.
STALE_RETRIES = 3
_API_MODULE = "recursion_core.control.api"


class _RegistryError(Exception):
    pass


def _api_attr(name: str, default):
    mod = _sys.modules.get(_API_MODULE)
    return getattr(mod, name, default) if mod is not None else default


# CAS persistence helpers, Stop orchestration, and stale-write reconciliation for ControlAPI.
class _ApiStopMixin:
    def _current(self, rec: dict) -> dict:
        """The registry's copy of ``rec``, or ``rec`` itself if the registry cannot answer."""
        reg_err = _api_attr("_RegistryError", _RegistryError)
        try:
            current = self._reg("get", rec["run_id"])
        except reg_err:
            current = None
        return current if current is not None else dict(rec)

    def _try_put(self, rec: dict) -> bool:
        """Write ``rec`` if its generation is still current. A stale generation is not a successful write."""
        reg_err = _api_attr("_RegistryError", _RegistryError)
        try:
            return self._commit(rec) == "ok"
        except reg_err:
            return False

    def _commit(self, rec: dict) -> str:
        """``ok``, ``stale``, ``unattested``, or raise ``_RegistryError``.

        A stale write leaves the registry untouched. ``unattested`` is a stopped row the registry
        refused (``StopUnattested``). The reason is the one the refusal carries, not a second look
        at the process table. That is not a failed disk, and the row was not stored.

        On success ``rec`` becomes the snapshot this put stored, not a later read. A registry that does
        not return that snapshot is refreshed in full, so a newer generation is never paired with an
        older payload.
        """
        stale_exc = _api_attr("StaleGeneration", StaleGeneration)
        unattested_exc = _api_attr("StopUnattested", StopUnattested)
        reg_err = _api_attr("_RegistryError", _RegistryError)
        try:
            stored = self._registry.put(dict(rec))
        except stale_exc:
            return "stale"
        except unattested_exc as err:
            reason = getattr(err, "reason", None)
            self._local.unattested_reason = reason if isinstance(reason, str) and reason else None
            return "unattested"
        except Exception as err:
            raise reg_err(f"put:{type(err).__name__}") from err
        if isinstance(stored, dict):
            rec.clear()
            rec.update(stored)
            return "ok"
        self._refresh(rec)
        return "ok"

    def _refresh(self, rec: dict) -> None:
        try:
            fresh = self._registry.get(rec["run_id"])
        except Exception:
            return
        if fresh is None:
            return
        rec.clear()
        rec.update(fresh)

    def _reread(self, rec: dict) -> dict | None:
        reg_err = _api_attr("_RegistryError", _RegistryError)
        try:
            return self._reg("get", rec["run_id"])
        except reg_err:
            return None

    # -- stop ---------------------------------------------------------------------------------
    def stop(self, run_id: str) -> dict:
        RUN_UNKNOWN = _api_attr("RUN_UNKNOWN", _RUN_UNKNOWN)
        self._enter_owner()
        try:
            if self._stop_target(run_id) is None:  # no lock is kept for ids that name no run
                return {"code": RUN_UNKNOWN, "run_id": run_id}
            with self._run_lock(run_id):
                rec = self._stop_target(run_id)
                if rec is None:
                    return {"code": RUN_UNKNOWN, "run_id": run_id}
                return self._stop(rec)
        finally:
            self._exit_owner()

    def _stop_target(self, run_id: str) -> dict | None:
        """The registry's record, or, when the registry cannot be read, the record this process kept for a
        launch whose write failed: that run is live and its cgroup is known, so Stop still reaches cleanup
        (S6). Any other read failure answers ``registry_unavailable``."""
        reg_err = _api_attr("_RegistryError", _RegistryError)
        try:
            return self._reg("get", run_id)
        except reg_err:
            launched = self._launched.get(run_id)
            if launched is None:
                raise
            return dict(launched)

    def _cgroup_identity(self, rec: dict) -> tuple:
        return (rec.get("cgroup"), rec.get("cgroup_marker"))

    def _carry_stop(self, stop: dict | None, source: dict, dest: dict) -> dict:
        """Copy ``stop`` onto ``dest``. ``requested`` is true only for the cgroup identity it was sent to."""
        if isinstance(stop, dict):
            carried = dict(stop)
        elif isinstance(dest.get("stop"), dict):
            carried = dict(dest["stop"])
        else:
            carried = {"requested_at": self._clock(), "checks": 0, "reason": None, "requested": False}
        if self._cgroup_identity(source) != self._cgroup_identity(dest):
            carried["requested"] = False
        return carried

    def _adopt_unrecorded_launch(self, rec: dict) -> dict | None:
        """Point a cgroup-less registry row at the launch this process kept.

        The row stays the base. The handle contributes its cgroup and any unwritten cleanup, and the
        row's generation is copied back onto the handle. A handle that already says stopped is not
        written as-is: the caller confirms that cgroup and builds a new proof. Returns a finished
        answer, or None when ``rec`` is ready for cleanup.
        """
        if rec.get("cgroup"):
            return None
        run_id = rec["run_id"]
        launched = self._launched.get(run_id)
        if launched is None:  # launch not confirmed yet: keep the Stop as intent
            return self._stop_intent(rec)
        # The registry row is newer than the handle (its engine, generation, and anything else written
        # after the launch). Keep that row and take only the cgroup the handle saw, plus a cleanup
        # decision that never landed. A handle that already says stopped is confirmed again so the
        # proof is rebuilt for this generation instead of replayed.
        if launched.get("cgroup"):
            rec["cgroup"] = launched["cgroup"]
        if launched.get("cgroup_marker"):
            rec["cgroup_marker"] = launched["cgroup_marker"]
        if isinstance(launched.get("stop"), dict):
            rec["stop"] = dict(launched["stop"])
        rec.pop("stop_attestation", None)
        if rec.get("generation") is not None:
            self._launched[run_id]["generation"] = rec["generation"]
        return None

    def _stop(self, rec: dict) -> dict:
        """One stop decision on ``rec``. Caller holds the run lock.

        A changed cgroup is cleaned up once more. That budget stays in this frame, so falling back to
        the retained launch cannot open another attempt.
        """
        STOPPED = _api_attr("STOPPED", _STOPPED)
        PENDING = _api_attr("PENDING", _PENDING)
        reconfirms_left = 1
        while True:
            adopted = self._adopt_unrecorded_launch(rec)
            if adopted is not None:
                return adopted
            run_id = rec["run_id"]
            if rec["state"] == "stopped":
                res = {"code": STOPPED, "run_id": run_id, "state": "stopped", "repeat": True}
                # A stopped launch this process still holds was never written: try again now.
                return self._recorded(res, rec) if run_id in self._launched else res
            result = self._stop_attempt(rec, reconfirm=reconfirms_left > 0)
            if not result.pop("_reconfirm", False):
                return result
            reconfirms_left -= 1
            if reconfirms_left < 0:  # the attempt above already consumed the one reconfirm
                return {"code": PENDING, "run_id": run_id, "state": "pending", "reason": "cgroup_changed",
                        "recorded": False}

    def _stop_attempt(self, rec: dict, *, reconfirm: bool) -> dict:
        """Request and confirm the cgroup on ``rec``, then record that decision. No recursion."""
        STOPPED = _api_attr("STOPPED", _STOPPED)
        empty_code = _api_attr("EMPTY", EMPTY)
        removed_code = _api_attr("REMOVED", REMOVED)
        pending_reason = _api_attr("_PENDING_REASON", _PENDING_REASON)
        run_id = rec["run_id"]
        self._stop_wanted.discard(run_id)
        first = rec["state"] != "stop_pending"
        if rec.get("stop") is None:
            rec["stop"] = {"requested_at": self._clock(), "checks": 0, "reason": None, "requested": False}
        # ``requested`` is only true for the cgroup path and marker stored on the stop itself.
        # A later edit that points the run at another cgroup has not been requested.
        sent = (rec["stop"].get("cgroup"), rec["stop"].get("cgroup_marker"))
        if rec["stop"].get("requested") and sent != self._cgroup_identity(rec):
            rec["stop"]["requested"] = False
        if not rec["stop"].get("requested", True):
            # First stop, a stop intent left during launch, or an earlier request raised before it was known
            # to be sent: (re)send it. A request is not reused for a different cgroup identity.
            try:
                self._kill.request_stop(rec["cgroup"])
            except Exception as err:
                return self._pending(rec, f"cleanup_error:{type(err).__name__}")
            rec["stop"]["requested"] = True
            rec["stop"]["cgroup"] = rec.get("cgroup")
            rec["stop"]["cgroup_marker"] = rec.get("cgroup_marker")
        try:
            answer = self._kill.confirm(rec["cgroup"], self._confirm_timeout_s)
        except Exception as err:
            return self._pending(rec, f"cleanup_error:{type(err).__name__}")
        if answer not in (empty_code, removed_code):
            return self._pending(rec, pending_reason.get(answer, "confirm_unknown"))
        blocked = self._block_stop(rec)
        if blocked:  # confirm said empty, but a member is still alive: that is not an attested stop
            return self._pending(rec, blocked)
        if answer == removed_code:
            proof_name = "removed"
        else:
            # The kill tree reported an empty cgroup and did not remove it. This Stop removes the
            # leaf only when the path is under the known cgroup root, inside the supervised slice,
            # named for this run and carrying this run's marker. Any doubt leaves the directory
            # and stores proof empty. ``absent`` is the word for a directory already gone.
            removed = self._remove_recorded_cgroup(rec)
            if removed == "populated":
                return self._pending(rec, "cgroup_populated")
            if removed == "unproven":
                # The root was not shown to be a cgroup2 mount: the cleanup is not confirmed.
                return self._pending(rec, "confirm_unknown")
            proof_name = "removed" if removed == "removed" else "empty"
        proof = self._attestation(rec, proof=proof_name)
        if proof is None:  # cleanup ran, but this copy cannot name a generation: typed, not KeyError
            if run_id in self._stale_stops:
                # An earlier write of this run's Stop came back stale and none has landed since, so
                # this copy may be behind the record: its empty result is not answered as stopped.
                res = self._held(rec, "cgroup_changed")
                res["recorded"] = False
                if run_id in self._launched:
                    self._launched[run_id] = dict(rec, stop=dict(rec["stop"]))
                return res
            res = {"code": STOPPED, "run_id": run_id, "state": "stopped", "repeat": not first, "recorded": False}
            if run_id in self._launched:
                self._launched[run_id] = dict(rec, state="stopped")
            return res
        rec["state"] = "stopped"
        rec["stop_attestation"] = proof
        rec["stop"].update(checks=rec["stop"]["checks"] + 1, reason=None)
        res = {"code": STOPPED, "run_id": run_id, "state": "stopped", "repeat": not first}
        return self._recorded(res, rec, reconfirm=reconfirm)

    def _stop_intent(self, rec: dict) -> dict:
        # Red-team r3 finding 2: the Stop is kept (in the record and in memory), and the start that is
        # still launching acts on it once the launch is recorded. The record keeps its launch state.
        PENDING = _api_attr("PENDING", _PENDING)
        self._stop_wanted.add(rec["run_id"])
        if rec.get("stop") is None:
            rec["stop"] = {"requested_at": self._clock(), "checks": 0, "reason": None, "requested": False}
        rec["stop"].update(checks=rec["stop"]["checks"] + 1, reason="cgroup_unknown")
        res = {"code": PENDING, "run_id": rec["run_id"], "state": "pending", "reason": "cgroup_unknown"}
        if not self._try_put(rec):
            res["recorded"] = False
        return res

    def _pending(self, rec: dict, reason: str) -> dict:
        PENDING = _api_attr("PENDING", _PENDING)
        rec["state"] = "stop_pending"
        rec["stop"].update(checks=rec["stop"]["checks"] + 1, reason=reason)
        return self._recorded({"code": PENDING, "run_id": rec["run_id"], "state": "pending", "reason": reason}, rec)

    def _held(self, rec: dict, reason: str, *, checked: bool = True) -> dict:
        """Put ``rec`` in the pending shape for ``reason`` and return that answer. Nothing is written.
        ``checked`` counts the look that led here; pass False when this Stop already counted it."""
        PENDING = _api_attr("PENDING", _PENDING)
        rec["state"] = "stop_pending"
        if rec.get("stop") is None:
            rec["stop"] = {"requested_at": self._clock(), "checks": 0, "reason": None, "requested": False}
        rec["stop"].update(checks=rec["stop"].get("checks", 0) + (1 if checked else 0), reason=reason)
        rec["stop_attestation"] = None
        return {"code": PENDING, "run_id": rec["run_id"], "state": "pending", "reason": reason}

    def _refused_attestation(self, rec: dict) -> dict:
        """Answer pending after the registry refused a stopped row.

        The check this attempt already counted stays. The reason is the one the refusal
        carries. It is not a second look at the process table, and a refusal that names
        nothing is not reported as a live member. The pending row is what gets written; the
        refused stopped row is not. ``stop`` is filled in when the row has none: the Stop
        path sets it, and this only keeps a bare row from raising.
        """
        PENDING = _api_attr("PENDING", _PENDING)
        reason = getattr(self._local, "unattested_reason", None)
        if not isinstance(reason, str) or not reason:
            reason = "cgroup_changed"
        rec["state"] = "stop_pending"
        rec["stop_attestation"] = None
        if not isinstance(rec.get("stop"), dict):
            rec["stop"] = {"requested_at": self._clock(), "checks": 0, "reason": None, "requested": False}
        rec["stop"]["reason"] = reason
        return self._recorded(
            {"code": PENDING, "run_id": rec["run_id"], "state": "pending", "reason": reason}, rec)

    def _recorded(self, res: dict, rec: dict, *, reconfirm: bool = False) -> dict:
        # The cleanup layer's answer is the truth; a failed write-back is reported, not raised. The next
        # stop then sees the old state and asks again, which is safe (cgroup.kill and pidfds repeat).
        #
        # A stale generation is not a failed disk: the record moved under us. The decision is then applied
        # to a fresh read, at most ``STALE_RETRIES`` times, and a member that joined in that window keeps
        # the stop pending. From the first stale write until a write of this run lands, what this process
        # holds of the record is not known to be current, so ``stopped`` is not answered from it: an
        # empty result that did not land answers ``pending`` (``member_alive`` when a member is seen
        # alive on the record now, else ``cgroup_changed``). That holds for a later Stop too, which may
        # be working from the launch record this process kept while the registry cannot be read.
        STOPPED = _api_attr("STOPPED", _STOPPED)
        PENDING = _api_attr("PENDING", _PENDING)
        reg_err = _api_attr("_RegistryError", _RegistryError)
        run_id = rec["run_id"]
        moved = run_id in self._stale_stops
        try:
            outcome = self._commit(rec)
        except reg_err:
            outcome = "down"
        if outcome == "stale":
            moved = True
            # What the cleanup layer said, and the record it said it of. Every retry starts from these.
            decided, confirmed = dict(res), dict(rec)
            empty = decided.get("code") == STOPPED
            for _ in range(_api_attr("STALE_RETRIES", STALE_RETRIES)):
                fresh = self._reread(rec)
                if fresh is None:
                    outcome = "down"
                    break
                if fresh.get("state") == "stopped":
                    # An older pending or populated result must not demote a stop that already committed.
                    rec.clear()
                    rec.update(fresh)
                    res = {"code": STOPPED, "run_id": fresh["run_id"], "state": "stopped", "repeat": True}
                    outcome = "ok"
                    break
                res = dict(decided)
                fresh["stop"] = self._carry_stop(confirmed.get("stop"), confirmed, fresh)
                if not empty:
                    fresh["state"] = confirmed.get("state", fresh.get("state"))
                    fresh["stop_attestation"] = None
                elif self._cgroup_identity(fresh) != self._cgroup_identity(confirmed):
                    # The empty result belongs to the cgroup we confirmed, not to the one stored now.
                    if reconfirm:
                        # The cleanup of the new cgroup starts from a stale write too: until one of
                        # its writes lands, it answers pending like any other unlanded stale Stop.
                        self._stale_stops.add(run_id)
                        rec.clear()
                        rec.update(fresh)
                        return {"_reconfirm": True}
                    res = self._held(fresh, "cgroup_changed")
                else:
                    reason = self._block_stop(fresh) or (None if fresh.get("cgroup") else "cgroup_unknown")
                    if reason:
                        res = self._held(fresh, reason)
                    else:
                        fresh["state"] = "stopped"
                        # Keep the proof this Stop already earned. Rebuilding from the default
                        # would drop ``removed`` on the stale-write retry.
                        prior = confirmed.get("stop_attestation")
                        proof_name = prior.get("proof") if isinstance(prior, dict) else "empty"
                        if proof_name not in ("empty", "removed"):
                            proof_name = "empty"
                        fresh["stop_attestation"] = self._attestation(fresh, proof=proof_name)
                try:
                    outcome = self._commit(fresh)
                except reg_err:
                    outcome = "down"
                rec.clear()
                rec.update(fresh)
                if outcome != "stale":
                    break
        if outcome == "unattested" and rec.get("state") == "stopped":
            # A refused proof is not a failed disk. Pending, never stopped.
            if moved:
                self._stale_stops.add(run_id)
            return self._refused_attestation(rec)
        if outcome == "ok":
            self._stale_stops.discard(run_id)
        elif moved:
            self._stale_stops.add(run_id)
            if res.get("code") == STOPPED or (res.get("code") == PENDING and
                                              res.get("reason") == "cgroup_changed"):
                # One read, for the reason only: a member seen alive now is named; anything else, an
                # unreadable record included, is a record that changed. A retry already held as
                # ``cgroup_changed`` gets this read too: a member may have joined after that retry read
                # the record. One held as ``member_alive`` is left as it is, so a read that fails here
                # does not un-name a member this Stop saw.
                latest = self._reread(rec)
                joined = latest is not None and self._block_stop(latest) == "member_alive"
                res = self._held(rec, "member_alive" if joined else "cgroup_changed", checked=False)
        if outcome != "ok":
            res["recorded"] = False
            if run_id in self._launched:  # keep the decision with the launch until a write lands
                self._launched[run_id] = dict(rec, stop=dict(rec["stop"]) if rec.get("stop") else None)
        else:
            self._launched.pop(run_id, None)  # the cgroup is in the registry now
        return res
