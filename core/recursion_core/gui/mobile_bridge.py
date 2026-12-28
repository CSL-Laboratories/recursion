"""In-process phone triage over the paired device book. No transport or decision store."""

from __future__ import annotations

import re

from recursion_core.gui.supervisory_rungs import PlaneBSource, SupervisoryError, checked_snapshot
from recursion_core.remote import pairing, rights

try:
    from recursion_core.remote import device_state as _DEVICE_STATE_MOD
except ImportError:
    _DEVICE_STATE_MOD = None


E_BRIDGE_MANAGE_SCOPE = "E_BRIDGE_MANAGE_SCOPE"
E_BRIDGE_GATE_DESKTOP_ONLY = "E_BRIDGE_GATE_DESKTOP_ONLY"
E_BRIDGE_DEVICE_STATE_UNAVAILABLE = "E_BRIDGE_DEVICE_STATE_UNAVAILABLE"
DESKTOP_ONLY_GATES = frozenset({"security", "merge"})
SYSTEM_FONT_STACK = "system-ui, -apple-system, sans-serif"

_EXTERNAL = re.compile(
    r"https?://|\b(?:https?|ftp|file|data|javascript|vbscript)\s*:|fonts\.(?:gstatic|googleapis)\.com|@import|@font-face|"
    r"(?:^|[\s'\"(=])//[a-z0-9]|<link\b|url\s*\(", re.IGNORECASE
)


class MobileBridgeError(SupervisoryError):
    pass


def _checked_copy(value):
    try:
        return checked_snapshot(value, _EXTERNAL)
    except ValueError as exc:
        raise MobileBridgeError(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid or external asset") from exc


def assert_no_external_assets(payload) -> None:
    _checked_copy(payload)


class MobileBridge(PlaneBSource):
    error = MobileBridgeError

    def __init__(self, device_book=None, *, on_plane_b=None, device_state_loader=None):
        super().__init__(on_plane_b=on_plane_b)
        self.device_book = device_book
        if device_book is None:
            try:
                module = _DEVICE_STATE_MOD if device_state_loader is None else device_state_loader()
                if callable(getattr(module, "admit", None)):
                    self.device_book = module
                elif module is not None:
                    self.device_book = module.DeviceBook()
            except (ImportError, AttributeError):
                self.device_book = None

    def _book(self):
        with self._lock:
            book = self.device_book
        if not callable(getattr(book, "admit", None)):
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "device book unavailable")
        return book

    def _admit(self, book, device_id, scope, method=None):
        # A single-method grant (notably run.stop) need not grant the whole right.
        checks = (scope, method) if method in rights.METHOD_RIGHTS and method != scope else (scope,)
        try:
            for check in checks:
                admission = book.admit(device_id, check)
                if getattr(admission, "ok", admission) is True:
                    return
        except Exception:
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "admission unavailable")
        self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "device or scope not admitted")

    def _snapshot(self, payload):
        try:
            return _checked_copy(payload)
        except MobileBridgeError as exc:
            self._refuse(exc.code, exc.detail)

    def assert_no_external_assets(self, payload) -> None:
        self._snapshot(payload)

    def project_for_phone(self, device_id: str, stories: list[dict], *, cards: list[dict] = (),
                          now_s: float | None = None) -> dict:
        """The caller's display time cannot override pairing expiry."""
        book = self._book()
        if type(stories) not in (list, tuple) or type(cards) not in (list, tuple):
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid projection")
        projection = self._snapshot({"device_id": device_id, "font_stack": SYSTEM_FONT_STACK,
                                     "stories": stories, "cards": cards})
        if any(type(story) is not dict for story in projection["stories"]):
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid story")
        for card in projection["cards"]:
            if type(card) is not dict:
                self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid card")
            gate = card.get("gate", {})
            kind = gate.get("kind") if type(gate) is dict else gate
            kinds = (kind, card.get("gate_kind"))
            if any(k is not None and type(k) is not str for k in kinds):
                self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid gate")
            if any(k is not None and k.strip().lower() in DESKTOP_ONLY_GATES for k in kinds):
                card.update(read_only=True, can_decide=False, desktop_only=True)
        # A successful admit renews inactivity time. Nothing may refuse after it.
        self._admit(book, device_id, "read")
        return projection

    def handle_phone_action(self, device_id: str, *, requested_scope: str | None = None,
                            method: str | None = None, gate_kind: str | None = None,
                            decision: str | None = None, card_ref: str | None = None) -> dict:
        book = self._book()
        method_right = rights.METHOD_RIGHTS.get(method, method) if type(method) is str else None
        scope = requested_scope or method_right
        # A narrower declared right cannot hide a management method.
        if pairing.MANAGE in (scope, method_right) or (
                type(scope) is str and rights.METHOD_RIGHTS.get(scope) == pairing.MANAGE):
            try:
                book.revoke(device_id)
            except Exception:
                self._refuse(E_BRIDGE_MANAGE_SCOPE, "pairing revocation failed", revoked=False)
            self._refuse(E_BRIDGE_MANAGE_SCOPE, "management refused", revoked=True)
        if type(gate_kind) is str:
            gate_kind = gate_kind.strip().lower()
        if decision is not None and (gate_kind is None or type(gate_kind) is str and gate_kind in DESKTOP_ONLY_GATES):
            self._refuse(E_BRIDGE_GATE_DESKTOP_ONLY, "decision requires desktop", gate_kind=gate_kind)
        if any(value is not None and (type(value) is not str or not value.strip())
               for value in (requested_scope, method, gate_kind, decision, card_ref)):
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid triage request")
        if scope is None:
            scope = "approve" if decision is not None else "read"
        if (scope not in rights.ALL_RIGHTS and scope not in rights.METHOD_RIGHTS
                or method is not None and scope not in (method, method_right)
                or decision is not None and scope not in ("approve", "approval.answer")):
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "inconsistent triage scope")
        self._admit(book, device_id, scope, method if requested_scope is None else None)
        return {"accepted": True, "device_id": device_id, "scope": scope, "method": method,
                "gate_kind": gate_kind, "decision": decision, "card_ref": card_ref}
