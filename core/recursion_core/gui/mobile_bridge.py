"""In-process phone triage over the paired device book. No transport or decision store."""

from __future__ import annotations

import re

from recursion_core.gui.supervisory_rungs import PlaneBSource, SupervisoryError, checked_snapshot
from recursion_core.remote import device_state, pairing, rights


E_BRIDGE_MANAGE_SCOPE = "E_BRIDGE_MANAGE_SCOPE"
E_BRIDGE_GATE_DESKTOP_ONLY = "E_BRIDGE_GATE_DESKTOP_ONLY"
E_BRIDGE_DEVICE_STATE_UNAVAILABLE = "E_BRIDGE_DEVICE_STATE_UNAVAILABLE"
DESKTOP_ONLY_GATES = frozenset({"security", "merge"})
SYSTEM_FONT_STACK = "system-ui, -apple-system, sans-serif"

_EXTERNAL = re.compile(
    r"\bhttps?\s*:|\b(?:ftp|file)\s*:(?:\s*[/\\]{2}|\S)|"
    r"\bdata\s*:\s*(?:[a-z][a-z0-9.+-]*/[a-z0-9.+-]+|;base64|,)|"
    r"\b(?:javascript|vbscript)\s*:|fonts\.(?:gstatic|googleapis)\.com|@import|@font-face|"
    r"(?:^|[\s'\"(=])//(?:\[[0-9a-f:.]+\]|[a-z0-9])|<link\b|url\s*\(", re.IGNORECASE
)
_DATA_PARAM = re.compile(r"\bdata\s*:\s*;", re.IGNORECASE)


class _ExternalMatcher:
    @staticmethod
    def search(text: str):
        hit = _EXTERNAL.search(text)
        if hit is not None: return hit
        comma = text.rfind(",")
        return _DATA_PARAM.search(text, 0, comma) if comma != -1 else None


class MobileBridgeError(SupervisoryError):
    pass


def _checked_copy(value):
    try:
        return checked_snapshot(value, _ExternalMatcher)
    except ValueError as exc:
        raise MobileBridgeError(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid or external asset") from exc


def assert_no_external_assets(payload) -> None:
    _checked_copy(payload)


def _book_method(book, name):
    if callable(getattr(type(book), name, None)): return getattr(book, name)
    inst = getattr(book, "__dict__", None)
    return inst[name] if type(inst) is dict and callable(inst.get(name)) else None


def _extract_gate_kind(mapping):
    gate = mapping.get("gate", {})
    kinds = (gate.get("kind") if type(gate) is dict else gate, mapping.get("gate_kind"))
    if any(k is not None and type(k) is not str for k in kinds): raise ValueError("invalid gate")
    normalized = [k.strip().lower() for k in kinds if k is not None and k.strip()]
    return next((k for k in normalized if k in DESKTOP_ONLY_GATES), normalized[0] if normalized else None)


class MobileBridge(PlaneBSource):
    error = MobileBridgeError

    def __init__(self, device_book=None, *, on_plane_b=None, device_state_loader=None,
                 on_close_connection=None, card_gate_resolver=None, require_connection=False):
        super().__init__(on_plane_b=on_plane_b)
        self._on_close_connection = on_close_connection
        self._card_gate_resolver = card_gate_resolver
        self._require_connection = bool(require_connection)
        self.device_book = device_book
        if device_book is None:
            if device_state_loader is None:
                self.device_book = device_state.DeviceBook()
            else:
                try:
                    module = device_state_loader()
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

    def _resolve_card_gate(self, card_ref):
        if type(card_ref) is str and card_ref.strip() and callable(self._card_gate_resolver):
            resolved = self._card_gate_resolver(card_ref)
            if type(resolved) is str and resolved.strip(): return resolved.strip().lower()
        return None

    def _peek(self, book, device_id, scope, method=None):
        peek = _book_method(book, "peek")
        if peek is None: return
        checks = (scope, method) if method in rights.METHOD_RIGHTS and method != scope else (scope,)
        try:
            for check in checks:
                res = peek(device_id, check)
                if getattr(res, "ok", res) is True: return
        except Exception:
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "admission unavailable")
        self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "device or scope not admitted")

    def peek_device(self, device_id: str | None, scope: str = "read", method: str | None = None,
                    *, conn_id=None) -> str | None:
        book = self._book()
        target = self._authenticate_target(book, device_id, conn_id)
        self._peek(book, target, scope, method)
        return target

    def _admit(self, book, device_id, scope, method=None, *, conn_id=None):
        checks = (scope, method) if method in rights.METHOD_RIGHTS and method != scope else (scope,)
        check_conn = _book_method(book, "check_connection") if conn_id is not None else None
        if conn_id is not None and check_conn is None:
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "connection binding unavailable")
        try:
            for check in checks:
                res = (check_conn(conn_id, check, expected_device_id=device_id)
                       if check_conn is not None else book.admit(device_id, check))
                if getattr(res, "ok", res) is True: return
        except Exception:
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "admission unavailable")
        self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "device or scope not admitted")

    def _close_connections(self, book, closing, device_id):
        if not closing or self._on_close_connection is None: return 0
        disconnect, owner_fn, closed = _book_method(book, "disconnect"), _book_method(book, "connection_owner"), 0
        for conn in closing:
            if owner_fn is not None and owner_fn(conn) is not None: continue
            try:
                self._on_close_connection(conn)
                closed += 1
                if disconnect is not None: disconnect(conn, expected_device_id=device_id)
            except Exception:
                pass
        return closed

    def _snapshot(self, payload):
        try:
            return _checked_copy(payload)
        except MobileBridgeError as exc:
            self._refuse(exc.code, exc.detail)

    def assert_no_external_assets(self, payload) -> None:
        self._snapshot(payload)

    def project_for_phone(self, device_id: str | None, stories: list[dict], *, cards: list[dict] = (),
                          now_s: float | None = None, conn_id=None) -> dict:
        """The caller's display time cannot override pairing expiry."""
        book = self._book()
        if any(type(rows) is not list and type(rows) is not tuple for rows in (stories, cards)):
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid projection")
        target_device = self._authenticate_target(book, device_id, conn_id)
        # Non-renewing pre-check avoids scanning large payloads for unknown/revoked devices.
        self._peek(book, target_device, "read")
        projection = self._snapshot({"device_id": target_device, "font_stack": SYSTEM_FONT_STACK,
                                     "stories": stories, "cards": cards})
        for story in projection["stories"]:
            if type(story) is not dict:
                self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid story")
            body = story.get("body")
            if type(body) is dict:
                try:
                    kind = _extract_gate_kind(body)
                except ValueError:
                    self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid gate")
                if kind in DESKTOP_ONLY_GATES:
                    story.update(read_only=True, can_decide=False, desktop_only=True)
        for card in projection["cards"]:
            if type(card) is not dict:
                self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid card")
            try:
                kind = _extract_gate_kind(card)
            except ValueError:
                self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid gate")
            if kind not in DESKTOP_ONLY_GATES:
                for ref_key in ("card_ref", "card_id", "card_digest", "effect_card_ref", "blocking_decision_ref"):
                    resolved = self._resolve_card_gate(card.get(ref_key))
                    if resolved in DESKTOP_ONLY_GATES:
                        kind = resolved
                        break
            if kind in DESKTOP_ONLY_GATES:
                card.update(read_only=True, can_decide=False, desktop_only=True)
        # A successful admit renews inactivity time. Nothing may refuse after it.
        self._admit(book, target_device, "read", conn_id=conn_id)
        return projection

    def _authenticate_target(self, book, device_id, conn_id):
        if conn_id is not None:
            owner_fn = _book_method(book, "connection_owner")
            if owner_fn is None:
                self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "connection binding unavailable")
            owner = owner_fn(conn_id)
            if owner is None:
                self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "connection not active")
            peek_fn = _book_method(book, "peek")
            if peek_fn is not None:
                status = peek_fn(owner, "read")
                if getattr(status, "code", None) in ("device_unknown", "device_revoked", "device_expired"):
                    self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "device not active")
            if device_id is not None and device_id != owner:
                self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "device does not match connection")
            return owner
        if self._require_connection:
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "authenticated connection required")
        has_any = _book_method(book, "has_any_live_connections")
        if has_any is not None and has_any():
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "authenticated connection required")
        has_live = _book_method(book, "has_live_connections")
        if has_live is not None and has_live(device_id):
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "authenticated connection required")
        return device_id

    def handle_phone_action(self, device_id: str | None = None, *, requested_scope: str | None = None,
                            method: str | None = None, gate_kind: str | None = None,
                            decision: str | None = None, card_ref: str | None = None,
                            conn_id=None) -> dict:
        book = self._book()
        method_right = rights.METHOD_RIGHTS.get(method, method) if type(method) is str else None
        scope = requested_scope or method_right
        target_device = self._authenticate_target(book, device_id, conn_id)
        # A narrower declared right cannot hide a management method.
        if pairing.MANAGE in (scope, method_right) or (
                type(scope) is str and rights.METHOD_RIGHTS.get(scope) == pairing.MANAGE):
            try:
                closing = book.revoke(target_device)
            except Exception:
                self._refuse(E_BRIDGE_MANAGE_SCOPE, "pairing revocation failed", revoked=False)
            closed = self._close_connections(book, closing, target_device)
            self._refuse(E_BRIDGE_MANAGE_SCOPE, "management refused", revoked=True, closed_connections=closed)
        if type(gate_kind) is str:
            gate_kind = gate_kind.strip().lower()
        server_gate = self._resolve_card_gate(card_ref)
        is_approval = decision is not None or scope in ("approve", "approval.answer") or method == "approval.answer"
        if server_gate in DESKTOP_ONLY_GATES and (is_approval or gate_kind is not None):
            self._refuse(E_BRIDGE_GATE_DESKTOP_ONLY, "decision requires desktop", gate_kind=server_gate)
        if is_approval:
            if gate_kind is None or (type(gate_kind) is str and gate_kind in DESKTOP_ONLY_GATES):
                self._refuse(E_BRIDGE_GATE_DESKTOP_ONLY, "decision requires desktop", gate_kind=gate_kind)
            if server_gate is None or (type(gate_kind) is str and gate_kind != server_gate):
                self._refuse(E_BRIDGE_GATE_DESKTOP_ONLY, "decision requires desktop",
                             gate_kind=server_gate or gate_kind)
        if any(value is not None and (type(value) is not str or not value.strip())
               for value in (requested_scope, method, gate_kind, decision, card_ref)):
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "invalid triage request")
        if scope is None:
            scope = "approve" if decision is not None else "read"
        if (scope not in rights.ALL_RIGHTS and scope not in rights.METHOD_RIGHTS
                or method is not None and scope not in (method, method_right)
                or decision is not None and scope not in ("approve", "approval.answer")):
            self._refuse(E_BRIDGE_DEVICE_STATE_UNAVAILABLE, "inconsistent triage scope")
        self._admit(book, target_device, scope, method if requested_scope is None else None, conn_id=conn_id)
        effective_gate = server_gate if server_gate is not None else gate_kind
        return {"accepted": True, "device_id": target_device, "scope": scope, "method": method,
                "gate_kind": effective_gate, "decision": decision, "card_ref": card_ref}
