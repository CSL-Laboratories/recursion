"""Folded turn-log state, incremental rollback journal, and atomic effect tickets."""

from __future__ import annotations

import errno
import json
import threading
from typing import Callable

from recursion_core.events import turn_codec as C

_MISSING = object()


def _is_nofollow_errno(err_no: int | None) -> bool:
    eloop = getattr(errno, 'ELOOP', None)
    return eloop is not None and err_no == eloop


def _initial_state() -> dict:
    return {'count': 0, 'kinds': {}, 'latest': {}, 'open_approvals': []}


def _fold(state: dict, record: dict, *, open_map: dict | None = None, undo: list | None = None) -> None:
    """Fold one verified turn record into state, optionally updating open_map and undo journal."""
    if undo is not None:
        undo.append(('count', state['count']))
    state['count'] += 1
    kinds = state['kinds']
    kind = record['kind']
    if undo is not None:
        undo.append(('kind', kind, kinds.get(kind, _MISSING)))
    kinds[kind] = kinds.get(kind, 0) + 1
    latest = state['latest']
    for name, value in record['payload'].items():
        if undo is not None:
            undo.append(('latest', name, latest.get(name, _MISSING)))
        latest[name] = {'v': value}
    for name, ref in record['refs'].items():
        if undo is not None:
            undo.append(('latest', name, latest.get(name, _MISSING)))
        latest[name] = {'ref': ref}
    if kind == 'approval.open':
        tid = record['turn_id']
        if open_map is not None:
            if undo is not None:
                undo.append(('open_map_add', tid, tid in open_map))
            open_map[tid] = record.get('seq', state['count'])
        else:
            state['open_approvals'].append(tid)
    elif kind == 'approval.close':
        opened = record['payload'].get('approval')
        if open_map is not None:
            if isinstance(opened, str) and opened in open_map:
                saved_seq = open_map.pop(opened)
                if undo is not None:
                    undo.append(('open_map_del', opened, saved_seq))
        elif opened in state['open_approvals']:
            state['open_approvals'].remove(opened)


def _rollback_state(state: dict, open_map: dict, undo: list) -> None:
    """Replay undo entries in reverse to restore state and open_map exactly."""
    need_sort = False
    for entry in reversed(undo):
        tag = entry[0]
        if tag == 'count':
            state['count'] = entry[1]
        elif tag == 'kind':
            if entry[2] is _MISSING:
                state['kinds'].pop(entry[1], None)
            else:
                state['kinds'][entry[1]] = entry[2]
        elif tag == 'latest':
            if entry[2] is _MISSING:
                state['latest'].pop(entry[1], None)
            else:
                state['latest'][entry[1]] = entry[2]
        elif tag == 'open_map_add':
            if not entry[2]:
                open_map.pop(entry[1], None)
        elif tag == 'open_map_del':
            open_map[entry[1]] = entry[2]
            need_sort = True
    if need_sort:
        ordered = sorted(open_map.items(), key=lambda kv: kv[1])
        open_map.clear()
        open_map.update(ordered)


def _state_refs(state: dict) -> list:
    return sorted({entry['ref']['sha256'] for entry in state['latest'].values() if 'ref' in entry})


def _copy_state(state: dict) -> dict:
    return json.loads(json.dumps(state))


def _check_state(state, refusal_cls) -> None:
    """Refuse a snapshot state that folding records validate_record accepted could never have produced."""
    if not isinstance(state, dict) or set(state) != {'count', 'kinds', 'latest', 'open_approvals'}:
        raise refusal_cls('snapshot_state_invalid')
    if not C._is_int(state['count']) or not 0 <= state['count'] <= C.MAX_SEQ:
        raise refusal_cls('snapshot_state_invalid')
    if not isinstance(state['latest'], dict) or not isinstance(state['kinds'], dict):
        raise refusal_cls('snapshot_state_invalid')
    for k, v in state['kinds'].items():  # known kind, folded at least once; together matching count
        if not isinstance(k, str) or k not in C.KINDS or not C._is_int(v) or not 1 <= v <= C.MAX_SEQ:
            raise refusal_cls('snapshot_state_invalid')
    if sum(state['kinds'].values()) != state['count']:
        raise refusal_cls('snapshot_state_invalid')
    oa = state['open_approvals']
    if not isinstance(oa, list):
        raise refusal_cls('snapshot_state_invalid')
    opens = state['kinds'].get('approval.open', 0)
    closes = state['kinds'].get('approval.close', 0)
    if not max(0, opens - closes) <= len(oa) <= opens:
        raise refusal_cls('snapshot_state_invalid')
    seen_oa: set[str] = set()
    for tid in oa:
        if not isinstance(tid, str) or not C._TURN_ID.fullmatch(tid) or tid in seen_oa:
            raise refusal_cls('snapshot_state_invalid')
        seen_oa.add(tid)
    for name, entry in state['latest'].items():
        if not isinstance(name, str) or not C._FIELD.fullmatch(name):
            raise refusal_cls('snapshot_state_invalid')
        if not isinstance(entry, dict) or len(entry) != 1 or not ({'v'} == set(entry) or {'ref'} == set(entry)):
            raise refusal_cls('snapshot_state_invalid')
        try:  # the frame codec's own checks: a snapshot holds only what the frame writer could have written
            if 'ref' in entry:
                C._check_ref(entry['ref'])
            else:
                C._check_value(entry['v'], 1)  # depth 1, as validate_record checks a payload value
        except C.TurnFrameError:
            raise refusal_cls('snapshot_state_invalid') from None


class EffectTicket:
    """Settled with the effect turn's seq only after COMMIT returns; one-shot atomic claim."""

    _refusal_cls: type[RuntimeError] = RuntimeError

    def __init__(self, on_settle: Callable[[int], object] | None = None) -> None:
        self._lock = threading.Lock()
        self._claimed = False
        self._done = threading.Event()
        self._on_settle = on_settle
        self.seq: int | None = None
        self.error: BaseException | None = None

    @property
    def settled(self) -> bool:
        return self._done.is_set()

    def wait(self, timeout: float | None = None) -> bool:
        return self._done.wait(timeout)

    def _settle(self, seq: int) -> None:
        with self._lock:
            if self._claimed:
                raise self._refusal_cls('ticket_already_settled')
            self._claimed = True
            self.seq = seq
        try:
            if self._on_settle is not None:
                try:
                    self._on_settle(seq)
                except BaseException as exc:      # noqa: BLE001 - a callback's failure/cancellation is the callback's
                    self.error = exc
        finally:
            self._done.set()


def _settle_all(tickets, refusal_cls) -> None:
    for ticket, seq in tickets:
        try:
            ticket._settle(seq)
        except refusal_cls as exc:
            if getattr(exc, 'reason', None) != 'ticket_already_settled':
                ticket.error = exc
