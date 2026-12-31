"""Event envelope rules and JSON value validation shared by both append paths."""

from __future__ import annotations

import re

MAX_DEPTH = 64                   # of a stored value

_LOG_ID = re.compile(r'(?:ses-[A-Za-z0-9_-]{1,60}|run:[A-Za-z0-9_-]{1,64})')
_RUN_ID = re.compile(r'[A-Za-z0-9_-]{1,64}')
_TURN_ID = re.compile(r'turn-[A-Za-z0-9_-]{1,59}')
_TOKEN = re.compile(r'[A-Za-z0-9._:-]{1,128}')
_COMMAND_ID = re.compile(r'[A-Za-z0-9._:-]{8,128}')
_DIGEST = re.compile(r'[0-9a-f]{64}')
_LANE = re.compile(r'[a-z][a-z0-9_]{0,31}')


def _check_value(value, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ValueError('value_too_deep')
    if isinstance(value, dict):
        for key, inner in value.items():
            if not isinstance(key, str):
                raise TypeError('an object key is text')
            _check_value(inner, depth + 1)
    elif isinstance(value, list):
        for inner in value:
            _check_value(inner, depth + 1)
    elif value is not None and not isinstance(value, (bool, int, str, float)):
        raise TypeError(f'not a JSON value: {type(value).__name__}')    # the serialiser refuses a non-finite float


def _plain(value, depth: int = 0) -> bool:
    """Whether a container and all in it are of exact JSON types, within MAX_DEPTH; False: _check_value decides.
    Types are compared by ``is`` alone: a metaclass may answer ``==`` and a set's lookup as it likes."""
    kind = type(value)
    if kind is dict and depth < MAX_DEPTH:
        for key in value:
            if type(key) is not str:
                return False
        value = value.values()
    elif kind is not list or depth >= MAX_DEPTH:
        return False
    for inner in value:
        if not ((kind := type(inner)) is str or kind is int or kind is float or kind is bool or inner is None
                or _plain(inner, depth + 1)):
            return False
    return True

# The envelope rules of event.v1 (EVENT_SCHEMA): the type list, and per type the sources it allows, the trust
# it requires and the ids it requires to be present. Every payload is the emitting lane's to shape.
EVENT_TYPES = frozenset({
    'state.changed', 'engine.output', 'tool.call', 'tool.result', 'approval.requested', 'approval.answered',
    'usage', 'limit', 'result', 'replay.gap', 'turn.started', 'turn.ended', 'steer.queued', 'steer.sent',
    'input.accepted', 'interrupt', 'stop.requested', 'stop.result', 'diff', 'checkpoint', 'fork',
    'workspace.grant', 'workspace.revoke', 'route.decision', 'effect.outcome_unknown',
})
_CORE, _ENGINE, _TOOL = frozenset({'core'}), frozenset({'engine'}), frozenset({'engine', 'plugin'})
_TYPE_RULES = {
    'state.changed': (_CORE, 'trusted', ()),
    'engine.output': (_ENGINE, None, ('run_id',)),
    'tool.call': (_TOOL, None, ()),
    'tool.result': (_TOOL, None, ()),
    'approval.requested': (_CORE, 'trusted', ()),
    'approval.answered': (_CORE, 'trusted', ()),
    'result': (_CORE, None, ()),
    'replay.gap': (_CORE, 'trusted', ()),
    'turn.started': (_CORE, None, ('turn_id',)),
    'turn.ended': (_CORE, None, ('turn_id',)),
    'steer.sent': (_CORE, None, ('turn_id',)),
    'input.accepted': (_ENGINE, None, ('turn_id',)),
    'interrupt': (_CORE, None, ()),
    'stop.requested': (_CORE, None, ()),
    'stop.result': (_CORE, 'trusted', ('run_id',)),
    'diff': (_CORE, None, ()),
    'checkpoint': (_CORE, None, ()),
    'fork': (_CORE, None, ()),
    'workspace.grant': (_CORE, None, ()),
    'workspace.revoke': (_CORE, None, ()),
    'route.decision': (_CORE, 'trusted', ()),
    'effect.outcome_unknown': (_CORE, 'trusted', ()),
}
_REQUIRED = ('session_id', 'run_id', 'turn_id', 'type', 'source', 'trust', 'payload')
_OPTIONAL = (('causation_id', _TOKEN), ('correlation_id', _TOKEN), ('command_id', _COMMAND_ID))
_FIELDS = frozenset(_REQUIRED) | {key for key, _pattern in _OPTIONAL}


def _checked(event) -> dict:
    """A shallow copy of the event; ValueError or TypeError when it breaks a rule of the envelope. A caller never
    supplies ``seq`` or ``time``: the helper assigns both."""
    if not isinstance(event, dict):
        raise TypeError('an event is an object')
    event = dict.copy(event)
    for key in ('seq', 'time'):
        if key in event:
            raise ValueError(f'assigned_by_the_store:{key}')
    if not _FIELDS.issuperset(event):
        raise ValueError(f'unknown_field:{sorted(set(event) - _FIELDS)[0]}')
    for key in _REQUIRED:
        if key not in event:
            raise ValueError(f'missing_field:{key}')
    log, run, turn = event['session_id'], event['run_id'], event['turn_id']
    if not isinstance(log, str) or not _LOG_ID.fullmatch(log):
        raise ValueError('session_id_not_a_log_id')
    if run is not None and (not isinstance(run, str) or not _RUN_ID.fullmatch(run)):
        raise ValueError('run_id_invalid')
    if turn is not None and (not isinstance(turn, str) or not _TURN_ID.fullmatch(turn)):
        raise ValueError('turn_id_invalid')
    kind, source, trust = event['type'], event['source'], event['trust']
    if kind not in EVENT_TYPES:
        raise ValueError('type_unknown')
    if source not in ('core', 'engine', 'plugin', 'client'):
        raise ValueError('source_unknown')
    if trust not in ('trusted', 'untrusted'):
        raise ValueError('trust_unknown')
    if source in ('engine', 'plugin') and trust != 'untrusted':
        raise ValueError('engine_or_plugin_content_is_untrusted')
    sources, required_trust, ids = _TYPE_RULES.get(kind, (None, None, ()))
    if sources is not None and source not in sources:
        raise ValueError(f'source_not_allowed_for:{kind}')
    if required_trust is not None and trust != required_trust:
        raise ValueError(f'trust_not_allowed_for:{kind}')
    for key in ids:
        if event[key] is None:
            raise ValueError(f'{key}_required_for:{kind}')
    if not isinstance(event['payload'], dict):
        raise TypeError('a payload is an object')
    for key, pattern in _OPTIONAL:
        if key in event and (not isinstance(event[key], str) or not pattern.fullmatch(event[key])):
            raise ValueError(f'{key}_invalid')
    return event


def _receipt_key(tenant, method, command_id) -> None:
    if not isinstance(tenant, str) or not tenant:          # common.v1: a tenant is any non-empty string
        raise TypeError('a receipt is keyed by a tenant: non-empty text')
    if not isinstance(method, str) or not _TOKEN.fullmatch(method):
        raise TypeError('a receipt is keyed by a method name')
    if not isinstance(command_id, str) or not _COMMAND_ID.fullmatch(command_id):
        raise TypeError('a receipt is keyed by a command_id: 8 to 128 of A-Z a-z 0-9 . _ : -')
