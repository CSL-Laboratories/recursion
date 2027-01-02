"""Accessible key bindings and a text-only boundary for push-to-talk plugins.

The plugin owns capture, playback and transcription. Each press gets its own
session so a late transcript cannot populate a subsequent press. Committing
only transfers text to the composer. The user must still confirm it there.
"""

from __future__ import annotations

import copy
import json
import re
import threading
from dataclasses import asdict, dataclass, field
from enum import StrEnum

from recursion_core.tui import keymap as keys
from recursion_core.tui.sanitize import printable_only


@dataclass(frozen=True, slots=True)
class AccessibilityCue:
    action_id: str
    aria_label: str
    politeness: str
    plain_equivalent: str
    group: str


def _leader_problem(km: keys.Keymap) -> str | None:
    # Apply the binding file's leader rules even to a directly constructed Keymap.
    if type(km.leader) is not str or keys.key_name(km.leader) != km.leader:
        return "invalid leader"
    if km.leader in km.never_bind or "esc" in km.never_bind:
        return "the leader and Esc must remain available"
    return keys._file_refusal({"version": keys.FILE_VERSION, "leader": km.leader}, km.leader)


def _conflicts(km: keys.Keymap) -> tuple[str, ...]:
    """Check the raw tables. Keymap.view already hides shadowed bindings."""
    problem = _leader_problem(km)
    issues = [problem] if problem else []
    km.never_bind |= keys.NEVER_BIND
    for context, table in km.bindings.items():
        if context not in keys.CONTEXTS:
            issues.append(f"unknown context {context!r}")
            continue
        sequences = []
        for seq, action in table.items():
            if (not isinstance(seq, tuple) or not seq or not isinstance(action, str)
                    or any(not isinstance(k, str) or keys.key_name(k) != k for k in seq)):
                issues.append(f"{context} invalid binding {seq!r}")
                continue
            problem = km._refusal(context, seq, action)
            if problem:
                issues.append(f"{context} {keys.show_sequence(seq)} - {problem}")
            sequences.append(seq)
        # All extensions of a prefix sort together. Keep the bound prefixes
        # until the scan leaves their subtree, including across siblings.
        prefixes = []
        for seq in sorted(sequences):
            while prefixes and seq[:len(prefixes[-1])] != prefixes[-1]:
                prefixes.pop()
            for prefix in prefixes:
                issues.append(f"{context} {keys.show_sequence(prefix)} overlaps {keys.show_sequence(seq)}")
            prefixes.append(seq)
    return tuple(sorted(issues))


class ShortcutBindingRegistry:
    """Share a live Keymap, taking a consistent copy for each validation or export."""

    def __init__(self, keymap: keys.Keymap | None = None) -> None:
        self.keymap = keys.Keymap.default() if keymap is None else keymap

    def bind(self, context: str, sequence: str, action_id: str) -> str | None:
        """Return the Keymap refusal, or None when the binding was applied."""
        client = self.keymap.for_client()
        client.never_bind |= keys.NEVER_BIND
        return _leader_problem(client) or client.bind(context, sequence, action_id)

    def detect_conflicts(self) -> tuple[str, ...]:
        return _conflicts(copy.deepcopy(self.keymap))

    @staticmethod
    def cue_for(action_id: str) -> AccessibilityCue:
        action = keys.BY_ID.get(action_id)
        if action is not None:
            politeness = "assertive" if action_id == "run.stop" else "polite"
            return AccessibilityCue(action.id, action.help, politeness, action.plain, action_id.partition(".")[0])
        if action_id.startswith(keys.PLUGIN_PREFIX):
            plugin, _, command = action_id.removeprefix(keys.PLUGIN_PREFIX).rpartition(".")
            if keys.PLUGIN_ID.fullmatch(plugin) and plugin != "host" and keys.PLUGIN_COMMAND.fullmatch(command):
                return AccessibilityCue(action_id, f"Plugin {plugin}, {command}", "polite",
                                        "(plugin command unavailable in plain mode)", "plugin")
        raise ValueError("unknown action")

    def export_bindings_json(self, surface: str = "tui") -> str:
        """Canonical shortcuts with their effective contexts and screen reader hints."""
        if surface not in ("tui", "cli", "gui", "mobile"):
            raise ValueError("unknown surface")
        km = copy.deepcopy(self.keymap)
        issues = _conflicts(km)
        if issues:
            raise ValueError(issues)
        # The focused table can shadow a global sequence or any prefix of it.
        active = {}
        for focus in sorted(keys.VIEWS):
            for seq in km.view(focus):
                origin = focus if seq in km.bindings.get(focus, {}) else "global"
                active.setdefault((origin, seq), []).append(focus)
        rows = []
        for context, table in sorted(km.bindings.items()):
            for seq, action_id in sorted(table.items()):
                rows.append({
                    "context": context,
                    "active_in": active.get((context, seq), []),
                    "keys": seq,
                    "shortcut": keys.show_sequence(seq),
                    "action_id": action_id,
                    "cue": asdict(self.cue_for(action_id)),
                })
        safety = {rule: True for rule in keys.SAFETY_RULES}
        safety.update(reserved=sorted(keys.RESERVED), never_bind=sorted(km.never_bind),
                      never_bind_global=sorted(keys.NEVER_BIND_GLOBAL))
        return json.dumps({"surface": surface, "leader": km.leader, "bindings": rows, "safety": safety},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@dataclass(frozen=True, slots=True)
class InputSourceDescriptor:
    source_id: str = "dictation"
    local_only: bool = True

    def __post_init__(self) -> None:
        if (type(self.source_id) is not str or not self.source_id.strip()
                or self.source_id != printable_only(self.source_id)):
            raise ValueError("invalid source id")
        if type(self.local_only) is not bool:
            raise ValueError("local_only must be a boolean")


@dataclass(frozen=True, slots=True)
class ComposerDraft:
    text: str
    source_id: str
    requires_explicit_confirm: bool = field(default=True, init=False)


class DictationState(StrEnum):
    IDLE = "IDLE"
    LISTENING = "LISTENING"
    DRAFT_READY = "DRAFT_READY"
    COMMITTED = "COMMITTED"
    CANCELLED = "CANCELLED"


# Remove whole control strings, CSI, SS3 and short escapes first. Dropping just
# ESC would leave the command parameters in the user's editable text.
_ESCAPES = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d-\x9f]).*?(?:\x07|\x9c|\x1b\\|\Z)"
    r"|(?:\x1b[\[O]|[\x8f\x9b])[^\n\x18\x1a\x1b\x40-\x7e\x80-\x9f]*[\x40-\x7e]?"
    r"|\x1b[ -/]*[0-~]?", re.DOTALL,
)


def _clean(text: str) -> str:
    if type(text) is not str:
        raise ValueError("a transcript must be text")
    return printable_only(_ESCAPES.sub("", text)).strip()


def _echo_key(clean: str) -> str:
    return " ".join(clean.casefold().split())


class PushToTalkSession:
    """A single press. Interrupted or already consumed sessions are terminal."""

    def __init__(self, source: InputSourceDescriptor = InputSourceDescriptor()) -> None:
        if not isinstance(source, InputSourceDescriptor):
            raise TypeError("expected an input source descriptor")
        self._source = source
        self._lock = threading.RLock()
        self._state = DictationState.IDLE
        self._playback = ""
        self._text = ""

    @property
    def state(self) -> DictationState:
        with self._lock:
            return self._state

    def _require(self, *states: DictationState) -> None:
        if self._state not in states:
            raise ValueError(f"invalid transition from {self._state}")

    def start(self, *, playback_text: str = "") -> None:
        with self._lock:
            self._require(DictationState.IDLE)
            self._playback = _echo_key(_clean(playback_text))
            self._state = DictationState.LISTENING

    def finish(self, utterance: str, *, is_echo: bool = False) -> bool:
        """Ignore empty or echoed input and keep listening for the speaker."""
        with self._lock:
            self._require(DictationState.LISTENING)
            if is_echo:
                return False
            text = _clean(utterance)
            if not text or _echo_key(text) == self._playback:
                return False
            self._text = text
            self._playback = ""
            self._state = DictationState.DRAFT_READY
            return True

    def cancel(self) -> None:
        with self._lock:
            self._require(DictationState.LISTENING, DictationState.DRAFT_READY)
            self._text = self._playback = ""
            self._state = DictationState.CANCELLED

    def interrupt(self) -> None:
        """Cancel an active press, tolerating an interrupt racing its completion."""
        with self._lock:
            if self._state in (DictationState.LISTENING, DictationState.DRAFT_READY):
                self.cancel()

    def commit_utterance(self) -> ComposerDraft:
        """Return a one-line draft exactly once. No command parsing or key events."""
        with self._lock:
            self._require(DictationState.DRAFT_READY)
            draft = ComposerDraft(printable_only(self._text), self._source.source_id)
            self._text = ""
            self._state = DictationState.COMMITTED
            return draft


class DictationInputSeam:
    """Own the active press for a text source. Interrupts affect dictation only."""

    def __init__(self, source: InputSourceDescriptor = InputSourceDescriptor()) -> None:
        self.source = source
        self._lock = threading.RLock()
        self._current: PushToTalkSession | None = None

    def start(self, *, playback_text: str = "") -> PushToTalkSession:
        with self._lock:
            if self._current and self._current.state in (DictationState.LISTENING, DictationState.DRAFT_READY):
                raise ValueError("a press is already active")
            session = PushToTalkSession(self.source)
            session.start(playback_text=playback_text)
            self._current = session
            return session

    def interrupt(self) -> None:
        with self._lock:
            if self._current is not None:
                self._current.interrupt()
                self._current = None

    def barge_in(self, *, playback_text: str = "") -> PushToTalkSession:
        """Interrupt any previous utterance and listen while suppressing playback."""
        with self._lock:
            self.interrupt()
            return self.start(playback_text=playback_text)

    def commit_utterance(self, session: PushToTalkSession) -> ComposerDraft:
        with self._lock:
            if session is None or session is not self._current:
                raise ValueError("stale dictation session")
            return session.commit_utterance()
