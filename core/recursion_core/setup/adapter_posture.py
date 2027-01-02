"""The local telemetry posture of the engine CLIs Recursion can drive. Read only.

Recursion itself sends no telemetry. The CLIs it drives (``claude``, ``codex``, ``gemini``,
``opencode``) each have their own client-side telemetry, usage statistics or feedback
uploads, most of them on by default. ``inspect`` reports, per CLI, whether its documented
opt-out switches are set on this machine, so an operator is not surprised by them.

What is read, and nothing else:

* the documented opt-out environment variables and the ``CODEX_HOME`` and
  ``CLAUDE_CONFIG_DIR`` folder overrides, by name, from the mapping given (never any
  other variable; a value is reduced to a word such as ``set`` and is never shown);
* one documented settings file per CLI, through ``open_guard.read_regular_file`` (one
  link, the caller's own file, no group or world write, real path inside its root, no
  symlink followed, a no-follow open), capped at ``MAX_CONFIG_BYTES``. Only the known
  telemetry keys are looked at. Gemini's file may carry ``//`` and ``/* */`` comments, as
  Gemini's own loader allows; Claude Code's stays strict JSON. A sign-in path (``deny.py``)
  is never opened: OpenCode's config folder is one, so OpenCode is reported from its
  environment switches alone;
* whether the command is on ``PATH`` (the ``which`` callable). No CLI is run, no socket
  is made and nothing is written. A config this report cannot read or parse is
  ``unparseable``; its bytes and the parser's message never reach the report.

Statuses: ``hardened`` (every documented opt-out the CLI has here is set), ``partial``
(some are), ``default_enabled`` (none are; the CLI's own defaults apply), ``not_detected``
(no command on ``PATH`` and no settings file) and ``unparseable``.

``remediation`` and ``remediation_text`` turn a doctor report's ``adapter.telemetry`` rows
into settings an operator can copy. They print text only and change no file.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib

CHECK_ID = "adapter.telemetry"
ADAPTERS = ("claude", "codex", "gemini", "opencode")
STATUSES = ("hardened", "partial", "default_enabled", "not_detected", "unparseable")
MAX_CONFIG_BYTES = 256 * 1024
_MAX_DIR_CHARS = 4096
_STATE = {
    "hardened": "ok",
    "partial": "warn",
    "default_enabled": "warn",
    "not_detected": "unknown",
    "unparseable": "unknown",
}
_STEP = "run `recursiond doctor --show-remediation` for settings to copy; Recursion changes no adapter config"
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_DETAIL = re.compile(r"^posture (hardened|partial|default_enabled|not_detected|unparseable);")

# Claude Code: these three count any non-empty value, 0 included, as set.
_CLAUDE_ANY_VALUE = ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING")
_CLAUDE_AUTOUPDATER = "DISABLE_AUTOUPDATER"
_GEMINI_ENV = "GEMINI_TELEMETRY_ENABLED"
_OPENCODE_ENV = ("OPENCODE_DISABLE_AUTOUPDATE", "OPENCODE_DISABLE_SHARE", "OPENCODE_DISABLE_MODELS_FETCH")


class _Unreadable(Exception):
    """A settings file that is not used. ``reason`` is one plain word and carries no file byte."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


_REASONS = {
    "symlink": "is a symlink and is not followed",
    "not_regular": "is not a regular file",
    "aliased": "has more than one link and is not read",
    "oversized": f"is larger than {MAX_CONFIG_BYTES} bytes",
    "malformed": "could not be parsed",
    "wrong_type": "has a telemetry key of an unexpected type",
    "refused": "was refused by the read gate",
    "unsupported": "cannot be read safely on this platform",
    "denied": "is a sign-in path and is not read",
    "unreadable": "could not be read",
}


def gate_read(path: str, root: str, home: str) -> bytes:
    """The bytes of ``path`` through ``open_guard``, or ``_Unreadable``."""

    from recursion_core.setup.open_guard import GateRefused, read_regular_file

    try:
        return read_regular_file(path, root=root, home=home, max_bytes=MAX_CONFIG_BYTES)
    except GateRefused as refused:
        if refused.reason == "platform_unsupported":
            raise _Unreadable("unsupported") from None
        if refused.reason == "not_followed":
            raise _Unreadable("symlink") from None
        if refused.reason == "denied":
            raise _Unreadable("denied") from None
        raise _Unreadable("refused") from None


def inspect(home, environ, which, read=None) -> list:
    """One posture per adapter in ``ADAPTERS`` order.

    ``home`` is the absolute home folder whose settings files are read, ``environ`` a
    mapping of environment variables, ``which`` a callable from a command name to a path
    or None, and ``read`` a callable ``(path, root, home) -> bytes`` (``gate_read`` when
    None). A posture is ``{"adapter", "status", "signals", "note"}``; ``signals`` is a
    list of ``name=word`` strings and ``note`` a string or None.
    """

    from recursion_core.setup.open_guard import nameable

    read = gate_read if read is None else read
    if type(home) is not str or not os.path.isabs(home) or not nameable(home):
        return [_posture(name, "unparseable", [], "the home folder could not be named") for name in ADAPTERS]
    env = _Env(environ)
    found = []
    for name, probe in (("claude", _claude), ("codex", _codex), ("gemini", _gemini), ("opencode", _opencode)):
        try:
            found.append(probe(home, env, which, read))
        except _Unreadable as exc:
            found.append(_posture(name, "unparseable", [], _REASONS.get(exc.reason, _REASONS["unreadable"])))
    return found


def rows(postures) -> list:
    """Doctor check bodies, one per posture, for the ``adapter.telemetry`` check."""

    bodies = []
    for item in postures:
        status = item["status"]
        detail = f"posture {status}"
        if item["signals"]:
            detail += "; " + ", ".join(item["signals"])
        if item["note"]:
            detail += "; " + item["note"]
        step = None if status in ("hardened", "not_detected") else _STEP
        bodies.append({"state": _STATE[status], "detail": detail, "fix": step, "subject": item["adapter"]})
    return bodies


def _posture(adapter: str, status: str, signals: list, note) -> dict:
    return {"adapter": adapter, "status": status, "signals": list(signals), "note": note}


class _Env:
    """Reads only the variables asked for by name. Nothing else of the mapping is touched."""

    def __init__(self, environ) -> None:
        self._environ = environ

    def get(self, name: str):
        try:
            value = self._environ.get(name)
        except Exception:
            return None
        return value if type(value) is str else None


def _word(value) -> str:
    """``set`` for a non-empty string, ``unset`` otherwise. The value itself is never shown."""

    return "set" if type(value) is str and value != "" else "unset"


def _truthy(value) -> bool:
    return type(value) is str and value.strip().lower() in _TRUTHY


def _on_path(which, command: str) -> bool:
    from recursion_core.setup.open_guard import nameable

    try:
        found = which(command)
    except Exception:
        return False
    return nameable(found) and os.path.isabs(found)


def _override_dir(env: _Env, name: str):
    """``(state, folder)`` for a folder override such as ``CODEX_HOME``.

    ``state`` is ``unset``, ``ok`` or ``bad``. A usable folder is an absolute path of
    bounded length with no NUL character. It is returned as given: after a symlink, ``..``
    names the parent of the link's target, so folding it by text could name another folder.
    """

    from recursion_core.setup.open_guard import nameable

    raw = env.get(name)
    if raw is None or raw == "":
        return "unset", None
    if len(raw) > _MAX_DIR_CHARS or not nameable(raw) or not os.path.isabs(raw):
        return "bad", None
    return "ok", raw


def _load(path: str, root: str, home: str, read, kind: str):
    """The parsed settings mapping, None when the file is not there, or ``_Unreadable``.

    The deny, size, link-count and file-type checks come before ``read`` and open nothing.
    """

    from recursion_core.setup.deny import is_denied
    from recursion_core.setup.value_rule import finite_float, toml_keys_bounded

    try:
        if is_denied(path, home):
            raise _Unreadable("denied")
    except (TypeError, ValueError, OSError, RecursionError):
        raise _Unreadable("denied") from None
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        raise _Unreadable("unreadable") from None
    if stat.S_ISLNK(info.st_mode):
        raise _Unreadable("symlink")
    if not stat.S_ISREG(info.st_mode):
        raise _Unreadable("not_regular")
    if getattr(info, "st_nlink", None) != 1:
        raise _Unreadable("aliased")
    if info.st_size > MAX_CONFIG_BYTES:
        raise _Unreadable("oversized")
    try:
        data = read(path, root, home)
    except (OSError, ValueError, RecursionError):
        raise _Unreadable("unreadable") from None
    if type(data) is not bytes:
        raise _Unreadable("unreadable")
    if len(data) > MAX_CONFIG_BYTES:
        raise _Unreadable("oversized")
    try:
        text = data.decode("utf-8")
        if kind == "toml":
            if not toml_keys_bounded(text):
                raise ValueError("a key has too many parts")
            parsed = tomllib.loads(text)
        else:
            text = _strip_comments(text) if kind == "jsonc" else text
            parsed = json.loads(text, object_pairs_hook=_no_repeats, parse_constant=finite_float,
                                parse_float=finite_float)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        raise _Unreadable("malformed") from None
    if type(parsed) is not dict:
        raise _Unreadable("malformed")
    return parsed


def _strip_comments(text: str) -> str:
    """``text`` with each ``//`` and ``/* */`` comment outside a string turned into one space.

    This is how Gemini CLI reads its settings (``strip-json-comments`` before ``JSON.parse``):
    a line comment runs up to the next CR or LF, which is kept, and a double-quoted string is
    kept as it is, a backslash and the character after it included. A block comment with no
    end raises ``ValueError``, as the file is then refused by Gemini too. One pass, no regex.
    """

    parts = []
    size = len(text)
    start = index = 0
    while index < size:
        char = text[index]
        if char == '"':
            index += 1
            while index < size and text[index] != '"':
                index += 2 if text[index] == "\\" else 1
            index += 1
        elif char == "/" and text[index + 1:index + 2] in ("/", "*"):
            parts.append(text[start:index])
            parts.append(" ")
            if text[index + 1] == "/":
                index += 2
                while index < size and text[index] not in "\r\n":
                    index += 1
            else:
                end = text.find("*/", index + 2)
                if end < 0:
                    raise ValueError("unterminated comment")
                index = end + 2
            start = index
        else:
            index += 1
    parts.append(text[start:])
    return "".join(parts)


def _no_repeats(pairs) -> dict:
    """A JSON object with a repeated key is refused: two readers could take different values."""

    found = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("repeated key")
        found[key] = value
    return found


def _table(mapping: dict, key: str) -> dict:
    if key not in mapping:
        return {}
    value = mapping[key]
    if type(value) is not dict:
        raise _Unreadable("wrong_type")
    return value


def _flag(mapping: dict, key: str) -> str:
    """``on``, ``off`` or ``unset`` for a boolean key."""

    if key not in mapping:
        return "unset"
    value = mapping[key]
    if type(value) is not bool:
        raise _Unreadable("wrong_type")
    return "on" if value else "off"


def _exporter(otel: dict, key: str) -> str:
    """``unset``, ``none``, ``statsig``, ``otlp`` or ``other`` for a Codex exporter key.

    An exporter table carries an endpoint and headers that can hold a token: only the
    exporter's kind is kept, never a field of it.
    """

    if key not in otel:
        return "unset"
    value = otel[key]
    if type(value) is str:
        if value in ("none", "statsig"):
            return value
        return "otlp" if value in ("otlp-http", "otlp-grpc") else "other"
    if type(value) is dict:
        return "otlp" if any(kind in value for kind in ("otlp-http", "otlp-grpc")) else "other"
    raise _Unreadable("wrong_type")


def _codex(home, env, which, read):
    state, folder = _override_dir(env, "CODEX_HOME")
    if state == "bad":
        return _posture("codex", "unparseable", [], "CODEX_HOME is not a usable absolute path")
    if state == "ok":
        root, path, label = folder, os.path.join(folder, "config.toml"), "$CODEX_HOME/config.toml"
    else:
        root, path, label = home, os.path.join(home, ".codex", "config.toml"), "~/.codex/config.toml"
    installed = _on_path(which, "codex")
    parsed = _load(path, root, home, read, "toml")
    if parsed is None and not installed:
        return _posture("codex", "not_detected", [], None)
    config = parsed or {}
    analytics = _flag(_table(config, "analytics"), "enabled")
    feedback = _flag(_table(config, "feedback"), "enabled")
    otel = _table(config, "otel")
    logs = _exporter(otel, "exporter")
    traces = _exporter(otel, "trace_exporter")
    metrics = _exporter(otel, "metrics_exporter")
    prompts = _flag(otel, "log_user_prompt")
    signals = [
        f"analytics.enabled={analytics}",
        f"feedback.enabled={feedback}",
        f"otel.exporter={logs}",
        f"otel.trace_exporter={traces}",
        f"otel.metrics_exporter={metrics}",
        f"otel.log_user_prompt={prompts}",
    ]
    exports_quiet = (logs in ("unset", "none") and traces in ("unset", "none")
                     and metrics in ("unset", "none", "statsig") and prompts != "on")
    if analytics == "off" and feedback == "off" and exports_quiet:
        status = "hardened"
    elif analytics != "off" and feedback != "off":
        status = "default_enabled"
    else:
        status = "partial"
    where = f"{label} read" if parsed is not None else f"{label} not there"
    note = f"{where}; account data controls are set in the vendor's web settings, apart from this file"
    return _posture("codex", status, signals, note)


def _claude(home, env, which, read):
    state, folder = _override_dir(env, "CLAUDE_CONFIG_DIR")
    if state == "bad":
        return _posture("claude", "unparseable", [], "CLAUDE_CONFIG_DIR is not a usable absolute path")
    if state == "ok":
        folder = os.path.normpath(folder)  # Claude Code joins with Node's path.join, which folds ".." by text
        root, path, label = folder, os.path.join(folder, "settings.json"), "$CLAUDE_CONFIG_DIR/settings.json"
    else:
        root, path, label = home, os.path.join(home, ".claude", "settings.json"), "~/.claude/settings.json"
    installed = _on_path(which, "claude")
    parsed = _load(path, root, home, read, "json")
    if parsed is None and not installed:
        return _posture("claude", "not_detected", [], None)
    block = _table(parsed or {}, "env")
    names = (*_CLAUDE_ANY_VALUE, _CLAUDE_AUTOUPDATER)
    values = {}
    for name in names:
        if name in block:
            if type(block[name]) is not str:
                raise _Unreadable("wrong_type")
            values[name] = block[name]  # the settings file wins over the shell
        else:
            values[name] = env.get(name)
    quiet = _word(values["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"]) == "set"
    telemetry_off = quiet or _word(values["DISABLE_TELEMETRY"]) == "set"
    errors_off = quiet or _word(values["DISABLE_ERROR_REPORTING"]) == "set"
    signals = [f"{name}={_word(values[name])}" for name in _CLAUDE_ANY_VALUE]
    signals.append(f"{_CLAUDE_AUTOUPDATER}={'on' if _truthy(values[_CLAUDE_AUTOUPDATER]) else 'unset'}")
    if telemetry_off and errors_off:
        status = "hardened"
    elif telemetry_off or errors_off:
        status = "partial"
    else:
        status = "default_enabled"
    where = f"{label} read" if parsed is not None else f"{label} not there"
    return _posture("claude", status, signals, where)


def _gemini(home, env, which, read):
    path = os.path.join(home, ".gemini", "settings.json")
    installed = _on_path(which, "gemini")
    parsed = _load(path, home, home, read, "jsonc")
    if parsed is None and not installed:
        return _posture("gemini", "not_detected", [], None)
    config = parsed or {}
    privacy = _table(config, "privacy")
    usage = _flag(privacy, "usageStatisticsEnabled")
    if usage == "unset":
        usage = _flag(config, "usageStatisticsEnabled")  # the settings layout before nesting
    raw = env.get(_GEMINI_ENV)
    if raw is not None and raw != "":
        telemetry = "on" if raw.strip().lower() in ("true", "1") else "off"
        source = "env"
    else:
        telemetry = _flag(_table(config, "telemetry"), "enabled")
        source = "settings"
    signals = [
        f"usageStatisticsEnabled={usage}",
        f"telemetry.enabled={telemetry}",
        f"{_GEMINI_ENV}={_word(raw)}",
    ]
    if usage == "off" and telemetry != "on":
        status = "hardened"
    elif usage == "off":
        status = "partial"
    else:
        status = "default_enabled"
    where = "~/.gemini/settings.json read" if parsed is not None else "~/.gemini/settings.json not there"
    return _posture("gemini", status, signals, f"{where}; telemetry from {source}")


def _opencode(home, env, which, read):
    # The config folder is a sign-in path (deny.py): it is not opened, not listed and not stat'ed.
    if not _on_path(which, "opencode"):
        return _posture("opencode", "not_detected", [], None)
    switches = tuple(_truthy(env.get(name)) for name in _OPENCODE_ENV)
    signals = [f"{name}={'on' if enabled else 'unset'}" for name, enabled in zip(_OPENCODE_ENV, switches)]
    status = "partial" if any(switches) else "default_enabled"
    note = ("opencode.json is in a sign-in folder this report does not open, so it is never hardened here; "
            "which switches a release reads varies by version, and a hosted plan's own data terms apply "
            "apart from client-side switches")
    return _posture("opencode", status, signals, note)


_REMEDY = {
    "codex": (
        "# ~/.codex/config.toml (or $CODEX_HOME/config.toml); merge into the tables already there\n"
        "[analytics]\n"
        "enabled = false\n"
        "\n"
        "[feedback]\n"
        "enabled = false\n"
        "\n"
        "[otel]\n"
        "exporter = \"none\"\n"
        "trace_exporter = \"none\"\n"
        "metrics_exporter = \"none\"\n"
        "log_user_prompt = false\n",
        "Account data controls for model training are set in the vendor's web account settings, "
        "not in this file.",
    ),
    "claude": (
        "# ~/.claude/settings.json: add these keys to the \"env\" object\n"
        "\"env\": {\n"
        "  \"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC\": \"1\",\n"
        "  \"DISABLE_TELEMETRY\": \"1\",\n"
        "  \"DISABLE_ERROR_REPORTING\": \"1\",\n"
        "  \"DISABLE_AUTOUPDATER\": \"1\"\n"
        "}\n"
        "# or, for one shell:\n"
        "export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1\n",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC also turns off auto-updates and /feedback. "
        "These variables count any non-empty value, 0 included, as set: unset one to allow that traffic again.",
    ),
    "gemini": (
        "# ~/.gemini/settings.json: merge into the object already there\n"
        "{\n"
        "  \"privacy\": { \"usageStatisticsEnabled\": false },\n"
        "  \"telemetry\": { \"enabled\": false }\n"
        "}\n"
        "# and leave GEMINI_TELEMETRY_ENABLED unset, or:\n"
        "export GEMINI_TELEMETRY_ENABLED=false\n",
        "Usage statistics are on unless usageStatisticsEnabled is false.",
    ),
    "opencode": (
        "export OPENCODE_DISABLE_AUTOUPDATE=1\n"
        "export OPENCODE_DISABLE_SHARE=1\n"
        "export OPENCODE_DISABLE_MODELS_FETCH=1\n"
        "# and in opencode.json, which Recursion does not open:\n"
        "#   \"share\": \"disabled\", \"autoupdate\": false\n",
        "Which switches a release reads varies by OpenCode version. A hosted plan's own data terms "
        "apply apart from these client-side switches.",
    ),
}
_HEADER = ("Recursion changes no adapter config. Copy what you want after checking it against the "
           "adapter's own documentation.")


def remediation(report) -> dict:
    """``{"note", "adapters"}`` for each ``adapter.telemetry`` row that is not hardened and was detected.

    Built from the report's own rows: no file is read again and none is written.
    """

    adapters = []
    checks = report.get("checks") if isinstance(report, dict) else None
    seen = set()
    for check in checks if type(checks) is list else []:
        if not isinstance(check, dict) or check.get("id") != CHECK_ID:
            continue
        adapter = check.get("subject")
        detail = check.get("detail")
        if type(adapter) is not str or adapter not in _REMEDY or adapter in seen or type(detail) is not str:
            continue
        matched = _DETAIL.match(detail)
        if matched is None or matched.group(1) in ("hardened", "not_detected"):
            continue
        seen.add(adapter)
        snippet, note = _REMEDY[adapter]
        adapters.append({"adapter": adapter, "status": matched.group(1), "snippet": snippet, "note": note})
    return {"note": _HEADER, "adapters": adapters}


def remediation_text(report) -> str:
    """The ``remediation`` entries as text, after the doctor's own lines."""

    found = remediation(report)
    if not found["adapters"]:
        return "remediation: nothing to copy; no detected adapter needs a change\n"
    lines = ["", f"remediation: {found['note']}"]
    for entry in found["adapters"]:
        lines.append("")
        lines.append(f"[{entry['adapter']}] posture {entry['status']}")
        lines.extend(entry["snippet"].rstrip("\n").split("\n"))
        lines.append(f"note: {entry['note']}")
    return "\n".join(lines) + "\n"
