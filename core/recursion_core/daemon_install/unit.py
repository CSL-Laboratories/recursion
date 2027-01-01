"""The systemd user unit for the per-user daemon. The text is data: nothing here starts systemd.

``Restart=on-failure`` and ``WantedBy=default.target`` are the directives in systemd.service(5) and
systemd.unit(5): the unit comes back after a crash, and ``enable`` attaches it to the user manager's
default target. ``KillMode=control-group`` ends only this unit's own processes: runs live in their
own transient ``recursion-run-*.service`` units, outside this unit's cgroup.

The stop timeout is the external backstop for a stalled drain (the requirement Codex wrote in its
read of plan version 3.3, applied as written): a stop that has not finished after
``TimeoutStopSec`` is ended with SIGKILL (``SendSIGKILL=yes``). That expiry is a daemon crash, not a
clean stop: the run units stay alive, and durable intents and ambiguous attempts are recovered at
the next start under seam S1. The timeout never lets the daemon's own close return, raise or close
a resource still in use; the kill ends the process instead (seam S13's shutdown rule).
"""

from __future__ import annotations

import os
import re

from .errors import InstallRefused

UNIT_NAME = "recursion-daemon.service"
DAEMON_MODULE = "recursion_core.daemon"
# The unit's first line. ``uninstall`` removes only a unit that starts with it.
MARKER = "# Recursion per-user daemon, written by `recursiond install` (csl-recursion)."
STOP_TIMEOUT_S = 90  # systemd's own default, stated: finite, and long enough for a normal drain
# The daemon keeps its state in $XDG_STATE_HOME/recursion, or <home>/.local/state/recursion when the
# variable is unset or empty (layout.state_home, which daemon/__main__.py takes it from). The unit sets
# the variable to the place install created the stores in: the default under the user manager's %h, or
# the absolute place the person chose, so a value in the user manager's own environment cannot point the
# daemon at another state folder than the one install prepared.
STATE_HOME = ".local/state"  # the standard's default, relative to the home (layout.default_state_home)
MAX_ARGS = 16
MAX_ARG_LEN = 256
MAX_SERVICE_BYTES = 1 << 20  # layout.held_regular must be able to read back every service we write
_ARG = re.compile(r"[A-Za-z0-9_./:%@=+-]+")
# systemd 255's line ends, a NUL among them (Grok R1 on #382); str.splitlines also ends lines at \v, \f, \x1c-\x1e,
# \x85, \u2028 and \u2029, which systemd reads within a line (Grok R3 of round 10)
_LINE_END = re.compile(r"\r\n|\r|\n|\x00")
_BLANKS = " \t\r\n"  # what systemd strips around a line, a key and a value
_ESCAPES = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "\"": "\"",
            "'": "'", "s": " "}  # systemd's C escapes (cunescape_one); \x, \u, \U and three octal digits below
_HEX_ESCAPES = {"x": 2, "u": 4, "U": 8}
_HEX_DIGITS = "0123456789abcdefABCDEF"
_OCTAL_DIGITS = "01234567"
_BYTE_HELD = 0xDC00  # surrogateescape: the escaped byte b is held as chr(0xDC00 + b) until its word is decoded


def daemon_exec_args(interpreter: str) -> tuple[str, ...]:
    """The ``ExecStart`` vector for the daemon under ``interpreter``, an installed Python's path.

    ``-I`` keeps the daemon from reading ``PYTHONPATH``, the user site folder or the working
    folder, so it runs the package installed beside that interpreter and nothing else. ``-X gil=0``
    turns the GIL off on the free-threaded build the daemon requires. The path is kept as given,
    not resolved: a virtual environment's ``bin/python`` is a link whose target is outside it. Its
    ``%`` signs are written ``%%``: systemd reads ``%`` in ``ExecStart`` as a specifier, and
    ``%%`` is its literal ``%``, so the unit runs this exact path.
    """

    if type(interpreter) is not str or not os.path.isabs(interpreter):
        raise InstallRefused("exec_arg", "the interpreter path is not absolute")
    if "\0" in interpreter:
        raise InstallRefused("exec_arg", "the interpreter path holds a NUL character")
    return (interpreter.replace("%", "%%"), "-I", "-X", "gil=0", "-m", DAEMON_MODULE)


def render_unit(exec_args: tuple[str, ...], state_home: str | None = None) -> str:
    """Return the unit file. ``exec_args`` is the ``ExecStart`` argument vector.

    ``state_home`` is the absolute place the person chose for the state (``Owned.state_home`` when
    ``Owned.chosen``); None is the default, written ``%h/.local/state`` as before. A chosen place is
    written in double quotes with systemd's escapes (a backslash, a quote, a control character) and
    ``%`` as ``%%``, so systemd gives the daemon exactly that path.

    Each argument is one token (no spaces, no quotes, no ``..`` segment), so the line needs no
    shell and no quoting. The first token is an absolute path or a systemd specifier such as ``%h``.
    A ``%`` is written as given, so systemd expands it: an argument meant literally has its ``%``
    written ``%%`` before it gets here (``daemon_exec_args`` does that for the interpreter's path).
    A path with a space in it is refused (``exec_arg``) rather than quoted.
    """

    if type(exec_args) is not tuple or not exec_args or len(exec_args) > MAX_ARGS:
        raise InstallRefused("exec_args")
    for arg in exec_args:
        if type(arg) is not str or len(arg) > MAX_ARG_LEN or not _ARG.fullmatch(arg):
            raise InstallRefused("exec_arg", "each argument is one token of letters, digits and ./:%@=+-_")
        if ".." in arg.split("/"):
            raise InstallRefused("exec_arg", "no '..' segment")
    if not (exec_args[0].startswith("/") or exec_args[0].startswith("%")):
        raise InstallRefused("exec_arg", "the program is an absolute path")
    if state_home is None:
        shown, environment = f"%h/{STATE_HOME}", f"XDG_STATE_HOME=%h/{STATE_HOME}"
    elif type(state_home) is str and os.path.isabs(state_home):
        if len(state_home) > MAX_SERVICE_BYTES // 2:
            raise InstallRefused("too_large", "the unit repeats the state folder twice")
        if "\0" in state_home:
            raise InstallRefused("state_home_invalid", "the unit's state folder holds a NUL character")
        if _has_noncharacter(state_home):
            raise InstallRefused("state_home_invalid", "the unit's state folder holds a Unicode noncharacter")
        try:
            state_home.encode("utf-8")
        except UnicodeEncodeError:
            raise InstallRefused("state_home_invalid", "the unit's state folder cannot be written as UTF-8") from None
        shown = _systemd_escaped(state_home)
        environment = f'"XDG_STATE_HOME={shown}"'
    else:
        shown = repr(state_home) if type(state_home) is str else "a non-string value"
        raise InstallRefused("state_home_relative", f"the unit's state folder must be an absolute path, not {shown}")
    text = (
        f"{MARKER}\n"
        "# `recursiond upgrade` rewrites this file and `recursiond uninstall` removes it.\n"
        "# Runs live in their own transient recursion-run-*.service units, not in this\n"
        "# unit's cgroup, so stopping or killing this unit never stops a run.\n"
        f"# A stop still running after {STOP_TIMEOUT_S} s is ended with SIGKILL: a daemon crash,\n"
        "# with the run units left alive and their state recovered at the next start.\n"
        f"# The daemon's state, with the stores `recursiond install` creates, is in {shown}/recursion.\n"
        "[Unit]\n"
        "Description=Recursion per-user daemon\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        "UnsetEnvironment=PYTHONPATH PYTHONHOME\n"
        f"Environment={environment}\n"
        f"ExecStart={' '.join(exec_args)}\n"
        "Restart=on-failure\n"
        "RestartSec=2\n"
        "UMask=0077\n"
        "KillMode=control-group\n"
        f"TimeoutStopSec={STOP_TIMEOUT_S}\n"
        "SendSIGKILL=yes\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )
    if state_home is not None and len(text.encode("utf-8")) > MAX_SERVICE_BYTES:
        raise InstallRefused("too_large", "the unit exceeds 1 MiB")
    return text


def _systemd_escaped(value: str) -> str:
    """``value`` for a double-quoted ``Environment=`` word: what ``_words`` and systemd read back as it."""

    out = []
    for char in value:
        if char in "\\\"":
            out.append("\\" + char)
        elif char == "%":
            out.append("%%")
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(char)
    return "".join(out)


def state_elsewhere(unit: bytes, home: str, state_home: str | None = None) -> str | None:
    """Why the daemon a unit starts may keep its state in another folder than ``state_home`` (the place
    ``layout.state_home`` names, the one ``render_unit`` writes; None is the default), or ``None``: what
    ``upgrade`` checks in a unit before it replaces it (the S6 sweep's F1 on
    #410: a hand-placed unit's own ``XDG_STATE_HOME`` was dropped, and the daemon's revocations with it).
    With a chosen place, a unit that leaves the daemon its default folder keeps the state elsewhere too.

    Its ``[Service]`` section is read as systemd reads it, near enough: an ``Environment=`` line is a
    list of assignments, each in double or single quotes or none, an empty one drops those before it,
    and the last ``XDG_STATE_HOME`` counts; a value naming ``home``'s ``.local/state`` (``%h`` is
    ``home``) is this unit's own. ``EnvironmentFile=`` can set it (its file is not read here), and
    ``PassEnvironment=XDG_STATE_HOME`` gives the daemon the user manager's own value; ``UnsetEnvironment``
    naming it with a bare name leaves the default (a ``NAME=value`` there drops only that exact assignment,
    as systemd drops it; with no assignment of that name in the unit, the manager's own value may be the one
    removed, which cannot be told), under ``$HOME``: the daemon's default is ``Path.home()``, which reads
    ``HOME``, so a unit's own ``HOME`` (or an ``EnvironmentFile``, which can set it) moves the state too,
    unless it names ``home`` or ``UnsetEnvironment`` drops it. The first column-0 byte order mark in the
    file is skipped and that line is read (one at byte 0 already counts); a later column-0 mark stays on
    the key. On a syntax error in one of these settings (a backslash then a space or a tab, an unknown
    escape), the words already accepted stay and that line stops. A ``\\u`` noncharacter skips that word
    and the line continues, unless an escape systemd refuses follows in that word, which stops the line there;
    a ``\\U`` noncharacter stops the line. Bytes written ``\\x`` or in octal are read as systemd 255 reads
    them: the bytes of a word are decoded when the word ends, so a run that forms valid UTF-8 is one character. A
    word whose bytes are not valid UTF-8 as systemd's ``utf8_is_valid`` judges it is not read here: that line's
    answer is that where the unit keeps the state cannot be told, never the words read before it. What remains is
    applied, and a unit
    whose applied state is the default is rewritten. Lines end where systemd ends
    them, at ``\\r\\n``, ``\\r``, ``\\n`` or a NUL byte only, and words are split and C escapes decoded by systemd's
    table (``_words``), and an empty ``XDG_STATE_HOME`` is the daemon's default, as the
    daemon reads it (``os.environ.get('XDG_STATE_HOME') or ...``). A unit that cannot be read
    so is answered too: then where it keeps the state cannot be told. A value only in the user manager's own
    environment
    (``environment.d``, ``systemctl --user set-environment``) is not seen: this package starts no
    process to ask it.
    """

    try:
        text = unit.decode("utf-8-sig")  # a byte order mark first is skipped, as systemd skips it (DeepSeek H9-3)
    except UnicodeDecodeError:
        return "is not UTF-8 text, so where it keeps the daemon's state cannot be told"
    if _has_noncharacter(text):
        return "contains a Unicode noncharacter, so where it keeps the daemon's state cannot be told"
    section = ""
    assigned: dict[str, str] = {}
    files: list[str] = []
    passed: set[str] = set()
    unset: set[str] = set()  # names UnsetEnvironment drops whatever their value
    unset_pairs: set[str] = set()  # NAME=value assignments it drops, only those exactly
    lines = _LINE_END.split(text)  # not str.splitlines, whose other line ends systemd reads within a line (Grok R3)
    # systemd skips one column-0 mark in the file and reads that line. utf-8-sig already took a mark at byte 0,
    # so that one counts; a later column-0 mark stays on the key (Grok R1 of review 13).
    bom_skipped = unit.startswith(b"\xef\xbb\xbf")
    i = 0
    while i < len(lines):
        number = i + 1  # the line's own number in the file, for a refusal's words
        raw, bom_skipped = _one_mark(lines[i], bom_skipped)
        i += 1
        line = raw.strip(_BLANKS)
        if not line or line[0] in "#;":  # a comment line is skipped whole, a backslash at its end too
            continue
        # A line continues on an odd run of backslashes at its very end, as read (a blank after the backslash ends it,
        # Grok R2 of round 12; an even run is escaped backslashes), and comment lines inside a continuation are
        # skipped, as systemd's parser skips them (DeepSeek F11-2 on #382).
        if _continues(raw):
            fragments = []
            while i < len(lines):
                raw, bom_skipped = _one_mark(lines[i], bom_skipped)
                i += 1
                following = raw.strip(_BLANKS)
                if following.startswith(("#", ";")):
                    continue
                # Only consume the pending backslash when a non-comment line follows.
                fragments.extend((line[:-1], " "))
                line = following
                if not _continues(raw):
                    break
            fragments.append(line)
            line = "".join(fragments)
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        key, sep, value = line.partition("=")
        if not sep:  # no '=': systemd ignores the line, it is not an empty directive (DeepSeek F11-1 on #382)
            continue
        key, value = key.strip(_BLANKS), value.strip(_BLANKS)
        if section != "Service" or key not in ("Environment", "EnvironmentFile", "PassEnvironment",
                                                "UnsetEnvironment"):
            continue
        if key == "EnvironmentFile":
            if value:
                files.append(value)
            else:
                files.clear()
            continue
        words = _words(value)
        if words is None:
            # A syntax error keeps every word already accepted and stops the line. A \u noncharacter skips
            # that word (an escape systemd refuses later in it stops the line there); a \U noncharacter stops
            # the line. A line that stored nothing leaves earlier lines
            # (Grok r14 R1, R2). Any other value this check cannot read refuses the unit.
            kept = _kept_words(value)
            if isinstance(kept, _Unread):  # never the words before it: what the line sets cannot be told
                return (f"has {key}={value} on line {number}, which cannot be read: its word {kept.shown()} holds "
                        "escaped bytes that do not form valid UTF-8, so where it keeps the daemon's state "
                        "cannot be told")
            if kept is None:
                return f"has {key}={value}, which cannot be read, so where it keeps the daemon's state cannot be told"
            if not kept:
                continue
            words = kept
        if key == "Environment":
            if not words:
                assigned.clear()
            for word in words:
                name, has, setting = word.partition("=")
                if has:
                    assigned[name] = setting
        elif key == "PassEnvironment":  # an empty one drops those before it
            if words:
                passed.update(words)
            else:
                passed.clear()
        else:  # UnsetEnvironment: a name drops the variable, NAME=value only that exact assignment (systemd.exec(5);
            # DeepSeek F10-1 on #382); an empty one drops those before it
            if not words:
                unset.clear()
                unset_pairs.clear()
            for word in words:
                (unset_pairs if "=" in word else unset).add(word)
    return _state_reason(home, state_home, assigned, tuple(files), frozenset(passed),
                         frozenset(unset), frozenset(unset_pairs))


def _state_reason(
    home: str, state_home: str | None, assigned: dict[str, str], files: tuple[str, ...],
    passed: frozenset[str], unset: frozenset[str], unset_pairs: frozenset[str],
) -> str | None:
    """Compare the effective service environment with the expected state folder."""

    from .layout import default_state_home  # the one resolver's default; layout imports this module

    default = default_state_home(home)
    expected = default if state_home is None else state_home
    # UnsetEnvironment is applied after Environment, EnvironmentFile and PassEnvironment.
    if "XDG_STATE_HOME" not in unset:
        if files:
            return f"reads EnvironmentFile={files[0]}, which can set XDG_STATE_HOME"
        if "XDG_STATE_HOME" in passed:
            return "passes the user manager's own XDG_STATE_HOME to the daemon (PassEnvironment)"
        value = assigned.get("XDG_STATE_HOME")
        if value is not None:
            is_unset, indet = _unset_exact("XDG_STATE_HOME", value, unset_pairs, home)
            if indet is not None:
                return (f"has UnsetEnvironment={indet}, which uses an unexpanded specifier, "
                        "so where it keeps the daemon's state cannot be told")
            if value and not is_unset:  # empty: the default, as the daemon reads it (Grok R2)
                if _names(value, expected, home):
                    return None
                return f"sets XDG_STATE_HOME={value}"
        elif any(pair.startswith("XDG_STATE_HOME=") for pair in unset_pairs):
            # No assignment in the unit. systemd removes the manager's variable only when it holds this exact
            # value, and this package does not read that environment, so the folder cannot be told (DeepSeek F3-2).
            shown = min(pair for pair in unset_pairs if pair.startswith("XDG_STATE_HOME="))
            return (f"has UnsetEnvironment={shown}, which may remove the user manager's own value, "
                    "so where it keeps the daemon's state cannot be told")
    # No XDG_STATE_HOME: the daemon falls back to <effective HOME>/.local/state (Path.home() reads HOME).
    # Evaluate the unit's effective HOME before comparing that fallback with expected.
    effective_home = home
    home_from_unit: str | None = None
    if "HOME" not in unset:
        if files:
            return f"reads EnvironmentFile={files[0]}, which can set HOME"
        home_val = assigned.get("HOME")
        if home_val is not None:
            is_unset, indet = _unset_exact("HOME", home_val, unset_pairs, home)
            if indet is not None:
                return (f"has UnsetEnvironment={indet}, which uses an unexpanded specifier, "
                        "so where it keeps the daemon's state cannot be told")
            if not is_unset:
                expanded_home = _expand_specifiers(home_val, home)
                if expanded_home is None or not os.path.isabs(expanded_home):
                    return f"sets HOME={home_val}, so the daemon's default state folder is under it"
                if os.path.realpath(expanded_home) != os.path.realpath(home):
                    effective_home = expanded_home
                    home_from_unit = home_val
    effective_default = default_state_home(effective_home)
    if os.path.realpath(expected) == os.path.realpath(effective_default):
        return None
    if home_from_unit is not None:
        if os.path.realpath(expected) == os.path.realpath(default):
            return f"sets HOME={home_from_unit}, so the daemon's default state folder is under it"
        return (f"sets HOME={home_from_unit}, so the daemon keeps its state under {effective_default}, "
                f"not under the chosen {expected}")
    return (f"sets no XDG_STATE_HOME, so the daemon keeps its state under {default}, "
            f"not under the chosen {expected}")


def _words(value: str) -> list[str] | None:
    """``value`` split as systemd splits ``Environment=``, ``PassEnvironment=`` and ``UnsetEnvironment=``
    (``extract_first_word`` with ``EXTRACT_UNQUOTE`` and ``EXTRACT_CUNESCAPE``): words between blanks, quotes
    taken away wherever they stand, and C escapes decoded by systemd's table, inside quotes too (Grok R3 on #382:
    ``shlex.split`` made ``\\s`` an ``s`` and ``\\x45`` an ``x45``). Escaped bytes are decoded with the rest of
    their word when it ends (``_word_text``). ``None`` when systemd would not read it (an escape its table refuses, a
    quote left open), or when a word holds what this check does not follow: a ``\\u`` noncharacter or surrogate, or
    bytes that do not form valid UTF-8. ``_kept_words`` then tells which."""

    words: list[str] = []
    word: list[str] = []
    quote = ""
    started = False
    i = 0
    while i < len(value):
        c = value[i]
        if c == "\\":
            decoded, i = _escape(value, i)
            if decoded is None:
                return None
            word.append(decoded)
            started = True
        elif quote:
            if c == quote:
                quote = ""
            else:
                word.append(c)
            i += 1
        elif c in "\"'":
            quote, started = c, True
            i += 1
        elif c in _BLANKS:
            if started:
                text = _word_text(word)
                if text is None:
                    return None
                words.append(text)
                word, started = [], False
            i += 1
        else:
            word.append(c)
            started = True
            i += 1
    if quote:
        return None
    if started:
        text = _word_text(word)
        if text is None:
            return None
        words.append(text)
    return words


def _escape(value: str, i: int) -> tuple[str | None, int]:
    """The text the C escape at ``value[i]`` (a backslash) stands for, by systemd 255's table, and the index after it.

    ``None`` where ``_escape_end`` says systemd refuses the escape (the line stops there), and for a ``\\u``
    noncharacter or surrogate, which systemd decodes into a word it then drops (``_kept_words`` skips that word). A
    byte from 0x80 to 0xff, written ``\\x`` or in octal, is held as the lone surrogate U+DC80 to U+DCFF, as Python's
    ``surrogateescape`` holds it: systemd puts the byte itself in the word, and ``_word_text`` decodes the word's
    bytes when it ends. No other character of a value can be such a surrogate: the unit was decoded as strict UTF-8.
    """

    end = _escape_end(value, i)
    if end is None:
        return None, i + 1
    e = value[i + 1]
    if e in _ESCAPES:
        return _ESCAPES[e], end
    if e == "x" or e in _OCTAL_DIGITS:
        code = int(value[i + 2:end], 16) if e == "x" else int(value[i + 1:end], 8)
        return (chr(code) if code < 0x80 else chr(_BYTE_HELD + code)), end
    code = int(value[i + 2:end], 16)  # \u or \U; _escape_end already refused a \U that unichar_is_valid refuses
    if 0xD800 <= code <= 0xDFFF or _noncharacter(code):
        return None, end
    return chr(code), end


def _word_text(word: list[str]) -> str | None:
    """The word ``word`` holds, its escaped bytes decoded with the characters around them, as systemd 255 builds a
    word: the bytes of each character in UTF-8 and each escaped byte itself. ``None`` when those bytes are not valid
    UTF-8 as systemd's ``utf8_is_valid`` judges it (strict, and no noncharacter): this check does not read such a
    word (``_Unread``). A word with no escaped byte above 0x7f is returned as it is."""

    text = "".join(word)
    if not any(_BYTE_HELD + 0x80 <= ord(c) <= _BYTE_HELD + 0xFF for c in text):
        return text
    try:
        decoded = text.encode("utf-8", "surrogateescape").decode("utf-8")
    except UnicodeError:
        return None
    if any(_noncharacter(ord(c)) for c in decoded):
        return None
    return decoded


class _Unread:
    """``_kept_words``'s answer for a word whose escaped bytes ``_word_text`` cannot decode. It is never the end of the
    line: ``state_elsewhere`` answers that the line cannot be read, so ``upgrade`` refuses and writes nothing."""

    __slots__ = ("word",)

    def __init__(self, word: list[str]) -> None:
        self.word = "".join(word)

    def shown(self) -> str:
        """The word with each escaped byte written back as ``\\x`` and two hex digits."""

        return "".join(f"\\x{ord(c) - _BYTE_HELD:02x}" if _BYTE_HELD + 0x80 <= ord(c) <= _BYTE_HELD + 0xFF else c
                       for c in self.word)


def _escape_end(value: str, i: int) -> int | None:
    """The index after the C escape at ``value[i]`` (a backslash) where systemd 255's ``cunescape_one`` ends it, or
    ``None`` where that function refuses it, which stops the line. Only the end is read, not the character: the word
    it stands in is dropped (``_past_word``). The forms are those of the table of escapes in systemd.syntax(7): the
    eleven of ``_ESCAPES``; ``\\x`` and two hex digits, any byte but 0; three octal digits, any byte but 0, at most
    0o377; ``\\u`` and four hex digits, any code point but 0, surrogates and noncharacters too; ``\\U`` and eight
    hex digits, a code point ``unichar_is_valid`` takes. Anything else is refused, a backslash at the end too. The
    rows of ``tests/test_unit_escape_forms.py`` hold each form and bound; where ``systemd-analyze`` is present they
    are compared with that host's own systemd (systemd 255 when they were written; other versions not verified)."""

    if i + 1 >= len(value):
        return None
    e = value[i + 1]
    if e in _ESCAPES:
        return i + 2
    if e in _HEX_ESCAPES:
        size = _HEX_ESCAPES[e]
        digits = value[i + 2:i + 2 + size]
        if len(digits) != size or not all(d in _HEX_DIGITS for d in digits):
            return None
        code = int(digits, 16)
        if code == 0:
            return None
        if e == "U" and (code > 0x10FFFF or 0xD800 <= code <= 0xDFFF or _noncharacter(code)):
            return None
        return i + 2 + size
    if e in _OCTAL_DIGITS:
        digits = value[i + 1:i + 4]
        if len(digits) != 3 or not all(d in _OCTAL_DIGITS for d in digits):
            return None
        code = int(digits, 8)
        if code == 0 or code > 0xFF:
            return None
        return i + 4
    return None


def _one_mark(raw: str, skipped: bool) -> tuple[str, bool]:
    """Drop one column-0 U+FEFF. A later one stays, so the key is not the name systemd would read."""

    if not skipped and raw.startswith("\ufeff"):
        return raw[1:], True
    return raw, skipped


def _has_noncharacter(text: str) -> bool:
    return not text.isascii() and any(_noncharacter(ord(c)) for c in text)


def _noncharacter(code: int) -> bool:
    """Whether ``code`` is a Unicode noncharacter. systemd's ``unichar_is_valid`` rejects these.
    A ``\\u`` one skips that word; a ``\\U`` one stops the line."""

    return 0xFDD0 <= code <= 0xFDEF or (code & 0xFFFF) in (0xFFFE, 0xFFFF)


def _unicode_noncharacter(value: str, i: int) -> str:
    """``'u'`` or ``'U'`` when the escape at ``value[i]`` is a noncharacter, else ``''``.

    A ``\\u`` surrogate is also ``'u'``. ``cunescape_one`` decodes ``\\u`` without
    ``unichar_is_valid``, so that word is dropped and the line goes on. A ``\\U`` surrogate
    fails ``unichar_is_valid`` and stays ``''``, which stops the line.
    """

    if i + 1 >= len(value) or value[i] != "\\":
        return ""
    letter = value[i + 1]
    if letter not in ("u", "U"):
        return ""
    size = 4 if letter == "u" else 8
    digits = value[i + 2:i + 2 + size]
    if len(digits) != size or any(d not in _HEX_DIGITS for d in digits):
        return ""
    code = int(digits, 16)
    if letter == "u" and 0xD800 <= code <= 0xDFFF:
        return "u"
    if code == 0 or code > 0x10FFFF or 0xD800 <= code <= 0xDFFF or not _noncharacter(code):
        return ""
    return letter


def _past_word(value: str, i: int, quote: str) -> int | None:
    """Index of the blank after the word that holds the ``\\u`` noncharacter at ``i``, or the end; ``None`` when
    an escape later in that word is one systemd refuses.

    systemd reads the whole word before it drops it, so such an escape ends the line there, as it does in any
    other word: nothing after it is read. Each escape in the word is stepped over where ``_escape_end`` ends it,
    as systemd 255's own reader does: a later ``\\u`` noncharacter or surrogate, and a byte from 0x80 to 0xff
    written ``\\x`` or in octal, are decoded by systemd and read on.
    """

    size = 4 if value[i + 1] == "u" else 8
    i += 2 + size
    while i < len(value):
        c = value[i]
        if c == "\\":
            nxt = _escape_end(value, i)
            if nxt is None:
                return None
            i = nxt
            continue
        if quote:
            if c == quote:
                quote = ""
            i += 1
            continue
        if c in "\"'":
            quote = c
            i += 1
            continue
        if c in _BLANKS:
            return i
        i += 1
    return i


def _kept_words(value: str) -> list[str] | _Unread | None:
    """Words systemd keeps when ``_words`` cannot read ``value``.

    ``None``: nothing was stored and the value still cannot be read, so the unit is refused.
    An empty list: this line stores nothing, and assignments already read stay.
    An ``_Unread``: a word holds escaped bytes ``_word_text`` cannot decode; the line's answer is that it cannot be
    told, never the words read before that word.
    Otherwise: the words accepted before a syntax error or a ``\\U`` stop, or the words left after a
    ``\\u`` noncharacter was skipped. Only an escape systemd refuses (``_escape_end``) stops the line here.
    """

    words: list[str] = []
    word: list[str] = []
    quote = ""
    started = False
    i = 0
    while i < len(value):
        c = value[i]
        if c == "\\":
            mark = _unicode_noncharacter(value, i)
            if mark == "u":
                end = _past_word(value, i, quote)
                if end is None:
                    return words if words else None
                word, started = [], False
                i = end
                quote = ""
                continue
            if mark == "U":
                return words
            if _escape_end(value, i) is None:  # systemd refuses it: the line stops, the words before it stay
                return words if words else None
            decoded, i = _escape(value, i)
            if decoded is None:  # not reached: the marks above take every other escape _escape does not decode
                return _Unread(word)
            word.append(decoded)
            started = True
            continue
        if quote:
            if c == quote:
                quote = ""
            else:
                word.append(c)
            i += 1
            continue
        if c in "\"'":
            quote, started = c, True
            i += 1
            continue
        if c in _BLANKS:
            if started:
                text = _word_text(word)
                if text is None:
                    return _Unread(word)
                words.append(text)
                word, started = [], False
            i += 1
            continue
        word.append(c)
        started = True
        i += 1
    if quote:
        return None
    if started:
        text = _word_text(word)
        if text is None:
            return _Unread(word)
        words.append(text)
    return words


def _continues(line: str) -> bool:
    """Whether ``line``, as read, ends in a backslash that is not itself escaped: an odd run of them, with nothing
    after it."""

    return (len(line) - len(line.rstrip("\\"))) % 2 == 1


def _expand_specifiers(value: str, home: str) -> str | None:
    """Expand ``%h`` (to ``home``) and ``%%`` (to literal ``%``) in one left-to-right pass.

    Returns ``None`` when ``value`` holds any other ``%`` specifier or trailing ``%``, so callers
    refuse conservatively rather than guessing what systemd expands it to. ``home`` is inserted
    verbatim so a ``%`` in the home path is never re-expanded.
    """

    if "%" not in value:
        return value if len(value) <= MAX_SERVICE_BYTES else None
    out: list[str] = []
    extra = 0
    i = 0
    n = len(value)
    while i < n:
        c = value[i]
        if c != "%":
            out.append(c)
            i += 1
            continue
        if i + 1 >= n:
            return None
        nxt = value[i + 1]
        if nxt == "%":
            out.append("%")
        elif nxt == "h":
            # Count the expansion before joining. Many short %h tokens can otherwise
            # multiply a bounded file by the length of the home directory.
            extra += len(home) - 1
            if len(out) + extra >= MAX_SERVICE_BYTES:
                return None
            out.append(home)
        else:
            return None
        i += 2
    return "".join(out) if len(out) + extra <= MAX_SERVICE_BYTES else None


def _unset_exact(var: str, value: str, unset_pairs: frozenset[str], home: str) -> tuple[bool, str | None]:
    """Whether any ``var=...`` entry in ``unset_pairs`` matches ``value`` after ``%h``/``%%`` expansion.

    Returns ``(matched, indeterminate_pair)``. When a ``var=...`` entry (or ``value`` alongside one)
    holds an unknown ``%`` specifier, exact removal cannot be decided, so ``indeterminate_pair`` names
    that entry for conservative refusal.
    """

    prefix = f"{var}="
    pairs = sorted(pair for pair in unset_pairs if pair.startswith(prefix))
    if not pairs:
        return False, None
    exp_value = _expand_specifiers(value, home)
    matched = False
    for pair in pairs:
        exp_target = _expand_specifiers(pair[len(prefix):], home)
        if exp_target is None or exp_value is None:
            return False, pair
        if exp_value == exp_target:
            matched = True
    return matched, None


def _names(value: str, folder: str, home: str) -> bool:
    """Whether a unit's ``value`` (``%h`` is ``home``) names ``folder``, links followed."""

    named = _expand_specifiers(value, home)
    if named is None:
        return False
    return os.path.isabs(named) and os.path.realpath(named) == os.path.realpath(folder)


def service_fields(unit: str) -> dict[str, str]:
    """Map ``Section.Key`` to the last value in ``unit``. Comments are ignored.

    Duplicate keys keep the last value. This is a reader for the small unit this package writes,
    not a systemd parser.
    """

    if type(unit) is not str:
        raise InstallRefused("unit")
    section = ""
    out: dict[str, str] = {}
    for raw in _LINE_END.split(unit):
        line = raw.strip(_BLANKS)
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]") and len(line) > 2:
            section = line[1:-1]
            continue
        key, sep, value = line.partition("=")
        key, value = key.strip(_BLANKS), value.strip(_BLANKS)
        if sep != "=" or not section or not key:
            raise InstallRefused("unit")
        out[f"{section}.{key}"] = value
    return out
