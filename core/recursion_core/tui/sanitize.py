"""Untrusted engine text to inert display text (CSL-799, candidate; fixtures UI-10, RJ-F21).

Engine output is data. ``OutputSanitizer`` is a streaming parser: ESC, CSI, OSC (including OSC 52
clipboard and OSC 0/2 titles), DCS, SOS, PM, APC, their C1 forms, other C0/C1 controls, bidi controls,
and other invisible characters never reach the terminal. Each is replaced by a visible marker such as
``<OSC 52>`` (in U+27E6 and U+27E7 brackets) so nothing is hidden either. Invisible characters are every
Unicode format (``Cf``), private-use (``Co``) and unassigned (``Cn``) character, the line and paragraph
separators (``Zl``, ``Zp``: U+2028 and U+2029 end a line for some readers, so they could forge one), every lone
surrogate (``Cs``: JSON carries one, and none can be written to a UTF-8 terminal; review 1 of #405, DeepSeek M1),
plus variation
selectors and the blank Hangul fillers, which are not in those categories but render as nothing. Parser
state carries across chunks, so splitting the same bytes at any point gives the same text; bytes that
end inside a UTF-8 sequence are shown as U+FFFD at ``flush``, not dropped. A control string longer than
``MAX_SEQ`` is cut, marked ``overlong`` and the parser returns to text, so a missing terminator cannot
swallow later output.

``visible`` and ``printable_only`` apply the same rule to what the user types or pastes (``keys.py``).
"""

from __future__ import annotations

from bisect import bisect_right
import codecs
import re
import threading
import unicodedata

MAX_SEQ = 4096

# Pinned Unicode 15.0.0 floor for cross-runtime parity (CPython 3.12 = 15.0.0, 3.13 = 15.1.0,
# 3.14t = 16.0.0). The 5,812 code points assigned in Unicode 15.1/16.0 are unassigned (Cn) on 3.12;
# marking them on newer runtimes keeps every supported runtime on the exact same 965,359-code-point
# marked set in the safe direction (mark more, never less).
UNIDATA_FLOOR = "15.0.0"
UNIDATA_VERSION = unicodedata.unidata_version
_POST_15_0_RANGES = (
    (0x0897, 0x0897), (0x1B4E, 0x1B4F), (0x1B7F, 0x1B7F), (0x1C89, 0x1C8A), (0x2427, 0x2429),
    (0x2FFC, 0x2FFF), (0x31E4, 0x31E5), (0x31EF, 0x31EF), (0xA7CB, 0xA7CD), (0xA7DA, 0xA7DC),
    (0x105C0, 0x105F3), (0x10D40, 0x10D65), (0x10D69, 0x10D85), (0x10D8E, 0x10D8F), (0x10EC2, 0x10EC4),
    (0x10EFC, 0x10EFC), (0x11380, 0x11389), (0x1138B, 0x1138B), (0x1138E, 0x1138E), (0x11390, 0x113B5),
    (0x113B7, 0x113C0), (0x113C2, 0x113C2), (0x113C5, 0x113C5), (0x113C7, 0x113CA), (0x113CC, 0x113D5),
    (0x113D7, 0x113D8), (0x113E1, 0x113E2), (0x116D0, 0x116E3), (0x11BC0, 0x11BE1), (0x11BF0, 0x11BF9),
    (0x11F5A, 0x11F5A), (0x13460, 0x143FA), (0x16100, 0x16139), (0x16D40, 0x16D79), (0x18CFF, 0x18CFF),
    (0x1CC00, 0x1CCF9), (0x1CD00, 0x1CEB3), (0x1E5D0, 0x1E5FA), (0x1E5FF, 0x1E5FF), (0x1F8B2, 0x1F8BB),
    (0x1F8C0, 0x1F8C1), (0x1FA89, 0x1FA89), (0x1FA8F, 0x1FA8F), (0x1FABE, 0x1FABE), (0x1FAC6, 0x1FAC6),
    (0x1FADC, 0x1FADC), (0x1FADF, 0x1FADF), (0x1FAE9, 0x1FAE9), (0x1FBCB, 0x1FBEF), (0x2EBF0, 0x2EE5D),
)
_POST_15_0_STARTS = tuple(lo for lo, _ in _POST_15_0_RANGES)
_POST_15_0_ENDS = tuple(hi for _, hi in _POST_15_0_RANGES)
_POST_15_0_MIN = _POST_15_0_STARTS[0]
_POST_15_0_MAX = _POST_15_0_ENDS[-1]
_APPLY_POST_15_0 = tuple(int(p) for p in UNIDATA_VERSION.split(".")) > (15, 0, 0)

# Not Cf/Co/Cn, but blank or invisible. U+034F and U+FE0F are the code points measured in the
# t1435u review; the rest of each variation-selector block is the same mechanism. U+115F and
# U+3164 are the blank Hangul fillers (t1435u and bot review 4503921323); U+1160 and U+FFA0 are the
# other two (R2 finding 11).
_EXTRA = frozenset("\u034f\u115f\u1160\u3164\uffa0")
# U+2028 and U+2029 (Zl, Zp) break a line for str.splitlines and for JavaScript (R2 finding 11).
_SEPARATORS = ("Zl", "Zp")
_STRING_INTRO = {"]": "OSC", "P": "DCS", "X": "SOS", "^": "PM", "_": "APC"}
_C1_STRING = {"\x9d": "OSC", "\x90": "DCS", "\x98": "SOS", "\x9e": "PM", "\x9f": "APC"}
_NAMED = {"\x07": "BEL", "\x08": "BS", "\x7f": "DEL", "\x0b": "VT", "\x0c": "FF", "\x18": "CAN", "\x1a": "SUB"}

_GROUND, _ESC, _ESC_INT, _CSI, _STR, _STR_ESC = range(6)


def exact_text(text: str) -> str:
    """``text`` as a plain ``str``: a subclass may answer ``len()``, a slice or a search as it likes, and so hand
    over characters no rule has looked at. Anything that is not text is refused."""

    if type(text) is str:
        return text
    if not isinstance(text, str):  # a list of characters would be read as if it were text
        raise TypeError(f"expected text, not {type(text).__name__}")
    return str.__str__(text)


def _marker(name: str) -> str:
    return f"\u27e6{name}\u27e7"


def _marked(ch: str) -> bool:
    """True when ``ch`` must become a marker instead of reaching the terminal.

    Newlines, tabs, CR and ESC are marked too; ``_ground`` still gives them their own handling.
    """

    o = ord(ch)
    if o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F:
        return True
    if 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF:
        return True
    if o < 0x80:
        return False
    if ch in _EXTRA:
        return True
    if _APPLY_POST_15_0 and _POST_15_0_MIN <= o <= _POST_15_0_MAX:
        idx = bisect_right(_POST_15_0_STARTS, o) - 1
        if idx >= 0 and o <= _POST_15_0_ENDS[idx]:
            return True
    return unicodedata.category(ch) in ("Cf", "Co", "Cs", "Cn", *_SEPARATORS)


def visible(ch: str) -> bool:
    """True when ``ch`` reaches the display as itself (the sanitizer leaves it alone)."""

    return not _marked(ch)


# The characters a paste keeps as they are or turns into a space: printable ASCII, tab, LF and CR. A paste of only
# these needs no per-character decision (``_marked`` passes every one of them).
_PLAIN_PASTE = re.compile(r"[^\x20-\x7e\t\n\r]")
_PASTE_SPACES = str.maketrans("\t\n\r", "   ")


def printable_only(text: str) -> str:
    """Pasted text for a one-line field: each line break or tab becomes a space, and every other
    character the sanitizer would mark (controls, ESC, bidi and invisible characters) is dropped, so
    nothing in a paste can act as a key or hide part of the line."""

    text = exact_text(text).replace("\r\n", "\n")
    if _PLAIN_PASTE.search(text) is None:  # every character is kept; each line break or tab becomes a space
        return text.translate(_PASTE_SPACES)
    return "".join(" " if ch in "\r\n\t" else ch for ch in text if ch in "\r\n\t" or not _marked(ch))


# Printable ASCII (U+0020..U+007E) is never marked, so the search skips it at C speed and ``_marked`` decides
# only the characters outside it.
_OUTSIDE_PRINTABLE_ASCII = re.compile(r"[^\x20-\x7e]")
# A whole CSI sequence (ESC [, the characters _step grows, a final byte) no longer than MAX_SEQ: _step ends it with
# the plain CSI marker, so the ground state takes it in one match. A sequence cut by the chunk end or a line
# feed, aborted or overlong still goes through _step.
_CSI_WHOLE = re.compile(r"\x1b\[[^\n\x40-\x7e\x18\x1a\x1b]{0,%d}[\x40-\x7e]" % MAX_SEQ)
_CSI_MARKER = _marker("CSI")


def _next_marked(text: str, start: int) -> int:
    n = len(text)
    i = start
    search = _OUTSIDE_PRINTABLE_ASCII.search
    marked = _marked
    while i < n:
        ch = text[i]
        if ch <= "~" and ch >= " ":
            found = search(text, i)
            if found is None:
                return n
            i = found.start()
            ch = text[i]
        if marked(ch):
            return i
        i += 1
    return n


def _char_marker(ch: str) -> str:
    o = ord(ch)
    if ch in _NAMED:
        return _marker(_NAMED[ch])
    if o < 0x20:
        return _marker("^" + chr(o + 0x40))
    if 0x80 <= o <= 0x9f:
        return _marker(f"C1 {o:02X}")
    return _marker(f"U+{o:04X}")


class OutputSanitizer:
    """Feed str or bytes chunks; get back text holding only printable characters and ``\\n``.

    A line feed that cuts an ESC or CSI short is hidden with it, unless ``keep_lines``: then it still ends its
    line, so a stream shown as lines (engine output, a transcript) never has two of them joined."""

    def __init__(self, keep_lines: bool = False) -> None:
        self._lock = threading.Lock()
        self._keep_lines = keep_lines
        self._state, self._kind, self._buf, self._len = _GROUND, "", "", 0
        self._cr = False
        self._utf8 = None

    @property
    def _decoder(self):
        """The UTF-8 decoder, made for the first chunk of bytes: str chunks never need one."""

        if self._utf8 is None:
            self._utf8 = codecs.getincrementaldecoder("utf-8")(errors="replace")
        return self._utf8

    def _feed_locked(self, chunk: str | bytes, plain: int = 0) -> str:
        """``plain``: how many characters at the start of a str are already known to be copied as they are."""

        text = self._decoder.decode(chunk) if isinstance(chunk, (bytes, bytearray)) else exact_text(chunk)
        out: list[str] = [text[:plain]] if plain else []
        i, n = plain, len(text)
        while i < n:
            if self._state == _GROUND and not self._cr:
                end = _next_marked(text, i)
                if end > i:  # fast path: plain text is copied as is
                    out.append(text[i:end])
                    i = end
                    continue
                ch = text[i]
                if ch == "\x1b":  # a whole CSI sequence (a colour, a cursor move) is one marker, as _step makes it
                    found = _CSI_WHOLE.match(text, i)
                    if found is not None:
                        out.append(_CSI_MARKER)
                        i = found.end()
                        continue
                elif ch == "\n":
                    out.append("\n")
                    i += 1
                    continue
                elif ch == "\r" and text.startswith("\n", i + 1):  # CR LF is one line end, as _step reads it
                    out.append("\n")
                    i += 2
                    continue
            self._step(text[i], out)
            i += 1
        return "".join(out)

    def feed(self, chunk: str | bytes) -> str:
        with self._lock:
            return self._feed_locked(chunk)

    def flush(self) -> str:
        """End of stream: an unfinished sequence, a trailing CR, or bytes that end inside a UTF-8
        character (shown as U+FFFD; R2 finding 11) are shown, not dropped."""

        with self._lock:
            out: list[str] = []
            tail = "" if self._utf8 is None else self._utf8.decode(b"", final=True)
            if tail:
                out.append(self._feed_locked(tail))
            if self._cr:
                out.append(_marker("CR"))
                self._cr = False
            if self._state != _GROUND:
                self._end(out, "unterminated")
            return "".join(out)

    # -- state machine --------------------------------------------------------------------------
    def _step(self, ch: str, out: list[str]) -> None:
        if self._cr:
            self._cr = False
            if ch == "\n":
                out.append("\n")
                return
            out.append(_marker("CR"))
        st = self._state
        if st == _GROUND:
            self._ground(ch, out)
        elif st == _ESC:
            self._after_esc(ch, out)
        elif st == _ESC_INT:
            if ch in "\x18\x1a":
                self._end(out, "aborted")
            elif 0x20 <= ord(ch) <= 0x2f:
                self._grow(ch, out)
            else:
                self._end_before(ch, out)
        elif st == _CSI:
            if ch in "\x18\x1a":
                self._end(out, "aborted")
            elif ch == "\x1b" or ch == "\n" and self._keep_lines:
                self._end_before(ch, out, "aborted")
            elif 0x40 <= ord(ch) <= 0x7e:
                self._end(out)
            else:
                self._grow(ch, out)
        elif st == _STR:
            if ch == "\x07" and self._kind == "OSC" or ch == "\x9c":
                self._end(out)
            elif ch == "\x1b":
                self._state = _STR_ESC
            elif ch in "\x18\x1a":
                self._end(out, "aborted")
            else:
                self._grow(ch, out)
        else:  # _STR_ESC: ESC \ is ST; any other ESC ends the string and starts a new escape
            if ch == "\\":
                self._end(out)
            else:
                self._end(out, "aborted")
                self._begin(_ESC, "ESC")
                self._after_esc(ch, out)

    def _ground(self, ch: str, out: list[str]) -> None:
        if not _marked(ch):
            out.append(ch)
        elif ch == "\n":
            out.append("\n")
        elif ch == "\t":
            out.append("    ")
        elif ch == "\r":
            self._cr = True
        elif ch == "\x1b":
            self._begin(_ESC, "ESC")
        elif ch == "\x9b":
            self._begin(_CSI, "CSI")
        elif ch in _C1_STRING:
            self._begin(_STR, _C1_STRING[ch])
        else:
            out.append(_char_marker(ch))

    def _after_esc(self, ch: str, out: list[str]) -> None:
        if ch == "[":
            self._begin(_CSI, "CSI")
        elif ch in _STRING_INTRO:
            self._begin(_STR, _STRING_INTRO[ch])
        elif ch in "\x18\x1a":
            self._end(out, "aborted")
        elif 0x20 <= ord(ch) <= 0x2f:
            self._state = _ESC_INT
            self._grow(ch, out)
        else:
            self._end_before(ch, out)

    def _end_before(self, ch: str, out: list[str], note: str = "") -> None:
        """End an escape at ``ch``. An ESC opens the next escape and, with ``keep_lines``, a line feed ends its
        line; any other character was the escape's last and is hidden with it."""

        self._end(out, note)
        if ch == "\n" and self._keep_lines:
            out.append(ch)
        elif ch == "\x1b":
            self._begin(_ESC, "ESC")

    def _begin(self, state: int, kind: str) -> None:
        self._state, self._kind, self._buf, self._len = state, kind, "", 0

    def _grow(self, ch: str, out: list[str]) -> None:
        self._len += 1
        if len(self._buf) < 8:
            self._buf += ch
        if self._len > MAX_SEQ:
            self._end(out, "overlong")

    def _end(self, out: list[str], note: str = "") -> None:
        name = self._kind
        if name == "OSC":  # name the OSC number (0/2 title, 52 clipboard, 8 hyperlink) so the drop is legible
            num = self._buf.split(";", 1)[0]
            if num.isascii() and num.isdigit():  # any other digit is payload, and varies by Unicode version
                name = f"OSC {num}"
        out.append(_marker(f"{name} {note}" if note else name))
        self._state, self._kind, self._buf, self._len = _GROUND, "", "", 0


# Printable ASCII and LF: ``OutputSanitizer`` copies a complete value of only these unchanged.
# The match is the faster scan of a long value; the search needs no working memory, which matters more for a short one.
_PLAIN_TEXT = re.compile(r"[\x20-\x7e\n]*+")
_NOT_PLAIN = re.compile(r"[^\x20-\x7e\n]")
_SHORT = 256


def sanitize(text: str | bytes) -> str:
    """One-shot sanitize of a complete value (an API field, a fixture)."""

    plain = 0
    if type(text) is str:
        if len(text) > _SHORT:
            plain = _PLAIN_TEXT.match(text).end()
            if plain == len(text):
                return text
        else:
            found = _NOT_PLAIN.search(text)
            if found is None:
                return text
            plain = found.start()
    s = OutputSanitizer()  # starts at the first other character: the plain start is copied, never scanned again
    return s._feed_locked(text, plain) + s.flush()  # no other thread has ``s``, so the feed needs no lock


def field(value: object) -> str:
    """An API-supplied value shown on one row: sanitized, and a newline is shown as a marker."""

    return sanitize(str(value)).replace("\n", _marker("LF"))


def cell_width(ch: str) -> int:
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def _bounded(width: int) -> int:
    """``width``, unless it is NaN or infinite: no row would ever be full, so a whole line would be one row."""

    if not width < float("inf"):
        raise ValueError("a width must be a finite number of cells")
    return width


def wrap(line: str, width: int) -> list[str]:
    """Split one sanitized line into rows of at most ``width`` terminal cells."""

    if type(line) is str and type(width) is int and line.isascii():
        # Every ASCII character is one cell (``cell_width``: none is combining or wide), so the rows are
        # slices of ``width`` characters; a width under 1 gives one character a row, as the loop does.
        step = width if width > 1 else 1
        return [line[i:i + step] for i in range(0, len(line), step)] or [""]
    width = _bounded(width)
    rows, cur, used = [], [], 0
    for ch in line:
        w = 1 if ch < "\x80" else cell_width(ch)  # ASCII is one cell (cell_width says so too)
        if used + w > width and cur:
            rows.append("".join(cur))
            cur, used = [], 0
        cur.append(ch)
        used += w
    rows.append("".join(cur))
    return rows


def clip(line: str, width: int) -> str:
    """The first row ``wrap`` would make, measured only as far as that row reaches."""

    if not line:
        return ""
    if type(line) is str and type(width) is int and line.isascii():
        return line[:width if width > 1 else 1]
    width = _bounded(width)
    cur, used = [], 0
    for ch in line:
        w = 1 if ch < "\x80" else cell_width(ch)
        if used + w > width and cur:
            break
        cur.append(ch)
        used += w
    return "".join(cur)


def fit_row(row: str, width: int) -> str:
    """A clipped row held to ``width`` cells: a wide character that does not fit gives way to the ellipsis."""

    if _bounded(width) <= 0:
        return ""
    if type(row) is str and type(width) is int and row.isascii():
        if len(row) <= width:
            return row
        return row[:width - 1] + "\u2026"
    if sum(map(cell_width, row)) <= width:
        return row
    used = 0
    for i, ch in enumerate(row):
        used += cell_width(ch)
        if used >= width:  # the last cell is the ellipsis's
            return row[:i] + "\u2026"
    return row


def fit_indent(row: str, width: int) -> str:
    """A wrapped row without its two-space indent when the indent pushes it past ``width`` cells (a wide
    character at width 3), so the text is shown and not clipped."""

    if type(row) is str and type(width) is int and row.isascii():
        return row[2:] if row.startswith("  ") and len(row) > width else row
    return row[2:] if row.startswith("  ") and sum(map(cell_width, row)) > width else row
