"""Terminal input to key names (lane TUI, slice 1). Toolkit-neutral and clock-free: bytes in, keys out.

``KeyDecoder`` is a stateful parser of what a terminal sends. State carries across reads, so a
sequence split between two reads decodes as if it had come in one. It yields:

- every printable character, in order, as itself (a one-character string);
- named keys: ``enter`` (CR or LF; cbreak mode turns Enter into LF), ``tab``, ``shift+tab``,
  ``backspace`` (DEL or BS), ``esc``, ``up``, ``down``, ``left``, ``right``, ``home``, ``end``,
  ``pageup``, ``pagedown``, ``insert``, ``delete``, ``f1`` to ``f12``, ``ctrl+a`` to ``ctrl+z`` (and
  ``ctrl+space``, ``ctrl+\\``, ``ctrl+]``, ``ctrl+^``, ``ctrl+_``), with xterm's modifier parameter
  as a ``ctrl+``, ``alt+`` and ``shift+`` prefix, in that order (``ESC [1;5C`` is ``ctrl+right``);
- ``alt+<key>`` for ESC followed by a key (``ESC x`` is ``alt+x``);
- one ``Paste`` for a bracketed paste (``ESC [200~`` ... ``ESC [201~``), whatever it holds.

CSI (``ESC [``) and SS3 (``ESC O``) sequences are parsed by their grammar; one that names no key here
(focus reports, device answers, unknown function keys) is dropped, never read as ``esc`` or as text. The
Linux console's ``ESC [ [ A`` to ``ESC [ [ E`` are ``f1`` to ``f5``. A terminal's string answers (OSC, DCS
and APC: a colour, a title, a version) are dropped whole too, up to their BEL or ``ESC \\``: their text is
not typed. They start like ``alt+]``, ``alt+P`` and ``alt+_``, so only the characters an answer starts with
make one (``_STRING_START``); the same wait that ends a lone ESC ends one that never finishes. The one-byte
ST (0x9C) ends an answer too, unless it is part of a UTF-8 character or of the start of one.

A lone ESC cannot be told apart from the start of a sequence until a short wait passes with nothing
after it. The decoder does not keep time: ``waiting`` says that it holds such a start, and the caller
(``term.Tty``) waits ``ESC_WAIT_S`` for more input, then calls ``timeout()``, which makes a lone ESC
``esc``. A bracketed paste is not timed out: it ends at its end marker, or at ``end()``.

Nothing here imports ``os`` or reads a terminal; ``term.py`` does that.
"""

from __future__ import annotations

import codecs
from dataclasses import dataclass

from recursion_core.tui.sanitize import exact_text, visible

ESC_WAIT_S = 0.05  # how long a lone ESC waits for the rest of a sequence (Neovim's default ttimeoutlen)
PASTE_CAP = 65_536  # characters of one paste that are kept; the rest are counted in Paste.dropped
MAX_SEQ = 64  # parameter characters of one CSI or SS3 sequence; a longer one is dropped whole

_PASTE_START, _PASTE_END = "200", "\x1b[201~"
_GROUND, _ESC, _CSI, _SS3, _SKIP, _PASTE, _INTRO, _STRING, _STRING_ESC = range(9)
# What follows ESC ], ESC P and ESC _ in an answer: an OSC number or a title report (l, L), a DCS parameter or
# intermediate character, and kitty's graphics answer (G).
_STRING_START = {"]": frozenset("0123456789lL"), "P": frozenset(map(chr, range(0x20, 0x40))), "_": frozenset("G")}

_CSI_FINAL = {"A": "up", "B": "down", "C": "right", "D": "left", "H": "home", "F": "end",
              "P": "f1", "Q": "f2", "R": "f3", "S": "f4"}
_LINUX_FINAL = {"A": "f1", "B": "f2", "C": "f3", "D": "f4", "E": "f5"}  # after ESC [ [
_SS3_FINAL = {**_CSI_FINAL, "M": "enter"}
_TILDE = {"1": "home", "2": "insert", "3": "delete", "4": "end", "5": "pageup", "6": "pagedown", "7": "home",
          "8": "end", "11": "f1", "12": "f2", "13": "f3", "14": "f4", "15": "f5", "17": "f6", "18": "f7",
          "19": "f8", "20": "f9", "21": "f10", "23": "f11", "24": "f12"}
_MODS = {1: "", 2: "shift+", 3: "alt+", 4: "alt+shift+", 5: "ctrl+", 6: "ctrl+shift+", 7: "ctrl+alt+",
         8: "ctrl+alt+shift+"}
_RAW_ST = "\udc9c"  # a byte 0x9C outside any UTF-8 character; no UTF-8 text decodes to a surrogate
_CTRL_PUNCT = {0x00: "ctrl+space", 0x1C: "ctrl+\\", 0x1D: "ctrl+]", 0x1E: "ctrl+^", 0x1F: "ctrl+_"}


def _keep_raw_st(err: UnicodeError) -> tuple[str, int]:
    """The ``replace`` error handler, except that a 0x9C byte on its own stays known as one (``_RAW_ST``)."""

    if isinstance(err, UnicodeDecodeError) and err.object[err.start:err.end] == b"\x9c":
        return _RAW_ST, err.end
    return codecs.replace_errors(err)


codecs.register_error("recursion_core.tui.keys", _keep_raw_st)


@dataclass(frozen=True, slots=True)
class Paste:
    """One bracketed paste: its text as the terminal sent it (``dropped`` characters past ``PASTE_CAP``
    were not kept). Whoever takes it decides what of it to keep; it never acts as keys."""

    text: str
    dropped: int = 0


Key = str | Paste


def _plain(ch: str) -> str | None:
    """One character outside any sequence: its key name, or None when it is not a key."""

    if ch in "\r\n":
        return "enter"
    if ch == "\t":
        return "tab"
    if ch in "\x7f\x08":
        return "backspace"
    o = ord(ch)
    if o in _CTRL_PUNCT:
        return _CTRL_PUNCT[o]
    if o < 0x20:
        return "ctrl+" + chr(o + 0x60)
    return ch if visible(ch) else None  # C1 controls, bidi and invisible characters are not keys


def _alt(name: str) -> str:
    return "ctrl+alt+" + name[5:] if name.startswith("ctrl+") else "alt+" + name


def _modified(base: str | None, mod: str) -> str | None:
    if base is None or not mod.isdigit():
        return None
    prefix = _MODS.get(int(mod))
    return None if prefix is None else prefix + base


def _csi_name(params: str, final: str) -> str | None:
    """``ESC [ params final`` as a key name, or None for a sequence that names no key here."""

    if params.startswith("["):
        return _LINUX_FINAL.get(final) if params == "[" else None
    if final == "Z":
        return "shift+tab" if params == "" else None
    parts = params.split(";")
    if final == "~":
        if len(parts) > 2:
            return None
        return _modified(_TILDE.get(parts[0]), parts[1] if len(parts) == 2 else "1")
    if final not in _CSI_FINAL:
        return None
    if params == "":
        return _CSI_FINAL[final]
    if len(parts) != 2 or parts[0] not in ("", "1"):
        return None
    return _modified(_CSI_FINAL[final], parts[1])


class KeyDecoder:
    """Feed bytes (or text) as they are read; get back the keys they finish, in order."""

    def __init__(self) -> None:
        self._utf8 = codecs.getincrementaldecoder("utf-8")(errors="recursion_core.tui.keys")
        self._state, self._seq = _GROUND, ""
        self._paste: list[str] = []
        self._paste_len = self._paste_dropped = 0
        self._paste_tail = ""  # the end of the paste so far that may be the start of its end marker
        # Sequences that ended without a key (unknown, overlong, broken by another character, or cut off
        # by the wait or the end of input). A read counts them as input beside its keys (term.Tty: burst).
        self.discarded = 0

    @property
    def waiting(self) -> bool:
        """It holds an ESC or an unfinished sequence that a short wait may complete."""

        return self._state not in (_GROUND, _PASTE)

    @property
    def in_paste(self) -> bool:
        return self._state == _PASTE

    @property
    def holding(self) -> bool:
        """It holds part of a key: bytes of an unfinished UTF-8 character, or an unfinished sequence. (A
        paste is one event however many reads it takes, so an unfinished paste does not count, nor do the
        bytes of a character inside it: they are the paste's, not a key's; review 5 of #372, Sol, later.)"""

        return bool(self._utf8.getstate()[0]) and not self.in_paste or self.waiting

    def feed(self, data: bytes | str) -> list[Key]:
        text = self._utf8.decode(data) if isinstance(data, (bytes, bytearray)) else exact_text(data)
        out: list[Key] = []
        i = 0
        while i < len(text):
            if self._state == _PASTE:
                i = self._paste_feed(text, i, out)
            else:
                ch = text[i]
                if ch == _RAW_ST:  # ST in a string answer; anywhere else a byte that is no text
                    ch = "\x9c" if self._state in (_STRING, _STRING_ESC) else "\ufffd"
                self._step(ch, out)
                i += 1
        return out

    def timeout(self) -> list[Key]:
        """The short wait after an ESC ended with nothing more: a lone ESC is ``esc``; ``ESC [`` and
        ``ESC O`` alone are ``alt+[`` and ``alt+O`` (``ESC ]``, ``ESC P`` and ``ESC _`` likewise); a longer
        unfinished sequence is dropped."""

        out: list[Key] = []
        if self._state == _ESC:
            out.append("esc")
        elif self._state in (_CSI, _SS3) and self._seq == "":
            out.append("alt+[" if self._state == _CSI else "alt+O")
        elif self._state == _INTRO:
            out.append("alt+" + self._seq)
        if self.waiting:
            if not out:
                self.discarded += 1
            self._state, self._seq = _GROUND, ""
        return out

    def end(self) -> list[Key]:
        """End of input: what ``timeout`` gives, and an unfinished paste with what arrived of it."""

        out = self.feed(self._utf8.decode(b"", final=True))
        out += self.timeout()
        if self._state == _PASTE:
            self._take(self._paste_tail)
            out.append(self._finish_paste())
            self._state = _GROUND  # the paste is delivered: nothing is open any more
        return out

    # -- the state machine ------------------------------------------------------------------------
    def _step(self, ch: str, out: list[Key]) -> None:
        st = self._state
        if st == _GROUND:
            if ch == "\x1b":
                self._state = _ESC
            else:
                key = _plain(ch)
                if key is not None:
                    out.append(key)
        elif st == _ESC:
            if ch == "[":
                self._state, self._seq = _CSI, ""
            elif ch == "O":
                self._state, self._seq = _SS3, ""
            elif ch in _STRING_START:
                self._state, self._seq = _INTRO, ch
            elif ch == "\x1b":  # ESC ESC: the first is a lone Esc; the second may start a sequence
                out.append("esc")
            else:
                self._state = _GROUND
                key = _plain(ch)
                if key is not None:
                    out.append(_alt(key))
                else:  # ESC and a character that is no key
                    self.discarded += 1
        elif st == _INTRO:
            intro, self._seq = self._seq, ""
            if ch in _STRING_START[intro]:
                self._state = _STRING  # its text is not kept
            else:  # the Alt key after all; the character is read on its own
                self._state = _GROUND
                out.append("alt+" + intro)
                self._step(ch, out)
        elif st == _STRING:
            if ch == "\x1b":
                self._state = _STRING_ESC
            elif ch in "\x07\x9c":  # BEL or the one-character ST ends it
                self._state = _GROUND
                self.discarded += 1
            elif ch < " ":  # any other control breaks it off and is read on its own (Ctrl-C still quits)
                self._state = _GROUND
                self.discarded += 1
                self._step(ch, out)
        elif st == _STRING_ESC:
            self.discarded += 1
            self._state = _GROUND
            if ch != "\\":  # not ST: that ESC started something else
                self._state = _ESC
                self._step(ch, out)
        elif st in (_CSI, _SS3, _SKIP):
            o = ord(ch)
            if st == _CSI and ch == "[" and self._seq == "":  # the Linux console's F1 to F5
                self._seq = ch
            elif 0x20 <= o <= 0x3F:  # parameter and intermediate characters
                if st != _SKIP:
                    self._seq += ch
                    if len(self._seq) > MAX_SEQ:
                        self._state, self._seq = _SKIP, ""
            elif 0x40 <= o <= 0x7E:  # the final character
                params, self._state, self._seq = self._seq, _GROUND, ""
                if st == _CSI and params == _PASTE_START and ch == "~":
                    self._state = _PASTE
                elif st == _CSI:
                    self._emit(_csi_name(params, ch), out)
                elif st == _SS3:
                    self._emit(_SS3_FINAL.get(ch) if params == "" else None, out)
                else:  # the end of an overlong sequence
                    self.discarded += 1
            else:  # a control or non-ASCII character ends the sequence unfinished; it is read on its own
                self._state, self._seq = _GROUND, ""
                self.discarded += 1
                self._step(ch, out)

    def _emit(self, name: str | None, out: list[Key]) -> None:
        if name is not None:
            out.append(name)
        else:
            self.discarded += 1

    # -- bracketed paste --------------------------------------------------------------------------
    def _paste_feed(self, text: str, i: int, out: list[Key]) -> int:
        """Take paste text from ``text[i:]``; return the index after what was used."""

        held = self._paste_tail
        if not held:  # the usual case: find the end in place, copy only what is taken
            k = text.find(_PASTE_END, i)
            if k >= 0:
                self._take(text[i:k])
                out.append(self._finish_paste())
                self._state = _GROUND
                return k + len(_PASTE_END)
        buf = held + text[i:]
        k = buf.find(_PASTE_END)
        if k < 0:
            keep = next((n for n in range(min(len(buf), len(_PASTE_END) - 1), 0, -1)
                         if _PASTE_END.startswith(buf[-n:])), 0)
            self._take(buf[:len(buf) - keep])
            self._paste_tail = buf[len(buf) - keep:]
            return len(text)
        self._take(buf[:k])
        self._paste_tail = ""
        out.append(self._finish_paste())
        self._state = _GROUND
        return i + k + len(_PASTE_END) - len(held)

    def _take(self, part: str) -> None:
        room = max(0, PASTE_CAP - self._paste_len)
        kept = part[:room]
        if kept:
            self._paste.append(kept.replace(_RAW_ST, "\ufffd"))
            self._paste_len += len(kept)
        self._paste_dropped += len(part) - len(kept)

    def _finish_paste(self) -> Paste:
        paste = Paste("".join(self._paste), self._paste_dropped)
        self._paste, self._paste_len, self._paste_dropped, self._paste_tail = [], 0, 0, ""
        return paste
