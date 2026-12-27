"""The bounded fast-path verbs: ``ls``, ``cat``, ``stat``, ``glob``, ``search`` and ``apply_patch``.

Every verb reads one immutable view (the mount's base and one branch head) and nothing else: a name that
is not in the view is ``not_found``, and the host filesystem is never read on a miss. No verb starts a
process, opens a socket or imports a module that does.

Bounds, each a refusal (``VfsError``) rather than a partial answer:

* ``search``: a pattern of 1 to ``SEARCH_MAX_PATTERN`` (128) printable ASCII characters, at most
  ``SEARCH_MAX_FILES`` (32,768) files and ``SEARCH_MAX_BYTES`` (1 MiB) of content in the scanned set,
  counted before any byte is scanned. The matcher is a Thompson NFA run as a lazily built DFA over bytes:
  each byte costs one table step, so the time is linear in the bytes scanned whatever the pattern, and
  no pattern backtracks. Patterns whose automaton is over ``SEARCH_MAX_STATES`` states are refused.
  The syntax: literals, ``.``, ``[...]`` and ``[^...]`` classes, ``\\d \\w \\s`` and their capitals,
  escaped punctuation, ``^`` and ``$`` (per line), groups ``(...)`` and ``(?:...)``, ``|``, and the
  quantifiers ``* + ?`` and ``{m}``, ``{m,}``, ``{m,n}`` with ``m, n <= 255``. Back references,
  look-around, lazy quantifiers and inline flags are refused.
* ``glob``: ``*`` and ``?`` within one component, ``[...]`` classes, ``**`` as a whole component for any
  depth; the matcher is a bounded dynamic program, at most ``GLOB_MAX_MATCHES`` names are returned.
* ``cat``: at most ``CAT_MAX_BYTES`` per call.
* ``apply_patch``: a unified diff of at most ``PATCH_MAX_BYTES``. Each hunk must match its stated
  position exactly on both sides: no fuzz, no offset search, so a hunk one line off is refused. Every file
  of the patch is computed first, then the whole batch lands in one commit bound to
  ``expected_generation``; a stale generation refuses the whole batch and writes nothing.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from itertools import chain

from recursion_core.vfs import names
from recursion_core.vfs.overlay import Branch, StaleGeneration, View, VfsError

SEARCH_MAX_PATTERN = 128
SEARCH_MAX_BYTES = 1024 * 1024
SEARCH_MAX_FILES = 32768
SEARCH_MAX_STATES = 4096
SEARCH_MAX_REPEAT = 255
SEARCH_LINE_SHOWN = 256
_DFA_MAX_STATES = 8192
CAT_MAX_BYTES = 64 * 1024 * 1024
GLOB_MAX_PATTERN = 1024
GLOB_MAX_MATCHES = 32768
PATCH_MAX_BYTES = 4 * 1024 * 1024
PATCH_MAX_FILES = 1024
PATCH_MAX_HUNKS = 65536

FAST_PATH_VERBS = ("ls", "cat", "stat", "glob", "search", "apply_patch")


def _view(target) -> View:
    if type(target) is View: return target
    if type(target) is Branch: return target.view()
    raise VfsError("bad_target", "a verb takes a Branch or a View")


def _file(view: View, name: str):
    blob = view.lookup(name)
    if blob is None: raise VfsError("not_found", "%s is not a file in this view" % name)
    return blob


@dataclass(frozen=True, slots=True)
class Stat:
    name: str; kind: str; size: int; sha256: object


def ls(target, path=names.ROOT) -> tuple:
    """The entries directly in directory ``path``: ``(component, "file" | "dir")`` in name order."""
    view, path = _view(target), names.canonical(path)
    if path != names.ROOT and view.lookup(path) is not None:
        raise VfsError("not_a_directory", "%s is a file" % path)
    skip, found = (1 if path == names.ROOT else len(path) + 1), {}
    for name, _ in view.iter_files(path):
        head, sep, _ = name[skip:].partition("/")
        found[head] = "dir" if sep else "file"
    if not found and path != names.ROOT:
        raise VfsError("not_found", "%s is not in this view" % path)
    return tuple(sorted(found.items()))


def cat(target, path, *, max_bytes=CAT_MAX_BYTES) -> bytes:
    """The bytes of file ``path``."""
    view, path = _view(target), names.canonical(path)
    blob = _file(view, path)
    if type(max_bytes) is not int or not 0 <= max_bytes <= CAT_MAX_BYTES:
        raise VfsError("bad_bound", "max_bytes is an int from 0 to %d" % CAT_MAX_BYTES)
    if blob.size > max_bytes:
        raise VfsError("too_large", "%s is over %d bytes" % (path, max_bytes))
    return blob.data


def stat(target, path) -> Stat:
    view, path = _view(target), names.canonical(path)
    blob = view.lookup(path)
    if blob is not None: return Stat(path, "file", blob.size, blob.sha256)
    if view.kind(path) == "dir": return Stat(path, "dir", 0, None)
    raise VfsError("not_found", "%s is not in this view" % path)


_STAR = "*"


def _class_bits(text: str, i: int):
    """Parse a ``[...]`` class at ``text[i] == '['``; returns (bits, next index)."""
    j = i + 1
    negate = j < len(text) and text[j] in "!^"
    if negate: j += 1
    bits, first = 0, True
    while j < len(text) and (text[j] != "]" or first):
        first, low = False, text[j]
        if low == "\\": raise VfsError("bad_pattern", "a class holds no backslash")
        if j + 2 < len(text) and text[j + 1] == "-" and text[j + 2] != "]":
            high = text[j + 2]
            if ord(high) < ord(low): raise VfsError("bad_pattern", "a class range runs backwards")
            for code in range(ord(low), ord(high) + 1): bits |= 1 << code
            j += 3
        else:
            bits |= 1 << ord(low); j += 1
    if j >= len(text): raise VfsError("bad_pattern", "a class is not closed")
    return (((1 << 256) - 1) & ~bits if negate else bits), j + 1


def _glob_component(part: str):
    if part == "**": return part
    tokens, i = [], 0
    while i < len(part):
        ch = part[i]
        if ch == "*":
            if not tokens or tokens[-1] != _STAR: tokens.append(_STAR)
            i += 1
        elif ch == "?": tokens.append(((1 << 256) - 1) & ~(1 << ord("/"))); i += 1
        elif ch == "[": bits, i = _class_bits(part, i); tokens.append(bits & ~(1 << ord("/")))
        else: tokens.append(1 << ord(ch)); i += 1
    return tuple(tokens)


def _component_matches(tokens, text: str) -> bool:
    t = s = mark = 0
    star = -1
    while s < len(text):
        if t < len(tokens) and tokens[t] != _STAR and (tokens[t] >> ord(text[s])) & 1:
            t += 1; s += 1
        elif t < len(tokens) and tokens[t] == _STAR:
            star, mark, t = t, s, t + 1
        elif star >= 0:
            mark += 1; t, s = star + 1, mark
        else:
            return False
    while t < len(tokens) and tokens[t] == _STAR: t += 1
    return t == len(tokens)


def _glob_matches(parts, comps) -> bool:
    reach = [True] + [False] * len(comps)
    for part in parts:
        nxt = [False] * (len(comps) + 1)
        if part == "**":
            seen = False
            for j in range(len(comps) + 1): seen = seen or reach[j]; nxt[j] = seen
        else:
            for j in range(len(comps)):
                if reach[j] and _component_matches(part, comps[j]): nxt[j + 1] = True
        reach = nxt
        if not any(reach): return False
    return reach[len(comps)]


def _glob_prefix(raw: list[str]) -> tuple[str, bool]:
    """(longest literal directory prefix, is_exact_file_pattern)."""
    for i, part in enumerate(raw):
        if part == "**" or any(ch in part for ch in "*?["):
            return ("/" + "/".join(raw[:i]) if i else names.ROOT), False
    return "/" + "/".join(raw), True


def glob(target, pattern) -> tuple:
    """The visible file names that ``pattern`` matches, in name order."""
    view = _view(target)
    if type(pattern) is not str or not 1 <= len(pattern) <= GLOB_MAX_PATTERN:
        raise VfsError("bad_pattern", "a glob is a str of 1 to %d characters" % GLOB_MAX_PATTERN)
    if not pattern.startswith("/") or "\\" in pattern or any(not " " <= ch <= "~" for ch in pattern):
        raise VfsError("bad_pattern", "a glob is an absolute printable ASCII path with no backslash")
    raw = pattern[1:].split("/")
    if any(part == "" or part in (".", "..") for part in raw):
        raise VfsError("bad_pattern", "a glob has no empty, '.' or '..' component")
    parts = tuple(_glob_component(part) for part in raw)
    prefix, exact = _glob_prefix(raw)
    if exact:
        return (prefix,) if view.lookup(prefix) is not None else ()
    # A trailing ** can consume zero components. iter_files yields only descendants.
    first = (prefix,) if prefix != names.ROOT and view.lookup(prefix) is not None else ()
    found = []
    for name in chain(first, (path for path, _ in view.iter_files(prefix))):
        if _glob_matches(parts, name[1:].split("/")):
            found.append(name)
            if len(found) > GLOB_MAX_MATCHES:
                raise VfsError("too_many_matches", "a glob returns at most %d names" % GLOB_MAX_MATCHES)
    return tuple(found)


# -- search: a linear-time matcher ------------------------------------------------------------------------------

_ALL = (1 << 256) - 1
_NEWLINE = 1 << 10


def _bits(chars) -> int:
    out = 0
    for ch in chars:
        out |= 1 << ord(ch)
    return out


_DIGIT = _bits("0123456789")
_WORD = _bits("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_SPACE = _bits(" \t\n\r\f\v")
_CLASS_ESCAPES = {"d": _DIGIT, "D": _ALL & ~_DIGIT, "w": _WORD, "W": _ALL & ~_WORD, "s": _SPACE,
                  "S": _ALL & ~_SPACE}
_CHAR_ESCAPES = {"t": "\t", "n": "\n", "r": "\r", "f": "\f", "v": "\v"}
_QUANT = re.compile(r"\{([0-9]+)(?:(,)([0-9]*))?\}")


def _fold(bits: int) -> int:
    for code in range(ord("a"), ord("z") + 1):
        upper = code - 32
        if (bits >> code) & 1 or (bits >> upper) & 1:
            bits |= (1 << code) | (1 << upper)
    return bits


class _Parser:
    """Recursive descent over the pattern; the result is a small tree of tuples."""

    def __init__(self, pattern: str, ignore_case: bool) -> None:
        self.text = pattern
        self.i = 0
        self.ignore_case = ignore_case
        self.depth = 0

    def refuse(self, why: str):
        raise VfsError("bad_pattern", "%s at offset %d" % (why, self.i))

    def peek(self):
        return self.text[self.i] if self.i < len(self.text) else ""

    def parse(self):
        node = self.alternation()
        if self.i != len(self.text):
            self.refuse("unbalanced ')'")
        return node

    def alternation(self):
        branches = [self.sequence()]
        while self.peek() == "|":
            self.i += 1
            branches.append(self.sequence())
        return ("alt", tuple(branches)) if len(branches) > 1 else branches[0]

    def sequence(self):
        items = []
        while self.peek() not in ("", "|", ")"):
            items.append(self.repeat())
        return ("cat", tuple(items))

    def repeat(self):
        node = self.atom()
        ch = self.peek()
        if ch in ("*", "+", "?"):
            self.i += 1
            low, high = {"*": (0, None), "+": (1, None), "?": (0, 1)}[ch]
        elif ch == "{" and (found := _QUANT.match(self.text, self.i)):
            self.i = found.end()
            g1, g2, g3 = found.group(1), found.group(2), found.group(3)
            if len(g1) > 3 or (g3 and len(g3) > 3):
                self.refuse("a counted repeat is at most %d" % SEARCH_MAX_REPEAT)
            low = int(g1)
            high = low if g2 is None else (int(g3) if g3 else None)
            if low > SEARCH_MAX_REPEAT or (high is not None and (high > SEARCH_MAX_REPEAT or high < low)):
                self.refuse("a counted repeat is at most %d and never runs backwards" % SEARCH_MAX_REPEAT)
        else:
            return node
        if self.peek() in ("?", "+"):
            self.refuse("lazy and possessive quantifiers are not supported")
        if self.peek() == "*" or (self.peek() == "{" and _QUANT.match(self.text, self.i)):
            self.refuse("stacked quantifiers require grouping")
        if node[0] in ("bol", "eol"):
            self.refuse("an anchor is not repeated")
        return ("rep", node, low, high)

    def atom(self):
        ch = self.peek()
        if ch == "":
            self.refuse("the pattern ends early")
        self.i += 1
        if ch == "(":
            if self.text.startswith("?:", self.i):
                self.i += 2
            elif self.peek() == "?":
                self.refuse("look-around, named groups and inline flags are not supported")
            self.depth += 1
            if self.depth > 64:
                self.refuse("groups nest at most 64 deep")
            node = self.alternation()
            self.depth -= 1
            if self.peek() != ")":
                self.refuse("a group is not closed")
            self.i += 1
            return node
        if ch in ("*", "+", "?"):
            self.refuse("nothing to repeat")
        if ch == "{" and re.match(r",[0-9]*\}", self.text[self.i:]):
            self.refuse("a counted repeat needs a lower bound")
        if ch == ".":
            return ("set", _ALL & ~_NEWLINE)
        if ch == "^":
            return ("bol",)
        if ch == "$":
            return ("eol",)
        if ch == "[":
            return ("set", self.char_class())
        if ch == "\\":
            return ("set", self.escape(in_class=False))
        return ("set", self.literal(ch))

    def literal(self, ch: str) -> int:
        bits = 1 << ord(ch)
        return _fold(bits) if self.ignore_case else bits

    def escape(self, in_class: bool) -> int:
        ch = self.peek()
        if ch == "":
            self.refuse("a trailing backslash")
        self.i += 1
        if ch in _CLASS_ESCAPES:
            return _CLASS_ESCAPES[ch]
        if ch in _CHAR_ESCAPES:
            return 1 << ord(_CHAR_ESCAPES[ch])
        if ch.isalnum():
            self.refuse("back references and other letter escapes are not supported")
        return self.literal(ch)

    def _class_atom(self) -> tuple[int, int | None]:
        ch = self.peek()
        self.i += 1
        if ch != "\\":
            return self.literal(ch), ord(ch)
        esc = self.peek()
        if esc == "":
            self.refuse("a trailing backslash")
        self.i += 1
        if esc in _CLASS_ESCAPES:
            return _CLASS_ESCAPES[esc], None
        if esc in _CHAR_ESCAPES:
            c = _CHAR_ESCAPES[esc]
            return 1 << ord(c), ord(c)
        if esc.isalnum():
            self.refuse("back references and other letter escapes are not supported")
        return self.literal(esc), ord(esc)

    def char_class(self) -> int:
        negate = self.peek() == "^"
        if negate:
            self.i += 1
        bits, first = 0, True
        while True:
            ch = self.peek()
            if ch == "":
                self.refuse("a class is not closed")
            if ch == "]" and not first:
                self.i += 1
                break
            first = False
            low_bits, low_ord = self._class_atom()
            if self.peek() == "-" and self.i + 1 < len(self.text) and self.text[self.i + 1] != "]":
                if low_ord is None:
                    self.refuse("a class escape cannot start a range")
                self.i += 1
                _, high_ord = self._class_atom()
                if high_ord is None or high_ord < low_ord:
                    self.refuse("a class range runs backwards or uses a class escape")
                for code in range(low_ord, high_ord + 1):
                    bits |= self.literal(chr(code))
            else:
                bits |= low_bits
        return _ALL & ~bits if negate else bits


_CHAR, _SPLIT, _BOL, _EOL, _MATCH = range(5)


def _simplify(node):
    tag = node[0]
    empty = ("cat", ())
    if tag in ("cat", "alt"):
        children = tuple(_simplify(child) for child in node[1])
        if tag == "cat":
            children = tuple(child for child in children if child != empty)
        if not children or all(child == empty for child in children):
            return empty
        return children[0] if len(children) == 1 else (tag, children)
    if tag == "rep":
        inner = _simplify(node[1])
        return empty if inner == empty or node[3] == 0 else (tag, inner, node[2], node[3])
    return node


class _DfaCache:
    __slots__ = ("masks", "index", "rows", "accepting", "end_accepting", "start_line", "empty_accepting")

    def __init__(self, matcher: "_Matcher") -> None:
        self.masks: list[int] = []
        self.index: dict[int, int] = {}
        self.rows: list[list[int]] = []
        self.accepting: list[bool] = []
        self.end_accepting: list[bool | None] = []
        self.start_line = self.state(matcher._close(1 << matcher.start, True, False), matcher.match_bit)
        self.empty_accepting: bool | None = None

    def state(self, mask: int, match_bit: int) -> int:
        found = self.index.get(mask)
        if found is None:
            found = len(self.masks)
            self.index[mask] = found
            self.masks.append(mask)
            self.rows.append([-1] * 256)
            self.accepting.append(bool(mask & match_bit))
            self.end_accepting.append(None)
        return found


class _Matcher:
    """A Thompson NFA run as a lazily built per-thread DFA. Each scanned byte is one table step."""

    def __init__(self, pattern: str, ignore_case: bool) -> None:
        tree = _simplify(_Parser(pattern, ignore_case).parse())
        self.compile_steps = 0
        self.kinds, self.sets, self.outs = [], [], []
        match = self._add(_MATCH, 0, None)
        self.match_bit = 1 << match
        self.start = self._compile(tree, match)
        self.eol_states = sum(1 << i for i, kind in enumerate(self.kinds) if kind == _EOL)
        self._local = threading.local()
        self._cache()

    def _add(self, kind, bits, out) -> int:
        if len(self.kinds) >= SEARCH_MAX_STATES:
            raise VfsError("pattern_too_complex", "the pattern needs over %d states" % SEARCH_MAX_STATES)
        self.kinds.append(kind); self.sets.append(bits); self.outs.append(out)
        return len(self.kinds) - 1

    def _compile(self, node, nxt) -> int:
        self.compile_steps += 1
        if self.compile_steps > SEARCH_MAX_STATES * 8:
            raise VfsError("pattern_too_complex", "compilation step budget exceeded")
        tag = node[0]
        if tag == "set": return self._add(_CHAR, node[1], nxt)
        if tag == "bol": return self._add(_BOL, 0, nxt)
        if tag == "eol": return self._add(_EOL, 0, nxt)
        if tag == "cat":
            for item in reversed(node[1]): nxt = self._compile(item, nxt)
            return nxt
        if tag == "alt":
            starts = [self._compile(branch, nxt) for branch in node[1]]
            head = starts[-1]
            for start in reversed(starts[:-1]): head = self._add(_SPLIT, 0, (start, head))
            return head
        _, inner, low, high = node
        tail = nxt
        if high is None:
            loop = self._add(_SPLIT, 0, None)
            self.outs[loop] = (self._compile(inner, loop), nxt)
            tail = loop
        else:
            for _ in range(high - low): tail = self._add(_SPLIT, 0, (self._compile(inner, tail), nxt))
        for _ in range(low): tail = self._compile(inner, tail)
        return tail

    def _close(self, seeds: int, bol: bool, eol: bool) -> int:
        out = seen = 0
        stack = []
        while seeds:
            low = seeds & -seeds; stack.append(low.bit_length() - 1); seeds ^= low
        kinds, outs = self.kinds, self.outs
        while stack:
            state = stack.pop()
            if (seen >> state) & 1: continue
            seen |= 1 << state
            kind = kinds[state]
            if kind == _SPLIT: stack.extend(outs[state])
            elif kind == _BOL:
                if bol: stack.append(outs[state])
            elif kind == _EOL:
                out |= 1 << state
                if eol: stack.append(outs[state])
            else: out |= 1 << state
        return out

    def _cache(self) -> _DfaCache:
        cache = getattr(self._local, "dfa", None)
        if cache is None:
            cache = _DfaCache(self)
            self._local.dfa = cache
        return cache

    def _step(self, cache: _DfaCache, state: int, byte: int) -> tuple[_DfaCache, int]:
        mask, nxt = cache.masks[state], 0
        kinds, sets, outs = self.kinds, self.sets, self.outs
        while mask:
            low = mask & -mask; index = low.bit_length() - 1; mask ^= low
            if kinds[index] == _CHAR and (sets[index] >> byte) & 1:
                nxt |= 1 << outs[index]
        target_mask = self._close(nxt | (1 << self.start), False, False)
        target = cache.index.get(target_mask)
        if target is not None:
            cache.rows[state][byte] = target
            return cache, target
        if len(cache.masks) >= _DFA_MAX_STATES:
            cache = _DfaCache(self)
            self._local.dfa = cache
            return cache, cache.state(target_mask, self.match_bit)
        target = cache.state(target_mask, self.match_bit)
        cache.rows[state][byte] = target
        return cache, target

    def _ends_in_match(self, cache: _DfaCache, state: int, empty_line: bool) -> bool:
        if cache.accepting[state]: return True
        if empty_line:
            if cache.empty_accepting is None:
                pending = cache.masks[state] & self.eol_states
                cache.empty_accepting = bool(pending and (self._close(pending, True, True) & self.match_bit))
            return cache.empty_accepting
        cached = cache.end_accepting[state]
        if cached is not None: return cached
        pending = cache.masks[state] & self.eol_states
        res = bool(pending and (self._close(pending, False, True) & self.match_bit))
        cache.end_accepting[state] = res
        return res

    def line_matches(self, line: bytes) -> bool:
        cache = self._cache()
        if not line: return self._ends_in_match(cache, cache.start_line, True)
        state = cache.start_line
        if cache.accepting[state]: return True
        rows, accepting = cache.rows, cache.accepting
        for byte in line:
            nxt = rows[state][byte]
            if nxt < 0:
                cache, nxt = self._step(cache, state, byte)
                rows, accepting = cache.rows, cache.accepting
            state = nxt
            if accepting[state]: return True
        return self._ends_in_match(cache, state, False)


@dataclass(frozen=True, slots=True)
class Match:
    name: str
    line: int
    text: str


@dataclass(frozen=True, slots=True)
class SearchResult:
    matches: tuple
    files_scanned: int
    bytes_scanned: int


def compile_pattern(pattern, *, ignore_case=False) -> _Matcher:
    """Check and compile a search pattern, or refuse it (``bad_pattern``, ``pattern_too_complex``)."""
    if type(pattern) is not str or not 1 <= len(pattern) <= SEARCH_MAX_PATTERN:
        raise VfsError("bad_pattern", "a pattern is a str of 1 to %d characters" % SEARCH_MAX_PATTERN)
    if any(not " " <= ch <= "~" for ch in pattern):
        raise VfsError("bad_pattern", "a pattern is printable ASCII")
    if type(ignore_case) is not bool:
        raise VfsError("bad_pattern", "ignore_case is a bool")
    return _Matcher(pattern, ignore_case)


def search(target, pattern, *, prefix=names.ROOT, ignore_case=False, max_bytes=SEARCH_MAX_BYTES,
           max_files=SEARCH_MAX_FILES) -> SearchResult:
    """Every line of every visible file beneath ``prefix`` that ``pattern`` matches somewhere."""
    view = _view(target)
    prefix = names.canonical(prefix)
    if type(max_bytes) is not int or not 0 <= max_bytes <= SEARCH_MAX_BYTES:
        raise VfsError("bad_bound", "max_bytes is an int from 0 to %d" % SEARCH_MAX_BYTES)
    if type(max_files) is not int or not 0 <= max_files <= SEARCH_MAX_FILES:
        raise VfsError("bad_bound", "max_files is an int from 0 to %d" % SEARCH_MAX_FILES)
    matcher = compile_pattern(pattern, ignore_case=ignore_case)
    single = view.lookup(prefix) if prefix != names.ROOT else None
    chosen = [(prefix, single)] if single is not None else []
    total = single.size if single is not None else 0
    if single is None:
        for name, blob in view.iter_files(prefix):
            chosen.append((name, blob))
            total += blob.size
            if len(chosen) > max_files:
                raise VfsError("file_budget", "the search set is over %d files" % max_files)
            if total > max_bytes:
                raise VfsError("byte_budget", "the search set is over %d bytes" % max_bytes)
    if total > max_bytes:
        raise VfsError("byte_budget", "the search set is over %d bytes" % max_bytes)
    if len(chosen) > max_files:
        raise VfsError("file_budget", "the completed selection exceeds max_files")
    found = []
    scanned = 0
    for name, blob in chosen:
        scanned += blob.size
        lines = blob.data.split(b"\n")
        if blob.data.endswith(b"\n"):
            lines.pop()
        for number, line in enumerate(lines, 1):
            if matcher.line_matches(line):
                shown = line[:SEARCH_LINE_SHOWN].decode("ascii", "backslashreplace")
                found.append(Match(name, number, shown))
    return SearchResult(tuple(found), len(chosen), scanned)


# -- apply_patch ---------------------------------------------------------------------------------------------

_HUNK = re.compile(rb"@@ -([0-9]{1,19})(?:,([0-9]{1,19}))? \+([0-9]{1,19})(?:,([0-9]{1,19}))? @@")
_NO_NEWLINE = b"\\ No newline at end of file"


@dataclass(frozen=True, slots=True)
class _Hunk:
    old_start: int; old_count: int; new_start: int; new_count: int; old: tuple; new: tuple


@dataclass(frozen=True, slots=True)
class PatchResult:
    generation: int; files: tuple


def _patch_name(raw: bytes, side: bytes):
    path = raw.split(b"\t", 1)[0].rstrip(b"\r")
    if path == b"/dev/null":
        return None
    if path.startswith(side + b"/"):
        path = path[2:]
    try:
        text = path.decode("ascii")
    except UnicodeDecodeError:
        raise VfsError("bad_patch", "a patch names files in ASCII") from None
    try:
        return names.canonical("/" + text)
    except names.NameRefused as exc:
        raise VfsError("bad_patch", "a patch names %s" % exc.detail) from None


def _lf_lines(data: bytes) -> list[bytes]:
    """Split on LF only, keeping line endings so embedded CR stays intact."""
    if not data:
        return []
    parts = data.split(b"\n")
    lines = [part + b"\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def parse_patch(patch) -> tuple:
    """``((old_name, new_name, hunks), ...)`` for a unified diff, or ``bad_patch``."""
    if type(patch) is str:
        if len(patch) > PATCH_MAX_BYTES:
            raise VfsError("bad_patch", "a patch is at most %d bytes" % PATCH_MAX_BYTES)
        try:
            patch = patch.encode("utf-8")
        except UnicodeEncodeError:
            raise VfsError("bad_patch", "a patch must be valid UTF-8") from None
    if type(patch) is not bytes:
        raise VfsError("bad_patch", "a patch is bytes or str")
    if len(patch) > PATCH_MAX_BYTES:
        raise VfsError("bad_patch", "a patch is at most %d bytes" % PATCH_MAX_BYTES)
    lines = _lf_lines(patch)
    files = []
    hunk_count = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.startswith(b"--- "):
            if line.startswith((b"@@", b"+++ ", b"+", b"-", b" ")):
                raise VfsError("bad_patch", "line %d stands outside a file section" % (i + 1))
            i += 1
            continue
        if i + 1 >= len(lines) or not lines[i + 1].startswith(b"+++ "):
            raise VfsError("bad_patch", "line %d: '---' is not followed by '+++'" % (i + 1))
        old_name = _patch_name(line[4:].rstrip(b"\n"), b"a")
        new_name = _patch_name(lines[i + 1][4:].rstrip(b"\n"), b"b")
        if old_name is None and new_name is None:
            raise VfsError("bad_patch", "a file section names /dev/null twice")
        i += 2
        hunks = []
        while i < len(lines) and lines[i].startswith(b"@@"):
            found = _HUNK.match(lines[i])
            if not found:
                raise VfsError("bad_patch", "line %d is not a hunk header" % (i + 1))
            old_start, old_count, new_start, new_count = map(int, found.groups(b"1"))
            i += 1
            old, new = [], []
            while i < len(lines) and (len(old) < old_count or len(new) < new_count):
                body = lines[i]
                tag, text = body[:1], body[1:]
                if tag == b" ":
                    old.append(text)
                    new.append(text)
                elif tag == b"-":
                    old.append(text)
                elif tag == b"+":
                    new.append(text)
                else:
                    raise VfsError("bad_patch", "line %d is not a hunk line" % (i + 1))
                i += 1
                if i < len(lines) and lines[i].rstrip(b"\r\n") == _NO_NEWLINE:
                    if tag in (b" ", b"-") and old:
                        old[-1] = old[-1].rstrip(b"\n")
                    if tag in (b" ", b"+") and new:
                        new[-1] = new[-1].rstrip(b"\n")
                    i += 1
            if len(old) != old_count or len(new) != new_count:
                raise VfsError("bad_patch", "a hunk ends before its counted lines")
            hunks.append(_Hunk(old_start, old_count, new_start, new_count, tuple(old), tuple(new)))
            hunk_count += 1
            if hunk_count > PATCH_MAX_HUNKS:
                raise VfsError("bad_patch", "a patch holds at most %d hunks" % PATCH_MAX_HUNKS)
        if not hunks:
            raise VfsError("bad_patch", "a file section holds no hunk")
        files.append((old_name, new_name, tuple(hunks)))
        if len(files) > PATCH_MAX_FILES:
            raise VfsError("bad_patch", "a patch names at most %d files" % PATCH_MAX_FILES)
    if not files:
        raise VfsError("bad_patch", "the patch holds no file section")
    return tuple(files)


def _apply_hunks(name: str, data: bytes, hunks) -> bytes:
    lines = _lf_lines(data)
    out = []
    upto = 0
    for hunk in hunks:
        start = hunk.old_start if hunk.old_count == 0 else hunk.old_start - 1
        if start < upto or start + hunk.old_count > len(lines):
            raise VfsError("context_mismatch", "%s: a hunk at line %d is out of place" % (name, hunk.old_start))
        if tuple(lines[start:start + hunk.old_count]) != hunk.old:
            raise VfsError("context_mismatch", "%s: the hunk at line %d does not match there" % (name, hunk.old_start))
        out.extend(lines[upto:start])
        expected_new = len(out) + 1 if hunk.new_count else len(out)
        if hunk.new_start != expected_new:
            raise VfsError("context_mismatch", "%s: the hunk's new side starts at %d, not %d"
                           % (name, hunk.new_start, expected_new))
        out.extend(hunk.new)
        upto = start + hunk.old_count
    out.extend(lines[upto:])
    if any(not out[i].endswith(b"\n") for i in range(len(out) - 1)):
        raise VfsError("bad_patch", "%s: only the final line may lack a newline" % name)
    return b"".join(out)


def apply_patch(branch, patch, *, expected_generation) -> PatchResult:
    """Apply every file of ``patch`` to ``branch`` as one commit bound to ``expected_generation``."""
    if type(branch) is not Branch:
        raise VfsError("bad_target", "apply_patch takes a Branch")
    if type(expected_generation) is not int or expected_generation < 0:
        raise VfsError("bad_generation", "expected_generation is a non-negative int")
    files = parse_patch(patch)
    view = branch.view()
    if view.generation != expected_generation:
        raise StaleGeneration(expected_generation, view.generation)
    changes = {}
    summary = []
    for old_name, new_name, hunks in files:
        if old_name is not None and new_name is not None and old_name != new_name:
            raise VfsError("rename_unsupported", "%s to %s: renames are not supported" % (old_name, new_name))
        name = new_name if new_name is not None else old_name
        if name in changes:
            raise VfsError("duplicate_file", "%s is patched twice" % name)
        current = view.lookup(name)
        if old_name is None:
            if current is not None:
                raise VfsError("exists", "%s is created by the patch but exists" % name)
            data, action = b"", "add"
        else:
            if current is None:
                raise VfsError("not_found", "%s is not a file in this view" % name)
            data, action = current.data, "modify"
        result = _apply_hunks(name, data, hunks)
        if new_name is None:
            if result:
                raise VfsError("context_mismatch", "%s: a removal leaves %d bytes" % (name, len(result)))
            changes[name] = None
            action = "delete"
        else:
            changes[name] = result
        summary.append((name, action))
    generation = branch.commit(changes, expected_generation)
    return PatchResult(generation, tuple(sorted(summary)))
