"""Parse and simplify bounded VFS search patterns before NFA compilation."""

from __future__ import annotations

import re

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
_QUANT = re.compile(r"\{([0-9]{1,3})(?:(,)([0-9]{0,3}))?\}")
_LOWER = _bits("abcdefghijklmnopqrstuvwxyz")
_UPPER = _bits("ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def _fold(bits: int) -> int:
    return bits | ((bits & _LOWER) >> 32) | ((bits & _UPPER) << 32)


class _Parser:
    """Recursive descent over the pattern; the result is a small tree of tuples."""

    def __init__(self, pattern: str, ignore_case: bool) -> None:
        # Limits and hooks belong to ops and may be overridden between compilations.
        from recursion_core.vfs import ops

        self._ops = ops
        self.text = pattern
        self.i = 0
        self.ignore_case = ignore_case
        self.depth = 0

    def refuse(self, why: str):
        raise self._ops.VfsError("bad_pattern", "%s at offset %d" % (why, self.i))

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
        while True:
            ch = self.peek()
            if ch in ("*", "+", "?"):
                self.i += 1
                low, high = {"*": (0, None), "+": (1, None), "?": (0, 1)}[ch]
            elif ch == "{" and (found := self._ops._QUANT.match(self.text, self.i)):
                self.i = found.end()
                low = int(found.group(1))
                high = low if found.group(2) is None else (int(found.group(3)) if found.group(3) else None)
                limit = self._ops.SEARCH_MAX_REPEAT
                if low > limit or (high is not None and (high > limit or high < low)):
                    self.refuse("a counted repeat is at most %d and never runs backwards" % limit)
            else:
                return node
            if self.peek() in ("?", "+"):
                self.refuse("lazy and possessive quantifiers are not supported")
            if node[0] in ("bol", "eol"):
                self.refuse("an anchor is not repeated")
            node = ("rep", node, low, high)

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
        if ch == ".":
            return ("set", self._ops._ALL & ~self._ops._NEWLINE)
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
        return self._ops._fold(bits) if self.ignore_case else bits

    def escape(self, in_class: bool) -> int:
        ch = self.peek()
        if ch == "":
            self.refuse("a trailing backslash")
        self.i += 1
        if ch in self._ops._CLASS_ESCAPES:
            return self._ops._CLASS_ESCAPES[ch]
        if ch in self._ops._CHAR_ESCAPES:
            return 1 << ord(self._ops._CHAR_ESCAPES[ch])
        if ch.isalnum():
            self.refuse("back references and other letter escapes are not supported")
        return self.literal(ch)

    def char_class(self) -> int:
        negate = self.peek() == "^"
        if negate:
            self.i += 1
        bits = 0
        first = True
        while True:
            ch = self.peek()
            if ch == "":
                self.refuse("a class is not closed")
            if ch == "]" and not first:
                self.i += 1
                break
            first = False
            self.i += 1
            if ch == "\\":
                low_bits = self.escape(in_class=True)
                bits |= low_bits
                continue
            if self.peek() == "-" and self.i + 1 < len(self.text) and self.text[self.i + 1] != "]":
                high = self.text[self.i + 1]
                if high == "\\" or ord(high) < ord(ch):
                    self.refuse("a class range runs backwards or ends in an escape")
                self.i += 2
                span = (1 << (ord(high) + 1)) - (1 << ord(ch))
                bits |= self._ops._fold(span) if self.ignore_case else span
                continue
            bits |= self.literal(ch)
        return self._ops._ALL & ~bits if negate else bits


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
