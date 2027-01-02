"""Viewport-bounded projection of the output pane (CSL-238, W1.2, candidate). Used when ``frame_hz=120``.

``RowIndex`` keeps one entry per finished output line and a Fenwick tree (binary indexed tree) over each
entry's wrapped row height at one width. With it:

- ``first_row(entry)`` is the exact 0-based display row an entry starts on, in O(log N);
- ``locate(row)`` finds the entry and the row within it that hold a display row, in O(log N), by
  descending the tree (no scan of the history);
- ``project(offset, rows, width)`` gives the row ids ``(entry, row within entry)`` and the row texts of
  ``rows`` display rows from ``offset``. A cold jump costs O(log N + W) (W = ``rows``); a warm projection,
  whose first row lies in the window projected last, costs O(W): it visits at most W + 1 entries and
  charges the same ops whatever the size of the history. Neither reads the whole log.

``append`` adds an entry in O(log N); ``rollback`` takes back the last one (a rejected row), leaving the tree,
the heights and the total exactly as before it. ``keep_last`` drops entries from the front as the pane's bounded
deque does. A width change invalidates the heights; they are counted again on the next query (the only step
that reads every entry). ``ops`` counts tree probes and entries visited, for the budget and its tests.

One ``RowIndex`` is used by one thread at a time: the app changes and reads it under ``TuiApp._lock``.
"""

from __future__ import annotations

from collections.abc import Iterable

from recursion_core.tui.sanitize import cell_width, exact_text

COMPACT_AFTER = 1024  # dropped entries kept before the lists are compacted


def _whole(name: str, value: object) -> int:
    """``value`` as a plain ``int`` when it is an integer. NaN, infinities, fractions and booleans are refused before anything
    changes: ``keep_last(nan)`` would otherwise drop every entry."""

    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    return int.__index__(value)  # not int(value): a subclass may override that, as it may any operator


def _entry(text: str) -> str:
    """An entry as a plain ``str``, so that its height and its rows are read from the same characters."""

    if not isinstance(text, str):  # an empty list or bytes would count as one row, and fail when it is drawn
        raise TypeError(f"an entry must be text, not {type(text).__name__}")
    return exact_text(text)


def row_height(text: str, width: int) -> int:
    """``len(wrap(text, width))``, without making the rows for ASCII text."""

    width = _whole("width", width)
    if type(text) is str and text.isascii():
        step = width if width > 1 else 1
        return max(1, -(-len(text) // step))
    text = _entry(text)
    rows, used, occupied = 1, 0, False
    for ch in text:
        size = cell_width(ch)
        if used + size > width and occupied:
            rows += 1
            used, occupied = 0, False
        used += size
        occupied = True
    return rows


class RowIndex:
    def __init__(self, width: int = 80) -> None:
        self._width = max(1, _whole("width", width))
        self._texts: list[str] = []  # by absolute entry; entries before ``_base`` were dropped
        self._heights: list[int] = []
        self._tree: list[int] = [0]  # 1-based Fenwick tree over ``_heights``
        self._base = 0
        self._dropped_rows = 0  # display rows of the dropped entries (the tree still counts them)
        self._total = 0  # display rows of the live entries
        self._stale = False  # the heights were counted at another width
        self._anchor: tuple[int, list[tuple[int, int]]] | None = None  # the last window: (offset, absolute ids)
        self._cache: dict[tuple[int, int], tuple[str, int]] = {}  # visible rows and next character positions
        self.ops = 0
        self.last_ops = 0

    # -- size and width -------------------------------------------------------------------------
    def __len__(self) -> int:
        return len(self._heights) - self._base

    @property
    def width(self) -> int:
        return self._width

    def set_width(self, width: int) -> None:
        width = max(1, _whole("width", width))
        if width != self._width:
            self._width = width
            self._stale = True
            self._anchor = None
            self._cache = {}

    def total_rows(self) -> int:
        self._refresh()
        return self._total

    def _refresh(self) -> None:
        if self._stale:
            self._compact()
            self._heights = [row_height(text, self._width) for text in self._texts]
            self._stale = False
            self._build()

    def _compact(self) -> None:
        if self._base:
            del self._texts[:self._base]
            del self._heights[:self._base]
            self._base = 0
            self._dropped_rows = 0
            self._anchor = None
            self._cache = {}

    def _build(self) -> None:
        """The tree over ``_heights`` in O(N)."""

        tree = [0, *self._heights]
        n = len(self._heights)
        for i in range(1, n + 1):
            j = i + (i & -i)
            if j <= n:
                tree[j] += tree[i]
        self._tree = tree
        self._total = sum(self._heights[self._base:])

    # -- changes --------------------------------------------------------------------------------
    def append(self, text: str) -> int:
        """Add one entry; returns its 0-based live index. O(log N)."""

        text = _entry(text)
        return self._add(text, row_height(text, self._width))

    def _add(self, text: str, h: int) -> int:
        self._texts.append(text)
        self._heights.append(h)
        i = len(self._tree)  # the new entry's 1-based tree index
        total, j, stop = h, i - 1, i - (i & -i)
        while j > stop:
            total += self._tree[j]
            j -= j & -j
        self._tree.append(total)
        self._total += h
        return i - 1 - self._base

    def extend(self, texts: Iterable[str]) -> None:
        """Add every entry, or none when one of them is not text."""

        if isinstance(texts, str):  # it would be added as one entry for each character
            raise TypeError("extend takes entries, not one text")
        texts = [_entry(text) for text in texts]
        heights = [row_height(text, self._width) for text in texts]  # a bad text raises before any is added
        if len(texts) > len(self) + 64:  # a large batch: one O(N) build beats N appends
            self._refresh()
            self._texts.extend(texts)
            self._heights.extend(heights)
            self._build()
            self._total = sum(self._heights[self._base:])
            return
        for text, h in zip(texts, heights):
            self._add(text, h)

    def rollback(self) -> None:
        """Take back the last entry (it was rejected): no trace of it stays in the tree."""

        if len(self) <= 0:
            raise IndexError("no entry to roll back")
        h = self._heights.pop()
        self._texts.pop()
        self._tree.pop()
        self._total -= h
        self._anchor = None
        self._cache = {}

    def keep_last(self, count: int) -> None:
        """Drop entries from the front so that at most ``count`` stay (the pane's deque dropped them)."""

        extra = len(self) - max(0, _whole("count", count))
        if extra <= 0:
            return
        self._anchor = None
        self._cache = {}
        for e in range(self._base, self._base + extra):
            self._dropped_rows += self._heights[e]
            self._total -= self._heights[e]
            self._texts[e] = ""  # the text is not needed again; the height stays in the tree
        self._base += extra
        if self._base > COMPACT_AFTER and self._base > len(self):
            self._compact()
            self._build()

    # -- queries --------------------------------------------------------------------------------
    def _prefix(self, count: int) -> int:
        """Display rows of the first ``count`` absolute entries (dropped ones included)."""

        s, i = 0, count
        while i > 0:
            s += self._tree[i]
            i -= i & -i
            self.ops += 1
        return s

    def _seek(self, row: int) -> tuple[int, int]:
        """The absolute entry holding absolute display row ``row``, and the row within it: a tree descent."""

        n = len(self._tree) - 1
        pos, rem, step = 0, row, 1 << (n.bit_length() - 1) if n else 0
        while step:
            nxt = pos + step
            if nxt <= n and self._tree[nxt] <= rem:
                pos = nxt
                rem -= self._tree[nxt]
            step >>= 1
            self.ops += 1
        return pos, rem

    def _seek_linear(self, row: int) -> tuple[int, int]:
        """The same answer as ``_seek`` by a walk over every height before it: the reference the tests compare
        against, never used to project."""

        pos, rem = 0, row
        while pos < len(self._heights) and self._heights[pos] <= rem:
            rem -= self._heights[pos]
            pos += 1
            self.ops += 1
        return pos, rem

    def first_row(self, entry: int) -> int:
        """The exact 0-based display row live entry ``entry`` starts on."""

        entry = _whole("entry", entry)
        self._refresh()
        if not 0 <= entry < len(self):
            raise IndexError("no such entry")
        return self._prefix(self._base + entry) - self._dropped_rows

    def locate(self, row: int) -> tuple[int, int]:
        """``(entry, row within it)`` of 0-based display row ``row``."""

        row = _whole("row", row)
        self._refresh()
        if not 0 <= row < self._total:
            raise IndexError("no such row")
        pos, sub = self._seek(row + self._dropped_rows)
        return pos - self._base, sub

    def _row_text(self, cache: dict, entry: int, sub: int) -> str:
        key = (entry, sub)
        found = self._cache.get(key)
        if found is not None:
            cache[key] = found
            return found[0]
        text = self._texts[entry]
        if text.isascii():
            start = sub * self._width
            end = start + self._width
        else:
            previous = cache.get((entry, sub - 1), self._cache.get((entry, sub - 1)))
            start = previous[1] if previous is not None else 0
            row = sub if previous is not None else 0
            # Cold jumps scan to the requested row without retaining skipped rows.
            # Warm windows continue at the character position saved beside the prior row.
            while True:
                end, used = start, 0
                while end < len(text):
                    size = cell_width(text[end])
                    if used + size > self._width and end > start:
                        break
                    used += size
                    end += 1
                if row == sub:
                    break
                start = end
                row += 1
        value = text[start:end]
        cache[key] = (value, end)
        return value

    def project(self, offset: int, rows: int, width: int) -> tuple[list[tuple[int, int]], list[str]]:
        """``rows`` display rows from 0-based display row ``offset`` at ``width``: their ids and their texts."""

        offset, rows = _whole("offset", offset), _whole("rows", rows)
        self.set_width(width)
        self._refresh()
        before = self.ops
        offset = max(0, min(offset, self._total))
        rows = max(0, min(rows, self._total - offset))
        if not rows:
            self.last_ops = 0
            return [], []
        start = None
        if self._anchor is not None:  # warm: the first row was in the last window
            a_offset, a_ids = self._anchor
            k = offset - a_offset
            if 0 <= k < len(a_ids) and a_ids[k][0] >= self._base:
                start = a_ids[k]
                self.ops += 1
        if start is None:  # cold: descend the tree
            start = self._seek(offset + self._dropped_rows)
        entry, sub = start
        ids: list[tuple[int, int]] = []
        end = len(self._heights)
        while len(ids) < rows and entry < end:
            height = self._heights[entry]
            self.ops += 1
            while sub < height and len(ids) < rows:
                ids.append((entry, sub))
                sub += 1
            if sub >= height:
                entry, sub = entry + 1, 0
        cache: dict[tuple[int, int], tuple[str, int]] = {}
        patch = [self._row_text(cache, e, s) for e, s in ids]
        self._cache = cache
        self._anchor = (offset, ids)
        self.last_ops = self.ops - before
        return [(e - self._base, s) for e, s in ids], patch

    def snapshot(self) -> tuple[tuple[int, ...], tuple[int, ...], int]:
        """The live heights, the tree and the total, for tests that a change left no trace."""

        return tuple(self._heights[self._base:]), tuple(self._tree), self._total
