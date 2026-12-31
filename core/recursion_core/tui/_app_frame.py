"""Full-screen and inline layout, including condition priorities and key hints."""

from __future__ import annotations

from recursion_core import tui
from recursion_core.tui import protocol as p
from recursion_core.tui.keymap import BY_ID, show_sequence
from recursion_core.tui.sanitize import cell_width, field, fit_indent, fit_row
from recursion_core.tui.view import Row, clip_prompt_row

RUN_ROWS = 5
HELP_ROWS = 3  # entries the open keys show at least; they take rows from the run list for them
CONDITION_ROWS = 4
_CURSOR = "\u258f"  # where the command line's cursor is, drawn only when it is not at the end
SESSION_LIST = object()  # ``TuiApp.pane`` when the output pane shows the session list (review 1 of #405, Sol R1)


def _row_end(text: str, start: int, width: int) -> int:
    """Where the first row ``wrap(text[start:], width)`` makes ends, read only as far as that row."""
    used, end, n = 0, start, len(text)
    if type(text) is str and type(width) is int and type(start) is int and 0 <= start < n and text.isascii():
        return min(n, start + max(1, width))
    while end < n:
        ch = text[end]
        cells = 1 if ch < "\x80" else cell_width(ch)
        if used + cells > width and end > start:
            break
        used += cells
        end += 1
    return end


def _clip_row(text: str, w: int) -> str:
    if not text or _row_end(text, 0, w) == len(text):
        return text
    return text[:_row_end(text, 0, w - 1)] + "\u2026" if w > 1 else "\u2026"


def _clip_inline_row(text: str, w: int) -> str:
    if w <= 0:
        return ""
    return _clip_row(text, w)


def _flow_rows(text: str, w: int, style: str | None) -> list[tuple[str, str | None]]:
    pad = "  " if w > 2 else ""
    out: list[tuple[str, str | None]] = []
    pos, n = 0, len(text)
    while pos < n or not out:
        lead = pad if out else ""
        chunk = text[pos:_row_end(text, pos, w - len(lead))]
        if pos + len(chunk) < n:
            cut = chunk.rfind(" ")
            if cut > 0 and (out or chunk.find(" ", 0, cut) >= 0) and chunk[:cut].strip():
                chunk = chunk[:cut + 1]
        out.append(((lead + chunk).rstrip(" ") or lead + chunk, style))
        pos += len(chunk)
        while pos < n and text[pos] == " ":
            pos += 1
    return out


class _Frame:
    def frame(self) -> list[Row]:
        """Render under the lock so neither the output nor the dimensions change mid-frame."""

        with self._lock:
            return self._frame()

    def _frame(self) -> list[Row]:
        """One full-screen frame of exactly ``self.height`` rows, none wider than ``self.width`` cells.

        It first logs any condition edge (one may appear with time alone). Every current condition stays
        on screen, and a condition's text or run id is wrapped onto more rows, never cut at the width:
        each condition in full when they fit; else one row per label with its subjects (run ids) named
        whole on the rows below it; else, when even those rows outnumber the terminal's, every label's row
        with as many names as fit (UNCERTAIN first) and a row saying how many are not named; else (a
        terminal only a few rows tall) one row naming every label. Runs, output, the notice, the header
        and the status row give up their rows first; conditions, the error row and the prompt last."""

        self.sync_conditions()
        w, h = self.width, self.height

        fixed = 5  # header, status, error, notice, prompt
        cond = self._condition_rows(w, h, fixed)
        rem = max(0, h - fixed - len(cond))
        pad = min(max(0, CONDITION_ROWS - len(cond)), max(0, rem - (RUN_ROWS + 3)))  # keep the layout steady
        rem -= pad
        run_rows = min(RUN_ROWS, rem - 1) if rem >= 2 else 0
        if self.mode == "help":  # the open keys take rows from the run list until HELP_ROWS of them show
            want = HELP_ROWS + 1  # and their header row (review 2 of #404, Astra 2)
            while run_rows and rem - run_rows - 1 < want:
                run_rows -= 1
        rem -= run_rows + (1 if run_rows else 0)

        mode = "watch_only" if self.watch_only else "live"
        # (priority, text, style) in screen order; when the terminal is too short the highest number goes first
        rows: list[tuple[int, str, str | None]] = [
            (3, f"Recursion TUI | surface={p.SURFACE} | view={mode} | runs={len(self.runs)} | control API client",
             "header"),
            (2, self.status_row(), None),
            *((0, text, style) for text, style in cond),
            *((0, "", None) for _ in range(pad)),
        ]
        if run_rows:
            rows.append((5, "runs:", None))
            ids = [str(r.get("run_id")) for r in self.runs]
            start = max(0, min(ids.index(self.selected) - run_rows + 1 if self.selected in ids else 0, len(ids)))
            for run in self.runs[start:start + run_rows]:
                rid = str(run.get("run_id"))
                mark = ">" if rid == self.selected else " "
                att = " attached" if rid == self.attached else ""
                rows.append((5, f"{mark} {field(rid)} state={field(run.get('state'))} "
                                f"engine={field(run.get('engine'))} tenant={field(run.get('tenant'))}{att}",
                             "selected" if rid == self.selected else None))
            rows.extend((5, "", None) for _ in range(run_rows - len(self.runs[start:start + run_rows])))
        self._keys_row = rem >= 2  # a row for the header and one for an entry; else the prompt says so
        if rem and self.mode == "help":  # the keys, in the output pane's place, until Esc, q or ?
            self._out_rows = rem - 1
            every = self._help_rows()
            self.help_scroll = min(self.help_scroll, max(0, len(every) - (rem - 1)))  # every row can be reached
            lines = every[self.help_scroll:self.help_scroll + rem - 1]
            more = (f"; rows {self.help_scroll + 1}-{self.help_scroll + len(lines)} of {len(every)}, j/k and "
                    f"Page Up/Down scroll" if len(every) > rem - 1 else "")
            if not lines:  # no row for an entry: name no range (review 2 of #404, Astra 2)
                more = "; no room to show them here"
            rows.append((6, f"-- keys (Esc, q or ? closes{more}; the transcript has them too) --", None))
        elif rem:
            self._out_rows = rem - 1
            out = self._pane_output()
            if self.scroll:
                self.scroll = min(self.scroll, self._top_scroll())  # retention may have dropped the rows it was on
            pager = ""
            if self.focus == "output" or self.scroll:
                pager = (f" [pager: {self.scroll} rows up, G follows]" if self.scroll else " [pager: following]")
            if self.pane is SESSION_LIST:
                head = "-- sessions (session.list: live, at most 20; transcript SESSION shows one; display only)"
            elif self.pane is not None:  # lines that left the pane are said, never dropped in silence (Devin, #405)
                left = out.left if out else 0
                # Said first, so an 80-column row still shows it and what to do (Sol's round 5 of #405, 1).
                lost = (f"{left} earlier text line{'' if left == 1 else 's'} not kept here, --plain shows every "
                        f"line; " if left else "")
                head = (f"-- transcript{': ' + lost if lost else ' '}session={field(self.pane)} (the daemon's "
                        f"lines; engine text untrusted, display only)")
            else:
                head = (f"-- output run={field(self.attached) if self.attached else 'none'} (untrusted engine "
                        f"text, display only)" + (f" skipped_events={self.skipped_events}"
                                                  if self.skipped_events else ""))
            rows.append((6, head + pager + " --", None))
            lines = out.tail(rem - 1, max(1, w - 2), self.scroll) if out else []
        if rem:
            rows.extend((6, "\u2502 " + line, None) for line in lines)
            rows.extend((6, "\u2502", None) for _ in range(rem - 1 - len(lines)))
        # On a two-row terminal keep the prompt and a real error ahead of conditions.
        # An empty error row gives way first, and the prompt wins ties.
        rows += [(-1 if self.last_error else 2, self.error_row(), "error" if self.last_error else None),
                 (4, self.notice, None), (-2 if self.last_error else 1, self.prompt(), "prompt")]
        while len(rows) > h:  # a terminal shorter than the layout: drop the least needed row
            rows.remove(max(reversed(rows), key=lambda r: (r[0], r[2] != "prompt")))
        hints = self.mode == "keys" and not self.closing and not self.keymap.pending
        frame = []
        for _, text, style in rows:
            if style == "prompt":
                text = clip_prompt_row(text, w, command=self.mode == "command", hints=hints, clip_fn=_clip_row)
                text = fit_row(text, w)
            else:
                text = _clip_row(text, w)
                # _row_end always keeps the first character. A wide first character
                # plus the ellipsis can overflow only below three cells.
                if w < 3:
                    text = fit_row(text, w)
            frame.append((text, style))
        return frame

    def _condition_rows(self, w: int, h: int, fixed: int) -> list[Row]:
        if not self.shown:
            return [("conditions: none", None)]

        def flow(text: str, style: str | None) -> list[tuple[str, str | None]]:
            # all of ``text`` on as many rows as it needs, broken at a space when one fits (later rows
            # indented): a run id is never cut off at the width
            return [(fit_indent(row, w), kind) for row, kind in _flow_rows(text, w, style)]

        def names(label: str, found: list[tuple[str, str]]) -> list[tuple[str, str | None, int]]:
            # each subject (a run id, or "api"/"answer"/"view") whole, packed on indented rows;
            # the int is how many subjects that row completes, so a cut list can count what it left out
            packed: list[tuple[str, int]] = []
            cur, n = "", 0
            for subject, _ in found:
                name = field(subject[4:] if subject.startswith("run=") else subject)
                joined = f"{cur}, {name}" if cur else f"  {name}"
                if cur and sum(cell_width(c) for c in joined) + 1 > w:  # room for the trailing ","
                    packed.append((cur + ",", n))
                    joined, n = f"  {name}", 0
                cur, n = joined, n + 1
            packed.append((cur, n))
            out = []
            for row, count in packed:
                part = flow(row, label)
                out += [(text, style, count if i == len(part) - 1 else 0) for i, (text, style) in enumerate(part)]
            return out

        keyed = self.shown.items()
        detail = []
        for (label, _), (_, text) in keyed:
            detail.extend(flow(f"{label}: {text}", label))
            if len(detail) + fixed > h:
                break
        else:
            return detail

        by_label: dict[str, list[tuple[str, str]]] = {}
        for (label, subject), (_, text) in keyed:
            by_label.setdefault(label, []).append((subject, text))
        # one head row per label, then (for several conditions, or any run's) the subjects named in full
        heads = {label: (f"{label}: {found[0][1]}" if len(found) == 1 else
                         f"{label}: {len(found)} active, listed below: {found[0][1]}", label)
                 for label, found in by_label.items()}
        listed = {label: names(label, found) if len(found) > 1 or found[0][0].startswith("run=") else []
                  for label, found in by_label.items()}
        budget = max(1, h - 2)  # header, status and notice give way before error and prompt
        if len(heads) + sum(map(len, listed.values())) <= budget:
            return [row for label in by_label for row in (heads[label], *((t, s) for t, s, _ in listed[label]))]
        if len(by_label) <= budget:
            return self._squeeze(by_label, heads, listed, budget, w)
        return [(f"{','.join(by_label)}: {len(keyed)} conditions active (terminal too small for detail; "
                 f"the transcript lists them)", next(iter(by_label)))]

    @staticmethod
    def _squeeze(by_label: dict, heads: dict, listed: dict, budget: int, width: int) -> list[Row]:
        """More named subjects than the terminal has rows: every label keeps its head row, and the rows
        left go to UNCERTAIN first (an unconfirmed Stop), then UNRECONCILED, then the rest. A label that
        cannot name all its subjects says on screen how many it left out and where to read them."""

        spare = budget - len(by_label)
        give: dict[str, int] = {}
        for label in sorted(by_label, key=lambda lb: (lb != p.UNCERTAIN, lb != p.UNRECONCILED)):
            give[label] = min(len(listed[label]), spare)
            spare -= give[label]
        out: list[Row] = []
        for label in by_label:
            rows, k = listed[label], give[label]
            if rows and k == 0:  # no row left under it: the head itself names what fits (bot 4511719327, 4517703119)
                out.append((_Frame._ids_on_one_row(label, by_label[label], width), label))
                continue
            out.append(heads[label])
            if k >= len(rows):
                out.extend((text, style) for text, style, _ in rows)
                continue
            shown = rows[:k - 1] if k else []
            out.extend((text, style) for text, style, _ in shown)
            if k:
                missing = len(by_label[label]) - sum(n for _, _, n in shown)
                out.append((f"  \u2026 {missing} more not named here (terminal too small; --plain or a larger "
                            f"terminal names every one)", label))
        return out

    @staticmethod
    def _ids_on_one_row(label: str, found: list[tuple[str, str]], width: int) -> str:
        """One head row and no name rows under it. Whole run ids come first; the omitted count is how
        many of those ids do not fit on the row (bot review 4517703119). A clipped id is not counted
        as named. The full condition text stays in the event log."""

        names = [field(subject[4:] if subject.startswith("run=") else subject) for subject, _ in found]
        n = len(names)
        line = f"{label}: {n} not named here"
        for count in range(1, n + 1):
            omitted = n - count
            body = ", ".join(names[:count])
            candidate = f"{label}: {body}" if omitted == 0 else f"{label}: {body} ({omitted} more not named here)"
            cells = (len(candidate) if candidate.isascii() and candidate.isprintable()
                     else sum(map(tui.app.cell_width, candidate)))
            if cells > width:
                break
            line = candidate
        return line

    def resize(self, width: int, height: int) -> bool:
        """Take the terminal's current size; True if it changed. No floor: the frame fits any size."""

        size = (max(int(width), 1), max(int(height), 1))
        with self._lock:
            changed = size != (self.width, self.height)
            self.width, self.height = size
            return changed

    def status_row(self) -> str:
        if self.last is None:
            return "status=none (no answer yet)"
        return " ".join(x for x in (f"status={field(self.last.get('code'))}", f"method={self.last_method}",
                                    self._answer_fields(self.last)) if x)

    def error_row(self) -> str:
        """The latest error stays until a newer error replaces it."""

        return self.last_error.text if self.last_error else "errors: none"

    def live_rows(self) -> list[Row]:
        """The inline mode's live region: status, current condition labels, the error that stays,
        the notice and the input line. Each row is clipped one cell short of the width (no autowrap)."""

        self.sync_conditions()
        w = self.width - 1

        def clip(text: str) -> str:
            # strictly fewer cells than the terminal, even at widths 1 and 2 (bot review 4511540618)
            return fit_row(_clip_inline_row(text, w), w)

        labels = ",".join(dict.fromkeys(label for label, _ in self.shown.values())) or "none"
        mode = "watch_only" if self.watch_only else "live"
        rows: list[Row] = [
            (clip(f"surface={p.SURFACE} view={mode} runs={len(self.runs)} | {self.status_row()}"), "header"),
            (clip(f"conditions now: {labels}"), None),
            (clip(self.error_row()), "error" if self.last_error else None),
        ]
        if self.notice:
            rows.append((clip(self.notice), None))
        rows.append((clip(self.prompt()), "prompt"))
        return rows

    def prompt(self) -> str:
        if self.closing and self.mode != "command":
            return f"recursion: waiting for stop answer ({self._pending_stop_label()}); press q or Ctrl+C to exit now"
        if self.mode == "confirm_stop":
            return f"recursion: stop run {field(self.stop_target)}? y sends run.stop, any other key cancels"
        km = self.keymap
        if km.pending:  # a sequence waits for its next key: say what can follow
            focus = "command" if self.mode == "command" else "help" if self.mode == "help" else self.focus
            nexts = "  ".join(f"{show_sequence((k,), km.leader)} {BY_ID[a].label if a in BY_ID else a}"
                              for k, a in km.continuations(focus))
            return f"recursion: {show_sequence(km.pending, km.leader)} ... {nexts}  Esc cancels"
        if self.mode == "command":
            at = self.cursor
            shown = self.line if at >= len(self.line) else self.line[:at] + _CURSOR + self.line[at:]
            if self.line_kind == "search":
                return f"search older lines: {shown}"
            return f"recursion: {'/' if self.line_kind == '/' else ''}{shown}"
        if self.mode == "help":
            if not self._keys_row:
                return "recursion: keys open, no room to show them here (the transcript has them); Esc, q or ? closes"
            return "recursion: keys shown; j/k and Page Up/Down scroll; Esc, q or ? closes"
        if self.focus == "output":
            return self._hints("output pager", (("pager.down", "pager.up", "line"), ("pager.half_down", "pager.half_up",
                               "half page"), ("pager.top", "pager.bottom", "top/newest"), ("pager.search", None, "search"),
                               ("pager.next", "pager.prev", "next/previous"), ("focus.runs", None, "run list")))
        return self._hints("", (("runs.next", "runs.prev", "select"), ("run.attach", None, "attach"),
                                ("runs.refresh", None, "refresh"), ("run.stop", None, "stop"),
                                ("line.command", None, "command"), ("help.show", None, "keys"),
                                ("app.quit", None, "close (runs keep going)")))

    def _hints(self, title: str, parts: tuple) -> str:
        """The prompt row's key hints, from the keymap in force: the shortest key of each action."""

        km = self.keymap
        bindings = km.view(self.focus)
        out = [title] if title else []
        for first, second, label in parts:
            keys = [_shortest(bindings, a, km.leader) for a in (first, second) if a]
            if all(keys):
                out.append(f"{'/'.join(keys)} {label}")
        return "recursion: " + "  ".join(out)

    def _first_key(self, action: str, focus: str) -> str | None:
        return _shortest(self.keymap.view(focus), action, self.keymap.leader)


def _shortest(bindings: dict, action: str, leader: str) -> str | None:
    best = None
    rank = None
    for seq, bound in bindings.items():
        if bound == action:
            key = show_sequence(seq, leader)
            size = len(seq), len(key)
            if rank is None or size < rank:
                best, rank = key, size
    return best
