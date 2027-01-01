"""Key sequences, command editing, help and output pager navigation."""

from __future__ import annotations

from recursion_core.tui import protocol as p
from recursion_core.tui import sessions as s
from recursion_core.tui.keymap import BY_ID, PLUGIN_PREFIX, Pending, Unbound, show_sequence
from recursion_core.tui.keys import Key, Paste
from recursion_core.tui.sanitize import field, printable_only, wrap


class _Input:
    def press(self, key: Key, *, burst: bool = False) -> None:
        """One key (a name from ``keys.KeyDecoder``, or a ``Paste``). ``burst`` means it came in one
        read with other input: an unbracketed paste, or typing faster than the client reads. Such a
        key cannot confirm a Stop or send the command line, because pasted text would otherwise act; nor
        can the next key, when the Stop was armed or the line typed with burst input. This is a heuristic
        for an unbracketed paste: input that arrives one key per read cannot be told from typing. Anything
        that is not a key name or a ``Paste`` is said as an error and does nothing (review 2 of #404, DeepSeek
        L3)."""

        with self._lock:
            if not isinstance(key, (str, Paste)):
                if not self.closed:
                    self._error(f"key ignored: a {type(key).__name__} is not a key name or a paste; nothing done")
                return
            self._press(key, burst)

    def _press(self, key: Key, burst: bool) -> None:
        if self.closed:
            return
        if key == "ctrl+c":  # the terminal sends Ctrl-C as a key (raw mode); it closes, from any mode
            self.close()
            return
        if self.closing:
            if self.mode == "command":
                self._edit(key, burst)
                return
            if key == "q":
                self.close()
                return
            if key in (":", "/"):
                self.mode, self.line, self.cursor, self._line_burst = "command", "", 0, burst
                self.line_kind = "/" if key == "/" else ":"
                return
            if isinstance(key, str):
                if self.keymap.feed(key, self.focus) == "app.quit":
                    self.close()
            return
        if self.mode == "confirm_stop":
            target, self.mode, self.stop_target = self.stop_target, "keys", None
            armed_by_burst, self._stop_burst = self._stop_burst, False
            if key in ("y", "Y") and not (burst or armed_by_burst):
                self.stop(target)
            elif key in ("y", "Y"):
                armed = show_sequence(self._stop_keys, self.keymap.leader)
                self._notice(f"stop of {field(target)} cancelled: the {armed} or the y came in one read with other "
                             f"input (a paste?); nothing sent; press {armed} and then y again")
            else:
                self._notice(f"stop of {field(target)} cancelled; nothing sent")
            return
        if self.mode == "command":
            self._edit(key, burst)
            return
        if isinstance(key, Paste):
            self.keymap.pending = ()
            if self.mode == "help":
                self._notice("paste ignored: the keys view takes keys, not text; Esc leaves it; nothing sent")
            else:
                place = "the output pager" if self.focus == "output" else "the run list"
                self._notice(f"paste ignored: {place} takes keys, not text; press : to paste a command; nothing sent")
            return
        if self.mode == "help":
            result = self.keymap.feed(key, "help")
            if isinstance(result, Unbound) and result.keys[-1] == "esc":
                result = self._cancelled(result.keys, "help")
            page = max(1, self._out_rows)
            step = {"help.down": 1, "help.up": -1, "help.page_down": page, "help.page_up": -page}.get(result)
            if result == "help.close":
                self.mode = "keys"
            elif step is not None:  # the frame keeps it within the rows (review 1 of #404, R5)
                self.help_scroll = max(0, self.help_scroll + step)
            elif result == "help.top":
                self.help_scroll = 0
            elif result == "help.bottom":
                self.help_scroll = max(0, len(self._help_rows()) - self._out_rows)
            return
        # A sequence is burst when any of its keys was: Ctrl+X read with other input arms a Stop that the
        # next y does not confirm, however the k arrives. A key read again on its own, after it broke a
        # prefix that names nothing (Ctrl+D, then s), is not part of that prefix and keeps its own mark.
        before = self.keymap.pending
        result = self.keymap.feed(key, self.focus)
        if isinstance(result, (Pending, Unbound)):
            seq = result.keys
        else:
            seq = self.keymap.last if result is not None else (key,)
        if before and seq[:-1] == before:  # this key went on with the pending sequence
            burst = burst or self._seq_burst
        self._seq_burst = burst and isinstance(result, Pending)
        if isinstance(result, Pending):
            return  # the prompt row shows what can follow
        if isinstance(result, Unbound) and result.keys[-1] == "esc":
            then = self._cancelled(result.keys, self.focus)
            if then is not None:
                self._act(then, "esc", False)
            return
        if isinstance(result, Unbound):
            self._notice(f"{show_sequence(result.keys, self.keymap.leader)} is not bound; nothing done")
            return
        if result is not None:
            self._act(result, key, burst)

    def _cancelled(self, keys: tuple[str, ...], context: str) -> str | None:
        """Esc ended a pending sequence: say so, and give back what Esc alone does in ``context``, so Esc
        still leaves the line, the help or the pager (review 1 of #404, M4). Esc is bound to nothing that
        sends a request (the keymap refuses it)."""

        then = self.keymap.view(context).get(("esc",))
        self._notice(f"{show_sequence(keys[:-1], self.keymap.leader)} cancelled; "
                     f"{'nothing done' if then is None else 'nothing sent'}")
        return then

    def _act(self, action: str, key: str, burst: bool) -> None:
        """One action from the keymap. Every action that sends goes through the same path as the CLI's
        command; the Stop action opens the confirmation and never sends by itself. ``burst`` is the mark
        of the keys that chose the action: a line or a Stop they open keeps it."""

        if action == "app.quit":
            self.request_close()
        elif action == "help.show":
            self.show_help()
        elif action == "line.command":
            self.mode, self.line, self.cursor, self._line_burst = "command", "", 0, burst
            self.line_kind = "/" if key == "/" else ":"
        elif action == "line.start":
            self.mode, self.line, self.line_kind, self._line_burst = "command", "start ", ":", burst
            self.cursor = len(self.line)
        elif action in ("runs.next", "runs.prev"):
            self._move(1 if action == "runs.next" else -1)
        elif action == "run.attach":
            if self.selected:
                self.attach(self.selected)
        elif action == "runs.refresh":
            self.refresh()
        elif action == "run.stop":
            if self.selected:  # the target is fixed now; a later refresh or output cannot change it
                self.mode, self.stop_target, self._stop_burst = "confirm_stop", self.selected, burst
                self._stop_keys = self.keymap.last
            else:
                self._notice("no run selected; nothing to stop")
        elif action == "conditions.show":
            self.show_conditions()
        elif action == "sessions.show":
            self.request(s.LIST, dict(s.LIST_PARAMS))
        elif action == "focus.output":
            self.focus = "output"
        elif action == "focus.runs":
            self.focus = "runs"
        elif action.startswith("pager."):
            self._page(action, burst)
        elif action.startswith(PLUGIN_PREFIX):
            self._notice(f"{field(action)}: no plugin host in this build; nothing sent")

    def _edit(self, key: Key, burst: bool) -> None:
        """The command line (":" or "/", or the pager's search): left, right, Home and End move the cursor;
        Backspace deletes before it and Delete at it; typed and pasted text goes in at it; Esc leaves the
        line; Enter sends it. The keys come from the keymap's ``command`` context. A line opened, typed or
        pasted with burst input is not sent by the next Enter, nor is one whose Enter is burst."""

        line, at = self.line, self.cursor
        if isinstance(key, Paste):
            self.keymap.pending = ()  # a paste breaks a pending sequence, as it does in the run list
            self._line_burst = self._line_burst or burst
            text = printable_only(key.text)  # a pasted line break is a space: a paste never sends the line
            self.line, self.cursor = line[:at] + text + line[at:], at + len(text)
            if key.dropped:
                self._notice(f"paste cut: {key.dropped} characters past the first {len(key.text)} were not kept")
            return
        action = self.keymap.feed(key, "command")
        if burst and action != "line.submit":
            self._line_burst = True
        if isinstance(action, Unbound) and action.keys[-1] == "esc":
            action = self._cancelled(action.keys, "command")  # and then Esc leaves the line
        if isinstance(action, (Pending, Unbound)):
            return
        if action == "line.submit" and (burst or self._line_burst):
            self._line_burst = False  # said once; the next Enter, on its own, sends the line
            send = self._first_key("line.submit", "command")  # the keys that just sent it are bound to it
            self._notice(f"the command line was not sent: it or its {send} came in one read with other input "
                         f"(a paste?); press {send} to send it")
        elif action == "line.submit":
            kind, self.mode, self.line, self.cursor = self.line_kind, "keys", "", 0
            if kind == "search":
                self._search(line, step=0)
            else:
                self.command(line)
        elif action == "line.cancel":
            self.mode, self.line, self.cursor = "keys", "", 0  # the next line starts with a fresh mark
        elif action == "line.backspace":
            if at:
                self.line, self.cursor = line[:at - 1] + line[at:], at - 1
        elif action == "line.delete":
            self.line = line[:at] + line[at + 1:]
        elif action == "line.left":
            self.cursor = max(0, at - 1)
        elif action == "line.right":
            self.cursor = min(len(line), at + 1)
        elif action == "line.home":
            self.cursor = 0
        elif action == "line.end":
            self.cursor = len(line)
        elif action is None and len(key) == 1 and key.isprintable():
            self.line, self.cursor = line[:at] + key + line[at:], at + 1

    # -- the output pager -------------------------------------------------------------------------
    def _pane_width(self) -> int:
        return max(1, self.width - 2)  # leave room for the output pane prefix

    def _help_rows(self) -> list[str]:
        return [row for text in self.help_lines for row in wrap(text, self._pane_width())]

    def _top_scroll(self) -> int:
        """The pager's largest offset: the oldest retained display row is the pane's newest (as before, in
        rows instead of lines, so a long line's first row is reachable too)."""

        out = self._pane_output()
        return max(0, out.total_rows(self._pane_width()) - 1) if out else 0

    def _page(self, action: str, burst: bool = False) -> None:
        """Pager steps in display rows (a long line's rows are each reachable; review 1 of #404, R2)."""

        half = max(1, self._out_rows // 2)
        step = {"pager.down": -1, "pager.up": 1, "pager.half_down": -half, "pager.half_up": half}.get(action)
        if step is not None:
            self.scroll = min(max(0, self.scroll + step), self._top_scroll())
        elif action == "pager.top":
            self.scroll = self._top_scroll()
        elif action == "pager.bottom":
            self.scroll = 0
        elif action == "pager.search":
            self.mode, self.line, self.cursor, self.line_kind, self._line_burst = "command", "", 0, "search", burst
        elif action in ("pager.next", "pager.prev"):
            if self.search:
                self._search(self.search, step=1 if action == "pager.next" else -1)
            else:
                self._notice("no search yet: press / in the output pager")

    def _search(self, pattern: str, step: int) -> None:
        """Find ``pattern`` (case-insensitive when it has no capital letter) in the attached run's output.
        A new search starts at the newest line shown and goes to older lines; ``n`` goes on to older ones,
        ``N`` back to newer ones, both wrapping around. The match's last display row becomes the pager's
        newest row."""

        self.search = pattern
        out = self._pane_output()
        src = out.source() if out else []
        if not pattern or not src:
            self._notice(f"search {field(pattern)}: no output to search")
            return
        fold = pattern == pattern.lower()
        needle = pattern.lower() if fold else pattern
        n, w = len(src), self._pane_width()
        counts = out.counts(w)
        below = 0  # display rows under the pane's newest row
        shown = n - 1
        while shown > 0 and below + counts[shown] <= self.scroll:  # the line holding the pane's newest row
            below += counts[shown]
            shown -= 1
        if step == 0:  # a new search: the newest line shown first, then older ones
            visit = [(shown - i) % n for i in range(n)]
        elif step == 1:  # n: on to older lines
            visit = [(shown - i) % n for i in range(1, n + 1)]
        else:  # N: back to newer lines
            visit = [(shown + i) % n for i in range(1, n + 1)]
        for idx in visit:
            if needle in (src[idx].lower() if fold else src[idx]):
                self.scroll = sum(counts[idx + 1:])  # the match's last row is the pane's newest
                self._notice(f"search {field(pattern)}: line {idx + 1} of {n}")
                return
        self._notice(f"search {field(pattern)}: not found in the {n} lines kept")

    # -- help -------------------------------------------------------------------------------------
    def show_help(self) -> None:
        """The keys in force, from the keymap, and the commands; logged, so every renderer says them."""

        km, lines = self.keymap, []
        for focus, title in (("runs", "run list"), ("output", "output pager (Tab from the run list)"),
                             ("command", "command line (: or /)")):
            lines.append(f"keys, {title}:")
            bindings: dict[str, list[str]] = {}
            for seq, action in km.view(focus).items():
                bindings.setdefault(action, []).append(show_sequence(seq, km.leader))
            for action, sequences in bindings.items():
                keys = ", ".join(sorted(sequences))
                lines.append(f"  {keys}: {BY_ID[action].help if action in BY_ID else action}")
        lines += ["stop always asks: y sends run.stop, any other key cancels",
                  "commands (: or /, and --plain): list (or runs), status RUN, stop RUN, "
                  "start --tenant T --engine E --prompt P [--client-key K], conditions, sessions, "
                  "transcript SESSION, help (or keys), quit",
                  "Ctrl+C closes the TUI from any mode; closing the TUI never stops a run; Esc never sends anything"]
        self.help_lines, self.help_scroll = lines, 0
        self.mode = "help"
        self._emit("help", "recursion", "\n".join(lines))

    def command(self, line: str) -> None:
        """A command line in the CLI's grammar: ``list``, ``status RUN``, ``stop RUN``, ``start ...``,
        ``conditions``, and the TUI's own ``help`` (``keys``) and ``quit``, which send nothing. A leading
        ``/`` is accepted (slash commands), and ``runs`` is another name for ``list``. ``sessions`` reads
        ``session.list`` and ``transcript SESSION`` reads that session's transcript (``events.read``)."""

        line = line.strip()
        if line.startswith("/"):
            line = line[1:]
        word, _, rest = line.partition(" ")
        if word in ("help", "keys") and not rest.strip():
            self.show_help()
            return
        if word in ("quit", "q") and not rest.strip():
            self.request_close()
            return
        if word == "sessions":
            if rest.strip():
                self._error("usage error: sessions takes no arguments; nothing sent")
            else:
                self.request(s.LIST, dict(s.LIST_PARAMS))
            return
        if word == "transcript":
            if len(rest.split()) != 1:
                self._error("usage error: transcript SESSION; nothing sent")
            else:
                self.open_transcript(rest.strip())
            return
        if word == "runs":
            line = "list" + (" " + rest if rest else "")
        try:
            method, params = p.parse_command(line)
        except p.CommandError as exc:
            self._error(f"usage error: {field(exc)}; nothing sent")
            return
        if method == p.CONDITIONS:
            self.show_conditions()
            return
        if method == "run.status":
            self._attach_view(params["run_id"])
        self.request(method, params)

    def stop(self, run_id: str) -> None:
        self._notice(f"stop requested for {field(run_id)}; waiting for the control API answer")
        self.request("run.stop", {"run_id": run_id})

    def show_conditions(self) -> None:
        """The ``conditions`` command: log every current condition again, for a user who missed one."""

        self.sync_conditions()
        rows = [f"{label}: {text}" for label, text in self.shown.values()]
        head = f"conditions now: {len(rows)}" if rows else "conditions now: none"
        self._emit("conditions", "recursion", "\n".join([head, *rows]))

    def _move(self, step: int) -> None:
        ids = [str(r.get("run_id")) for r in self.runs]
        if ids:
            i = ids.index(self.selected) if self.selected in ids else 0
            self.selected = ids[(i + step) % len(ids)]
