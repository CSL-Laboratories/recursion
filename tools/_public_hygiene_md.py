"""CommonMark block-container, inline-link, and entity helpers for check_public_hygiene."""

from __future__ import annotations

from bisect import bisect_right
import html.entities
import re

_ASCII_PUNCT = frozenset("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
_FENCE_RE = re.compile(r"[ ]{0,3}(`{3,}|~{3,})")
_MD_DEST_TOKEN_RE = re.compile(
    r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])"
    r"|&(#[0-9]{1,7};|#[Xx][0-9A-Fa-f]{1,6};|[A-Za-z][A-Za-z0-9]{1,31};)"
)
_ATX_HEADING_RE = re.compile(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)")
_SETEXT_UNDERLINE_RE = re.compile(r"^[ ]{0,3}(?:=+|-+)[ \t]*$")
_HTML_TYPE1_TAGS = frozenset(("pre", "script", "style", "textarea"))
_HTML_TYPE1_OPEN_RE = re.compile(r"^<(?:pre|script|style|textarea)(?:[ \t>]|$)", re.IGNORECASE | re.ASCII)
_HTML_TYPE1_CLOSE_RE = re.compile(r"</(?:pre|script|style|textarea)>", re.IGNORECASE | re.ASCII)
_HTML_TYPE6_RE = re.compile(
    r"^</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup"
    r"|dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset"
    r"|h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu|menuitem|nav|noframes|ol"
    r"|optgroup|option|p|param|search|section|summary|table|tbody|td|tfoot|th|thead|title|tr"
    r"|track|ul)(?:[ \t>]|/>|$)",
    re.IGNORECASE | re.ASCII,
)
_HTML_TYPE7_CLOSE_RE = re.compile(r"^</[A-Za-z][A-Za-z0-9-]*[ \t]*>[ \t]*$")
_HTML_BLANK_CLOSER = object()
_AUTOLINK_URI_RE = re.compile(r"<[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\x00-\x20\x7f<>]*>")
_AUTOLINK_EMAIL_RE = re.compile(
    r"<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*>"
)
_HTML_CLOSE_INLINE_RE = re.compile(r"</[A-Za-z][A-Za-z0-9-]*[ \t\n]*>")
_BARE_DEST_STOP_RE = re.compile(r"[\\ \t\n()\x00-\x1f\x7f]")
_BACKTICK_RUN_RE = re.compile(r"`+")
_MAX_BARE_PAREN_DEPTH = 32


def _decode_md_dest(dest: str) -> str:
    """Single-pass CommonMark backslash-escape and HTML5 character-reference decoder."""
    def _sub(m: re.Match[str]) -> str:
        if (esc := m.group(1)) is not None: return esc
        ent = m.group(2)
        if ent.startswith("#"):
            val = int(ent[2:-1], 16) if ent[1] in "xX" else int(ent[1:-1], 10)
            return "\ufffd" if val == 0 or val > 0x10FFFF or 0xD800 <= val <= 0xDFFF else chr(val)
        return html.entities.html5.get(ent, m.group(0))
    return _MD_DEST_TOKEN_RE.sub(_sub, dest)


def _match_parens(text: str) -> dict[int, int]:
    """Build strict O(N) open->close parenthesis map skipping backslash escapes and valid <...> spans."""
    angle_end: dict[int, int] = {}
    open_lt: int | None = None
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] in _ASCII_PUNCT: i += 2; continue
        if ch == "<": open_lt = i
        elif ch == "\n": open_lt = None
        elif ch == ">" and open_lt is not None: angle_end[open_lt] = i; open_lt = None
        i += 1
    matches: dict[int, int] = {}
    stack: list[int] = []
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] in _ASCII_PUNCT: i += 2; continue
        if ch == "<" and stack and i in angle_end: i = angle_end[i] + 1; continue
        if ch == "(": stack.append(i)
        elif ch == ")" and stack: matches[stack.pop()] = i
        i += 1
    return matches


def _is_fence_opener(line: str, pos: int = 0) -> tuple[str, int] | None:
    fm = _FENCE_RE.match(line, pos)
    if fm is None: return None
    mk = fm.group(1)
    return (mk[0], len(mk)) if (mk[0] == "~" or "`" not in line[fm.end():]) else None


def _cursor_indent(line: str, i: int, col: int, extra: int) -> tuple[int, int, int]:
    """Return (indent_columns, first_non_ws_index, col_at_non_ws) with 4-column tab stops."""
    indent, c, j, n = extra, col + extra, i, len(line)
    while j < n:
        if line[j] == " ": indent += 1; c += 1; j += 1
        elif line[j] == "\t": step = 4 - (c % 4); indent += step; c += step; j += 1
        else: break
    return indent, j, c


def _consume_cols(line: str, i: int, col: int, extra: int, need: int) -> tuple[bool, int, int, int]:
    """Consume `need` columns of leading spaces/tabs; keep original cursor intact on failure."""
    if need <= 0: return True, i, col, extra
    ci, ccol, cextra, got, n = i, col, extra, 0, len(line)
    if cextra:
        if cextra >= need: return True, ci, ccol + need, cextra - need
        got, ccol, cextra = cextra, ccol + cextra, 0
    while got < need and ci < n:
        ch = line[ci]
        if ch == " ": got += 1; ccol += 1; ci += 1
        elif ch == "\t":
            step = 4 - (ccol % 4)
            if got + step >= need:
                return True, ci + 1, ccol + (need - got), (got + step) - need
            got += step; ccol += step; ci += 1
        else: return False, i, col, extra
    return (True, ci, ccol, 0) if got >= need else (False, i, col, extra)


def _try_bq(line: str, i: int, col: int, extra: int) -> tuple[bool, int, int, int]:
    sp, c, j, n = extra, col + extra, i, len(line)
    while j < n and sp <= 3:
        if line[j] == " ": sp += 1; c += 1; j += 1
        elif line[j] == "\t": step = 4 - (c % 4); sp += step; c += step; j += 1
        else: break
    if sp > 3 or j >= n or line[j] != ">": return False, i, col, extra
    c += 1; j += 1; out_extra = 0
    if j < n and line[j] == " ": c += 1; j += 1
    elif j < n and line[j] == "\t":
        pad = 4 - (c % 4)
        c += 1; j += 1; out_extra = pad - 1
    return True, j, c, out_extra


def _strip_blockquotes(line: str) -> tuple[int, int, str]:
    """Strip CommonMark blockquote prefixes in linear O(N) time."""
    depth, i, col, extra = 0, 0, 0, 0
    while True:
        ok, i, col, extra = _try_bq(line, i, col, extra)
        if not ok: break
        depth += 1
    return depth, col, (" " * extra + line[i:]) if extra else line[i:]


def _thematic_tail(line: str) -> tuple[str, int]:
    """Return (marker_char, earliest_start) for any trailing CommonMark thematic break on `line`."""
    end = len(line)
    while end > 0 and line[end - 1] in " \t": end -= 1
    if end == 0 or line[end - 1] not in "-*_": return "", end
    ch = line[end - 1]
    k = end - 1
    while k >= 0 and line[k] in (ch, " ", "\t"): k -= 1
    return ch, k + 1


def _is_thematic_at(line: str, j: int, tb_ch: str, tb_start: int) -> bool:
    if not tb_ch or j >= len(line) or line[j] != tb_ch or j < tb_start: return False
    cnt, k, n = 0, j, len(line)
    while k < n:
        if line[k] == tb_ch:
            cnt += 1
            if cnt >= 3: return True
        k += 1
    return False


def _try_list(
    line: str, i: int, col: int, extra: int, *, in_para: bool, tb_ch: str = "", tb_start: int = 0,
) -> tuple[int, str, int, int, int, bool] | None:
    """Match a CommonMark bullet or ASCII-digit ordered list marker."""
    sp, c, j, n = extra, col + extra, i, len(line)
    while j < n and sp <= 3:
        if line[j] == " ": sp += 1; c += 1; j += 1
        elif line[j] == "\t": step = 4 - (c % 4); sp += step; c += step; j += 1
        else: break
    if sp > 3 or j >= n: return None
    ch = line[j]
    if ch in "-+*":
        if _is_thematic_at(line, j, tb_ch, tb_start): return None
        m_end, delim, is_one = j + 1, ch, True
    elif "0" <= ch <= "9":
        k = j
        while k < n and "0" <= line[k] <= "9" and k - j < 9: k += 1
        if k >= n or line[k] not in ".)": return None
        m_end, delim, is_one = k + 1, line[k], int(line[j:k]) == 1
    else: return None
    if m_end < n and line[m_end] not in " \t": return None
    if in_para and not is_one: return None
    marker_len = m_end - j
    c_after = c + marker_len
    ws, c_ws, p = 0, c_after, m_end
    while p < n:
        if line[p] == " ": ws += 1; c_ws += 1; p += 1
        elif line[p] == "\t": step = 4 - (c_ws % 4); ws += step; c_ws += step; p += 1
        else: break
    is_empty = p >= n
    if in_para and is_empty: return None
    if is_empty: return sp + marker_len + 1, delim, n, c_after + 1, 0, True
    if ws <= 4: return sp + marker_len + ws, delim, p, c_ws, 0, False
    _, new_i, new_col, new_extra = _consume_cols(line, m_end, c_after, 0, 1)
    return sp + marker_len + 1, delim, new_i, new_col, new_extra, False


def _is_html_type7(body: str) -> bool:
    if _HTML_TYPE7_CLOSE_RE.match(body) is not None: return True
    end = _match_inline_html_tag(body, 0, len(body), {})
    if end is None or body[end:].strip(" \t"): return False
    k = 1
    while k < end and body[k].isascii() and (body[k].isalnum() or body[k] == "-"): k += 1
    return body[1:k].lower() not in _HTML_TYPE1_TAGS


def _html_block_closer(body: str, *, in_para: bool = False):
    """Return closing matcher for CommonMark 4.6 HTML block types 1-7, or None."""
    if not body.startswith("<"): return None
    if body.startswith("<!--"): return "-->"
    if body.startswith("<?"): return "?>"
    if body.startswith("<![CDATA["): return "]]>"
    if len(body) >= 3 and body[1] == "!" and body[2].isascii() and body[2].isalpha(): return ">"
    if _HTML_TYPE1_OPEN_RE.match(body) is not None: return _HTML_TYPE1_CLOSE_RE
    if _HTML_TYPE6_RE.match(body) is not None: return _HTML_BLANK_CLOSER
    if not in_para and _is_html_type7(body): return _HTML_BLANK_CLOSER
    return None


def _html_block_ends(closer, body: str) -> bool:
    if closer is _HTML_BLANK_CLOSER: return False
    return (closer in body) if isinstance(closer, str) else (closer.search(body) is not None)


class _ContainerStack:
    """Blockquote + list-item stack with O(1) blank-line and O(len(line)) nested-list matching."""

    def __init__(self) -> None:
        self.frames: list[tuple[str, int, str]] = []
        # Contiguous segments: either ("bq", frame_idx) or ("li", start_idx, cum_widths).
        self._segs: list[tuple[str, int, list[int]]] = []

    def __len__(self) -> int: return len(self.frames)

    def push_bq(self) -> None:
        self._segs.append(("bq", len(self.frames), []))
        self.frames.append(("bq", 0, ">"))

    def push_li(self, width: int, delim: str) -> None:
        idx = len(self.frames)
        self.frames.append(("li", width, delim))
        if self._segs and self._segs[-1][0] == "li":
            cum = self._segs[-1][2]
            cum.append(cum[-1] + width)
        else: self._segs.append(("li", idx, [width]))

    def trim(self, depth: int) -> None:
        if depth >= len(self.frames): return
        del self.frames[depth:]
        while self._segs:
            kind, start, cum = self._segs[-1]
            if start >= depth: self._segs.pop()
            elif kind == "li" and start + len(cum) > depth: del cum[depth - start:]; break
            else: break

    def match(self, line: str) -> tuple[int, int, int, int, bool]:
        i, col, extra, matched, n = 0, 0, 0, 0, len(line)
        for kind, _start, cum in self._segs:
            if kind == "bq":
                ok, i, col, extra = _try_bq(line, i, col, extra)
                if not ok: break
                matched += 1
            else:
                avail, pos, _c = _cursor_indent(line, i, col, extra)
                if pos >= n: matched += len(cum); i, extra = n, 0; continue
                if avail < cum[0]: break
                cnt = bisect_right(cum, avail, 0, min(len(cum), avail))
                ok, i, col, extra = _consume_cols(line, i, col, extra, cum[cnt - 1])
                if ok: matched += cnt
                if cnt < len(cum): break
        _ind, pos, _c = _cursor_indent(line, i, col, extra)
        return matched, i, col, extra, (pos >= n)


def _parse_dest(text: str, start: int, end: int, *, allow_nul: bool) -> tuple[str, int] | None:
    """Parse a CommonMark angle or balanced bare link destination starting at `start`."""
    if start >= end: return None
    if text[start] == "<":
        j = start + 1
        while j < end:
            ch = text[j]
            if ch == "\\" and j + 1 < end and text[j + 1] in _ASCII_PUNCT: j += 2; continue
            if ch in "<\n": return None
            if ch == ">": return text[start + 1:j], j + 1
            j += 1
        return None
    j, depth = start, 0
    while j < end:
        m = _BARE_DEST_STOP_RE.search(text, j, end)
        if m is None: j = end; break
        j = m.start()
        ch = text[j]
        if ch == "\\": j += 2 if (j + 1 < end and text[j + 1] in _ASCII_PUNCT) else 1; continue
        if ch in " \t\n": break
        if ch == "(":
            depth += 1
            if depth > _MAX_BARE_PAREN_DEPTH: return None
        elif ch == ")":
            if depth == 0: break
            depth -= 1
        elif not (allow_nul and ch == "\x00"): return None
        j += 1
    if depth != 0 or j == start: return None
    return text[start:j], j


def _parse_title(text: str, start: int, end: int, no_close: dict[str, int] | None = None) -> int | None:
    """Parse a CommonMark quoted/parenthesized title at `start`, returning index after closing char."""
    if start >= end: return None
    close_ch = {'"': '"', "'": "'", "(": ")"}.get(text[start])
    if close_ch is None: return None
    if no_close is not None and start < no_close.get(close_ch, -1): return None
    j = start + 1
    while j < end:
        ch = text[j]
        if ch == "\\" and j + 1 < end and text[j + 1] in _ASCII_PUNCT: j += 2; continue
        if close_ch == ")" and ch == "(": return None
        if ch == close_ch: return j + 1
        j += 1
    if no_close is not None: no_close[close_ch] = end
    return None


def _norm_label(label: str) -> str: return " ".join(label.split()).casefold()


def _scan_link_label(text: str, start: int, end: int) -> tuple[str, int] | None:
    """Scan a CommonMark 6.3 link label `[...]` (<= 999 chars) at `start`."""
    if start >= end or text[start] != "[": return None
    lbl_start = start + 1
    j, limit = lbl_start, min(end, lbl_start + 1000)
    while j < limit:
        ch = text[j]
        if ch == "\\" and j + 1 < end and text[j + 1] in _ASCII_PUNCT: j += 2; continue
        if ch == "[": return None
        if ch == "]":
            if j - lbl_start > 999: return None
            label = text[lbl_start:j]
            return (label, j + 1) if label.strip() else None
        j += 1
    return None


def _strip_para_ref_defs(
    para_lines: list[tuple[int, str]], seen_labels: set[str],
) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """Strip CommonMark 4.7 link reference definitions from the start of a paragraph."""
    raw = "\n".join(ln for _no, ln in para_lines)
    n = len(raw)
    starts, off = [0], 0
    for _no, ln in para_lines[:-1]:
        off += len(ln) + 1
        starts.append(off)
    line_cursor, num_lines = 0, len(starts)

    def _line_idx(offset: int) -> int:
        nonlocal line_cursor
        while line_cursor + 1 < num_lines and starts[line_cursor + 1] <= offset:
            line_cursor += 1
        return line_cursor

    emitted: list[tuple[int, str]] = []
    pos = 0
    while pos < n:
        p = pos
        sp = 0
        while p < n and raw[p] == " " and sp < 3: p += 1; sp += 1
        lbl_res = _scan_link_label(raw, p, n)
        if lbl_res is None: break
        label, lbl_end = lbl_res
        if lbl_end >= n or raw[lbl_end] != ":": break
        norm_label = _norm_label(label)
        q = lbl_end + 1
        while q < n and raw[q] in " \t": q += 1
        if q < n and raw[q] == "\n":
            q += 1
            while q < n and raw[q] in " \t": q += 1
        dest_res = _parse_dest(raw, q, n, allow_nul=False)
        if dest_res is None: break
        dest, d_end = dest_res
        r = d_end
        while r < n and raw[r] in " \t": r += 1
        if r == n or raw[r] == "\n":
            next_pos = r + 1 if r < n else n
            t0 = next_pos
            while t0 < n and raw[t0] in " \t": t0 += 1
            t_end = _parse_title(raw, t0, n) if t0 < n and raw[t0] in "\"'(" else None
            if t_end is not None:
                te = t_end
                while te < n and raw[te] in " \t": te += 1
                if te == n or raw[te] == "\n":
                    next_pos = te + 1 if te < n else n
            after_pos = next_pos
        else:
            if r == d_end: break
            t_end = _parse_title(raw, r, n)
            if t_end is None: break
            te = t_end
            while te < n and raw[te] in " \t": te += 1
            if te < n and raw[te] != "\n": break
            after_pos = te + 1 if te < n else n
        if norm_label not in seen_labels:
            seen_labels.add(norm_label)
            emitted.append((para_lines[_line_idx(q)][0], dest))
        pos = after_pos
    if pos == 0: return emitted, list(para_lines)
    if pos >= n: return emitted, []
    return emitted, para_lines[_line_idx(pos):]


def _index_backticks(text: str) -> tuple[dict[int, list[tuple[int, int]]], dict[int, tuple[int, int]]]:
    """Index raw closing runs and valid unescaped/remainder openers in linear O(N) time."""
    by_len: dict[int, list[tuple[int, int]]] = {}
    open_at: dict[int, tuple[int, int]] = {}
    for m in _BACKTICK_RUN_RE.finditer(text):
        s, e = m.span()
        k, b = e - s, s
        while b > 0 and text[b - 1] == "\\": b -= 1
        by_len.setdefault(k, []).append((s, e))
        if ((s - b) & 1) == 0: open_at[s] = (k, e)
        elif k > 1: open_at[s + 1] = (k - 1, e)
    return by_len, open_at


def _match_inline_html_tag(text: str, i: int, n: int, no_close: dict[str, int]) -> int | None:
    """Match a CommonMark 6.6 inline HTML open tag at `i`, returning index after `>`."""
    if i + 2 >= n or not (text[i + 1].isascii() and text[i + 1].isalpha()): return None
    j = i + 2
    while j < n and text[j].isascii() and (text[j].isalnum() or text[j] == "-"): j += 1
    while j < n:
        ws_start = j
        while j < n and text[j] in " \t\n": j += 1
        if j >= n: return None
        if text[j] == ">": return j + 1
        if text[j] == "/" and j + 1 < n and text[j + 1] == ">": return j + 2
        if j == ws_start: return None
        if not (text[j].isascii() and (text[j].isalpha() or text[j] in "_:")): return None
        j += 1
        while j < n and text[j].isascii() and (text[j].isalnum() or text[j] in "_.:-"): j += 1
        eq = j
        while eq < n and text[eq] in " \t\n": eq += 1
        if eq < n and text[eq] == "=":
            j = eq + 1
            while j < n and text[j] in " \t\n": j += 1
            if j >= n: return None
            qch = text[j]
            if qch in ("'", '"'):
                key = f"attr{qch}"
                if j < no_close.get(key, -1): return None
                end_q = text.find(qch, j + 1)
                if end_q == -1: no_close[key] = n; return None
                j = end_q + 1
            else:
                v0 = j
                while j < n and text[j] not in " \t\n\"'=<>`": j += 1
                if j == v0: return None
    return None


def _match_inline_angle(text: str, i: int, n: int, no_close: dict[str, int]) -> tuple[int, str | None] | None:
    """Match a CommonMark autolink or inline raw HTML at `<`, returning `(end, autolink_dest)`.

    `autolink_dest` is the raw URI for URI autolinks, `""` for email autolinks, and `None` for raw HTML.
    """
    if (m := _AUTOLINK_URI_RE.match(text, i)) is not None: return m.end(), text[i + 1:m.end() - 1]
    if (m := _AUTOLINK_EMAIL_RE.match(text, i)) is not None: return m.end(), ""
    if text.startswith("<!--", i):
        if text.startswith("<!-->", i) or text.startswith("<!--->", i): return None
        if i < no_close.get("<!--", -1): return None
        end = text.find("-->", i + 4)
        if end == -1: no_close["<!--"] = n; return None
        return end + 3, None
    if text.startswith("<?", i):
        if i < no_close.get("<?", -1): return None
        end = text.find("?>", i + 2)
        if end == -1: no_close["<?"] = n; return None
        return end + 2, None
    if text.startswith("<![CDATA[", i):
        if i < no_close.get("cdata", -1): return None
        end = text.find("]]>", i + 9)
        if end == -1: no_close["cdata"] = n; return None
        return end + 3, None
    if i + 2 < n and text[i + 1] == "!" and text[i + 2].isascii() and text[i + 2].isalpha():
        if i < no_close.get("decl", -1): return None
        end = text.find(">", i + 3)
        if end == -1: no_close["decl"] = n; return None
        return end + 1, None
    if (m := _HTML_CLOSE_INLINE_RE.match(text, i)) is not None: return m.end(), None
    tag_end = _match_inline_html_tag(text, i, n, no_close)
    return (tag_end, None) if tag_end is not None else None


def _parse_inline_link_at(text: str, lparen: int, n: int, no_close: dict[str, int]) -> tuple[str, int, int] | None:
    """Parse CommonMark inline link `(dest [title])` at `lparen` in strict O(N) amortized time.

    Returns `(dest, dest_start, end)`; `dest_start` can be on a later line than `lparen`.
    """
    p = lparen + 1
    while p < n and text[p] in " \t\n": p += 1
    if p >= n: return None
    if text[p] == ")": return "", p, p + 1
    dest_res = _parse_dest(text, p, n, allow_nul=True)
    if dest_res is None: return None
    dest, d_end = dest_res
    q = d_end
    while q < n and text[q] in " \t\n": q += 1
    if q < n and text[q] == ")": return dest, p, q + 1
    if q == d_end or q >= n: return None
    t_end = _parse_title(text, q, n, no_close)
    if t_end is None: return None
    r = t_end
    while r < n and text[r] in " \t\n": r += 1
    return (dest, p, r + 1) if (r < n and text[r] == ")") else None


def _match_ref_at(raw: str, op_pos: int, is_img: bool, i: int, n: int, ref_labels: set[str]) -> int | None:
    """Match full, collapsed, or shortcut CommonMark reference link/image at closing `]`."""
    lbrack = op_pos + 1 if is_img else op_pos
    after = i + 1
    if after < n and raw[after] == "[":
        if after + 1 < n and raw[after + 1] == "]": after += 2
        elif (lbl := _scan_link_label(raw, after, n)) is not None:
            return lbl[1] if _norm_label(lbl[0]) in ref_labels else None
    if i - lbrack - 1 > 999: return None
    lbl = _scan_link_label(raw, lbrack, i + 1)
    return after if (lbl is not None and lbl[1] == i + 1 and _norm_label(lbl[0]) in ref_labels) else None


def _extract_paragraph_links(
    para_lines: list[tuple[int, str]], ref_labels: set[str] | None = None,
) -> list[tuple[int, str]]:
    """Extract inline Markdown links and URI autolinks in strict O(N) time with monotonic line tracking."""
    if not para_lines: return []
    raw = "\n".join(ln for _no, ln in para_lines)
    if not (("(" in raw and "[" in raw) or ("<" in raw and ":" in raw and ">" in raw)): return []
    n = len(raw)
    has_ticks = "`" in raw
    by_len, open_at = _index_backticks(raw) if has_ticks else ({}, {})
    cursors = {k: 0 for k in by_len}
    no_close: dict[str, int] = {}
    line_nos = [no for no, _ in para_lines]
    starts, off = [0], 0
    for _no, ln in para_lines[:-1]:
        off += len(ln) + 1
        starts.append(off)
    line_cursor = 0
    num_lines = len(starts)

    def _lineno_monotonic(offset: int) -> int:
        nonlocal line_cursor
        while line_cursor + 1 < num_lines and starts[line_cursor + 1] <= offset:
            line_cursor += 1
        return line_nos[line_cursor]

    links: list[tuple[int, str]] = []
    openers: list[tuple[int, bool]] = []  # (pos, is_image)
    deactivated_before = -1
    i = 0
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n and raw[i + 1] in _ASCII_PUNCT: i += 2; continue
        if ch == "`" and has_ticks and (op := open_at.get(i)) is not None:
            k, end_op = op
            lst = by_len.get(k)
            if lst:
                c = cursors[k]
                while c < len(lst) and lst[c][0] < end_op: c += 1
                cursors[k] = c
                if c < len(lst): i = lst[c][1]; continue
            i = end_op; continue
        if ch == "<" and (angle_hit := _match_inline_angle(raw, i, n, no_close)) is not None:
            angle_end, auto_dest = angle_hit
            if auto_dest is not None:
                if auto_dest: links.append((_lineno_monotonic(i), auto_dest))
                deactivated_before = i
            i = angle_end; continue
        if ch == "!" and i + 1 < n and raw[i + 1] == "[":
            openers.append((i, True)); i += 2; continue
        if ch == "[":
            openers.append((i, False)); i += 1; continue
        if ch == "]":
            if openers:
                op_pos, is_img = openers.pop()
                if is_img or op_pos > deactivated_before:
                    parsed = _parse_inline_link_at(raw, i + 1, n, no_close) if i + 1 < n and raw[i + 1] == "(" else None
                    if parsed is not None:
                        dest, dest_start, after = parsed
                        if dest: links.append((_lineno_monotonic(dest_start), dest))
                        if not is_img: deactivated_before = i
                        i = after; continue
                    if ref_labels and (ref_after := _match_ref_at(raw, op_pos, is_img, i, n, ref_labels)) is not None:
                        if not is_img: deactivated_before = i
                        i = ref_after; continue
            i += 1; continue
        i += 1
    return links


def _split_md_lines(text: str) -> list[str]:
    """Split text strictly on CommonMark 2.1 line endings (CRLF, LF, CR)."""
    if not text: return []
    if "\r" in text: text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    if text.endswith("\n"): lines.pop()
    return lines


def _iter_markdown_links(text: str) -> list[tuple[int, str]]:
    """Extract inline and reference links outside fenced, indented, and HTML code blocks."""
    chunks: list[tuple[bool, list[tuple[int, str]]]] = []
    para_lines: list[tuple[int, str]] = []
    seen_ref_labels: set[str] = set()
    stack = _ContainerStack()
    fence: tuple[str, int, int] | None = None
    html_blk: tuple[object, int] | None = None
    in_para, empty_li = False, False

    def _flush() -> None:
        nonlocal in_para
        if para_lines:
            ref_links, rem_para = _strip_para_ref_defs(para_lines, seen_ref_labels)
            if ref_links: chunks.append((False, ref_links))
            if rem_para: chunks.append((True, rem_para))
            para_lines.clear()
        in_para = False

    for idx, line in enumerate(_split_md_lines(text)):
        lineno = idx + 1
        matched, i, col, extra, is_blank = stack.match(line)
        if fence is not None:
            f_char, f_len, f_depth = fence
            if matched < f_depth: fence = None
            else:
                if matched == f_depth and not is_blank:
                    indent, pos, _c = _cursor_indent(line, i, col, extra)
                    if indent <= 3 and (cm := _FENCE_RE.match(line, pos)) is not None:
                        mk = cm.group(1)
                        if mk[0] == f_char and len(mk) >= f_len and not line[cm.end():].strip(" \t"):
                            fence = None
                continue
        if html_blk is not None:
            h_closer, h_depth = html_blk
            if matched < h_depth: html_blk = None
            elif h_closer is _HTML_BLANK_CLOSER:
                if is_blank: html_blk = None
                else: continue
            else:
                if not is_blank and _html_block_ends(h_closer, line[i:]): html_blk = None
                continue
        if is_blank:
            _flush()
            if matched < len(stack): stack.trim(matched); empty_li = False
            if empty_li and len(stack) and stack.frames[-1][0] == "li":
                stack.trim(len(stack) - 1); empty_li = False
            continue
        empty_li = False
        tb_ch, tb_start = _thematic_tail(line)
        unmatched = matched < len(stack)
        at_list_boundary = unmatched and stack.frames[matched][0] == "li"
        if unmatched and in_para:
            indent, pos, _c = _cursor_indent(line, i, col, extra)
            body = line[pos:]
            opens_bq = _try_bq(line, i, col, extra)[0]
            opens_li = _try_list(
                line, i, col, extra, in_para=not at_list_boundary, tb_ch=tb_ch, tb_start=tb_start,
            ) is not None
            leaf_int = indent <= 3 and (
                (body[0] in "`~" and _is_fence_opener(line, pos) is not None)
                or (body[0] == "#" and _ATX_HEADING_RE.match(body) is not None)
                or _is_thematic_at(line, pos, tb_ch, tb_start)
                or _html_block_closer(body, in_para=True) is not None
            )
            if not (opens_bq or opens_li or leaf_int):
                para_lines.append((lineno, (" " * extra + line[i:]) if extra else line[i:]))
                continue
        if unmatched: _flush(); stack.trim(matched)
        list_in_para = False if at_list_boundary else in_para
        while True:
            ok_bq, bi, bcol, bextra = _try_bq(line, i, col, extra)
            if ok_bq:
                _flush(); stack.push_bq(); i, col, extra, list_in_para = bi, bcol, bextra, False; continue
            li_m = _try_list(line, i, col, extra, in_para=list_in_para, tb_ch=tb_ch, tb_start=tb_start)
            if li_m is not None:
                width, delim, li_i, li_col, li_extra, li_empty = li_m
                _flush(); stack.push_li(width, delim); i, col, extra, list_in_para = li_i, li_col, li_extra, False
                if li_empty: empty_li = True; break
                continue
            break
        indent, pos, _c = _cursor_indent(line, i, col, extra)
        if pos >= len(line): _flush(); continue
        body = line[pos:]
        if indent <= 3 and body[0] in "`~" and (f_open := _is_fence_opener(line, pos)) is not None:
            _flush(); fence = (f_open[0], f_open[1], len(stack)); continue
        if not in_para and indent >= 4: continue
        if indent <= 3 and _is_thematic_at(line, pos, tb_ch, tb_start):
            _flush(); continue
        if indent <= 3 and in_para and _SETEXT_UNDERLINE_RE.match(body) is not None:
            ref_links, rem_para = _strip_para_ref_defs(para_lines, seen_ref_labels)
            if ref_links: chunks.append((False, ref_links))
            para_lines.clear(); in_para = False
            if rem_para: chunks.append((True, rem_para)); continue
        if indent <= 3 and body[0] == "#" and _ATX_HEADING_RE.match(body) is not None:
            _flush(); chunks.append((True, [(lineno, body)])); continue
        if indent <= 3 and (h_closer := _html_block_closer(body, in_para=in_para)) is not None:
            _flush()
            if not _html_block_ends(h_closer, body): html_blk = (h_closer, len(stack))
            continue
        para_lines.append((lineno, (" " * extra + line[i:]) if extra else line[i:]))
        in_para = True
    _flush()
    results: list[tuple[int, str]] = []
    for is_inline, payload in chunks:
        results.extend(_extract_paragraph_links(payload, seen_ref_labels) if is_inline else payload)
    return results
