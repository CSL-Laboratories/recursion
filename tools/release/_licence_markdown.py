"""CommonMark block and inline Markdown scanner for licence checks (delegates HTML/entity helpers)."""
from __future__ import annotations

import bisect
import re

if __package__:
    from . import _licence_html as _lh
else:
    import _licence_html as _lh

ATOM = _lh.ATOM
RUN = _lh.RUN
LITERAL = _lh.LITERAL
DECODE = _lh.DECODE
DECODE_HTML5 = _lh.DECODE_HTML5
MARKUP = _lh.MARKUP
SCRIPT = _lh.SCRIPT
SEEN = _lh.SEEN
PUNCT = _lh.PUNCT
MAILTO_URI = _lh.MAILTO_URI
_PCT_RUN = _lh._PCT_RUN
_URL_EDGE_CHARS = _lh._URL_EDGE_CHARS
_ANGLE_END = _lh._ANGLE_END
_CLOSE_TAG_LINE = _lh._CLOSE_TAG_LINE
_RAW_HIDDEN = _lh._RAW_HIDDEN
_text = _lh._text
_end_tag = _lh._end_tag
_skip_link_ws = _lh._skip_link_ws
_link_title_end = _lh._link_title_end
_Links = _lh._Links
_link_spans = _lh._link_spans
_one_tag = _lh._one_tag
_attribute_spans = _lh._attribute_spans
_merge_spans = _lh._merge_spans
_ignore_spans = _lh._ignore_spans
_in_spans = _lh._in_spans
_escaped = _lh._escaped
_html = _lh._html
_visible_from_pieces = _lh._visible_from_pieces
_quoted_start = _lh._quoted_start
_addresses = _lh._addresses
_is_contact = _lh._is_contact
_decode_entity = _lh._decode_entity
_decode_scan = _lh._decode_scan
_decoded = _lh._decoded
_decoded_html5 = _lh._decoded_html5
_percent_decode = _lh._percent_decode
_strip_rfc5322_comments = _lh._strip_rfc5322_comments
_emit_mailto_body = _lh._emit_mailto_body
_normalize_whatwg_url = _lh._normalize_whatwg_url
_mailto_targets = _lh._mailto_targets

FENCE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
COMMENT_BLOCK = re.compile(r" {0,3}<!--")
SPECIAL_BLOCK = re.compile(r" {0,3}(<!--|<\?|<!\[CDATA\[|<![A-Za-z])")
RAW_BLOCK = re.compile(r" {0,3}<(?:script|pre|style|textarea|template)(?=[\s>]|$)", re.I)
RAW_END = re.compile(r"</(?:script|pre|style|textarea|template)>", re.I)
INDENTED = re.compile(r" {0,3}\t| {4}")
HTML_BLOCK = re.compile(r" {0,3}</?([A-Za-z][A-Za-z0-9-]*)(?=[\s/>]|$)")
BLOCK_TAGS = frozenset(
    "address article aside base basefont blockquote body caption center col colgroup dd details dialog dir div dl dt "
    "fieldset figcaption figure footer form frame frameset h1 h2 h3 h4 h5 h6 head header hr html iframe legend li link "
    "main menu menuitem nav noframes ol optgroup option p param search section summary table tbody td tfoot th thead "
    "title tr track ul".split()
)
HEADING = re.compile(r" {0,3}#{1,6}(?:[ \t]|$)")
QUOTE = re.compile(r" {0,3}>[ \t]?")
ITEM = re.compile(r" {0,3}(?:([-+*])|([0-9]{1,9})[.)])( {1,4}|\t)(?=\S)")
EMPTY_ITEM = re.compile(r" {0,3}([-+*]|[0-9]{1,9}[.)])[ \t]*$")
BREAK = re.compile(r" {0,3}(?:(?:-[ \t]*){3,}|(?:_[ \t]*){3,}|(?:\*[ \t]*){3,}|=+[ \t]*)$")
SETEXT = re.compile(r" {0,3}(?:=+|-+)[ \t]*$")
# Link reference definition: container markers before it, its label, and the end of its last line.
_REF_LEAD = re.compile(r"[ \t]*(?:(?:>|(?:[-+*]|[0-9]{1,9}[.)])(?=[ \t]))[ \t]*)*")
_REF_LABEL = re.compile(r"\[((?:\\.|[^\[\]\\]){1,999})\]:", re.S)
_REF_NEXT = re.compile(r"[ \t]*(?:\n[ \t]*(?:>[ \t]*)*)?")
_REF_EOL = re.compile(r"[ \t]*(?:\n|\Z)")
# Tags that part the text before them from the text after them; any other tag leaves the two joined.
_PARTING = BLOCK_TAGS | frozenset(
    "audio br button canvas embed img input object pre select sub sup svg textarea video".split()
)
_JOINT = re.compile(r"\\[!-/:-@\[-`{-~]|\]|</?([A-Za-z][A-Za-z0-9-]*)")
INLINE = re.compile(r"\\[!-/:-@\[-`{-~]|`+|<!--|<\?|<!\[CDATA\[|<![A-Za-z]+[ \t\n]|<(?=[A-Za-z])")


def _inline(text: str) -> list[tuple[str, str]]:
    """Cut a paragraph or heading into (kind, piece): shown, code, or gone."""
    runs: dict[int, list[int]] = {}
    for run in re.finditer("`+", text):
        runs.setdefault(len(run.group()), []).append(run.start())
    last_end, last_pi, last_cdata, last_gt = (
        text.rfind("-->"), text.rfind("?>"), text.rfind("]]>"), text.rfind(">"),
    )
    pieces: list[tuple[str, str]] = []
    done = at = 0
    while mark := INLINE.search(text, at):
        token, at = mark.group(), mark.end()
        if token == "<!--" and mark.start() + 2 <= last_end:
            end = text.find("-->", mark.start() + 2) + 3
            pieces += [("shown", text[done:mark.start()]), ("gone", text[mark.start():end])]
            done = at = end
        elif token == "<?" and mark.start() + 2 <= last_pi:
            end = text.find("?>", mark.start() + 2) + 2
            gt = text.find(">", mark.start() + 2) + 1
            pieces += [("shown", text[done:mark.start()]), ("gone", text[mark.start():gt])]
            if gt < end:
                pieces.append(("raw", text[gt:end]))
            done = at = end
        elif token == "<![CDATA[" and mark.start() + 9 <= last_cdata:
            end = text.find("]]>", mark.start() + 9) + 3
            gt = text.find(">", mark.start() + 9) + 1
            pieces += [("shown", text[done:mark.start()]), ("gone", text[mark.start():gt])]
            if gt < end:
                pieces.append(("raw", text[gt:end]))
            done = at = end
        elif token.startswith("<!") and mark.end() <= last_gt:
            end = text.find(">", mark.end()) + 1
            pieces += [("shown", text[done:mark.start()]), ("gone", text[mark.start():end])]
            done = at = end
        elif token == "<" and mark.start() < last_gt:
            if (end := _one_tag(text, mark.start(), [], True, complete=True)) > mark.start() + 1 and text[end - 1] == ">":
                at = end
        elif token[0] == "`":
            starts = runs.get(len(token), [])
            if (later := bisect.bisect_left(starts, at)) < len(starts):
                end = starts[later] + len(token)
                pieces += [("shown", text[done:mark.start()]), ("code", text[mark.start():end])]
                done = at = end
    return pieces + [("shown", text[done:])]


def _reference_end(text: str, at: int) -> int | None:
    """End of the CommonMark link reference definition at `at` (which renders as nothing), or None."""
    label = _REF_LABEL.match(text, _REF_LEAD.match(text, at).end())
    if label is None or not label.group(1).strip():
        return None
    i, n, depth = _REF_NEXT.match(text, label.end()).end(), len(text), 0
    start, angle = i, text.startswith("<", i)
    i += angle
    while i < n and (text[i] not in "<>\n" if angle else text[i] > " "):
        if text[i] == "\\" and i + 1 < n and text[i + 1] in PUNCT:
            i += 2
            continue
        if not angle:
            depth += (text[i] == "(") - (text[i] == ")")
            if depth < 0:
                return None
        i += 1
    if angle:
        if not text.startswith(">", i):
            return None
        i += 1
    if i == start or depth:
        return None
    title = _REF_NEXT.match(text, i).end()
    if title > i and text.startswith(("\"", "'", "("), title):
        closed = _link_title_end(text, title)
        if closed is not None and (line := _REF_EOL.match(text, closed)):
            return line.end()
    line = _REF_EOL.match(text, i)
    return line.end() if line else None


def _paragraph(text: str) -> list[tuple[str, str]]:
    """Cut a paragraph, its leading link reference definitions as one ("reference", ...) piece."""
    at = 0
    while at < len(text) and (end := _reference_end(text, at)) is not None:
        at = end
    return ([("reference", text[:at])] if at else []) + _inline(text[at:])


def _joined(text: str, markdown: bool) -> str:
    """Text as a reader sees it run together: inline tags and the `](...)` of links taken out."""
    tails = {start - 2: end + 1 for start, end in _link_spans(text)} if markdown else {}
    last_gt = text.rfind(">")
    parts: list[str] = []
    done = at = 0
    while mark := _JOINT.search(text, at):
        start, at = mark.start(), mark.end()
        if text[start] == "\\":
            at = at if markdown else start + 1
            continue
        if text[start] == "]":
            end, gap = tails.get(start, -1), ""
        elif start > last_gt:
            break
        else:
            end = _one_tag(text, start, [], markdown, complete=True)
            if end <= start + 1 or text[end - 1] != ">":
                if markdown:
                    continue
                break  # an unterminated tag takes in the rest of raw HTML
            gap = " " if mark.group(1).lower() in _PARTING else ""
        if end > start:
            parts += [text[done:start], gap]
            done = at = end
    return "".join(parts) + text[done:]


def _closes(line: str, fence: str) -> bool:
    close = FENCE.fullmatch(line)
    return bool(close and close.group(1)[0] == fence[0] and len(close.group(1)) >= len(fence)
                and not close.group(2).strip(" \t"))


def _match_quote(line: str, at: int, col: int, vsp: int) -> tuple[int, int, int] | None:
    """Match one CommonMark `>` prefix with 4-col tab stops and partial-tab virtual spaces."""
    j, c, sp, n = at, col, vsp, len(line)
    while sp < 4 and j < n and line[j] in " \t":
        step = ((c + 4) & ~3) - c if line[j] == "\t" else 1
        if sp + step >= 4:
            break
        sp, c, j = sp + step, c + step, j + 1
    if not (sp < 4 and j < n and line[j] == ">"):
        return None
    j, c, vsp = j + 1, c + 1, 0
    if j < n and line[j] == " ":
        j, c = j + 1, c + 1
    elif j < n and line[j] == "\t":
        nxt = (c + 4) & ~3
        vsp, j, c = nxt - c - 1, j + 1, nxt
    return j, c, vsp


def _containers(line: str) -> tuple[list[int], int]:
    found: list[int] = []
    at = col = vsp = 0
    while True:
        if (q := _match_quote(line, at, col, vsp)) is not None:
            found.append(0)
            at, col, vsp = q
        elif (box := ITEM.match(line, at)) and box.end() > at:
            lead = (box.start(1) if box.group(1) else box.start(2)) - at
            if vsp + lead >= 4:
                break
            nxt_col = _advance_col(line[at:box.end()], col)
            found.append(nxt_col - (col - vsp))
            at, col, vsp = box.end(), nxt_col, 0
        else:
            break
    return found, at


def _inside_pos(line: str, boxes: list[int]) -> int | None:
    at = col = vsp = 0
    n = len(line)
    for width in boxes:
        if width == 0:
            if (q := _match_quote(line, at, col, vsp)) is None:
                return None
            at, col, vsp = q
        elif line[at:].strip(" \t"):
            need = width
            if vsp:
                take = min(need, vsp)
                need -= take
                vsp -= take
            while need > 0 and at < n and line[at] in " \t":
                if line[at] == "\t":
                    nxt = (col + 4) & ~3
                    step = nxt - col
                    at, col = at + 1, nxt
                    if step > need:
                        vsp, need = step - need, 0
                    else:
                        need -= step
                else:
                    at, col, need = at + 1, col + 1, need - 1
            if need > 0:
                return None
    return at


def _inside(line: str, boxes: list[int]) -> bool:
    return _inside_pos(line, boxes) is not None


def _indent(line: str, start: int = 0, col: int = 0) -> tuple[int, int]:
    i, n = start, len(line)
    while i < n and line[i] in " \t":
        col, i = ((col + 4) & ~3 if line[i] == "\t" else col + 1), i + 1
    return i, col


def _advance_col(s: str, col: int) -> int:
    for ch in s:
        col = (col + 4) & ~3 if ch == "\t" else col + 1
    return col


def _scan_quotes(line: str, max_quotes: int = -1) -> tuple[int, int, int, int, int]:
    """Scan CommonMark `>` prefixes with 4-col tab stops: (quotes, after_i, quote_col, lead_i, lead_col)."""
    i = col = quotes = vsp = 0
    while max_quotes < 0 or quotes < max_quotes:
        if (q := _match_quote(line, i, col, vsp)) is None:
            break
        quotes += 1
        i, col, vsp = q
    lead_i, lead_col = _indent(line, i, col)
    return quotes, i, col - vsp, lead_i, lead_col


def _is_type7(line: str, pos: int) -> bool:
    if line[pos + 1:pos + 2] == "/":
        return bool(_CLOSE_TAG_LINE.fullmatch(line, pos))
    end = _one_tag(line, pos, [], True, complete=True)
    return end > pos + 1 and line[end - 1] == ">" and not line[end:].strip(" \t\f")


def _special_end(tok: str) -> tuple[str, int]:
    if tok == "<!--":
        return "-->", 2
    if tok == "<?":
        return "?>", 2
    if tok == "<![CDATA[":
        return "]]>", 9
    return ">", 2


def _blocks(text: str) -> list[tuple[str, str]]:
    """Cut text into CommonMark block-level pieces before browser HTML scanning."""
    rows = [row for row in re.split(r"(?<=\n)", text) if row]
    pieces: list[tuple[str, str]] = []
    paragraph: list[str] = []
    depth = item_quotes = para_col = 0
    in_item = empty_open = False
    item_cols: list[int] = []

    def end_paragraph() -> None:
        pieces.extend(_paragraph("".join(paragraph)))
        paragraph.clear()

    def pop_items(col: int) -> None:
        nonlocal in_item
        while item_cols and item_cols[-1] > col:
            item_cols.pop()
        if not item_cols:
            in_item = False

    def push_items(line: str, pos: int, col: int) -> tuple[bool, int, int]:
        pushed = False
        while m := ITEM.match(line, pos):
            col = _advance_col(line[pos:m.end()], col)
            item_cols.append(col)
            pos, pushed = m.end(), True
        return pushed, pos, col

    def in_box(nxt: str, min_col: int, allow_blank: bool) -> bool:
        if has_list_box:
            pos = _inside_pos(nxt, boxes)
            return pos is not None and (allow_blank or bool(nxt[pos:].strip(" \t")))
        if quotes:
            nq, _, _, nxt_i, nxt_col = _scan_quotes(nxt, quotes)
            return nq == quotes and ((allow_blank and not nxt[nxt_i:]) or (bool(nxt[nxt_i:]) and nxt_col >= min_col))
        nxt_i, nxt_col = _indent(nxt)
        return (allow_blank and not nxt[nxt_i:]) or (bool(nxt[nxt_i:]) and nxt_col >= min_col)

    def enter_raw() -> int:
        nonlocal in_item
        end_paragraph()
        pop_items(lead_col)
        if has_list_box:
            pushed, _, _ = push_items(line, lead_i, lead_col)
            if pushed:
                in_item = True
            return 0
        if item_start is not None:
            pushed, _, _ = push_items(line, lead_i, lead_col)
            if pushed:
                in_item = True
            return item_cols[-1] if item_cols else item_html_col
        return item_html_col

    at = 0
    while at < len(rows):
        line = rows[at].rstrip("\n")
        opening = FENCE.fullmatch(line)
        quotes, after, quote_col, lead_i, lead_col = _scan_quotes(line)
        boxes, inner = _containers(line)
        blank = not line[lead_i:]
        if quotes != item_quotes:
            item_cols.clear()
            in_item, empty_open, item_quotes = False, False, quotes
        if empty_open:
            empty_open = False
            if blank and item_cols:
                item_cols.pop()
                if not item_cols:
                    in_item = False
        if not blank and not paragraph:
            pop_items(lead_col)
        idx = bisect.bisect_right(item_cols, lead_col) - 1
        parent_col = item_cols[idx] if idx >= 0 else quote_col
        item_html_col = parent_col if idx >= 0 and lead_col <= parent_col + 3 else 0
        can_block = lead_col <= quote_col + 3 or bool(item_html_col)
        cand = ITEM.match(line, lead_i) if lead_col <= parent_col + 3 else None
        item_start = cand if cand and (
            not paragraph or quotes > depth or cand.group(1) or int(cand.group(2)) == 1 or lead_col < para_col
        ) else None
        has_list_box = bool(boxes and any(w > 0 for w in boxes)) and (
            not paragraph or quotes > depth or item_start is not None
        )
        item_after = inner if has_list_box else (item_start.end() if item_start is not None else -1)
        is_setext = bool(
            paragraph and quotes == depth and para_col <= lead_col <= para_col + 3 and SETEXT.match(line, lead_i)
        )
        empty_item = (
            EMPTY_ITEM.match(line, lead_i)
            if not is_setext and lead_col <= parent_col + 3 and (not paragraph or quotes > depth or lead_col < para_col)
            else None
        )
        margin = not blank and lead_col == quote_col and item_start is None and empty_item is None
        if is_setext:
            end_paragraph()
            pieces += _inline(rows[at])
            last = at
        elif opening and not (opening.group(1)[0] == "`" and "`" in opening.group(2)):
            end_paragraph()
            pop_items(lead_col)
            last = next((i for i in range(at + 1, len(rows)) if _closes(rows[i].rstrip("\n"), opening.group(1))),
                        len(rows) - 1)
            pieces.append(("hidden", "".join(rows[at:last + 1])))
        elif (
            spec := (SPECIAL_BLOCK.match(line, lead_i) if can_block else None)
            or (item_after >= 0 and SPECIAL_BLOCK.match(line, item_after))
        ):
            min_col = enter_raw()
            start = line.index(spec.group(1), spec.start())
            end_tok, off = _special_end(spec.group(1))
            last, closed = at, end_tok in line[start + off:]
            raw_lines = [rows[at][start:]]
            while not closed and last + 1 < len(rows) and in_box(rows[last + 1].rstrip("\n"), min_col, True):
                last += 1
                nxt_row = rows[last]
                if spec.group(1) != "<!--":
                    if has_list_box:
                        nxt_pos = _inside_pos(nxt_row.rstrip("\n"), boxes)
                        if nxt_pos:
                            nxt_row = nxt_row[nxt_pos:]
                    elif quotes:
                        _, nxt_after, _, _, _ = _scan_quotes(nxt_row.rstrip("\n"), quotes)
                        nxt_row = nxt_row[nxt_after:]
                raw_lines.append(nxt_row)
                closed = end_tok in nxt_row
            pieces += [("shown", line[:start]), ("raw", "".join(raw_lines))]
        elif (can_block and RAW_BLOCK.match(line, lead_i)) or (item_after >= 0 and RAW_BLOCK.match(line, item_after)):
            min_col, last = enter_raw(), at
            while not RAW_END.search(rows[last]) and last + 1 < len(rows) and in_box(
                    rows[last + 1].rstrip("\n"), min_col, True):
                last += 1
            pieces.append(("raw", "".join(rows[at:last + 1])))
        elif (
            raw := (HTML_BLOCK.match(line, lead_i) if can_block else None)
            or (item_after >= 0 and HTML_BLOCK.match(line, item_after))
        ) and (raw.group(1).lower() in BLOCK_TAGS or (
                (not paragraph or quotes > depth or item_start is not None)
                and _is_type7(line, line.index("<", raw.start())))):
            min_col, last = enter_raw(), at
            while last + 1 < len(rows) and in_box(rows[last + 1].rstrip("\n"), min_col, False):
                last += 1
            pieces.append(("raw", "".join(rows[at:last + 1])))
        elif blank or (can_block and (HEADING.match(line, lead_i) or BREAK.match(line, lead_i))):
            end_paragraph()
            if not blank:
                pop_items(lead_col)
            pieces += _inline(rows[at])
            last = at
        elif empty_item is not None:
            end_paragraph()
            pop_items(lead_col)
            item_cols.append(lead_col + len(empty_item.group(1)) + 1)
            in_item = empty_open = True
            pieces += _inline(rows[at])
            last = at
        elif not paragraph and not in_item and lead_col >= quote_col + 4:
            pieces.append(("indented", rows[at]))
            last = at
        else:
            empty_tail = None
            if item_start is not None:
                pop_items(lead_col)
                _, pos, col = push_items(line, lead_i, lead_col)
                if paragraph:
                    end_paragraph()
                empty_tail = EMPTY_ITEM.match(line, pos)
            elif paragraph and quotes > depth:
                end_paragraph()
            if empty_tail is not None:
                item_cols.append(col + len(empty_tail.group(1)) + 1)
                in_item = empty_open = True
                pieces += _inline(rows[at])
            elif has_list_box and (not line[inner:].strip(" \t") or EMPTY_ITEM.match(line, inner)):
                in_item = True
                pieces += _inline(rows[at])
            else:
                if not paragraph:
                    depth = quotes
                    in_item = in_item or (item_start is not None)
                    para_col = item_cols[-1] if item_cols else quote_col
                else:
                    margin = False
                paragraph.append(rows[at])
            last = at
        if margin:
            in_item = False
            item_cols.clear()
        at = last + 1
    end_paragraph()
    return pieces


def _pieces(text: str) -> list[tuple[str, str]]:
    if text.startswith("\ufeff"):  # a byte order mark is no text: what follows it starts its line
        return [("gone", "\ufeff"), *_html(_blocks(text[1:]))]
    return _html(_blocks(text))


def _visible(text: str) -> str:
    return _visible_from_pieces(_pieces(text), include_indented=False)
