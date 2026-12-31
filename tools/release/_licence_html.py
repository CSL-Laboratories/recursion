"""Pure HTML, inline tag/link, entity, mailto, and address scanner for licence checks."""
from __future__ import annotations

import html
import re

# RFC 5322 atext (RFC 6532 non-ASCII included): any char except whitespace, control, and specials.
ATOM = r"[^\s\x00-\x1f\x7f()<>\[\]:;@\\,.\"]+"
RUN = re.compile(rf"(?:{ATOM}|\.)+")
LITERAL = re.compile(r"\[[^\[\]\\\r\n]*\]")
# Backslash escape, or HTML5 numeric/named character reference with semicolon (O(N), zero backtracking).
DECODE = re.compile(r"\\([!-/:-@\[-`{-~])|&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]{1,31});")
# HTML5 character references inside raw HTML and URL attributes (semicolon optional on numeric refs).
DECODE_HTML5 = re.compile(r"&(?:#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[A-Za-z][A-Za-z0-9]{1,31};)")
MARKUP = "`*_~"
SCRIPT = re.compile(r"<(script|style|template)(?=[\s/>])", re.I)
SEEN = ("shown", "code", "raw", "indented")
PUNCT = frozenset("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
MAILTO_URI = re.compile(r"(?i)\bmailto:")
_PCT_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_URL_EDGE_CHARS = "".join(chr(c) for c in range(0x21))
_ANGLE_END = re.compile(r"[>\n\r]")
_CLOSE_TAG_LINE = re.compile(r"</[A-Za-z][A-Za-z0-9-]*[ \t\f]*>[ \t\f]*")
_RAW_HIDDEN = re.compile(r"<!--|<\?|<!\[CDATA\[|<![A-Za-z]")


def _text(data: bytes) -> str:
    """Decode bytes with LF line endings (normalizing CRLF and lone CR)."""
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").decode("utf-8", errors="replace")


def _end_tag(name: str) -> re.Pattern[str]:
    return re.compile(rf"</{name}[ \t\n\f\r]*>", re.I)


def _skip_link_ws(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] in " \t":
        i += 1
    if i < n and text[i] == "\n":
        i += 1
        while i < n and text[i] in " \t":
            i += 1
    return i


def _link_title_end(text: str, i: int) -> int | None:
    closer, i, n = {"\"": "\"", "'": "'", "(": ")"}[text[i]], i + 1, len(text)
    while i < n:
        if text[i] == "\\" and i + 1 < n and text[i + 1] in PUNCT:
            i += 2
            continue
        if text[i] == closer:
            return i + 1
        i += 1
    return None


class _Links:
    """Linear-time inline link scanner preventing quadratic rescanning after `](`."""

    def __init__(self, text: str) -> None:
        n = len(text)
        self.text, self.depth, self.closes, self.stop = text, [0] * (n + 1), [-1] * n, [n] * (n + 1)
        self.stray: dict[int, int] = {}
        self.gaps: dict[int, int] = {}
        self.titles: dict[str, tuple[int, int | None]] = {}
        opens: list[int] = []
        run = depth = i = 0
        while i < n:
            char = text[i]
            if char == "\\" and i + 1 < n and text[i + 1] in PUNCT:
                self.depth[i + 1] = self.depth[i + 2] = depth
                i += 2
                continue
            if char in " \t\n" or ord(char) < 32:
                opens.clear()
                run = i + 1
            elif char == "(":
                opens.append(i)
                depth += 1
            elif char == ")":
                depth -= 1
                if opens:
                    self.closes[opens.pop()] = i
                else:
                    self.stray.setdefault(run, i)
            self.depth[i + 1] = depth
            i += 1
        for i in range(n - 1, -1, -1):
            self.stop[i] = i if text[i] in " \t\n" or ord(text[i]) < 32 else self.stop[i + 1]

    def gap(self, i: int) -> int:
        if i not in self.gaps:
            self.gaps[i] = _skip_link_ws(self.text, i)
        return self.gaps[i]

    def title_end(self, i: int) -> int | None:
        closer = {"\"": "\"", "'": "'", "(": ")"}[self.text[i]]
        last = self.titles.get(closer)
        if last and last[0] < i and (last[1] is None or i < last[1] - 1):
            return last[1]
        end = _link_title_end(self.text, i)
        self.titles[closer] = (i, end)
        return end

    def interior(self, i: int) -> tuple[int, int, int] | None:
        text, n = self.text, len(self.text)
        start = i
        i = self.gap(i)
        if i >= n:
            return None
        if text[i] == "<":
            i += 1
            while i < n and text[i] not in ">\n":
                if text[i] == "\\" and i + 1 < n and text[i + 1] in PUNCT:
                    i += 2
                    continue
                if text[i] == "<":
                    return None
                i += 1
            if i >= n or text[i] != ">":
                return None
            i += 1
        else:
            end = self.closes[i - 1] if i == start else self.stray.get(i, -1)
            if end < 0:
                end = self.stop[i]
                if end >= n or text[end] not in " \t\n" or self.depth[end] != self.depth[i]:
                    return None
            i = end
        i = self.gap(i)
        if i < n and text[i] in "\"'(":
            title = self.title_end(i)
            if title is None:
                return None
            i = self.gap(title)
        if i < n and text[i] == ")":
            return start, i, i + 1
        return None


def _link_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    if "](" not in text:
        return spans
    links = _Links(text)
    opens: list[int] = []
    i, n = 0, len(text)
    while i < n:
        if text[i] == "\\" and i + 1 < n and text[i + 1] in PUNCT:
            i += 2
            continue
        if text[i] == "[":
            opens.append(i)
            i += 1
            continue
        if text[i] == "]" and opens and i + 1 < n and text[i + 1] == "(":
            opens.pop()
            parsed = links.interior(i + 2)
            if parsed is not None:
                start, end, after = parsed
                spans.append((start, end))
                i = after
                continue
        i += 1
    return spans


def _one_tag(
    text: str, i: int, spans: list[tuple[int, int]], markdown: bool = False, *, complete: bool = False,
) -> int:
    values: list[tuple[int, int]] = []
    n = len(text)
    gap = False
    j = i + 1
    if j >= n:
        return j
    if text[j] == "/":
        j += 1
    elif text[j] in "!?":
        return i + 1
    if j >= n or not ("A" <= text[j] <= "Z" or "a" <= text[j] <= "z"):
        return i + 1
    j += 1
    while j < n and ("A" <= text[j] <= "Z" or "a" <= text[j] <= "z" or "0" <= text[j] <= "9" or text[j] == "-"):
        j += 1
    if j >= n or text[j] not in " \t\n\r\f/>":
        return i + 1
    while j < n:
        k = j
        while j < n and text[j] in " \t\n\r\f":
            j += 1
        gap = gap or j > k
        if j >= n:
            break
        if text[j] == ">":
            spans.extend(values)
            return j + 1
        if text[j] == "/":
            if j + 1 < n and text[j + 1] == ">":
                spans.extend(values)
                return j + 2
            if markdown:
                return j + 1
            j += 1  # an HTML tokenizer drops a stray slash and reads on in the same tag
            continue
        name = j
        while j < n and text[j] not in " \t\n\r\f=/>":
            j += 1
        if markdown:
            valid = gap and name < j
            k = name
            while valid and k < j:
                c = text[k]
                valid = ("A" <= c <= "Z" or "a" <= c <= "z" or c in "_:"
                         or (k > name and ("0" <= c <= "9" or c in ".-")))
                k += 1
            if not valid:
                return i + 1
        k = j
        while j < n and text[j] in " \t\n\r\f":
            j += 1
        if j >= n or text[j] != "=":
            gap = j > k
            continue
        gap = False
        j += 1
        while j < n and text[j] in " \t\n\r\f":
            j += 1
        if j >= n:
            break
        if text[j] in "\"'":
            quote = text[j]
            j += 1
            start = j
            while j < n and text[j] != quote:
                j += 1
            values.append((start, j))
            if j < n:
                j += 1
        else:
            start = j
            while j < n:
                c = text[j]
                if c in " \t\n\r\f>":
                    break
                if markdown and c in "\"'=<`":
                    return i + 1
                j += 1
            if markdown and j == start:
                return i + 1
            if markdown:
                values.append((start, j))
    if not markdown:
        spans.extend(values)
    return i + 1 if complete else j


def _past_hidden(text: str, i: int, markdown: bool) -> int:
    """Where to read on after a comment (raw HTML) or script-like element that starts at `i`, or `i`."""
    n = len(text)
    if not markdown and text.startswith(("<!", "<?"), i):
        end, step = (text.find("-->", i + 2), 3) if text.startswith("<!--", i) else (text.find(">", i + 2), 1)
        return end + step if end >= 0 else n
    if (tag := SCRIPT.match(text, i)) is None:
        return i
    ends = _end_tag(tag.group(1)).finditer(text, i)
    return next((one.end() for one in ends if not markdown or not _escaped(text, one.start())), n)


def _attribute_spans(text: str, markdown: bool, *, skip_hidden: bool = False) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    i, n = 0, len(text)
    while i < n:
        if markdown and text[i] == "\\" and i + 1 < n and text[i + 1] in PUNCT:
            i += 2
            continue
        if text[i] != "<":
            i += 1
            continue
        nxt = _one_tag(text, i, spans, markdown)
        if skip_hidden:  # what looks like a tag in a comment or a script is none
            nxt = max(nxt, past) if (past := _past_hidden(text, i, markdown)) > i else nxt
        i = nxt if nxt > i else i + 1
    return spans


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not spans:
        return []
    spans.sort()
    merged = [spans[0]]
    for start, end in spans[1:]:
        ps, pe = merged[-1]
        if start <= pe:
            merged[-1] = (ps, max(pe, end))
        else:
            merged.append((start, end))
    return merged


def _ignore_spans(text: str, markdown: bool) -> list[tuple[int, int]]:
    spans = _attribute_spans(text, markdown, skip_hidden=True)
    return _merge_spans(spans + _link_spans(text) if markdown else spans)


def _in_spans(spans: list[tuple[int, int]], at: int) -> bool:
    lo, hi = 0, len(spans)
    while lo < hi:
        mid = (lo + hi) // 2
        if at < spans[mid][0]:
            hi = mid
        elif at >= spans[mid][1]:
            lo = mid + 1
        else:
            return True
    return False


def _escaped(text: str, at: int) -> bool:
    start = at
    while start and text[start - 1] == "\\":
        start -= 1
    return (at - start) % 2 == 1


def _html(pieces: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Hide HTML comments, bogus comments (Types 3-5), script, style, and template elements.

    A link reference definition is held to open such an element (which fails closed) but never to end one.
    """
    found: list[tuple[str, str]] = []
    close: re.Pattern[str] | None = None
    held: list[str] = []

    def flush() -> None:
        if held:
            found.append(("hidden", "".join(held)))
            held.clear()

    for index, (kind, piece) in enumerate(pieces):
        at = 0
        tag: re.Match[str] | bool | None = None
        hidden: re.Match[str] | bool | None = None
        spans: list[tuple[int, int]] | None = None
        while at < len(piece):
            if close is not None:
                ends = close.finditer(piece, at) if kind in ("shown", "raw") else ()
                end = next((one for one in ends if kind == "raw" or not _escaped(piece, one.start())), None)
                stop = end.end() if end else len(piece)
                held.append(piece[at:stop])
                if end:
                    flush()
                    close = None
                at = stop
                continue
            if kind not in ("shown", "raw", "reference"):
                found.append((kind, piece[at:]))
                break
            if spans is None:
                spans = [(a + at, b + at) for a, b in _ignore_spans(piece[at:], kind != "raw")]
            if tag is None or (tag and tag.start() < at):
                starts = SCRIPT.finditer(piece, at)
                tag = next((one for one in starts if not _in_spans(spans, one.start())
                            and (kind == "raw" or not _escaped(piece, one.start()))), False)
            if kind == "raw" and (hidden is None or (hidden and hidden.start() < at)):
                hidden = next((one for one in _RAW_HIDDEN.finditer(piece, at)
                               if not _in_spans(spans, one.start())), False)
            if kind == "raw" and hidden and (not tag or hidden.start() < tag.start()):
                start = hidden.start()
                is_comment = hidden.group(0) == "<!--"
                if is_comment:
                    end, step = piece.find("-->", start + 2), 3
                else:
                    end, step = piece.find(">", start + 2), 1
                found.append((kind, piece[at:start]))
                if end < 0:
                    if is_comment:
                        flush()
                        return found + [("hidden", piece[start:])] + [("hidden", rest) for _, rest in pieces[index + 1:]]
                    found.append(("hidden", piece[start:]))
                    break
                found.append(("hidden", piece[start:end + step]))
                at = end + step
            else:
                stop = tag.start() if tag else len(piece)
                found.append((kind, piece[at:stop]))
                close, at = _end_tag(tag.group(1)) if tag else None, stop
    flush()
    return found


def _visible_from_pieces(pieces: list[tuple[str, str]], *, include_indented: bool = False) -> str:
    """Render visible text from already-parsed pieces (optionally excluding indented code)."""
    allowed = SEEN if include_indented else ("shown", "code", "raw")
    parts: list[str] = []
    open_value = False
    for kind, piece in pieces:
        if kind == "gone":
            continue
        if open_value or kind not in allowed:
            parts.append(_blank(piece))
        elif kind in ("shown", "raw") and ("<" in piece or "](" in piece):
            # A reader does not see attribute values, link destinations or link titles as text.
            done = 0
            for start, end in _merge_spans(_ignore_spans(piece, kind == "shown")):
                parts += [piece[done:start], _blank(piece[start:end])]
                done = end
                # A value whose quote raw HTML leaves open takes in the rest of the page.
                open_value = kind == "raw" and end == len(piece)
            parts.append(piece[done:])
        else:
            parts.append(piece)
    return "".join(parts)


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def _quoted_start(text: str, close: int) -> int | None:
    if _escaped(text, close):
        return None
    at = close - 1
    while at >= 0 and text[at] not in "\r\n":
        if text[at] == '"' and not _escaped(text, at):
            return at
        at -= 1
    return None


def _addresses(text: str) -> list[tuple[int, int]]:
    """Find RFC 5322/6532 addresses in linear time outwards from each `@`."""
    runs = {match.end(): match.start() for match in RUN.finditer(text)}
    found: list[tuple[int, int, int]] = []
    for at in (match.start() for match in re.finditer("@", text)):
        if found and at < found[-1][2]:
            continue
        domain = LITERAL.match(text, at + 1) or RUN.match(text, at + 1)
        end = domain.start() + len(domain.group().rstrip(".")) if domain else at + 1
        while domain and domain.re is LITERAL and end < len(text) and text[end] in MARKUP:
            end += 1
        start = runs.get(at) if at in runs else _quoted_start(text, at - 1) if text[at - 1:at] == '"' else None
        if start is None or end == at + 1:
            continue
        start = runs.get(start, start)
        while found and found[-1][1] >= start:
            found.pop()
        found.append((start, at, end))
    return [(start, end) for start, _, end in found]


def _is_contact(address: str, contact: str, literal: set[int] | frozenset[int] = frozenset()) -> bool:
    start, end = 0, len(address)
    while not (end - start == len(contact) and address.startswith(contact, start)):
        mark = address[start:start + 1]
        if not mark or mark not in MARKUP:
            return False
        inner = start
        while inner < end and address[inner] == mark:
            inner += 1
        outer = end
        while outer > inner and address[outer - 1] == mark:
            outer -= 1
        if end - outer != inner - start or (mark == "~" and inner - start > 2):
            return False
        if any(at in literal for at in (*range(start, inner), *range(outer, end))):
            return False
        if mark == "`":
            return outer - inner == len(contact) and address.startswith(contact, inner)
        start, end = inner, outer
    return True


def _decode_entity(token: str) -> str:
    """Decode an HTML5 character reference, including multi-leading-zero and semicolon-optional numeric forms."""
    if not token.startswith("&#"):
        return html.unescape(token)
    body = token[2:-1] if token.endswith(";") else token[2:]
    is_hex = body[0] in "xX"
    digits = (body[1:] if is_hex else body).lstrip("0") or "0"
    if len(digits) > (6 if is_hex else 7):
        return "\ufffd"
    return html.unescape(f"&#{'x' if is_hex else ''}{digits};")


def _decode_scan(pattern: re.Pattern[str], text: str, at: int, literal: list[int], markdown: bool) -> str:
    parts: list[str] = []
    done = 0
    for one in pattern.finditer(text):
        char = one.group(1) if markdown and one.group(1) is not None else _decode_entity(one.group())
        at += one.start() - done
        parts += [text[done:one.start()], char]
        literal.extend(range(at, at + len(char)))
        at, done = at + len(char), one.end()
    return "".join(parts) + text[done:]


def _decoded(text: str, at: int, literal: list[int]) -> str:
    return _decode_scan(DECODE, text, at, literal, True)


def _decoded_html5(text: str, at: int, literal: list[int]) -> str:
    return _decode_scan(DECODE_HTML5, text, at, literal, False)


def _percent_decode(text: str) -> str:
    return _PCT_RUN.sub(
        lambda m: bytes.fromhex(m.group(0).replace("%", "")).decode("utf-8", errors="replace"), text,
    ) if "%" in text else text


def _strip_rfc5322_comments(text: str) -> str:
    """Remove top-level RFC 5322 (...) comments and spaces/tabs around `@` outside quotes."""
    if "(" not in text and " " not in text and "\t" not in text:
        return text
    out: list[str] = []
    in_quote, depth, i, n = False, 0, 0, len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            in_quote = ch != '"'
        elif depth > 0:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            depth += 1 if ch == "(" else -1 if ch == ")" else 0
        elif ch == "(":
            depth = 1
        elif ch == '"':
            in_quote = True
            out.append(ch)
        elif ch == "@":
            while out and out[-1] in " \t":
                out.pop()
            out.append("@")
        elif not (ch in " \t" and out and out[-1] == "@"):
            out.append(ch)
        i += 1
    return "".join(out)


def _emit_mailto_body(body: str, chunks: list[str]) -> None:
    path_part, _, query_part = body.partition("?")
    groups = [path_part.partition("#")[0]]
    if query_part:
        groups += [v for pair in query_part.partition("#")[0].split("&")
                   for _, sep, v in (pair.partition("="),) if sep and v]
    for group in groups:
        for item in re.split(r"[,;]", group):
            if item:
                decoded = _percent_decode(item)
                chunks.append(decoded)
                if (stripped := _strip_rfc5322_comments(decoded)) != decoded:
                    chunks.append(stripped)


def _normalize_whatwg_url(raw: str) -> str:
    decoded = DECODE_HTML5.sub(lambda m: _decode_entity(m.group(0)), raw) if "&" in raw else raw
    return decoded.replace("\t", "").replace("\n", "").replace("\r", "").strip(_URL_EDGE_CHARS)


def _mailto_targets(text: str) -> list[str]:
    """Return normalized, percent-decoded recipient/query chunks from HTML attribute and Markdown mailto: URIs."""
    chunks: list[str] = []
    if "<" in text and "=" in text:
        for start, end in _attribute_spans(text, markdown=False):
            raw = text[start:end]
            if (":" in raw or "&" in raw) and (norm := _normalize_whatwg_url(raw)).lower().startswith("mailto:"):
                _emit_mailto_body(norm[7:], chunks)
    if "mailto:" not in text.lower():
        return chunks
    n, at = len(text), 0
    while (match := MAILTO_URI.search(text, at)) is not None:
        pos, body_start = match.start(), match.end()
        prev = text[pos - 1] if pos > 0 else ""
        if prev == "<":
            stop = _ANGLE_END.search(text, body_start)
            end = stop.start() if stop else n
        elif prev and prev in "\"'":
            end = found if (found := text.find(prev, body_start)) >= 0 else n
        else:
            end, depth = body_start, 0
            while end < n and text[end] not in " \t\n\r\f<>\"":
                if text[end] == "(":
                    depth += 1
                elif text[end] == ")":
                    if depth == 0:
                        break
                    depth -= 1
                end += 1
        if norm := _normalize_whatwg_url(text[body_start:end]):
            _emit_mailto_body(norm, chunks)
        at = max(end, body_start)
    return chunks
