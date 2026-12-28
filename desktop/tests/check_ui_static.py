"""What the desktop's frontend may not contain, read from its source (desktop/ui).

It opens no connection and makes no HTTP request: every request goes through the proxy, and the page's
policy allows no connection at all. It writes no markup from data. It sends nothing when it closes. A theme
cannot reach the approval region, and nothing can be drawn above it.
"""

from __future__ import annotations

import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

UI = Path(__file__).resolve().parent.parent / "ui"
SCRIPTS = sorted((UI / "js").glob("*.js"))
HTML = (UI / "index.html").read_text(encoding="utf-8")
CSS = (UI / "style.css").read_text(encoding="utf-8")
CSP = {
    "default-src": ["'none'"], "script-src": ["'self'"], "style-src": ["'self'"], "img-src": ["'self'"],
    "font-src": ["'self'"], "connect-src": ["'none'"], "object-src": ["'none'"], "base-uri": ["'none'"],
    "form-action": ["'none'"],
}
MARKUP_SINKS = re.compile(
    r"\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\s*\.\s*write(?:ln)?\b|"
    r"\beval\s*(?:\?\.\s*)?\(|\(\s*[^()]*,\s*(?:(?:window|globalThis|self)\s*\.\s*)?eval\s*\)\s*(?:\?\.\s*)?\(|"
    r"new\s+Function\b|createContextualFragment|DOMParser|srcdoc|\bsetHTMLUnsafe\b|\bparseHTMLUnsafe\b"
)
NETWORK = re.compile(r"\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|\bimport\s*\(|https?://|"
                     r"RTCPeerConnection|\bWorker\s*\(|navigator\s*\.\s*serviceWorker|window\s*\.\s*open")
CLOSING = re.compile(r"""addEventListener\(\s*["'](?:beforeunload|unload|pagehide|visibilitychange|freeze)["']"""
                     r"|\bon(?:beforeunload|unload|pagehide|visibilitychange)\b")
_REGEX_PREV_KEYWORDS = frozenset({
    "return", "throw", "case", "typeof", "void", "delete", "in", "instanceof", "of",
    "await", "yield", "else", "do", "default",
})
_CTRL_PAREN_KEYWORDS = frozenset({"if", "while", "for", "with"})
_STMT_BRACE_KEYWORDS = frozenset({"else", "do", "try", "finally", "catch"})
_EXPR_PREV_KEYWORDS = frozenset({
    "return", "throw", "yield", "await", "typeof", "void", "delete", "in", "instanceof", "of", "case", "new", "default",
})
_REGEX_PREV_CHARS = frozenset("([{,;:=!?&|^~*%<>")
_MODULE_SPECIFIER = re.compile(
    r"""(?:^|[;\n}])\s*(?:import\s*["']([^"']+)["']"""
    r"""|import\b[^;]*?\bfrom\s*["']([^"']+)["']"""
    r"""|export\s*(?:\*(?:\s+as\s+(?:[A-Za-z_$][\w$]*|["'][^"']*["']))?|\{[^}]*\})\s*from\s*["']([^"']+)["'])""",
    flags=re.S,
)


def _prev_non_ws_index(out: list[str], end: int | None = None) -> int:
    idx = (len(out) if end is None else end) - 1
    while idx >= 0 and out[idx].isspace():
        idx -= 1
    return idx


def _prev_word_not_prop(out: list[str], end: int | None = None) -> str | None:
    idx = _prev_non_ws_index(out, end)
    if idx < 0 or not (out[idx].isalnum() or out[idx] in ("_", "$")):
        return None
    start = idx
    while start > 0 and (out[start - 1].isalnum() or out[start - 1] in ("_", "$")):
        start -= 1
    before = _prev_non_ws_index(out, start)
    if before >= 0 and out[before] == ".":
        return None
    return "".join(out[start:idx + 1])


def _is_stmt_start(out: list[str], end: int | None = None) -> bool:
    idx = _prev_non_ws_index(out, end)
    if idx < 0:
        return True
    ch = out[idx]
    if ch in (";", "{", "}"):
        return True
    word = _prev_word_not_prop(out, idx + 1)
    if word == "async":
        start = idx
        while start > 0 and (out[start - 1].isalnum() or out[start - 1] in ("_", "$")):
            start -= 1
        return _is_stmt_start(out, start)
    if word in ("export", "default", "else", "do"):
        return True
    if word in _EXPR_PREV_KEYWORDS:
        return False
    return ch not in _REGEX_PREV_CHARS and ch not in ("+", "-", "/", ".")


def _brace_is_stmt(out: list[str], brace_stmt: list[bool], last_paren: str | None,
                   pending_decl: bool | None, last_colon_ternary: bool) -> bool:
    idx = _prev_non_ws_index(out)
    if idx < 0:
        return True
    ch = out[idx]
    if ch == ")":
        return last_paren != "func_expr"
    if (ch == ">" and idx > 0 and out[idx - 1] == "=") or ch in (";", "{", "}"):
        return True
    if ch == ":":
        return False if last_colon_ternary else (not brace_stmt or brace_stmt[-1])
    if pending_decl is not None:
        return pending_decl
    word = _prev_word_not_prop(out)
    if word in _STMT_BRACE_KEYWORDS:
        return True
    if word in _EXPR_PREV_KEYWORDS or ch in _REGEX_PREV_CHARS or ch in ("+", "-", "/", "."):
        return False
    return True


def _allows_regex(out: list[str], last_close_regex: bool, last_tok_regex: bool) -> bool:
    if last_tok_regex:
        return False
    idx = _prev_non_ws_index(out)
    if idx < 0:
        return True
    ch = out[idx]
    if ch in (")", "}"):
        return last_close_regex
    if ch in _REGEX_PREV_CHARS or ch == "/":
        return True
    if ch in ("+", "-"):
        return idx == 0 or out[idx - 1] != ch
    word = _prev_word_not_prop(out)
    return word in _REGEX_PREV_KEYWORDS if word is not None else False


def strip_js_comments(text: str) -> str:
    """Strip JS // and /* */ comments while preserving string, template, and regex literals."""
    out: list[str] = []
    n, i = len(text), 0
    tpl_braces: list[int] = []
    paren_stack: list[str] = []
    brace_stmt: list[bool] = []
    ternary_depth: list[int] = [0]
    last_close_regex = last_tok_regex = last_colon_ternary = False
    last_paren: str | None = None
    pending_decl: bool | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(text[i])
                    i += 1
                elif c == quote:
                    break
            last_tok_regex = False
            continue
        if ch == "`" or (ch == "}" and tpl_braces and tpl_braces[-1] == 0):
            if ch == "}":
                tpl_braces.pop()
                if len(ternary_depth) > 1:
                    ternary_depth.pop()
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.extend((c, text[i + 1]))
                    i += 2
                elif c == "$" and i + 1 < n and text[i + 1] == "{":
                    out.extend(("$", "{"))
                    tpl_braces.append(0)
                    ternary_depth.append(0)
                    i += 2
                    break
                else:
                    out.append(c)
                    i += 1
                    if c == "`":
                        break
            last_tok_regex = False
            continue
        if ch in ("(", ")", "[", "]"):
            if ch == "(":
                word = _prev_word_not_prop(out)
                if word in _CTRL_PAREN_KEYWORDS:
                    paren_stack.append("ctrl")
                elif word == "catch":
                    paren_stack.append("catch")
                elif pending_decl is not None:
                    paren_stack.append("func_decl" if pending_decl else "func_expr")
                    pending_decl = None
                else:
                    paren_stack.append("other")
                ternary_depth.append(0)
            elif ch == ")":
                last_paren = paren_stack.pop() if paren_stack else "other"
                last_close_regex = last_paren == "ctrl"
                if len(ternary_depth) > 1:
                    ternary_depth.pop()
            elif ch == "[":
                ternary_depth.append(0)
            elif len(ternary_depth) > 1:
                ternary_depth.pop()
            last_tok_regex = False
            out.append(ch)
            i += 1
            continue
        if ch in ("{", "}"):
            if ch == "{":
                if tpl_braces:
                    tpl_braces[-1] += 1
                brace_stmt.append(_brace_is_stmt(out, brace_stmt, last_paren, pending_decl, last_colon_ternary))
                ternary_depth.append(0)
            else:
                if tpl_braces:
                    tpl_braces[-1] -= 1
                last_close_regex = brace_stmt.pop() if brace_stmt else True
                if len(ternary_depth) > 1:
                    ternary_depth.pop()
            pending_decl = last_paren = None
            last_tok_regex = False
            out.append(ch)
            i += 1
            continue
        if ch in ("?", ":"):
            last_tok_regex = False
            if ch == "?" and (nxt == "?" or (nxt == "." and not (i + 2 < n and text[i + 2].isdigit()))):
                out.extend((ch, nxt))
                i += 2
                continue
            if ch == "?":
                ternary_depth[-1] += 1
            elif ternary_depth[-1] > 0:
                ternary_depth[-1] -= 1
                last_colon_ternary = True
            else:
                last_colon_ternary = False
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            if out and out[-1] == "\\":
                out.append(ch)
                last_tok_regex = False
                i += 1
                continue
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            out.append(" ")
            continue
        if ch == "/" and _allows_regex(out, last_close_regex, last_tok_regex):
            out.append(ch)
            i += 1
            in_class = False
            while i < n:
                c = text[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(text[i])
                    i += 1
                elif c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif (c == "/" and not in_class) or c == "\n":
                    break
            while i < n and text[i].isalpha():
                out.append(text[i])
                i += 1
            last_tok_regex = True
            continue
        if ch.isalpha() or ch in ("_", "$"):
            start = i
            while i < n and (text[i].isalnum() or text[i] in ("_", "$")):
                i += 1
            word = text[start:i]
            before = _prev_non_ws_index(out)
            if word in ("function", "class") and not (before >= 0 and out[before] == "."):
                pending_decl = _is_stmt_start(out)
            out.extend(word)
            last_tok_regex = False
            continue
        if ch == ";":
            pending_decl = last_paren = None
            ternary_depth[-1] = 0
        if not ch.isspace():
            last_tok_regex = False
        out.append(ch)
        i += 1
    return "".join(out)


def code_of(path: Path) -> str:
    """The source with JS comments removed via a literal-aware scanner."""
    return strip_js_comments(path.read_text(encoding="utf-8"))


def module_import_specifiers(text: str) -> list[str]:
    """Return every static import or export-from module specifier in JS source."""
    code = strip_js_comments(text)
    return [next(g for g in groups if g) for groups in _MODULE_SPECIFIER.findall(code)]


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict, list[str]]] = []
        self.stack: list[str] = []
        self.script_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs), list(self.stack)))
        if tag not in ("meta", "link", "input", "br", "img"):
            self.stack.append(tag)

    def handle_endtag(self, tag):
        while self.stack and self.stack.pop() != tag:
            pass

    def handle_data(self, data):
        if self.stack and self.stack[-1] in ("script", "style") and data.strip():
            self.script_text.append(data)


def page() -> Page:
    parser = Page()
    parser.feed(HTML)
    return parser


def css_rules() -> list[tuple[str, str]]:
    body = re.sub(r"/\*.*?\*/", "", CSS, flags=re.S)
    return [(sel.strip(), block) for sel, block in re.findall(r"([^{}]+)\{([^{}]*)\}", body)]


class ScriptTest(unittest.TestCase):
    def test_there_are_scripts_to_check(self) -> None:
        self.assertGreaterEqual({p.name for p in SCRIPTS},
                                {"app.js", "actions.js", "model.js", "sanitize.js", "transport.js", "views.js"})

    def test_no_script_writes_markup(self) -> None:
        for path in SCRIPTS:
            with self.subTest(path.name):
                self.assertIsNone(MARKUP_SINKS.search(code_of(path)))

    def test_no_script_opens_a_connection_or_makes_a_request(self) -> None:
        for path in SCRIPTS:
            with self.subTest(path.name):
                self.assertIsNone(NETWORK.search(code_of(path)))

    def test_no_script_acts_when_the_window_closes(self) -> None:
        for path in SCRIPTS:
            with self.subTest(path.name):
                self.assertIsNone(CLOSING.search(code_of(path)))

    def test_scripts_import_only_each_other(self) -> None:
        names = {p.name for p in SCRIPTS}
        for path in SCRIPTS:
            for target in module_import_specifiers(path.read_text(encoding="utf-8")):
                with self.subTest(f"{path.name} -> {target}"):
                    self.assertTrue(target.startswith("./"))
                    self.assertIn(target[2:], names)

    def test_sources_are_plain_ascii(self) -> None:
        for path in [*SCRIPTS, UI / "index.html", UI / "style.css"]:
            with self.subTest(path.name):
                data = path.read_bytes()
                self.assertTrue(all(b == 0x0A or 0x20 <= b <= 0x7E for b in data))


class PageTest(unittest.TestCase):
    def test_the_policy_allows_no_connection_and_no_inline_code(self) -> None:
        metas = [a for t, a, _ in page().tags if t == "meta" and a.get("http-equiv") == "Content-Security-Policy"]
        self.assertEqual(len(metas), 1)
        directives = {}
        for part in metas[0]["content"].split(";"):
            name, *values = part.split()
            directives[name] = values
        self.assertEqual(directives, CSP)

    def test_scripts_load_from_files_and_no_element_carries_a_handler(self) -> None:
        parsed = page()
        self.assertEqual(parsed.script_text, [])
        scripts = [a for t, a, _ in parsed.tags if t == "script"]
        self.assertEqual(scripts, [{"type": "module", "src": "js/app.js"}])
        for tag, attrs, _ in parsed.tags:
            with self.subTest(tag):
                self.assertFalse([k for k in attrs if k.startswith("on")])
                self.assertNotIn("style", attrs)

    def test_nothing_is_loaded_from_elsewhere(self) -> None:
        self.assertIsNone(re.search(r"https?://|//[a-z]", HTML + CSS))

    def test_the_approval_region_is_the_cores_and_outside_the_theme(self) -> None:
        parsed = page()
        regions = [(a, parents) for t, a, parents in parsed.tags if a.get("id") == "core-approval"]
        self.assertEqual(len(regions), 1)
        attrs, parents = regions[0]
        self.assertEqual(attrs.get("aria-live"), "assertive")
        self.assertNotIn("main", parents)
        themed = [a for t, a, _ in parsed.tags if "data-theme-scope" in a]
        self.assertEqual([a.get("id") for a in themed], ["workspace"])

    def test_the_stop_confirmation_is_the_cores_and_outside_every_view(self) -> None:
        # A Stop asked from any view is confirmed in the bar every view shares, so it is never inside a hidden view.
        found = [(a, parents) for t, a, parents in page().tags if a.get("id") == "stop-confirm"]
        self.assertEqual(len(found), 1)
        attrs, parents = found[0]
        self.assertIn("header", parents)
        self.assertNotIn("main", parents)
        self.assertNotIn("section", parents)
        self.assertIn("hidden", attrs)

    def test_the_stop_answers_are_the_cores_and_outside_every_view(self) -> None:
        # A Stop's answer is drawn in the same bar, so a view's refresh cannot replace it and no view hides it.
        tags = page().tags
        found = [(a, parents) for t, a, parents in tags if a.get("id") == "stop-answers"]
        self.assertEqual(len(found), 1)
        attrs, parents = found[0]
        self.assertIn("header", parents)
        self.assertNotIn("main", parents)
        self.assertNotIn("section", parents)
        self.assertEqual(attrs.get("role"), "status")
        for inner in ("stop-answers-list", "stop-answers-clear"):
            with self.subTest(inner):
                self.assertEqual([p for t, a, p in tags if a.get("id") == inner], [[*parents, "div"]])

    def test_the_window_says_it_is_beta_and_that_closing_stops_nothing(self) -> None:
        self.assertIn('class="beta"', HTML)
        self.assertIn("Closing this window stops nothing", HTML)


class StyleTest(unittest.TestCase):
    def test_theme_tokens_are_read_only_inside_the_workspace(self) -> None:
        for selector, block in css_rules():
            if "--theme-" in block:
                with self.subTest(selector):
                    for one in selector.split(","):
                        self.assertTrue(one.strip().startswith("[data-theme-scope]"), one)

    def test_the_approval_region_uses_core_tokens_only(self) -> None:
        rules = [(s, b) for s, b in css_rules() if "core-approval" in s]
        self.assertTrue(rules)
        for selector, block in rules:
            with self.subTest(selector):
                self.assertNotIn("--theme-", block)
                self.assertNotIn("data-theme-scope", selector)

    def test_nothing_but_the_approval_region_sets_a_layer_or_hides_it(self) -> None:
        for selector, block in css_rules():
            with self.subTest(selector):
                if "z-index" in block or "position: fixed" in block:
                    self.assertEqual(selector, "#core-approval")
        region = dict(re.findall(r"([a-z-]+)\s*:\s*([^;]+);", dict(css_rules())["#core-approval"]))
        self.assertEqual(region["z-index"].strip(), "2147483647")
        self.assertEqual(region["position"].strip(), "fixed")

    def test_no_rule_outside_the_region_can_select_it(self) -> None:
        for selector, _ in css_rules():
            if "core-approval" in selector:
                continue
            with self.subTest(selector):
                self.assertNotRegex(selector, r"\baside\b|^\*|\s\*|:not\(|:has\(|\[aria-live")


if __name__ == "__main__":
    unittest.main()
