"""Offline UI review. Run with --out-dir DIR and open the HTML, SVG and text files.

The web audit checks source DOM, shared view bindings and CSS layout constraints.
The SVG shows the pre-script shell. Open index.html for the populated, fixed-size
workspace, or desktop.html for the shared sessions and approval renderers.
Only --screenshots invokes a browser. PNGs depend on the browser and host fonts.
"""

import argparse
import base64
import hashlib
import html
from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from recursion_core.approvals.effects import bind
from recursion_core.control import cli
from recursion_core.gui import workspace_assets, workspace_ui, workspace_views
from recursion_core.tui import view
from recursion_core.tui.app import TuiApp

SURFACES = ("cli", "tui", "gui", "mobile")
THEMES = ("dark", "light")
SESSION_FIELDS = ("session_id", "state", "route.engine", "route.model", "workspace.path", "active_turn_id")
RUN = dict(run_id="run-7", state="running", engine="codex", tenant="workspace")
SESSION = dict(session_id="ses-2", state="live", route=dict(engine="codex", model="default"),
               workspace=dict(path="demo"), active_turn_id="turn-3", title="Review release notes",
               turns=[dict(turn_id="turn-3", run_id="run-7", prompt="Check the release notes for missing steps.")])
OUTPUT = ("## Release checklist\n\n"
          "I found two steps to verify before publishing the next build. The first one affects new installations.\n\n"
          "- Check the setup command in `NOTES.md`.\n- Compare the version with the release tag.\n")


def approval():
    effect = bind("engine_tool", dict(kind="engine_tool", engine="codex", session_id="ses-2",
                                     run_id="run-7", tool="Read", cwd=".", input={"path": "NOTES.md"}))
    return dict(approval_id="apr-1", state="pending", revision=1, rendered=effect.rendered, digest=effect.digest)


class Fixture:
    def call(self, method, params):
        if method == "approval.open":
            return dict(code="ok", approval=approval())
        if method == "run.stop":
            return dict(code="pending", run_id=params["run_id"], state="pending", reason="timeout")
        pending = dict(RUN, run_id="run-5", state="stop_pending", stop={"reason": "timeout"})
        return dict(code="ok", **{
            "run.list": dict(runs=[RUN, pending]), "run.status": dict(run=RUN),
            "session.list": dict(sessions=[SESSION]),
        }[method])


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def contains(source, fields, where):
    for field in fields:
        require(field in source, f"{where}: missing {field}")


def encode(value):
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def write(path, text):
    path.write_bytes(text.encode("utf-8"))


def command(args, expected=0):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args.split(), Fixture(), out, err, cli.shipped_commands())
    require(code == expected, f"{args}: exit {code} {err.getvalue()}")
    return out.getvalue()


def capture_cli(folder):
    # argparse takes width and color hints from the host even for an in-memory stream.
    settings = {"COLUMNS": "90", "NO_COLOR": "1", "TERM": "dumb"}
    saved = {key: os.environ.get(key) for key in settings}
    try:
        os.environ.update(settings)
        help_text = command("--help")
    finally:
        for key, old in saved.items():
            if old is None:
                del os.environ[key]
            else:
                os.environ[key] = old
    contains(help_text, ("request and confirm Stop", "status", "approval"), "cli help")
    write(folder / "help.txt", help_text)
    stop = command("stop run-5", cli.EXIT_PENDING)
    require(json.loads(stop)["state"] == "pending", "cli stop pending")
    write(folder / "stop.json", stop)
    for name in ("list", "status", "conditions"):
        text = command("status run-7" if name == "status" else name)
        answer = json.loads(text)
        if name == "conditions":
            require(answer["conditions"][0]["label"] == "UNRECONCILED", "cli conditions")
        else:
            record = answer["run"] if name == "status" else answer["runs"][0]
            require(record == RUN, f"cli {name}: run status")
        write(folder / (name + ".json"), text)
    text = command("approval open apr-1")
    card = approval()
    for line in card["rendered"]:
        prefix = "" if line["trust"] == "trusted" else "  | "
        require(prefix + line["text"] in text.splitlines(), "cli approval: rendered text or trust")
    contains(text, ("revision: 1", "digest: " + card["digest"], "state: pending"), "cli approval")
    write(folder / "approval.txt", text)
    return dict(status_indicators=["running", "UNRECONCILED", "pending"], stop_control_visible=True,
                approval_fields=["rendered.text", "rendered.trust", "revision", "digest", "state"],
                session_fields=None, session_note="Control CLI lists runs only")


def terminal_svg(frame, width, height):
    rows = []
    for i, (text, style) in enumerate(frame):
        color = {"selected": "#152335", "UNRECONCILED": "#ffd181"}.get(style, "#e7ebef")
        if style == "selected":
            rows.append(f'<rect y="{i*20}" width="100%" height="20" fill="#bddcff"/>')
        weight = "bold" if style else "normal"
        rows.append(f'<text x="0" y="{i*20+15}" fill="{color}" font-weight="{weight}">'
                    f'{html.escape(view.inert(text))}</text>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width*10}" height="{height*20}" '
            'xml:space="preserve" font-family="monospace" font-size="16">\n'
            '<rect width="100%" height="100%" fill="#101418"/>\n' + "\n".join(rows) + "\n</svg>\n")


def capture_tui(folder):
    frames = {}
    for width, height in ((120, 36), (80, 24)):
        app = TuiApp(Fixture(), clock=lambda: 0, width=width, height=height, frame_hz=120)
        app.open()
        app.attach("run-7")
        app.on_event(dict(run_id="run-7", text=OUTPUT))
        for scene in ("run", "sessions"):
            if scene == "sessions":
                app.command("sessions")
            name = f"{scene}-{width}x{height}"
            frame = app.frame()
            text = view.to_text(frame)
            lines = text.split("\n")
            used = max(map(view._row_width, lines))
            require(len(lines) == height and used <= width, name + ": viewport overflow")
            contains(text, ("run-7 state=running", "UNRECONCILED", "status=ok"), name)
            contains(lines[-1], ("s stop",), name)
            pane = "".join(line[2:] for line in lines if line.startswith("\u2502 "))
            if scene == "sessions":
                contains(pane, ("session=ses-2", "state=live", "engine=codex", "model=default",
                                "workspace=demo", "active_turn=turn-3"), name)
            else:
                contains(pane, ("Release checklist", "release tag."), name)
            write(folder / (name + ".txt"), text + "\n")
            write(folder / (name + ".svg"), terminal_svg(frame, width, height))
            frames[name] = dict(columns=width, rows=height, max_cells=used, overflow=False)
    return dict(status_indicators=["running", "UNRECONCILED"], stop_control_visible=True,
                session_fields=SESSION_FIELDS, approval_fields=None, approval_note="No TUI approval command",
                viewports=frames)


class Document(HTMLParser):
    """Index the original landmarks and links. Serialize void tags for XHTML in SVG."""
    def __init__(self, source):
        super().__init__()
        self.nodes, self.links, self.xml = {}, [], []
        self.feed(source)
        self.close()
        for link in self.links:
            if link.startswith("#"):
                require(link[1:] in self.nodes, f"broken fragment {link}")

    def handle_starttag(self, tag, attrs):
        node = dict(attrs)
        if "id" in node:
            require(node["id"] not in self.nodes, "duplicate id " + node["id"])
            self.nodes[node["id"]] = dict(node, tag=tag)
        self.links.extend(node[key] for key in ("src", "href") if key in node)
        props = "".join(f' {k}="{html.escape(v or "")}"' for k, v in attrs)
        end = "/>" if tag in ("input", "img", "br", "meta", "link", "hr") else ">"
        self.xml.append("<" + tag + props + end)

    def handle_endtag(self, tag):
        self.xml.append(f"</{tag}>")

    def handle_data(self, data):
        self.xml.append(html.escape(data))


def check_assets(doc, files, base):
    for link in doc.links:
        if link != "/" and not link.startswith("#"):
            require(link in files, "broken asset " + link)
    for name, source in files.items():
        if name.endswith(".css"):
            for ref in re.findall(r"""(?:url\(|@import\s+)\s*['"]?([^'")\s]+)""", source):
                require(ref in files, "broken CSS asset " + ref)
        if name.endswith(".js"):
            for ref in re.findall(r"""\b(?:from\s+|import\s*)["']([^"']+)["']""", source):
                path = base + ref[2:] if ref.startswith("./") else ref
                require(path in files, "broken module " + ref)


def web_sources():
    page, css, app = workspace_ui.PAGE_HTML, workspace_ui.APP_CSS, workspace_assets.APP_JS
    views = workspace_views.VIEWS_JS
    files = {"/workspace/app.css": css, "/workspace/app.js": app, "/workspace/views.js": views,
             "/workspace/model.js": workspace_views.MODEL_JS, "/workspace/sanitize.js": workspace_views.SANITIZE_JS}
    doc = Document(page)
    check_assets(doc, files, "/workspace/")
    contains(doc.links, ("/workspace/app.css", "/workspace/app.js"), "workspace")
    contains(doc.nodes, ("conn", "conn-label", "stop-btn", "stop-label", "thread-list", "composer", "stream"),
             "workspace DOM")
    require(doc.nodes["conn"].get("role") == "status", "connection status role")
    stop = doc.nodes["stop-btn"]
    require(stop["tag"] == "button" and "hidden" not in stop and stop.get("aria-hidden") != "true"
            and 'id="stop-label">Stop<' in page, "stop-btn visibility")
    contains(app, ('$("stop-btn").addEventListener("click", stop)', 'pill(st.state)', 'safeField(t.title)',
                   't.turns.length', 'familyBadge(m.label, m.family)', 'setConn(S.live'), "workspace bindings")
    session_view = views.partition("function renderSessions(")[2].split("\n}", 1)[0]
    cells = session_view.partition("for (const value of [")[2].partition("]")[0].split(", ")
    contains(cells, ("s.session_id", "s.state", "s.active_turn_id", *SESSION_FIELDS[2:5]), "session list")
    contains(session_view, ('"session.stop"', '"Stop"'), "session actions")
    card_view = views.partition("function renderApproval(")[2].split("\n}", 1)[0]
    contains(card_view, ("approval.rendered.filter", "line.trust", "field(line.text)", '"approve"', '"deny"'),
             "approval card")
    root = ROOT / "desktop/ui"
    desktop = (root / "index.html").read_text(encoding="utf-8")
    native = Document(desktop)
    assets = {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
              for p in [root / "style.css", *sorted((root / "js").glob("*.js"))]}
    check_assets(native, assets, "js/")
    contains(native.links, ("style.css", "js/app.js"), "desktop")
    contains(native.nodes, ("sessions-list", "core-approval", "link-state"), "desktop DOM")
    for name in ("views.js", "model.js", "sanitize.js"):
        require(assets["js/" + name] == files["/workspace/" + name], "desktop parity: " + name)
    return doc, files, desktop, assets


def palette(css, theme):
    def tokens(selector):
        block = css.partition(selector + "{")[2].partition("}")[0]
        return dict(re.findall(r"(--[\w-]+):([^;}]+)", block))

    root, light = tokens(":root"), tokens(":root[data-theme=light]")
    common = {"--rail", "--radius", "--radius-sm", "--font", "--mono"}
    keys = set(re.findall(r"var\((--[\w-]+)", css)) - {"--fam"}
    contains(root, sorted(keys | {"--bg", "--text", "--accent", "--err", "--focus"}), "dark theme")
    contains(light, sorted(set(root) - common), "light theme")
    for key, value in sorted(light.items()):
        contains(root, [key], "dark theme")
        for color in (root[key], value):
            if key == "--shadow":
                require("rgba(" in color, "theme " + key)
            elif key in ("--accent-soft", "--add", "--del"):
                require(re.fullmatch(r"rgba\(\d+,\d+,\d+,\.\d+\)", color), "theme " + key)
            else:
                require(re.fullmatch("#[0-9a-fA-F]{6}", color), "theme " + key)
    require(tokens(":root:not([data-theme])") == light, "light system theme parity")
    return root if theme == "dark" else root | light


def contrast(tokens):
    # Same pairs and thresholds as desktop/ui/js/views.js applyTheme.
    def luminance(key):
        rgb = bytes.fromhex(tokens[key][1:])
        channels = [v / 255 for v in rgb]
        linear = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in channels]
        return sum(a * b for a, b in zip(linear, (0.2126, 0.7152, 0.0722))) + 0.05

    ratios = {}
    for key in ("--text", "--muted", "--accent"):
        low, high = sorted((luminance("--bg"), luminance(key)))
        require(high / low >= (3 if key == "--accent" else 4.5), f"contrast {key} on --bg")
        ratios[key] = round(high / low, 2)
    return ratios


def layout(css, tokens, width):
    # Static constraints, not an estimate of glyph widths or a browser layout.
    breakpoint = re.search(r"@media \(max-width:(\d+)px\)\{\.app\{grid-template-columns:minmax\(0,1fr\)", css)
    require(breakpoint, "viewport overflow: missing rail breakpoint")
    rail = int(tokens["--rail"].removesuffix("px"))
    collapsed = width <= int(breakpoint[1])
    main = width if collapsed else width - rail
    contains(css, (".app{display:grid;grid-template-columns:var(--rail) minmax(0,1fr)",
                   ".rail{position:fixed", ".composer-bar{display:flex;flex-wrap:wrap",
                   "grid-template-rows:auto minmax(0,1fr) auto;min-width:0"), "overflow guards")
    require(0 < rail < width and main >= 320 and collapsed == (width == 390), "viewport overflow")
    for selector, rule in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if re.search(r"(?:#stop-btn|\.btn-stop|\.actions|\.composer|\.btn)$", selector):
            require(not re.search(r"display:\s*none|visibility:\s*hidden|opacity:\s*0(?:;|$)", rule),
                    "stop-btn hidden")
        if selector.strip() in (".app", ".main", ".composer", ".topbar", ".stream", "body"):
            for value in re.findall(r"(?:^|;)(?:min-)?width:\s*(\d+)px", rule):
                require(int(value) <= main, "viewport overflow: " + selector)
    return dict(method="static CSS constraints", rail_collapsed=collapsed, main_px=main, overflow=False)


def modules(files):
    # Give data: modules absolute dependencies so file: snapshots need no server.
    urls = {}
    for name in ("sanitize.js", "model.js", "views.js"):
        source = files["/workspace/" + name]
        for dep, url in urls.items():
            source = source.replace(f'"./{dep}"', f'"{url}"')
        urls[name] = "data:text/javascript;base64," + base64.b64encode(source.encode()).decode()
    return urls["views.js"]


def snapshot(page, script, css, src):
    # Both fixture transports are local. Block network access even when opened manually.
    page = re.sub('<meta http-equiv="Content-Security-Policy"[^>]*>', "", page)
    policy = ("default-src 'none'; script-src 'unsafe-inline' data:; style-src 'self' 'unsafe-inline'; "
              "connect-src 'none'; base-uri 'none'; form-action 'none'")
    page = page.replace("<head>", f'<head><meta http-equiv="Content-Security-Policy" content="{policy}">')
    freeze = ('<style>*,*::before,*::after{animation:none!important;transition:none!important;'
              'caret-color:transparent!important}</style>')
    page = page.replace("</head>", freeze + "</head>")
    tag = f'<script type="module" src="{src}"></script>'
    require(tag in page and "</script" not in script.lower(), "module embedding: " + src)
    return page.replace(tag, '<script type="module">\n' + script + '\n</script>').replace(
        "/workspace/app.css", css)


def desktop_page(page, url, tokens):
    colors = {key: tokens["--" + key] for key in ("bg", "muted", "accent", "border")}
    colors["fg"] = tokens["--text"]
    script = f"""
import {{applyTheme, renderSessions, renderApproval}} from "{url}";
applyTheme(document.getElementById("workspace"), {json.dumps(colors)});
document.querySelector('section[data-view="runs"]').hidden = true;
document.querySelector('section[data-view="sessions"]').hidden = false;
renderSessions(document, document.getElementById("sessions-list"), {{sessions:[{json.dumps(SESSION)}]}}, () => {{}});
renderApproval(document, document.getElementById("core-approval"), {json.dumps(approval())}, {{held:"offline"}});
"""
    return snapshot(page, script, "style.css", "js/app.js")


def workspace_page(theme, files, url):
    bootstrap = dict(connection=dict(live=True), sessions=dict(sessions=[SESSION], mode="live"),
                     engines=[dict(name="codex", label="Codex", family="openai", family_label="OpenAI",
                                   configured=True)])
    status = dict(RUN, code="ok", live=True, text=OUTPUT)
    prelude = f"""
const localStorage = {{getItem: () => "{theme}", setItem: () => {{}}}};
const reply = value => ({{ok:true, status:200, json:async () => value}});
const fetch = async (path, init) => {{
  if (path === "/api/workspace/bootstrap") return reply({json.dumps(bootstrap)});
  if (path === "/api/workspace/dispatch" && JSON.parse(init.body).op === "run.status")
    return reply({json.dumps(status)});
  return Response.error();
}};
"""
    probe = """
const ready = new MutationObserver(() => {
  const thread = $("thread-list").querySelector(".thread");
  if (thread) {
    ready.disconnect();
    thread.click();
  }
});
ready.observe($("thread-list"), {childList:true});
window.addEventListener("load", () => {
  setTimeout(() => {
    const stop = $("stop-btn"), r = stop.getBoundingClientRect(), root = document.documentElement;
    const fits = [root, $("app"), $("composer")].every(e => e.scrollWidth <= e.clientWidth);
    const visible = getComputedStyle(stop).visibility === "visible" && r.width && r.height && r.left >= 0 && r.top >= 0 &&
      r.right <= innerWidth && r.bottom <= innerHeight;
    if (fits && visible && !stop.disabled && $("messages").querySelector(".pill") && $("conn").dataset.state === "live")
      parent.postMessage(innerWidth + "x" + innerHeight, "*");
  }, 400);
});
"""
    source = files["/workspace/app.js"].replace('"/workspace/views.js"', f'"{url}"')
    page = workspace_ui.PAGE_HTML.replace('<html lang="en">', f'<html lang="en" data-theme="{theme}">')
    page = page.replace('href="/"', 'href="desktop.html"')
    return snapshot(page, prelude + source + probe, "app.css", "/workspace/app.js")


def shell_svg(doc, css, theme, width, height):
    body = "".join(doc.xml).partition("<body>")[2].partition("</body>")[0]
    body = body.replace('href="/"', 'href="desktop.html"')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">'
            '<foreignObject width="100%" height="100%">'
            f'<html xmlns="http://www.w3.org/1999/xhtml" data-theme="{theme}">'
            f'<head><style>{html.escape(css)}</style></head><body>{body}</body></html></foreignObject></svg>\n')


def browser_path():
    for name in ("chromium", "chromium-browser", "google-chrome", "chrome"):
        if path := shutil.which(name):
            return path
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    with sync_playwright() as driver:
        path = driver.chromium.executable_path
        return path if Path(path).is_file() else None


def screenshot(folder, width, height):
    browser = browser_path()
    if not browser:
        return "browser unavailable"
    with tempfile.TemporaryDirectory() as profile:
        png = Path(profile) / "workspace.png"
        cmd = [browser, "--headless", "--no-first-run", "--disable-background-networking", "--disable-sync",
               "--run-all-compositor-stages-before-draw", "--disable-threaded-animation", "--num-raster-threads=1",
               "--disable-partial-raster", "--disable-skia-runtime-opts",
               "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1", "--virtual-time-budget=600",
               f"--user-data-dir={profile}", f"--window-size={width},{height}",
               f"--screenshot={png}", "--dump-dom", (folder / "index.html").resolve().as_uri()]
        try:
            result = subprocess.run(cmd, capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return "browser unavailable or timed out"
        if result.returncode:
            return f"browser unavailable (exit {result.returncode})"
        require(f'data-review="{width}x{height}"'.encode() in result.stdout, "browser overflow or render failure")
        data = png.read_bytes()
        require(data.startswith(b"\x89PNG\r\n\x1a\n") and data[16:24] == width.to_bytes(4) + height.to_bytes(4),
                "browser PNG dimensions")
        (folder / png.name).write_bytes(data)
        return png.name


def capture_web(folder, themes, screenshots):
    width, height = (390, 844) if folder.name == "mobile" else (1440, 900)
    doc, files, desktop, native = web_sources()
    css, url = files["/workspace/app.css"], modules(files)
    checks = dict(status_indicators=["conn", "conn-label", "pill"], stop_control_visible=True,
                  approval_fields=["rendered.text", "rendered.trust", "approve", "deny"],
                  session_fields=SESSION_FIELDS, shared_views="desktop.html", broken_assets=[],
                  theme_tokens_complete=True, width=width, height=height)
    variants = {}
    for theme in themes:
        path = folder / theme
        path.mkdir()
        tokens = palette(css, theme)
        audit = dict(checks, theme=theme, tokens=tokens, contrast_on_bg=contrast(tokens), dom=doc.nodes, links=doc.links,
                     assets=sorted(files), desktop_assets=sorted(native), viewport=layout(css, tokens, width))
        write(path / "app.css", css)
        write(path / "style.css", native["style.css"])
        write(path / "desktop.html", desktop_page(desktop, url, tokens))
        write(path / "workspace.html", workspace_page(theme, files, url))
        write(path / "shell.svg", shell_svg(doc, css, theme, width, height))
        write(path / "index.html", '<!doctype html><meta charset="utf-8"><title>Recursion</title>'
              '<script>onmessage=e=>{if(e.source===frames[0])document.body.dataset.review=e.data}</script>'
              f'<body style="margin:0"><iframe title="Workspace" width="{width}" height="{height}" '
              'style="border:0;display:block" src="workspace.html"></iframe></body>\n')
        write(path / "audit.json", encode(audit))
        variants[theme] = dict(audit["viewport"])
        if screenshots:
            variants[theme]["screenshot"] = screenshot(path, width, height)
    return dict(checks, viewports=variants)


def selection(choices):
    def parse(raw):
        values = raw.split(",")
        if set(values) - set(choices) or len(values) != len(set(values)):
            raise argparse.ArgumentTypeError("choose unique names from " + ",".join(choices))
        return [name for name in choices if name in values]
    return parse


def review_index(root, surfaces):
    page = ['<!doctype html><meta charset="utf-8"><title>Recursion UI review</title>',
            '<style>body{font:16px/1.6 system-ui;max-width:68rem;margin:4vw auto;padding:0 1rem;color:#202636}',
            'a{color:#2252ac;margin-right:1rem}section{padding:1rem 0;border-top:1px solid #cbd2dd}',
            'h2{margin:0 0 .5rem}h1{margin-bottom:0}</style><h1>Recursion UI review</h1>',
            '<p>Offline fixture. Open a workspace at its captured size or inspect the desktop session and approval views.</p>']
    for name in surfaces:
        page.append(f'<section><h2>{name.upper()}</h2>')
        for path in sorted((root / name).rglob("*")):
            if path.suffix in (".txt", ".svg", ".png", ".json", ".html") and path.name != "workspace.html":
                link = path.relative_to(root).as_posix()
                label = link.split("/", 1)[1].replace("index.html", "workspace")
                page.append(f'<a href="{link}">{label}</a>')
        page.append('</section>')
    write(root / "index.html", "\n".join(page) + '\n<a href="manifest.json">Manifest</a>\n')


def capture(options):
    out = options.out_dir
    out.mkdir(parents=True, exist_ok=True)
    surfaces = {}
    # Build in isolation, so neither old screenshots nor unrelated files enter the manifest.
    with tempfile.TemporaryDirectory(dir=out) as stage:
        root = Path(stage)
        for name in options.surfaces:
            folder = root / name
            folder.mkdir()
            if name == "cli":
                surfaces[name] = capture_cli(folder)
            elif name == "tui":
                surfaces[name] = capture_tui(folder)
            else:
                surfaces[name] = capture_web(folder, options.themes, options.screenshots)
        review_index(root, surfaces)
        artifacts = {}
        for item in sorted(root.rglob("*")):
            if item.is_file():
                rel = item.relative_to(root).as_posix()
                artifacts[rel] = hashlib.sha256(item.read_bytes()).hexdigest()
                target = out / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                item.replace(target)
        report = dict(ok=True, surfaces=surfaces, sha256=artifacts)
        write(root / "manifest.json", encode(report))
        (root / "manifest.json").replace(out / "manifest.json")
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--surfaces", type=selection(SURFACES), default=SURFACES)
    parser.add_argument("--themes", type=selection(THEMES), default=THEMES)
    parser.add_argument("--screenshots", action="store_true")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args(argv)
    try:
        report = capture(options)
    except (AssertionError, ValueError, KeyError, IndexError, OSError, subprocess.TimeoutExpired) as exc:
        print(encode(dict(ok=False, error=str(exc))) if options.json else f"Capture failed: {exc}")
        return 1
    print(encode(report) if options.json else f"Captured {len(report['sha256'])} artifacts. See manifest.json.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
