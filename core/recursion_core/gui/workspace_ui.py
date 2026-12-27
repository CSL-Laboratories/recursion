"""The workspace page and its stylesheet: a classic three-zone chat workspace, no dependencies.

``PAGE_HTML`` has no inline script, no inline style and no event-handler attribute; it loads only
``/workspace/app.css`` and the ES module ``/workspace/app.js`` from the same origin. Landmarks: a
rail (``aside``), a status header, the conversation (``main``) and the composer (``form``). Every
control is at least 32 by 32 CSS px (the floor is 24), focus is always visible, and the layout has
no horizontal overflow from 1280 by 800 up (and stacks below 900 px).

``APP_CSS`` is two palettes over one set of custom properties: slate/obsidian (dark, the default
when the system asks for nothing) and warm paper (light). Plain ASCII; no external font or image.
"""

from __future__ import annotations

__all__ = ["APP_CSS", "PAGE_HTML"]

PAGE_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<meta name="referrer" content="same-origin">
<title>Recursion</title>
<link rel="stylesheet" href="/workspace/app.css">
<script type="module" src="/workspace/app.js"></script>
</head>
<body>
<a class="skip" href="#stream">Skip to the conversation</a>
<a class="skip" href="#composer-input">Skip to the message composer</a>
<h1 class="sr-only">Recursion workspace</h1>
<div class="app" id="app">
<aside class="rail" id="rail" aria-label="Threads and subagents">
  <div class="brand"><span class="brand-mark" aria-hidden="true"></span><span class="brand-name">Recursion</span></div>
  <button type="button" class="btn btn-primary new-thread" id="new-thread"><span class="plus" aria-hidden="true">+</span>New Thread</button>
  <div class="search">
    <label for="thread-search" class="sr-only">Search threads</label>
    <input id="thread-search" type="search" placeholder="Search threads" autocomplete="off" spellcheck="false">
    <kbd aria-hidden="true">Ctrl K</kbd>
  </div>
  <nav class="threads" aria-labelledby="threads-h">
    <h2 id="threads-h" class="rail-h">Threads <span class="mode-tag" id="session-mode"></span></h2>
    <ul id="thread-list" class="thread-list"></ul>
    <p id="threads-empty" class="rail-empty">No threads yet. Start one below.</p>
  </nav>
  <details class="lineage" id="lineage" open>
    <summary class="rail-h">Cross-Family Subagents <span id="lineage-count" class="count">0</span></summary>
    <ul id="lineage-tree" class="tree" aria-label="Subagent lineage"></ul>
    <p class="rail-empty" id="lineage-empty">No subagents spawned yet.</p>
  </details>
  <div class="rail-foot">
    <button type="button" class="btn btn-ghost theme-toggle" id="theme-toggle" aria-pressed="false">
      <span class="theme-icon" aria-hidden="true"></span><span id="theme-label">Light mode</span></button>
    <a class="legacy" href="/">Operator page</a>
  </div>
</aside>
<div class="main">
  <header class="topbar" aria-label="Connection and telemetry">
    <button type="button" class="btn btn-icon rail-toggle" id="rail-toggle" aria-controls="rail" aria-expanded="false"><span class="sr-only">Show threads</span><span class="bars" aria-hidden="true"></span></button>
    <div class="conn" id="conn" role="status" data-state="connecting"><span class="dot" aria-hidden="true"></span><span id="conn-label">Connecting</span></div>
    <dl class="metrics" aria-label="Telemetry">
      <div class="metric metric-engine"><dt>Engine</dt><dd id="m-engine">--</dd></div>
      <div class="metric"><dt>TTFT</dt><dd id="m-ttft">--</dd></div>
      <div class="metric"><dt>Throughput</dt><dd id="m-tps">--</dd></div>
      <div class="metric"><dt>Cache hit</dt><dd id="m-cache">--</dd></div>
      <div class="metric"><dt>Subagents</dt><dd id="m-sub">0</dd></div>
      <div class="metric"><dt>Context / cost</dt><dd id="m-cost">--</dd></div>
    </dl>
  </header>
  <main id="stream" class="stream" tabindex="-1" aria-label="Conversation">
    <div class="stream-inner">
      <section class="empty" id="empty" aria-labelledby="empty-h">
        <div class="empty-mark" aria-hidden="true"></div>
        <h2 id="empty-h">What are we working on?</h2>
        <p class="empty-sub">One conversation, any engine. Pick a CLI below, and spawn a subagent from another model family to check its work.</p>
        <ul class="suggestions" id="suggestions"></ul>
      </section>
      <ol class="messages" id="messages" aria-live="polite" aria-relevant="additions"></ol>
    </div>
  </main>
  <form class="composer" id="composer" aria-label="Message composer" novalidate>
    <div class="composer-box">
      <label for="composer-input" class="sr-only">Message</label>
      <textarea id="composer-input" rows="1" placeholder="Message Recursion" autocomplete="off"></textarea>
      <div class="composer-bar">
        <div class="pickers">
          <label class="picker"><span class="sr-only">Engine</span><select id="engine-picker"></select></label>
          <label class="switch" for="subagent-toggle"><input type="checkbox" id="subagent-toggle" role="switch"><span class="switch-track" aria-hidden="true"></span><span class="switch-label">Spawn subagent</span></label>
          <label class="picker" id="subagent-wrap" hidden><span class="sr-only">Subagent engine</span><select id="subagent-picker"></select></label>
        </div>
        <div class="actions">
          <span id="composer-status" class="composer-status" role="status"></span>
          <button type="button" class="btn btn-stop" id="stop-btn" disabled><span class="stop-square" aria-hidden="true"></span><span id="stop-label">Stop</span></button>
          <button type="submit" class="btn btn-send" id="send-btn" disabled><span>Send</span><span class="send-arrow" aria-hidden="true"></span></button>
        </div>
      </div>
    </div>
    <p class="hint"><kbd>Enter</kbd> to send, <kbd>Shift</kbd>+<kbd>Enter</kbd> for a new line. Every state is shown as the control API reports it.</p>
  </form>
</div>
</div>
</body>
</html>
"""

APP_CSS = r"""
:root{--rail:260px;--radius:10px;--radius-sm:6px;--font:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:ui-monospace,"SF Mono","Cascadia Code","JetBrains Mono",Menlo,Consolas,monospace;
--bg:#0c0e11;--rail-bg:#101317;--surface:#15191e;--surface-2:#1b2027;--hover:#1f252d;--border:#252b33;--border-strong:#323a44;--control-border:#758291;
--text:#e7e9ec;--muted:#a1a9b4;--faint:#949eaa;--accent:#7aa7ff;--accent-ink:#0b1220;--accent-soft:rgba(122,167,255,.14);
--user:#1d232b;--ok:#46c26b;--warn:#e0a43a;--err:#fa766c;--add:rgba(70,194,107,.13);--add-ink:#7fdc9a;--del:rgba(242,102,92,.13);--del-ink:#ff9b93;
--shadow:0 1px 0 rgba(255,255,255,.03),0 8px 24px rgba(0,0,0,.35);--focus:#9bbcff;color-scheme:dark}
@media (prefers-color-scheme:light){:root:not([data-theme]){--bg:#faf8f4;--rail-bg:#f3efe8;--surface:#fffdf9;--surface-2:#f5f1ea;--hover:#eee8de;--border:#e3ddd2;--border-strong:#d3cbbe;--control-border:#79756f;
--text:#1d2026;--muted:#565d68;--faint:#58616e;--accent:#2052bc;--accent-ink:#ffffff;--accent-soft:rgba(43,99,217,.10);--user:#efe8dc;--ok:#1b7039;--warn:#835700;--err:#ae2b21;
--add:rgba(31,138,68,.10);--add-ink:#17663a;--del:rgba(200,56,45,.09);--del-ink:#a32c22;--shadow:0 1px 0 rgba(0,0,0,.02),0 8px 24px rgba(60,40,10,.08);--focus:#2b63d9;color-scheme:light}}
:root[data-theme=light]{--bg:#faf8f4;--rail-bg:#f3efe8;--surface:#fffdf9;--surface-2:#f5f1ea;--hover:#eee8de;--border:#e3ddd2;--border-strong:#d3cbbe;--control-border:#79756f;
--text:#1d2026;--muted:#565d68;--faint:#58616e;--accent:#2052bc;--accent-ink:#ffffff;--accent-soft:rgba(43,99,217,.10);--user:#efe8dc;--ok:#1b7039;--warn:#835700;--err:#ae2b21;
--add:rgba(31,138,68,.10);--add-ink:#17663a;--del:rgba(200,56,45,.09);--del-ink:#a32c22;--shadow:0 1px 0 rgba(0,0,0,.02),0 8px 24px rgba(60,40,10,.08);--focus:#2b63d9;color-scheme:light}
*,*::before,*::after{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--text);font:15px/1.6 var(--font);-webkit-font-smoothing:antialiased;overflow:hidden}
button,input,select,textarea{font:inherit;color:inherit}
:focus{outline:none}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:var(--radius-sm)}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;border:0}
.skip{position:absolute;left:-9999px;top:8px;z-index:20;background:var(--surface);color:var(--text);padding:8px 12px;border:1px solid var(--border);border-radius:var(--radius-sm)}
.skip:focus{left:8px}
kbd{font:11px/1 var(--mono);padding:3px 5px;border:1px solid var(--border);border-bottom-width:2px;border-radius:4px;color:var(--muted);background:var(--surface-2)}
.mono{font-family:var(--mono)}
.app{display:grid;grid-template-columns:var(--rail) minmax(0,1fr);height:100vh;height:100dvh}
.rail{display:flex;flex-direction:column;gap:12px;min-height:0;padding:14px 12px 12px;background:var(--rail-bg);border-right:1px solid var(--border)}
.brand{display:flex;align-items:center;gap:10px;padding:2px 6px 4px;font-weight:650;letter-spacing:-.01em;font-size:16px}
.brand-mark{width:22px;height:22px;border-radius:6px;border:2px solid var(--text);position:relative}
.brand-mark::after{content:"";position:absolute;inset:4px;border-radius:3px;border:2px solid var(--accent)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:32px;min-width:32px;padding:6px 12px;border-radius:var(--radius-sm);border:1px solid var(--control-border);background:var(--surface);cursor:pointer;font-size:14px;font-weight:550;transition:background .12s,border-color .12s,color .12s}
.btn:hover:not(:disabled){background:var(--hover);border-color:var(--control-border)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn-primary{background:var(--text);color:var(--bg);border-color:var(--text)}
.btn-primary:hover:not(:disabled){background:var(--text);opacity:.9}
.btn-ghost{background:transparent;border-color:transparent;color:var(--muted)}
.btn-ghost:hover:not(:disabled){color:var(--text)}
.btn-icon{padding:6px;width:32px}
.new-thread{width:100%;justify-content:flex-start;padding:8px 12px}
.plus{font-size:18px;line-height:1;width:16px;text-align:center}
.search{position:relative}
.search input{width:100%;min-height:34px;padding:6px 64px 6px 10px;border:1px solid var(--control-border);border-radius:var(--radius-sm);background:var(--surface)}
.search input::placeholder{color:var(--faint)}
.search kbd{position:absolute;right:8px;top:50%;transform:translateY(-50%)}
.rail-h{margin:0;padding:4px 6px;font-size:11px;font-weight:650;text-transform:uppercase;letter-spacing:.06em;color:var(--faint);display:flex;align-items:center;gap:6px}
.mode-tag{font-weight:550;text-transform:none;letter-spacing:0;color:var(--muted)}
.threads{flex:1 1 auto;min-height:0;overflow:auto;margin:0 -4px;padding:0 4px}
.thread-list,.tree{list-style:none;margin:0;padding:0}
.thread-list li+li{margin-top:2px}
.thread{width:100%;display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:2px 8px;padding:7px 8px;border:1px solid transparent;border-radius:var(--radius-sm);background:none;text-align:left;cursor:pointer;min-height:44px}
.thread:hover{background:var(--hover)}
.thread[aria-current=true]{background:var(--surface);border-inline-start:3px solid var(--accent)}
.thread-title{font-size:13.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.thread-meta{grid-column:1/-1;display:flex;align-items:center;gap:6px;font-size:11.5px;color:var(--faint);min-width:0}
.rail-empty{margin:4px 6px;font-size:12.5px;color:var(--faint)}
.badge{display:inline-flex;align-items:center;gap:5px;padding:1px 7px;border-radius:999px;border:1px solid var(--border);font-size:11px;font-weight:550;color:var(--muted);white-space:nowrap;background:var(--surface-2)}
.badge::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--fam,var(--faint))}
.fam-anthropic{--fam:#d97757}.fam-openai{--fam:#3fb68b}.fam-google{--fam:#5b8def}.fam-xai{--fam:#a0a7b4}.fam-cursor{--fam:#b48ead}.fam-multi{--fam:#e0b84a}.fam-nous{--fam:#c678dd}
.pill{display:inline-flex;align-items:center;gap:5px;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid var(--border);color:var(--muted)}
.pill::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.pill[data-tone=live]{color:var(--accent);border-color:var(--accent-soft);background:var(--accent-soft)}
.pill[data-tone=live]::before{animation:pulse 1.2s ease-in-out infinite}
.pill[data-tone=ok]{color:var(--ok)}.pill[data-tone=warn]{color:var(--warn)}.pill[data-tone=err]{color:var(--err)}
@keyframes pulse{50%{opacity:.25}}
.lineage{border-top:1px solid var(--border);padding-top:8px;max-height:34vh;overflow:auto}
.lineage summary{cursor:pointer;list-style:none;min-height:28px}
.lineage summary::-webkit-details-marker{display:none}
.lineage summary::before{content:"";width:6px;height:6px;border-right:1.5px solid currentColor;border-bottom:1.5px solid currentColor;transform:rotate(-45deg);transition:transform .15s;margin-right:2px}
.lineage[open] summary::before{transform:rotate(45deg)}
.count{margin-left:auto;font-family:var(--mono);color:var(--muted)}
.tree li{position:relative;padding-left:14px}
.tree .node{display:flex;align-items:center;gap:6px;min-height:28px;font-size:12.5px;min-width:0}
.tree .node .rid{color:var(--faint);font-family:var(--mono);font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tree ul{list-style:none;margin:0 0 0 2px;padding:0;border-left:1px solid var(--border-strong)}
.tree ul li::before{content:"";position:absolute;left:0;top:14px;width:10px;border-top:1px solid var(--border-strong)}
.rail-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;border-top:1px solid var(--border);padding-top:10px}
.theme-icon{width:14px;height:14px;border-radius:50%;border:1.5px solid currentColor;background:linear-gradient(90deg,currentColor 50%,transparent 50%)}
.legacy{font-size:12.5px;color:var(--faint);text-decoration:none;padding:6px 4px;min-height:32px;display:inline-flex;align-items:center}
.legacy:hover{color:var(--text);text-decoration:underline}
.main{display:grid;grid-template-rows:auto minmax(0,1fr) auto;min-width:0;min-height:0}
.topbar{display:flex;align-items:center;gap:14px;padding:10px 20px;border-bottom:1px solid var(--border);min-width:0}
.rail-toggle{display:none}
.bars{width:14px;height:10px;border-top:1.5px solid currentColor;border-bottom:1.5px solid currentColor;position:relative}
.bars::after{content:"";position:absolute;left:0;right:0;top:50%;border-top:1.5px solid currentColor;transform:translateY(-50%)}
.conn{display:inline-flex;align-items:center;gap:8px;padding:5px 11px;border-radius:999px;border:1px solid var(--border);font-size:12.5px;font-weight:600;white-space:nowrap;color:var(--muted)}
.conn .dot{width:8px;height:8px;border-radius:50%;background:var(--faint)}
.conn[data-state=live]{color:var(--ok)}.conn[data-state=live] .dot{background:var(--ok);box-shadow:0 0 0 3px rgba(70,194,107,.18)}
.conn[data-state=offline]{color:var(--err)}.conn[data-state=offline] .dot{background:var(--err)}
.metrics{display:flex;flex:1 1 auto;justify-content:flex-end;gap:0;margin:0;min-width:0;overflow:hidden}
.metric{display:flex;flex-direction:column;padding:0 14px;border-left:1px solid var(--border);min-width:0}
.metric dt{font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;color:var(--faint);white-space:nowrap}
.metric dd{margin:0;font:600 13px/1.4 var(--mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.metric-engine dd{font-family:var(--font);max-width:200px}
.stream{overflow-y:auto;overflow-x:hidden;min-height:0;scroll-behavior:smooth}
.stream-inner{max-width:820px;margin:0 auto;padding:28px 24px 24px}
.empty{padding:9vh 0 2vh;text-align:center}
.empty-mark{width:44px;height:44px;margin:0 auto 18px;border-radius:12px;border:2.5px solid var(--text);position:relative}
.empty-mark::after{content:"";position:absolute;inset:8px;border-radius:6px;border:2.5px solid var(--accent)}
.empty h2{margin:0 0 8px;font-size:26px;font-weight:650;letter-spacing:-.02em}
.empty-sub{margin:0 auto 22px;max-width:520px;color:var(--muted)}
.suggestions{list-style:none;padding:0;margin:0 auto;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;max-width:640px}
.suggestion{width:100%;text-align:left;padding:12px 14px;border:1px solid var(--control-border);border-radius:var(--radius);background:var(--surface);cursor:pointer;min-height:56px}
.suggestion:hover{border-color:var(--control-border);background:var(--hover)}
.suggestion strong{display:block;font-size:13.5px;font-weight:600}
.suggestion span{display:block;font-size:12.5px;color:var(--muted)}
.messages{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:26px}
.msg{min-width:0}
.msg-user{display:flex;justify-content:flex-end}
.bubble{max-width:78%;padding:10px 14px;border-radius:16px 16px 4px 16px;background:var(--user);white-space:pre-wrap;overflow-wrap:anywhere}
.msg-assistant{display:grid;grid-template-columns:28px minmax(0,1fr);gap:14px}
.avatar{width:28px;height:28px;border-radius:7px;border:1.5px solid var(--border-strong);display:grid;place-items:center;font:700 12px var(--mono);color:var(--muted);background:var(--surface)}
.msg-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;min-height:28px;margin-bottom:4px}
.run-id{font:11.5px var(--mono);color:var(--faint);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:260px}
.content{overflow-wrap:anywhere}
.content p{margin:0 0 12px}
.content p:last-child{margin-bottom:0}
.content h3{font-size:15.5px;margin:16px 0 8px}
.content ul,.content ol{margin:0 0 12px;padding-left:22px}
.content code{font:13px var(--mono);padding:1px 5px;border-radius:4px;background:var(--surface-2);border:1px solid var(--border)}
.content pre code{font:inherit;padding:0;border:0;border-radius:0;background:none}
.typing{display:inline-flex;gap:4px;padding:8px 0}
.typing i{width:6px;height:6px;border-radius:50%;background:var(--faint);animation:pulse 1s infinite}
.typing i:nth-child(2){animation-delay:.15s}.typing i:nth-child(3){animation-delay:.3s}
.note{margin:8px 0 0;font-size:13px;color:var(--muted)}
.note[data-tone=err]{color:var(--err)}.note[data-tone=warn]{color:var(--warn)}
.card{margin-top:12px;border:1px solid var(--border);border-radius:var(--radius);background:var(--surface);overflow:hidden;min-width:0}
.card>summary{display:flex;align-items:center;gap:8px;min-height:38px;padding:6px 12px;cursor:pointer;list-style:none;font-size:13px;color:var(--muted)}
.card>summary::-webkit-details-marker{display:none}
.card>summary::before{content:"";width:6px;height:6px;border-right:1.5px solid currentColor;border-bottom:1.5px solid currentColor;transform:rotate(-45deg);transition:transform .15s;flex:none}
.card[open]>summary::before{transform:rotate(45deg)}
.card>summary:focus-visible{outline-offset:-3px}
.card>summary:hover{color:var(--text);background:var(--hover)}
.card-title{font-weight:600;color:var(--text)}
.card-body{padding:10px 12px;border-top:1px solid var(--border)}
.card-body h4{margin:8px 0 4px;font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--faint)}
pre{margin:0;font:12.5px/1.55 var(--mono);overflow:auto;max-height:420px;white-space:pre;tab-size:4}
.trace dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 14px;margin:0 0 10px;font-size:12.5px}
.trace dt{color:var(--faint)}.trace dd{margin:0;font-family:var(--mono);overflow-wrap:anywhere}
.code{margin:12px 0;border:1px solid var(--border);border-radius:var(--radius);overflow:hidden;background:var(--surface)}
.code-head,.diff-head{display:flex;align-items:center;gap:10px;min-height:36px;padding:4px 6px 4px 12px;border-bottom:1px solid var(--border);background:var(--surface-2);font:12px var(--mono);color:var(--muted)}
.code-head .spacer,.diff-head .spacer{flex:1}
.code pre{padding:12px 14px}
.copy{min-height:28px;padding:3px 10px;font-size:12px}
.diff{margin:12px 0;border:1px solid var(--border);border-radius:var(--radius);overflow:hidden;background:var(--surface)}
.diff-file{font-weight:600;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.diff-stat .a{color:var(--add-ink)}.diff-stat .d{color:var(--del-ink)}
.diff-body{overflow:auto;max-height:480px}
.diff-table{border-collapse:collapse;width:100%;font:12.5px/1.6 var(--mono)}
.diff-table td{padding:0 10px;white-space:pre;vertical-align:top}
.diff-table .ln{width:1%;min-width:44px;text-align:right;color:var(--faint);user-select:none;border-right:1px solid var(--border)}
.diff-table .sg{width:1%;padding:0 4px;user-select:none;color:var(--faint)}
.diff-table tr.add{background:var(--add)}.diff-table tr.add .sg,.diff-table tr.add .tx{color:var(--add-ink)}
.diff-table tr.del{background:var(--del)}.diff-table tr.del .sg,.diff-table tr.del .tx{color:var(--del-ink)}
.diff-table tr.hunk td{background:var(--accent-soft);color:var(--accent);padding:2px 10px}
.widget-set{margin-top:12px;display:grid;grid-template-columns:minmax(0,1fr);gap:12px}
.widget-set,.widget,.widget-title,.widget p,.widget blockquote,.widget figure,.metric-card,
.widget-foot,.widget-foot>*,.widget-actions,.control,.control>*{min-width:0;overflow-wrap:anywhere}
.widget{border:1px solid var(--border);border-radius:var(--radius);background:var(--surface);padding:14px 16px}
.widget-title{margin:0 0 10px;font-size:14.5px;font-weight:650}
.widget table{width:100%;border-collapse:collapse;font-size:13px;display:block;overflow-x:auto}
.widget th,.widget td{padding:7px 10px;border-bottom:1px solid var(--border);text-align:left;white-space:nowrap}
.widget th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--faint);font-weight:600}
.widget td.num{text-align:right;font-family:var(--mono)}
.chart{list-style:none;margin:0;padding:0;display:grid;gap:6px}
.chart li{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.2fr);gap:12px;align-items:center;font-size:13px}
.chart .bar{height:10px;border-radius:3px;background:var(--surface-2);overflow:hidden}
.chart .bar i{display:block;height:100%;background:var(--accent);border-radius:3px}
.metric-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(130px,100%),1fr));gap:10px}
.metric-card{border:1px solid var(--border);border-radius:var(--radius-sm);padding:10px 12px;background:var(--surface-2)}
.metric-card b{display:block;font:650 18px/1.3 var(--mono)}
.metric-card span{font-size:12px;color:var(--muted)}
.widget blockquote{margin:8px 0;padding:6px 12px;border-left:3px solid var(--border-strong);color:var(--muted)}
.widget p{margin:4px 0;font-size:13.5px}
.widget figure{margin:6px 0;padding:22px;border:1px dashed var(--border-strong);border-radius:var(--radius-sm);text-align:center;color:var(--muted);font-size:13px}
.controls{display:grid;gap:6px;margin:8px 0}
.control{display:flex;justify-content:space-between;gap:12px;padding:7px 10px;border:1px solid var(--control-border);border-radius:var(--radius-sm);font-size:13px}
.control output{font-family:var(--mono)}
.widget-actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.widget-foot{display:flex;flex-wrap:wrap;gap:6px 14px;margin-top:12px;padding-top:10px;border-top:1px solid var(--border);font:11.5px var(--mono);color:var(--faint)}
.plan canvas{display:block;width:100%;height:auto;border-radius:var(--radius-sm);border:1px solid var(--border)}
.refused{border-color:var(--warn)}
.subagent{margin-top:14px;padding:12px 14px;border:1px solid var(--border);border-left:3px solid var(--fam,var(--accent));border-radius:var(--radius);background:var(--surface)}
.subagent-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;font-size:12.5px;color:var(--muted);margin-bottom:6px}
.msg-foot{display:flex;align-items:center;gap:10px;margin-top:10px;font:11.5px var(--mono);color:var(--faint);min-height:28px}
.msg-foot:empty{display:none}
.subagent .msg-head{margin-bottom:2px}
.composer{padding:10px 24px 14px;max-width:868px;width:100%;margin:0 auto}
.composer-box{border:1px solid var(--control-border);border-radius:16px;background:var(--surface);box-shadow:var(--shadow);transition:border-color .12s}
.composer-box:focus-within{border-color:var(--accent)}
.composer textarea{display:block;width:100%;min-height:52px;max-height:40vh;resize:none;border:0;background:transparent;padding:14px 16px 4px;line-height:1.55;overflow-y:auto}
.composer textarea::placeholder{color:var(--faint)}
.stream:focus-visible,.lineage summary:focus-visible,.composer textarea:focus-visible{outline-offset:-3px}
.composer-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:6px 8px 8px 10px}
.pickers,.actions{display:flex;align-items:center;gap:8px;min-width:0;flex-wrap:wrap}
.picker select{min-height:32px;max-width:220px;padding:4px 28px 4px 10px;border:1px solid var(--control-border);border-radius:var(--radius-sm);background:var(--surface-2);cursor:pointer;appearance:none;-webkit-appearance:none;
background-image:linear-gradient(45deg,transparent 50%,var(--muted) 50%),linear-gradient(135deg,var(--muted) 50%,transparent 50%);background-position:calc(100% - 15px) 50%,calc(100% - 10px) 50%;background-size:5px 5px;background-repeat:no-repeat;font-size:13px}
.switch{display:inline-flex;align-items:center;gap:8px;min-height:32px;padding:0 6px;cursor:pointer;font-size:13px;color:var(--muted);position:relative}
.switch input{position:absolute;opacity:0;width:36px;height:20px;margin:0;cursor:pointer}
.switch-track{width:32px;height:18px;border-radius:999px;background:var(--control-border);position:relative;transition:background .15s;flex:none}
.switch-track::after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:var(--surface);transition:transform .15s}
.switch input:checked+.switch-track{background:var(--accent)}
.switch input:checked+.switch-track::after{transform:translateX(14px)}
.switch input:focus-visible+.switch-track{outline:2px solid var(--focus);outline-offset:2px}
.composer-status{font-size:12.5px;color:var(--muted);max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.btn-send{background:var(--accent);border-color:var(--accent);color:var(--accent-ink);padding:6px 14px}
.btn-send:hover:not(:disabled){background:var(--accent);filter:brightness(1.08)}
.send-arrow{width:8px;height:8px;border-top:2px solid currentColor;border-right:2px solid currentColor;transform:rotate(45deg);margin-left:-2px}
.btn-stop{color:var(--err);border-color:var(--err);background:transparent}
.btn-stop:hover:not(:disabled){background:var(--del);border-color:var(--err)}
.btn-stop[data-confirm=true],.btn-stop[data-confirm=true]:hover:not(:disabled){background:var(--err);border-color:var(--err);color:var(--bg)}
.stop-square{width:9px;height:9px;border-radius:2px;background:currentColor}
.hint{margin:8px 4px 0;font-size:11.5px;color:var(--faint);text-align:center}
@media (max-width:1360px){.metric{padding:0 10px}.metric-engine dd{max-width:150px}}
@media (max-width:1180px){.metric:nth-child(4){display:none}}
@media (max-width:900px){.app{grid-template-columns:minmax(0,1fr)}.rail{position:fixed;inset:0 auto 0 0;width:var(--rail);z-index:10;transform:translateX(-100%);transition:transform .2s;box-shadow:var(--shadow)}
.rail{visibility:hidden}
.app[data-rail=open] .rail{transform:none;visibility:visible}.rail-toggle{display:inline-flex}.metric:nth-child(n+3){display:none}.suggestions{grid-template-columns:minmax(0,1fr)}.bubble{max-width:92%}}
@media (prefers-contrast:more){
:root,:root[data-theme],:root:not([data-theme]){--muted:var(--text);--faint:var(--text);--control-border:var(--text);--border:var(--text);--border-strong:var(--text)}}
@media (forced-colors:active){
.picker select{-webkit-appearance:auto;appearance:auto;background-image:none}
.btn,.search input,.picker select,.composer-box,.suggestion,.control,.switch-track{border:1px solid ButtonText}
.switch-track::after{top:1px;left:1px;border:2px solid ButtonText}
.switch input:checked+.switch-track,.thread[aria-current=true]{border-color:Highlight}
:focus-visible,.switch input:focus-visible+.switch-track{outline-color:Highlight}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
"""
