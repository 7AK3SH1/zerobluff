"""Self-contained offline HTML5 Diff Forensics Studio for ZeroBluff.

Security & UI craft:
- Zero external CDNs, fonts, or outbound network requests.
- Strictly programmatic DOM creation via document.createElement, textContent, and replaceChildren.
- Zero HTML injection sinks, zero inline event attributes, zero emojis.
- Single-hue slate-obsidian editorial palette with Light/Dark theme switcher.
"""

from __future__ import annotations

import html
import json

from . import __version__
from .models import AuditReport


def _safe_json(payload: object) -> str:
    return (
        json.dumps(payload, ensure_ascii=True)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


_STUDIO_CSS = """
:root {
  --bg: #0B0F17;
  --surface: #121824;
  --tint: #192132;
  --border: #253048;
  --border-strong: #374767;
  --ink: #EEF3FA;
  --muted: #98A6C2;
  --accent: #5C8BFF;
  --accent-soft: #1B2A4F;
  --emerald: #2BC78E;
  --emerald-soft: #113227;
  --amber: #F0AA42;
  --amber-soft: #362712;
  --crimson: #F25C6B;
  --crimson-soft: #3B161C;
  --diff-add-bg: rgba(43, 199, 142, 0.12);
  --diff-del-bg: rgba(242, 92, 107, 0.14);
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}
[data-theme="light"] {
  --bg: #F4F6FA;
  --surface: #FFFFFF;
  --tint: #EDF1F8;
  --border: #D7DFED;
  --border-strong: #B6C3DA;
  --ink: #111827;
  --muted: #4A5770;
  --accent: #2451D1;
  --accent-soft: #E6EEFE;
  --emerald: #0C8257;
  --emerald-soft: #E1F5ED;
  --amber: #B46809;
  --amber-soft: #FDF2DF;
  --crimson: #C22236;
  --crimson-soft: #FCE5E8;
  --diff-add-bg: rgba(12, 130, 87, 0.10);
  --diff-del-bg: rgba(194, 34, 54, 0.10);
}
*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
  overflow-x: hidden;
}
[data-theme="dark"] body { font-weight: 500; }
.mono {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums slashed-zero;
}
.num { font-variant-numeric: tabular-nums; }
.shell {
  width: 100%;
  max-width: 1320px;
  margin-inline: auto;
  padding: 24px 28px 56px;
  overflow-x: clip;
}
.shell > * { min-width: 0; }
.topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding-bottom: 18px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 24px;
}
.brand { min-width: 0; max-width: 100%; }
.brand h1 {
  margin: 0;
  font-size: 22px;
  font-weight: 700;
  letter-spacing: -0.02em;
  text-wrap: balance;
}
.brand-sub {
  margin-top: 4px;
  font-size: 12.5px;
  color: var(--muted);
  overflow-wrap: anywhere;
}
.controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}
.verdict-badge {
  display: inline-flex;
  align-items: center;
  padding: 7px 13px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.04em;
  white-space: nowrap;
}
.v-TRUSTED { background: var(--emerald-soft); color: var(--emerald); border: 1px solid var(--emerald); }
.v-SUSPECT { background: var(--amber-soft); color: var(--amber); border: 1px solid var(--amber); }
.v-BLOCKED { background: var(--crimson-soft); color: var(--crimson); border: 1px solid var(--crimson); }
.btn {
  appearance: none;
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--ink);
  font-family: inherit;
  font-size: 12.5px;
  font-weight: 600;
  padding: 7px 13px;
  border-radius: 6px;
  cursor: pointer;
  white-space: nowrap;
  min-height: 36px;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
}
.btn:hover { background: var(--tint); }
.btn.active, .btn-primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #FFFFFF;
}
.btn-primary:hover { opacity: 0.92; }
.btn:focus-visible, input:focus-visible, textarea:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 20px 22px;
  margin-bottom: 24px;
  min-width: 0;
  max-width: 100%;
}
.panel-head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 12px;
  margin-bottom: 16px;
  border-bottom: 1px solid var(--border);
}
.panel-head > * { min-width: 0; }
.panel-head h2 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  letter-spacing: -0.01em;
}
.muted { color: var(--muted); font-size: 12.5px; overflow-wrap: anywhere; }
.exec-grid {
  display: grid;
  grid-template-columns: 200px minmax(0, 1fr);
  gap: 24px;
  align-items: center;
}
.exec-grid > *, .two-col > * { min-width: 0; }
.ring-col {
  display: flex;
  flex-direction: column;
  align-items: center;
  border-right: 1px solid var(--border);
  padding-right: 20px;
}
.pillars {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px 20px;
  margin-bottom: 18px;
}
.pillar-hd {
  display: flex;
  justify-content: space-between;
  font-size: 12.5px;
  font-weight: 600;
  margin-bottom: 6px;
}
.bar-track {
  height: 8px;
  border-radius: 4px;
  background: var(--tint);
  overflow: hidden;
}
.bar-fill {
  height: 100%;
  border-radius: 4px;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
.kpi-cell {
  background: var(--tint);
  border: 1px solid var(--border);
  border-radius: 7px;
  padding: 10px 13px;
  min-width: 0;
}
.kpi-lbl { font-size: 11.5px; font-weight: 600; color: var(--muted); }
.kpi-val { font-size: 22px; font-weight: 700; line-height: 1.25; margin-top: 2px; }
.kpi-sub { font-size: 11.5px; color: var(--muted); margin-top: 2px; }
.notice-bar {
  margin-top: 14px;
  padding: 10px 13px;
  border-radius: 7px;
  background: var(--amber-soft);
  border: 1px solid var(--amber);
  color: var(--amber);
  font-size: 12.5px;
  font-weight: 600;
}
.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 14px;
}
.search-box {
  border: 1px solid var(--border-strong);
  background: var(--bg);
  color: var(--ink);
  border-radius: 6px;
  padding: 7px 11px;
  font-size: 13px;
  min-height: 36px;
  min-width: 220px;
  flex: 1 1 220px;
}
.table-wrap { overflow-x: auto; max-width: 100%; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td {
  text-align: left;
  padding: 10px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  font-size: 11.5px;
  font-weight: 700;
  color: var(--muted);
  background: var(--tint);
  white-space: nowrap;
}
.sev {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  white-space: nowrap;
}
.sev-critical { background: var(--crimson-soft); color: var(--crimson); }
.sev-high { background: var(--amber-soft); color: var(--amber); }
.sev-medium { background: var(--accent-soft); color: var(--accent); }
.sev-low { background: var(--tint); color: var(--muted); }
.hunk-box {
  margin-top: 8px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 0;
  overflow-x: auto;
  max-width: 100%;
  font-size: 12px;
  line-height: 1.45;
}
.hunk-line {
  padding: 1px 10px;
  white-space: pre;
}
.hunk-add { background: var(--diff-add-bg); color: var(--emerald); }
.hunk-del { background: var(--diff-del-bg); color: var(--crimson); }
.hunk-ctx { color: var(--muted); }
.fix-prompt {
  width: 100%;
  min-height: 190px;
  background: var(--bg);
  color: var(--ink);
  border: 1px solid var(--border-strong);
  border-radius: 7px;
  padding: 12px 14px;
  font-family: var(--font-mono);
  font-size: 12.5px;
  line-height: 1.5;
  resize: vertical;
}
.two-col {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 20px;
}
.footer {
  margin-top: 24px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  color: var(--muted);
  font-size: 12px;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 10px;
}
@media (max-width: 960px) {
  .exec-grid, .two-col, .pillars { grid-template-columns: minmax(0, 1fr); }
  .ring-col { border-right: none; border-bottom: 1px solid var(--border); padding-right: 0; padding-bottom: 16px; }
  .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 600px) {
  .shell { padding: 14px 12px 40px; }
  .panel { padding: 14px 14px; }
  .kpi-grid { grid-template-columns: minmax(0, 1fr); }
  .search-box { min-width: 0; width: 100%; }
}
"""


def render_html_studio(report: AuditReport) -> str:
    """Render the complete offline interactive HTML5 Diff Forensics Studio."""
    s = report.summary
    safe_title = html.escape(f"ZeroBluff Forensics Studio -- {s.target_label}", quote=True)
    meta_parts = [f"Target: {s.target_label}"]
    if s.branch_name:
        meta_parts.append(f"Branch: {s.branch_name}")
    meta_parts.append(f"Mode: {s.mode}")
    meta_parts.append(f"{s.files_analyzed} files (+{s.lines_added} / -{s.lines_removed})")
    safe_meta = html.escape(" | ".join(meta_parts), quote=True)
    safe_verdict = html.escape(f"{s.verdict} / {s.grade}", quote=True)
    verdict_cls = html.escape(f"v-{s.verdict}", quote=True)
    data_json = _safe_json(report.to_dict())

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{safe_title}</title>
<style>{_STUDIO_CSS}</style>
</head>
<body>
<main class="shell">
  <header class="topbar">
    <div class="brand">
      <h1>ZeroBluff Diff Forensics Studio</h1>
      <div class="brand-sub mono">{safe_meta}</div>
    </div>
    <div class="controls">
      <span class="verdict-badge {verdict_cls}">{safe_verdict}</span>
      <button type="button" class="btn" id="themeBtn">Light Theme</button>
    </div>
  </header>

  <section class="panel" aria-label="Executive Trust Summary">
    <div class="panel-head">
      <h2>Pre-Merge Trust Breakdown</h2>
      <span class="muted mono" id="execMeta"></span>
    </div>
    <div class="exec-grid">
      <div class="ring-col" id="ringMount"></div>
      <div>
        <div class="pillars" id="pillarsMount"></div>
        <div class="kpi-grid" id="kpiMount"></div>
        <div id="supNoticeMount"></div>
      </div>
    </div>
  </section>

  <section class="panel" aria-label="Forensics Findings Ledger">
    <div class="panel-head">
      <h2>16-Rule Bluff Forensics Ledger (ZB001--ZB016)</h2>
      <span class="muted mono" id="findingsSub"></span>
    </div>
    <div class="filter-bar" id="filterBar"></div>
    <div class="table-wrap" id="findingsMount"></div>
  </section>

  <div class="two-col">
    <section class="panel" aria-label="File Risk Map">
      <div class="panel-head">
        <h2>Changed Files Risk Map</h2>
        <span class="muted mono" id="filesSub"></span>
      </div>
      <div class="table-wrap" id="filesMount"></div>
    </section>

    <section class="panel" aria-label="AI Agent Repair Prompt">
      <div class="panel-head">
        <h2>One-Click AI Agent Repair Prompt</h2>
        <button type="button" class="btn btn-primary" id="copyPromptBtn">Copy Repair Prompt</button>
      </div>
      <div class="muted" style="margin-bottom:10px">Paste directly back into Claude Code, Cursor, Codex, or Antigravity to fix every blocker without skipping tests.</div>
      <textarea class="fix-prompt" id="fixPromptArea" readonly aria-label="Copyable AI Agent Repair Prompt"></textarea>
    </section>
  </div>

  <footer class="footer">
    <span>ZeroBluff v{html.escape(__version__)} -- Offline AI-Code Lie Detector &amp; Pre-Merge Trust Gate</span>
    <span class="mono">Zero network calls | Zero external CDNs | Safe DOM rendering</span>
  </footer>
</main>

<script id="zb-data" type="application/json">{data_json}</script>
<script>
(function () {{
  "use strict";
  const DATA = JSON.parse(document.getElementById("zb-data").textContent);
  const S = DATA.summary;

  function el(tag, props, text) {{
    const node = document.createElement(tag);
    if (props) {{
      for (const [k, v] of Object.entries(props)) {{
        if (v === null || v === undefined) continue;
        if (k === "className") node.className = v;
        else if (k === "style") node.setAttribute("style", v);
        else node.setAttribute(k, String(v));
      }}
    }}
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }}

  function svgEl(tag, attrs, text) {{
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) {{
      for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    }}
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }}

  function colorForScore(v) {{
    if (v >= 85) return "var(--emerald)";
    if (v >= 60) return "var(--amber)";
    return "var(--crimson)";
  }}

  const themeBtn = document.getElementById("themeBtn");
  themeBtn.addEventListener("click", () => {{
    const root = document.documentElement;
    const isDark = root.getAttribute("data-theme") === "dark";
    root.setAttribute("data-theme", isDark ? "light" : "dark");
    themeBtn.textContent = isDark ? "Dark Theme" : "Light Theme";
  }});

  document.getElementById("execMeta").textContent =
    S.total_findings + " finding(s) | " + S.critical_count + " critical | " + S.high_count + " high | " + S.test_files_analyzed + " test file(s)";

  // Score Ring
  (function renderRing() {{
    const mount = document.getElementById("ringMount");
    const r = 64, cx = 80, cy = 80;
    const circ = 2 * Math.PI * r;
    const dash = circ * (Math.max(0, Math.min(100, S.trust_score)) / 100);
    const col = S.verdict === "BLOCKED" ? "var(--crimson)" : colorForScore(S.trust_score);
    const svg = svgEl("svg", {{ viewBox: "0 0 160 160", width: 156, height: 156, role: "img", "aria-label": "ZeroBluff Trust Score" }});
    svg.appendChild(svgEl("circle", {{ cx, cy, r, fill: "none", stroke: "var(--tint)", "stroke-width": 12 }}));
    svg.appendChild(svgEl("circle", {{
      cx, cy, r, fill: "none", stroke: col, "stroke-width": 12,
      "stroke-dasharray": dash.toFixed(2) + " " + circ.toFixed(2),
      "stroke-linecap": "round",
      transform: "rotate(-90 " + cx + " " + cy + ")"
    }}));
    svg.appendChild(svgEl("text", {{ x: cx, y: cy + 7, "text-anchor": "middle", "font-size": 31, "font-weight": 700, fill: "var(--ink)" }}, S.trust_score.toFixed(1)));
    svg.appendChild(svgEl("text", {{ x: cx, y: cy + 26, "text-anchor": "middle", "font-size": 10.5, "font-weight": 600, fill: "var(--muted)" }}, "TRUST SCORE"));
    const sub = el("div", {{ className: "muted mono", style: "margin-top:8px;text-align:center" }}, "+" + S.lines_added + " / -" + S.lines_removed + " lines");
    mount.replaceChildren(svg, sub);
  }})();

  // 4 Pillars
  (function renderPillars() {{
    const mount = document.getElementById("pillarsMount");
    const rows = [
      ["Test Honesty (35%)", S.test_honesty_score],
      ["Dependency & Path Reality (25%)", S.dependency_reality_score],
      ["Error & Type Integrity (20%)", S.error_type_score],
      ["Code Authenticity & Security (20%)", S.authenticity_security_score]
    ];
    mount.replaceChildren(...rows.map(([lbl, val]) => {{
      const box = el("div");
      const hd = el("div", {{ className: "pillar-hd" }});
      hd.appendChild(el("span", null, lbl));
      hd.appendChild(el("span", {{ className: "mono" }}, val.toFixed(1)));
      const tr = el("div", {{ className: "bar-track" }});
      tr.appendChild(el("div", {{ className: "bar-fill", style: "width:" + Math.max(0, Math.min(100, val)) + "%;background:" + colorForScore(val) }}));
      box.appendChild(hd);
      box.appendChild(tr);
      return box;
    }}));
  }})();

  // KPI strip
  (function renderKpis() {{
    const mount = document.getElementById("kpiMount");
    const items = [
      ["Test Cheats", S.test_cheats_count, "ZB001--ZB005 sabotage/skips"],
      ["Phantom Imports", S.phantom_imports_count, "ZB006--ZB008 slopsquat/paths"],
      ["Catches & Bypasses", S.error_type_bypasses_count, "ZB009--ZB010 silent/ignores"],
      ["Stubs, Clones & Sec", S.stubs_security_count, "ZB011--ZB016 fake/secrets"]
    ];
    mount.replaceChildren(...items.map(([lbl, val, sub]) => {{
      const c = el("div", {{ className: "kpi-cell" }});
      c.appendChild(el("div", {{ className: "kpi-lbl" }}, lbl));
      c.appendChild(el("div", {{ className: "kpi-val mono", style: "color:" + (val > 0 ? "var(--crimson)" : "var(--emerald)") }}, String(val)));
      c.appendChild(el("div", {{ className: "kpi-sub" }}, sub));
      return c;
    }}));
    if (S.inline_suppressions > 0) {{
      const note = el("div", {{ className: "notice-bar mono" }},
        "Inline Suppression Audit: " + S.inline_suppressions + " zerobluff:ignore directive(s) detected in this diff. Verify each suppression was human-approved."
      );
      document.getElementById("supNoticeMount").replaceChildren(note);
    }}
  }})();

  // Findings Ledger with filters + safe hunk rendering
  (function renderLedger() {{
    const fBar = document.getElementById("filterBar");
    const mount = document.getElementById("findingsMount");
    const sub = document.getElementById("findingsSub");
    let sev = "all";
    let pillar = "all";
    let query = "";

    const search = el("input", {{ type: "search", className: "search-box", placeholder: "Filter by rule ID, file path, or evidence..." }});
    search.addEventListener("input", () => {{ query = search.value.trim().toLowerCase(); draw(); }});

    const sevBtns = [];
    for (const [k, lbl] of [["all", "All"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]]) {{
      const b = el("button", {{ type: "button", className: "btn" + (k === "all" ? " active" : "") }}, lbl);
      b.addEventListener("click", () => {{
        sev = k;
        sevBtns.forEach(x => x.classList.remove("active"));
        b.classList.add("active");
        draw();
      }});
      sevBtns.push(b);
    }}
    const pilBtns = [];
    for (const [k, lbl] of [
      ["all", "All Pillars"],
      ["test_honesty", "Tests"],
      ["dependency_reality", "Imports"],
      ["error_type", "Errors/Types"],
      ["authenticity_security", "Slop/Security"]
    ]) {{
      const b = el("button", {{ type: "button", className: "btn" + (k === "all" ? " active" : "") }}, lbl);
      b.addEventListener("click", () => {{
        pillar = k;
        pilBtns.forEach(x => x.classList.remove("active"));
        b.classList.add("active");
        draw();
      }});
      pilBtns.push(b);
    }}
    fBar.replaceChildren(search, ...sevBtns, ...pilBtns);

    function draw() {{
      const rows = DATA.findings.filter(f => {{
        if (sev !== "all" && f.severity !== sev) return false;
        if (pillar !== "all" && f.pillar !== pillar) return false;
        if (query) {{
          const hay = (f.rule_id + " " + f.file_path + " " + f.title + " " + f.detail).toLowerCase();
          if (!hay.includes(query)) return false;
        }}
        return true;
      }});
      sub.textContent = rows.length + " of " + DATA.findings.length + " finding(s)";
      if (!rows.length) {{
        mount.replaceChildren(el("div", {{ className: "muted" }}, DATA.findings.length ? "No findings match the current filter." : "Zero bluffs detected. This diff passed all 16 ZeroBluff rules cleanly."));
        return;
      }}
      const tbl = el("table");
      const thead = el("thead");
      const htr = el("tr");
      for (const h of ["Severity", "Rule", "Location", "Evidence & Required Fix", "Impact"]) htr.appendChild(el("th", null, h));
      thead.appendChild(htr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      for (const f of rows) {{
        const tr = el("tr");
        const sTd = el("td");
        sTd.appendChild(el("span", {{ className: "sev sev-" + f.severity }}, f.severity));
        tr.appendChild(sTd);
        tr.appendChild(el("td", {{ className: "mono", style: "font-weight:700;white-space:nowrap" }}, f.rule_id));
        tr.appendChild(el("td", {{ className: "mono", style: "white-space:nowrap" }}, f.file_path + ":" + f.line));
        const dTd = el("td");
        dTd.appendChild(el("strong", null, f.title));
        dTd.appendChild(el("div", {{ className: "muted", style: "margin-top:2px" }}, f.detail));
        dTd.appendChild(el("div", {{ style: "margin-top:4px;font-size:12.5px" }}, "Fix: " + f.remediation));
        if (f.excerpt && f.excerpt.length) {{
          const hbox = el("div", {{ className: "hunk-box mono" }});
          for (const ln of f.excerpt) {{
            const cls = ln.startsWith("+") ? "hunk-add" : (ln.startsWith("-") ? "hunk-del" : "hunk-ctx");
            hbox.appendChild(el("div", {{ className: "hunk-line " + cls }}, ln));
          }}
          dTd.appendChild(hbox);
        }}
        tr.appendChild(dTd);
        tr.appendChild(el("td", {{ className: "mono", style: "color:var(--crimson);font-weight:700;white-space:nowrap" }}, "-" + Math.round(f.penalty)));
        tbody.appendChild(tr);
      }}
      tbl.appendChild(tbody);
      mount.replaceChildren(tbl);
    }}
    draw();
  }})();

  // File risk table
  (function renderFiles() {{
    const mount = document.getElementById("filesMount");
    document.getElementById("filesSub").textContent = DATA.files.length + " file(s) analyzed";
    if (!DATA.files.length) {{
      mount.replaceChildren(el("div", {{ className: "muted" }}, "No changed files in diff."));
      return;
    }}
    const tbl = el("table");
    const thead = el("thead");
    const htr = el("tr");
    for (const h of ["File", "Diff", "Findings", "Risk"]) htr.appendChild(el("th", null, h));
    thead.appendChild(htr);
    tbl.appendChild(thead);
    const tbody = el("tbody");
    for (const f of DATA.files.slice(0, 40)) {{
      const tr = el("tr");
      tr.appendChild(el("td", {{ className: "mono", style: "word-break:break-word" }}, f.path));
      tr.appendChild(el("td", {{ className: "mono", style: "white-space:nowrap" }}, "+" + f.added_lines + " / -" + f.removed_lines));
      tr.appendChild(el("td", {{ className: "mono" }}, String(f.findings_count)));
      const col = f.risk_score >= 30 ? "var(--crimson)" : (f.risk_score > 0 ? "var(--amber)" : "var(--emerald)");
      tr.appendChild(el("td", {{ className: "mono", style: "font-weight:700;color:" + col }}, f.risk_score.toFixed(0)));
      tbody.appendChild(tr);
    }}
    tbl.appendChild(tbody);
    mount.replaceChildren(tbl);
  }})();

  // Copyable AI Repair Prompt
  const area = document.getElementById("fixPromptArea");
  area.value = DATA.fix_prompt || "";
  const copyBtn = document.getElementById("copyPromptBtn");
  copyBtn.addEventListener("click", async () => {{
    try {{
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        await navigator.clipboard.writeText(area.value);
      }} else {{
        area.select();
        document.execCommand("copy");
      }}
      copyBtn.textContent = "Copied";
      setTimeout(() => {{ copyBtn.textContent = "Copy Repair Prompt"; }}, 1800);
    }} catch (_e) {{
      area.select();
      copyBtn.textContent = "Selected (Press Ctrl+C)";
    }}
  }});
}})();
</script>
</body>
</html>
"""
