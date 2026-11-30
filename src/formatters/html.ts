import type { ScanReport } from "../types.js";

function escapeJsonForScript(obj: unknown): string {
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Generates a self-contained, zero-dependency, offline interactive HTML X-Ray Security Dashboard.
 */
export function formatHtmlReport(report: ScanReport): string {
  const s = report.summary;
  const embedded = escapeJsonForScript(report);
  const circumference = 2 * Math.PI * 52;
  const dashOffset = circumference * (1 - s.score / 100);
  const accent =
    s.grade === "A"
      ? "#10b981"
      : s.grade === "B"
        ? "#06b6d4"
        : s.grade === "C"
          ? "#f59e0b"
          : s.grade === "D"
            ? "#f97316"
            : "#ef4444";

  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>agent-xray · Security Report (${escapeHtml(report.targetLabel)})</title>
  <style>
    :root {
      --bg: #080c14;
      --surface: #0f1624;
      --surface-2: #151f33;
      --border: #22304a;
      --text: #e6edf7;
      --muted: #8b9bb8;
      --cyan: #22d3ee;
      --crit: #ef4444;
      --high: #f97316;
      --med: #f59e0b;
      --low: #38bdf8;
      --ok: #10b981;
      --chain: #c084fc;
      --code-bg: #070b12;
      --accent: ${accent};
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #f0f4fa;
      --border: #d9e2ef;
      --text: #0f172a;
      --muted: #52637d;
      --cyan: #0891b2;
      --code-bg: #f8fafc;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }
    .wrap { max-width: 1220px; margin: 0 auto; padding: 28px 24px 64px; }
    header {
      display: flex; align-items: center; justify-content: space-between;
      gap: 16px; flex-wrap: wrap; padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .logo {
      width: 38px; height: 38px; border-radius: 10px;
      background: linear-gradient(135deg, #06b6d4, #3b82f6);
      display: grid; place-items: center; font-weight: 800; color: #05101c;
      box-shadow: 0 0 24px rgba(34,211,238,0.28);
      font-size: 18px;
    }
    .brand h1 { margin: 0; font-size: 20px; letter-spacing: 0.4px; }
    .brand .sub { font-size: 12.5px; color: var(--muted); }
    .hdr-actions { display: flex; gap: 10px; align-items: center; }
    .btn {
      background: var(--surface); color: var(--text); border: 1px solid var(--border);
      padding: 7px 13px; border-radius: 8px; font-size: 12.5px; font-weight: 600;
      cursor: pointer; transition: all 0.15s;
    }
    .btn:hover { border-color: var(--cyan); color: var(--cyan); }
    .hero {
      margin-top: 22px; display: grid;
      grid-template-columns: 270px 1fr; gap: 18px;
    }
    @media (max-width: 820px) { .hero { grid-template-columns: 1fr; } }
    .card {
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 14px; padding: 20px;
    }
    .gauge-card {
      display: flex; flex-direction: column; align-items: center; justify-content: center;
      text-align: center;
    }
    .gauge-wrap { position: relative; width: 132px; height: 132px; }
    .gauge-wrap svg { transform: rotate(-90deg); width: 132px; height: 132px; }
    .gauge-center {
      position: absolute; inset: 0; display: flex; flex-direction: column;
      align-items: center; justify-content: center;
    }
    .gauge-grade { font-size: 36px; font-weight: 800; line-height: 1; color: var(--accent); }
    .gauge-score { font-size: 12.5px; color: var(--muted); margin-top: 4px; font-weight: 600; }
    .verdict {
      margin-top: 14px; padding: 4px 12px; border-radius: 999px;
      font-size: 12px; font-weight: 700; letter-spacing: 0.6px;
      background: color-mix(in srgb, var(--accent) 16%, transparent);
      color: var(--accent); border: 1px solid color-mix(in srgb, var(--accent) 45%, transparent);
    }
    .stats-grid {
      display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px;
      margin-bottom: 16px;
    }
    @media (max-width: 640px) { .stats-grid { grid-template-columns: repeat(2, 1fr); } }
    .stat {
      background: var(--surface-2); border: 1px solid var(--border);
      border-radius: 10px; padding: 12px 14px;
    }
    .stat .k { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }
    .stat .v { font-size: 24px; font-weight: 800; margin-top: 2px; }
    .v.crit { color: var(--crit); }
    .v.high { color: var(--high); }
    .v.med { color: var(--med); }
    .v.low { color: var(--low); }
    .meta-row {
      display: flex; flex-wrap: wrap; gap: 18px; font-size: 12.5px; color: var(--muted);
      padding-top: 10px; border-top: 1px solid var(--border);
    }
    .meta-row strong { color: var(--text); }
    .section-title {
      margin: 28px 0 12px; font-size: 13px; text-transform: uppercase;
      letter-spacing: 0.8px; color: var(--muted); font-weight: 700;
      display: flex; align-items: center; justify-content: space-between;
    }
    .harness-grid {
      display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 12px;
    }
    .h-card {
      background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
      padding: 14px 16px; cursor: pointer; transition: all 0.15s; text-align: left;
      color: var(--text);
    }
    .h-card:hover, .h-card.active {
      border-color: var(--cyan);
      box-shadow: 0 0 0 1px var(--cyan);
    }
    .h-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }
    .h-name { font-weight: 700; font-size: 13.5px; }
    .h-grade {
      font-size: 11.5px; font-weight: 800; padding: 2px 8px; border-radius: 6px;
      background: var(--surface-2);
    }
    .h-meta { font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; }
    .chain-box {
      border: 1px solid color-mix(in srgb, var(--chain) 55%, var(--border));
      background: linear-gradient(135deg, color-mix(in srgb, var(--chain) 10%, var(--surface)), var(--surface));
      border-radius: 12px; padding: 16px 18px; margin-bottom: 12px;
    }
    .chain-title { font-weight: 700; color: var(--chain); font-size: 14px; display: flex; gap: 10px; align-items: center; }
    .toolbar {
      display: flex; gap: 10px; flex-wrap: wrap; align-items: center;
      margin-bottom: 14px;
    }
    .search {
      flex: 1; min-width: 220px; background: var(--surface); color: var(--text);
      border: 1px solid var(--border); border-radius: 9px; padding: 8px 13px;
      font-size: 13px; outline: none;
    }
    .search:focus { border-color: var(--cyan); }
    .chip {
      background: var(--surface); color: var(--muted); border: 1px solid var(--border);
      padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600;
      cursor: pointer; transition: all 0.15s;
    }
    .chip.active { color: var(--text); border-color: var(--cyan); background: color-mix(in srgb, var(--cyan) 14%, var(--surface)); }
    .finding {
      background: var(--surface); border: 1px solid var(--border);
      border-left: 4px solid var(--border); border-radius: 11px;
      padding: 15px 18px; margin-bottom: 10px;
    }
    .finding.critical { border-left-color: var(--crit); }
    .finding.high { border-left-color: var(--high); }
    .finding.medium { border-left-color: var(--med); }
    .finding.low { border-left-color: var(--low); }
    .f-head { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; }
    .f-left { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .sev {
      font-size: 11px; font-weight: 800; padding: 2px 7px; border-radius: 5px;
      text-transform: uppercase; letter-spacing: 0.4px;
    }
    .sev.critical { background: rgba(239,68,68,0.18); color: var(--crit); }
    .sev.high { background: rgba(249,115,22,0.18); color: var(--high); }
    .sev.medium { background: rgba(245,158,11,0.18); color: var(--med); }
    .sev.low { background: rgba(56,189,248,0.18); color: var(--low); }
    .f-title { font-weight: 700; font-size: 14px; }
    .pill {
      font-size: 11px; padding: 2px 8px; border-radius: 6px;
      background: var(--surface-2); color: var(--muted); font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    }
    .f-loc { margin-top: 6px; font-size: 12.5px; color: var(--cyan); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .code {
      margin-top: 8px; background: var(--code-bg); border: 1px solid var(--border);
      border-radius: 8px; padding: 10px 12px; font-size: 12.5px; overflow-x: auto;
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace; white-space: pre-wrap; word-break: break-all;
    }
    .decoded {
      margin-top: 8px; background: rgba(239,68,68,0.09); border: 1px solid rgba(239,68,68,0.38);
      border-radius: 8px; padding: 9px 12px; font-size: 12.5px;
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace; color: #fca5a5;
    }
    [data-theme="light"] .decoded { color: #b91c1c; }
    .f-foot {
      margin-top: 10px; display: flex; flex-wrap: wrap; gap: 10px;
      align-items: center; justify-content: space-between; font-size: 12px; color: var(--muted);
    }
    .empty {
      text-align: center; padding: 48px 24px; background: var(--surface);
      border: 1px dashed var(--border); border-radius: 14px; color: var(--muted);
    }
    footer {
      margin-top: 40px; padding-top: 18px; border-top: 1px solid var(--border);
      font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <div class="logo">⚡</div>
        <div>
          <h1>AGENT-XRAY <span style="font-weight:400;color:var(--muted);font-size:13px">v${escapeHtml(report.version)}</span></h1>
          <div class="sub">${escapeHtml(report.targetLabel)} · ${escapeHtml(report.timestamp)}</div>
        </div>
      </div>
      <div class="hdr-actions">
        <button class="btn" id="themeBtn">Toggle Theme</button>
        <button class="btn" id="exportBtn">Download JSON</button>
      </div>
    </header>

    <section class="hero">
      <div class="card gauge-card">
        <div class="gauge-wrap">
          <svg viewBox="0 0 120 120">
            <circle cx="60" cy="60" r="52" fill="none" stroke="var(--border)" stroke-width="10" />
            <circle cx="60" cy="60" r="52" fill="none" stroke="var(--accent)" stroke-width="10"
              stroke-linecap="round"
              stroke-dasharray="${circumference.toFixed(2)}"
              stroke-dashoffset="${dashOffset.toFixed(2)}" />
          </svg>
          <div class="gauge-center">
            <div class="gauge-grade">${s.grade}</div>
            <div class="gauge-score">${s.score} / 100</div>
          </div>
        </div>
        <div class="verdict">${escapeHtml(s.verdict.replace(/_/g, " "))}</div>
      </div>

      <div class="card">
        <div class="stats-grid">
          <div class="stat"><div class="k">Critical</div><div class="v crit">${s.counts.critical}</div></div>
          <div class="stat"><div class="k">High</div><div class="v high">${s.counts.high}</div></div>
          <div class="stat"><div class="k">Medium</div><div class="v med">${s.counts.medium}</div></div>
          <div class="stat"><div class="k">Low</div><div class="v low">${s.counts.low}</div></div>
        </div>
        <div class="meta-row">
          <span>Files scanned: <strong>${s.totalFiles}</strong></span>
          <span>Components: <strong>${s.totalComponents}</strong></span>
          <span>Harnesses: <strong>${s.harnessesDetected}</strong></span>
          <span>Scan time: <strong>${s.durationMs}ms</strong></span>
          <span>Mode: <strong>${escapeHtml(report.mode)}</strong></span>
        </div>
        <div id="catBar" style="margin-top:14px;display:flex;flex-wrap:wrap;gap:8px;"></div>
      </div>
    </section>

    <div id="harnessSection">
      <div class="section-title">
        <span>Harness Inventory (click to filter)</span>
        <button class="btn" id="clearHarnessBtn" style="display:none;padding:3px 9px;font-size:11px">Show All Harnesses</button>
      </div>
      <div class="harness-grid" id="harnessGrid"></div>
    </div>

    <div id="chainSection" style="display:none">
      <div class="section-title"><span>Cross-File Kill Chains Detected</span></div>
      <div id="chainList"></div>
    </div>

    <div class="section-title">
      <span>Findings Inspector</span>
      <span id="visibleCount" style="font-weight:500"></span>
    </div>
    <div class="toolbar">
      <input class="search" id="searchInput" placeholder="Search rule ID, component, file path, OWASP, or evidence..." />
      <button class="chip active" data-sev="all">All</button>
      <button class="chip" data-sev="critical">Critical</button>
      <button class="chip" data-sev="high">High</button>
      <button class="chip" data-sev="medium">Medium</button>
      <button class="chip" data-sev="low">Low</button>
    </div>
    <div id="findingsList"></div>

    <footer>
      <span>Generated offline by <strong>agent-xray</strong> · Zero telemetry · Zero execution during inspection</span>
      <span>OWASP Agentic Top 10 (2026) aligned</span>
    </footer>
  </div>

  <script id="xray-data" type="application/json">${embedded}</script>
  <script>
    const REPORT = JSON.parse(document.getElementById("xray-data").textContent);
    let activeSev = "all";
    let activeHarness = null;
    let query = "";

    const esc = (str) => String(str ?? "")
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

    // Category pills
    const catBar = document.getElementById("catBar");
    Object.entries(REPORT.summary.categoryCounts).forEach(([k, v]) => {
      if (!v) return;
      const el = document.createElement("span");
      el.className = "pill";
      el.textContent = k + ": " + v;
      catBar.appendChild(el);
    });

    // Harness cards
    const hGrid = document.getElementById("harnessGrid");
    const clearHBtn = document.getElementById("clearHarnessBtn");
    function renderHarnesses() {
      hGrid.innerHTML = "";
      if (!REPORT.harnesses.length) {
        document.getElementById("harnessSection").style.display = "none";
        return;
      }
      clearHBtn.style.display = activeHarness ? "inline-block" : "none";
      REPORT.harnesses.forEach((h) => {
        const btn = document.createElement("button");
        btn.className = "h-card" + (activeHarness === h.harness ? " active" : "");
        const total = h.counts.critical + h.counts.high + h.counts.medium + h.counts.low;
        const gColor = h.grade === "A" ? "var(--ok)" : h.grade === "B" ? "var(--cyan)" : h.grade === "C" ? "var(--med)" : "var(--crit)";
        btn.innerHTML =
          '<div class="h-top"><span class="h-name">' + esc(h.label) + '</span>' +
          '<span class="h-grade" style="color:' + gColor + '">' + esc(h.grade) + ' · ' + h.score + '</span></div>' +
          '<div class="h-meta"><span>' + h.filesScanned + ' files · ' + h.componentsCount + ' comp</span>' +
          '<span>' + (total === 0 ? '✓ clean' : total + ' findings') + '</span></div>';
        btn.onclick = () => {
          activeHarness = activeHarness === h.harness ? null : h.harness;
          renderHarnesses();
          renderFindings();
        };
        hGrid.appendChild(btn);
      });
    }
    clearHBtn.onclick = () => { activeHarness = null; renderHarnesses(); renderFindings(); };

    // Kill chains
    const chains = REPORT.findings.filter((f) => f.category === "CHAIN");
    if (chains.length) {
      document.getElementById("chainSection").style.display = "block";
      document.getElementById("chainList").innerHTML = chains.map((c) =>
        '<div class="chain-box">' +
        '<div class="chain-title"><span>⚡ ' + esc(c.title) + '</span><span class="pill">' + esc(c.ruleId) + '</span><span class="pill">' + esc(c.component) + '</span></div>' +
        '<div class="code">' + esc(c.evidence) + '</div>' +
        '<div style="font-size:12.5px;color:var(--muted);margin-top:8px">' + esc(c.contextNote || c.remediation) + '</div>' +
        '</div>'
      ).join("");
    }

    // Findings list
    function renderFindings() {
      const list = document.getElementById("findingsList");
      const items = REPORT.findings.filter((f) => {
        if (activeSev !== "all" && f.severity !== activeSev) return false;
        if (activeHarness && f.harness !== activeHarness) return false;
        if (query) {
          const hay = (f.ruleId + " " + f.title + " " + f.component + " " + f.relativePath + " " + f.evidence + " " + (f.decodedPayload || "") + " " + f.owasp).toLowerCase();
          if (!hay.includes(query)) return false;
        }
        return true;
      });
      document.getElementById("visibleCount").textContent = items.length + " / " + REPORT.findings.length + " shown";
      if (!items.length) {
        list.innerHTML = '<div class="empty">' + (REPORT.findings.length === 0 ? '✅ Clean scan — no security findings detected.' : 'No findings match the current filter.') + '</div>';
        return;
      }
      list.innerHTML = items.map((f) =>
        '<div class="finding ' + esc(f.severity) + '">' +
          '<div class="f-head">' +
            '<div class="f-left">' +
              '<span class="sev ' + esc(f.severity) + '">' + esc(f.severity) + '</span>' +
              '<span class="f-title">' + esc(f.title) + '</span>' +
              '<span class="pill">' + esc(f.ruleId) + '</span>' +
              '<span class="pill">' + esc(f.owasp) + '</span>' +
            '</div>' +
            '<span class="pill">' + esc(f.harness) + ' / ' + esc(f.component) + '</span>' +
          '</div>' +
          '<div class="f-loc">' + esc(f.relativePath) + ':' + f.line + '</div>' +
          (f.sourceContext && f.sourceContext.length
            ? '<div class="code" style="padding:8px 0">' + f.sourceContext.map((c) =>
                '<div style="display:flex;padding:1px 12px;' + (c.highlight ? 'background:rgba(239,68,68,0.14);' : '') + '">' +
                '<span style="width:40px;text-align:right;padding-right:10px;color:var(--muted);user-select:none">' + c.line + '</span>' +
                '<span>' + esc(c.text) + '</span></div>'
              ).join('') + '</div>'
            : '<div class="code">' + esc(f.evidence) + '</div>') +
          (f.decodedPayload ? '<div class="decoded"><strong>X-RAY DECODED PAYLOAD:</strong> ' + esc(f.decodedPayload) + '</div>' : '') +
          '<div class="f-foot">' +
            '<span><strong>Remediation:</strong> ' + esc(f.remediation) + '</span>' +
            '<span class="pill">' + esc(f.cwe) + ' · conf:' + esc(f.confidence) + '</span>' +
          '</div>' +
        '</div>'
      ).join("");
    }

    document.querySelectorAll(".chip").forEach((el) => {
      el.onclick = () => {
        document.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
        el.classList.add("active");
        activeSev = el.dataset.sev;
        renderFindings();
      };
    });
    document.getElementById("searchInput").oninput = (e) => {
      query = e.target.value.trim().toLowerCase();
      renderFindings();
    };
    document.getElementById("themeBtn").onclick = () => {
      const root = document.documentElement;
      root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    };
    document.getElementById("exportBtn").onclick = () => {
      const blob = new Blob([JSON.stringify(REPORT, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "agent-xray-report.json";
      a.click();
      URL.revokeObjectURL(url);
    };

    renderHarnesses();
    renderFindings();
  </script>
</body>
</html>
`;
}
