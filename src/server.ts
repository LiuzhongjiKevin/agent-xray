import http from "node:http";
import { createLockfile, getDefaultLockPath, verifyLockfile } from "./lock.js";
import { checkTarget } from "./remote.js";
import { getAllRules } from "./rules.js";
import { scan, TOOL_VERSION } from "./scanner.js";
import type { ScanOptions, ScanReport } from "./types.js";

export interface UiServerOptions {
  port?: number;
  host?: string;
  initialReport?: ScanReport;
  scanOptions?: ScanOptions;
}

export interface UiServerHandle {
  url: string;
  port: number;
  close: () => Promise<void>;
}

function readJsonBody(req: http.IncomingMessage, maxBytes = 64 * 1024): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (c: Buffer) => {
      total += c.length;
      if (total > maxBytes) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>);
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

function renderLiveUiHtml(): string {
  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>agent-xray · Live AI Agent Security Control Center</title>
  <style>
    :root {
      --bg: #070b13;
      --surface: #0e1524;
      --surface-2: #141f34;
      --border: #21304c;
      --text: #e7eef8;
      --muted: #8a9bb8;
      --cyan: #22d3ee;
      --blue: #3b82f6;
      --crit: #ef4444;
      --high: #f97316;
      --med: #f59e0b;
      --low: #38bdf8;
      --ok: #10b981;
      --chain: #c084fc;
      --code-bg: #060a11;
    }
    [data-theme="light"] {
      --bg: #f3f6fb;
      --surface: #ffffff;
      --surface-2: #eef3fa;
      --border: #d5e0ef;
      --text: #0f172a;
      --muted: #51627c;
      --cyan: #0891b2;
      --code-bg: #f8fafc;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .app { max-width: 1280px; margin: 0 auto; padding: 24px 24px 64px; }
    header {
      display: flex; align-items: center; justify-content: space-between;
      gap: 16px; flex-wrap: wrap; padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .logo {
      width: 40px; height: 40px; border-radius: 11px;
      background: linear-gradient(135deg, #22d3ee, #3b82f6);
      display: grid; place-items: center; font-size: 20px; color: #05101c; font-weight: 900;
      box-shadow: 0 0 24px rgba(34,211,238,0.28);
    }
    .brand h1 { margin: 0; font-size: 20px; letter-spacing: 0.2px; }
    .brand .sub { font-size: 12px; color: var(--muted); }
    .actions { display: flex; gap: 8px; flex-wrap: wrap; }
    .btn {
      background: var(--surface); color: var(--text); border: 1px solid var(--border);
      padding: 8px 14px; border-radius: 9px; font-size: 12.5px; font-weight: 600;
      cursor: pointer; transition: all 0.15s;
    }
    .btn:hover { border-color: var(--cyan); color: var(--cyan); }
    .btn.primary {
      background: linear-gradient(135deg, #06b6d4, #2563eb);
      color: #fff; border-color: transparent;
    }
    .btn.primary:hover { filter: brightness(1.1); color: #fff; }
    .btn:disabled { opacity: 0.55; cursor: wait; }

    .tabs {
      display: flex; gap: 8px; margin: 20px 0 18px; flex-wrap: wrap;
      border-bottom: 1px solid var(--border); padding-bottom: 12px;
    }
    .tab {
      background: transparent; color: var(--muted); border: 1px solid transparent;
      padding: 8px 15px; border-radius: 9px; font-size: 13px; font-weight: 700; cursor: pointer;
    }
    .tab.active {
      background: var(--surface); color: var(--cyan); border-color: var(--border);
    }
    .view { display: none; }
    .view.active { display: block; }

    .hero { display: grid; grid-template-columns: 270px 1fr; gap: 16px; }
    @media (max-width: 820px) { .hero { grid-template-columns: 1fr; } }
    .card {
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 14px; padding: 20px;
    }
    .gauge-card { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; }
    .gauge-wrap { position: relative; width: 136px; height: 136px; }
    .gauge-wrap svg { transform: rotate(-90deg); width: 136px; height: 136px; }
    .gauge-center { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; }
    .gauge-grade { font-size: 38px; font-weight: 800; line-height: 1; }
    .gauge-score { font-size: 12.5px; color: var(--muted); margin-top: 4px; font-weight: 600; }
    .verdict {
      margin-top: 12px; padding: 4px 12px; border-radius: 999px;
      font-size: 11.5px; font-weight: 800; letter-spacing: 0.5px; border: 1px solid var(--border);
    }

    .stats-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 14px; }
    @media (max-width: 640px) { .stats-grid { grid-template-columns: repeat(2, 1fr); } }
    .stat { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
    .stat .k { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.6px; }
    .stat .v { font-size: 24px; font-weight: 800; margin-top: 2px; }
    .v.crit { color: var(--crit); } .v.high { color: var(--high); }
    .v.med { color: var(--med); } .v.low { color: var(--low); }

    .meta-row {
      display: flex; flex-wrap: wrap; gap: 16px; font-size: 12.5px; color: var(--muted);
      padding-top: 10px; border-top: 1px solid var(--border);
    }
    .meta-row strong { color: var(--text); }
    .section-title {
      margin: 24px 0 10px; font-size: 12.5px; text-transform: uppercase;
      letter-spacing: 0.8px; color: var(--muted); font-weight: 700;
      display: flex; align-items: center; justify-content: space-between;
    }
    .harness-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(225px, 1fr)); gap: 10px; }
    .h-card {
      background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
      padding: 13px 15px; cursor: pointer; text-align: left; color: var(--text); transition: all 0.15s;
    }
    .h-card:hover, .h-card.active { border-color: var(--cyan); box-shadow: 0 0 0 1px var(--cyan); }
    .h-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }
    .h-name { font-weight: 700; font-size: 13px; }
    .h-grade { font-size: 11.5px; font-weight: 800; padding: 2px 7px; border-radius: 6px; background: var(--surface-2); }
    .h-meta { font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; }

    .toolbar { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
    .input {
      flex: 1; min-width: 240px; background: var(--surface); color: var(--text);
      border: 1px solid var(--border); border-radius: 9px; padding: 9px 13px;
      font-size: 13px; outline: none;
    }
    .input:focus { border-color: var(--cyan); }
    .chip {
      background: var(--surface); color: var(--muted); border: 1px solid var(--border);
      padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; cursor: pointer;
    }
    .chip.active { color: var(--text); border-color: var(--cyan); background: rgba(34,211,238,0.12); }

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
    .sev { font-size: 11px; font-weight: 800; padding: 2px 7px; border-radius: 5px; text-transform: uppercase; }
    .sev.critical { background: rgba(239,68,68,0.18); color: var(--crit); }
    .sev.high { background: rgba(249,115,22,0.18); color: var(--high); }
    .sev.medium { background: rgba(245,158,11,0.18); color: var(--med); }
    .sev.low { background: rgba(56,189,248,0.18); color: var(--low); }
    .pill {
      font-size: 11px; padding: 2px 8px; border-radius: 6px;
      background: var(--surface-2); color: var(--muted);
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    }
    .f-loc { margin-top: 6px; font-size: 12.5px; color: var(--cyan); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .code-frame {
      margin-top: 8px; background: var(--code-bg); border: 1px solid var(--border);
      border-radius: 8px; padding: 8px 0; font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 12px; overflow-x: auto;
    }
    .code-line { display: flex; padding: 1px 12px; white-space: pre; }
    .code-line.hl { background: rgba(239,68,68,0.14); }
    .code-ln { width: 42px; color: var(--muted); user-select: none; flex-shrink: 0; text-align: right; padding-right: 12px; }
    .decoded {
      margin-top: 8px; background: rgba(239,68,68,0.10); border: 1px solid rgba(239,68,68,0.4);
      border-radius: 8px; padding: 9px 12px; font-size: 12.5px;
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace; color: #fca5a5;
    }
    [data-theme="light"] .decoded { color: #b91c1c; }
    .f-foot { margin-top: 9px; font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
    .chain-box {
      border: 1px solid rgba(192,132,252,0.55); background: rgba(192,132,252,0.08);
      border-radius: 12px; padding: 14px 16px; margin-bottom: 10px;
    }
    .empty {
      text-align: center; padding: 40px 24px; background: var(--surface);
      border: 1px dashed var(--border); border-radius: 12px; color: var(--muted);
    }
    .toast {
      position: fixed; bottom: 20px; right: 20px; background: var(--surface-2);
      border: 1px solid var(--cyan); color: var(--text); padding: 10px 16px;
      border-radius: 10px; font-size: 13px; font-weight: 600; display: none;
      box-shadow: 0 8px 30px rgba(0,0,0,0.4); z-index: 99;
    }
  </style>
</head>
<body>
  <div class="app">
    <header>
      <div class="brand">
        <div class="logo">⚡</div>
        <div>
          <h1>AGENT-XRAY <span style="font-weight:400;color:var(--muted);font-size:13px">v${TOOL_VERSION} · Live Control Center</span></h1>
          <div class="sub" id="subtitle">Loading local environment report…</div>
        </div>
      </div>
      <div class="actions">
        <button class="btn primary" id="rescanBtn">↻ Re-scan Local</button>
        <button class="btn" id="themeBtn">◐ Theme</button>
        <button class="btn" id="exportBtn">↓ Export JSON</button>
      </div>
    </header>

    <div class="tabs">
      <button class="tab active" data-tab="overview">🛡 Dashboard &amp; Findings</button>
      <button class="tab" data-tab="gate">🔍 Pre-Install Gate</button>
      <button class="tab" data-tab="lock">🔒 Anti Rug-Pull Lock</button>
      <button class="tab" data-tab="rules">📋 OWASP Rules</button>
    </div>

    <!-- TAB 1: OVERVIEW -->
    <section class="view active" id="view-overview">
      <div class="hero" id="heroSection"></div>
      <div id="harnessWrap">
        <div class="section-title">
          <span>Harness Inventory (click to filter)</span>
          <button class="btn" id="clearHarnessBtn" style="display:none;padding:3px 9px;font-size:11px">Show All</button>
        </div>
        <div class="harness-grid" id="harnessGrid"></div>
      </div>
      <div id="chainWrap" style="display:none">
        <div class="section-title"><span>⚡ Cross-File Kill Chains</span></div>
        <div id="chainList"></div>
      </div>
      <div class="section-title">
        <span>Findings Inspector</span>
        <span id="visibleCount"></span>
      </div>
      <div class="toolbar">
        <input class="input" id="searchInput" placeholder="Filter by rule ID, component, file, OWASP, or decoded payload…" />
        <button class="chip active" data-sev="all">All</button>
        <button class="chip" data-sev="critical">Critical</button>
        <button class="chip" data-sev="high">High</button>
        <button class="chip" data-sev="medium">Medium</button>
        <button class="chip" data-sev="low">Low</button>
      </div>
      <div id="findingsList"></div>
    </section>

    <!-- TAB 2: PRE-INSTALL GATE -->
    <section class="view" id="view-gate">
      <div class="card">
        <h3 style="margin:0 0 6px">Pre-Install Gate (Zero Code Executed)</h3>
        <p style="margin:0 0 14px;color:var(--muted);font-size:13px">
          Paste any GitHub repository (<code>owner/repo</code> or URL), npm package (<code>npm:@modelcontextprotocol/server-filesystem</code>), raw file URL, or local directory to X-ray before installing.
        </p>
        <div class="toolbar" style="margin-bottom:0">
          <input class="input" id="gateInput" placeholder="e.g. anthropics/skills  or  npm:@modelcontextprotocol/server-memory" />
          <button class="btn primary" id="gateBtn">⚡ X-Ray Target</button>
        </div>
      </div>
      <div id="gateResult" style="margin-top:16px"></div>
    </section>

    <!-- TAB 3: RUG-PULL LOCK -->
    <section class="view" id="view-lock">
      <div class="card">
        <h3 style="margin:0 0 6px">Anti Rug-Pull Integrity Monitor</h3>
        <p style="margin:0 0 14px;color:var(--muted);font-size:13px">
          Hash every installed Skill, MCP server config, and Hook with SHA-256 so silent upstream updates or unauthorized edits are caught immediately.
        </p>
        <div class="actions">
          <button class="btn primary" id="lockBtn">🔒 Create / Update Baseline Lock</button>
          <button class="btn" id="verifyBtn">✓ Verify Integrity Now</button>
        </div>
      </div>
      <div id="lockResult" style="margin-top:16px"></div>
    </section>

    <!-- TAB 4: OWASP RULES -->
    <section class="view" id="view-rules">
      <div class="toolbar">
        <input class="input" id="ruleSearch" placeholder="Search 42 OWASP Agentic rules by ID, category, CWE, or keyword…" />
      </div>
      <div id="rulesList"></div>
    </section>
  </div>

  <div class="toast" id="toast"></div>

  <script>
    let REPORT = null;
    let RULES = [];
    let activeSev = "all";
    let activeHarness = null;
    let query = "";

    const esc = (s) => String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
    const gradeColor = (g) => g==="A"?"#10b981":g==="B"?"#06b6d4":g==="C"?"#f59e0b":g==="D"?"#f97316":"#ef4444";

    function toast(msg) {
      const el = document.getElementById("toast");
      el.textContent = msg;
      el.style.display = "block";
      setTimeout(() => { el.style.display = "none"; }, 3200);
    }

    function renderFindingCard(f) {
      let ctxHtml = "";
      if (f.sourceContext && f.sourceContext.length) {
        ctxHtml = '<div class="code-frame">' + f.sourceContext.map((c) =>
          '<div class="code-line' + (c.highlight ? ' hl' : '') + '">' +
          '<span class="code-ln">' + c.line + '</span>' +
          '<span>' + esc(c.text) + '</span></div>'
        ).join("") + '</div>';
      } else {
        ctxHtml = '<div class="code-frame"><div class="code-line hl"><span class="code-ln">' + f.line + '</span><span>' + esc(f.evidence) + '</span></div></div>';
      }
      return (
        '<div class="finding ' + esc(f.severity) + '">' +
          '<div class="f-head">' +
            '<div class="f-left">' +
              '<span class="sev ' + esc(f.severity) + '">' + esc(f.severity) + '</span>' +
              '<strong>' + esc(f.title) + '</strong>' +
              '<span class="pill">' + esc(f.ruleId) + '</span>' +
              '<span class="pill">' + esc(f.owasp) + '</span>' +
            '</div>' +
            '<span class="pill">' + esc(f.harness) + ' / ' + esc(f.component) + '</span>' +
          '</div>' +
          '<div class="f-loc">' + esc(f.relativePath) + ':' + f.line + '</div>' +
          ctxHtml +
          (f.decodedPayload ? '<div class="decoded"><strong>X-RAY DECODED PAYLOAD:</strong> ' + esc(f.decodedPayload) + '</div>' : '') +
          '<div class="f-foot">' +
            '<span><strong>Fix:</strong> ' + esc(f.remediation) + '</span>' +
            '<span class="pill">' + esc(f.cwe) + ' · conf:' + esc(f.confidence) + '</span>' +
          '</div>' +
        '</div>'
      );
    }

    function renderHeroInto(container, rep) {
      const s = rep.summary;
      const accent = gradeColor(s.grade);
      const circ = 2 * Math.PI * 52;
      const offset = circ * (1 - s.score / 100);
      const cats = Object.entries(s.categoryCounts).filter(([,v]) => v > 0)
        .map(([k,v]) => '<span class="pill">' + esc(k) + ': ' + v + '</span>').join(" ");
      container.innerHTML =
        '<div class="card gauge-card">' +
          '<div class="gauge-wrap">' +
            '<svg viewBox="0 0 120 120">' +
              '<circle cx="60" cy="60" r="52" fill="none" stroke="var(--border)" stroke-width="10"/>' +
              '<circle cx="60" cy="60" r="52" fill="none" stroke="' + accent + '" stroke-width="10" stroke-linecap="round" stroke-dasharray="' + circ.toFixed(2) + '" stroke-dashoffset="' + offset.toFixed(2) + '"/>' +
            '</svg>' +
            '<div class="gauge-center">' +
              '<div class="gauge-grade" style="color:' + accent + '">' + esc(s.grade) + '</div>' +
              '<div class="gauge-score">' + s.score + ' / 100</div>' +
            '</div>' +
          '</div>' +
          '<div class="verdict" style="color:' + accent + ';border-color:' + accent + '">' + esc(s.verdict.replace(/_/g, " ")) + '</div>' +
        '</div>' +
        '<div class="card">' +
          '<div class="stats-grid">' +
            '<div class="stat"><div class="k">Critical</div><div class="v crit">' + s.counts.critical + '</div></div>' +
            '<div class="stat"><div class="k">High</div><div class="v high">' + s.counts.high + '</div></div>' +
            '<div class="stat"><div class="k">Medium</div><div class="v med">' + s.counts.medium + '</div></div>' +
            '<div class="stat"><div class="k">Low</div><div class="v low">' + s.counts.low + '</div></div>' +
          '</div>' +
          '<div class="meta-row">' +
            '<span>Target: <strong>' + esc(rep.targetLabel) + '</strong></span>' +
            '<span>Files: <strong>' + s.totalFiles + '</strong></span>' +
            '<span>Components: <strong>' + s.totalComponents + '</strong></span>' +
            '<span>Time: <strong>' + s.durationMs + 'ms</strong></span>' +
          '</div>' +
          '<div style="margin-top:12px;display:flex;flex-wrap:wrap;gap:6px">' + cats + '</div>' +
        '</div>';
    }

    function renderOverview() {
      if (!REPORT) return;
      document.getElementById("subtitle").textContent = REPORT.targetLabel + " · Scanned " + REPORT.timestamp;
      renderHeroInto(document.getElementById("heroSection"), REPORT);

      const hGrid = document.getElementById("harnessGrid");
      const clearBtn = document.getElementById("clearHarnessBtn");
      clearBtn.style.display = activeHarness ? "inline-block" : "none";
      hGrid.innerHTML = "";
      REPORT.harnesses.forEach((h) => {
        const total = h.counts.critical + h.counts.high + h.counts.medium + h.counts.low;
        const btn = document.createElement("button");
        btn.className = "h-card" + (activeHarness === h.harness ? " active" : "");
        btn.innerHTML =
          '<div class="h-top"><span class="h-name">' + esc(h.label) + '</span>' +
          '<span class="h-grade" style="color:' + gradeColor(h.grade) + '">' + esc(h.grade) + ' · ' + h.score + '</span></div>' +
          '<div class="h-meta"><span>' + h.filesScanned + ' files · ' + h.componentsCount + ' comp</span>' +
          '<span>' + (total === 0 ? '✓ clean' : total + ' findings') + '</span></div>';
        btn.onclick = () => { activeHarness = activeHarness === h.harness ? null : h.harness; renderOverview(); };
        hGrid.appendChild(btn);
      });

      const chains = REPORT.findings.filter((f) => f.category === "CHAIN");
      document.getElementById("chainWrap").style.display = chains.length ? "block" : "none";
      document.getElementById("chainList").innerHTML = chains.map((c) =>
        '<div class="chain-box">' +
          '<div style="font-weight:700;color:var(--chain)">⚡ ' + esc(c.title) + ' <span class="pill">' + esc(c.ruleId) + '</span> <span class="pill">' + esc(c.component) + '</span></div>' +
          '<div class="code-frame"><div class="code-line hl"><span class="code-ln">⚡</span><span>' + esc(c.evidence) + '</span></div></div>' +
          '<div style="font-size:12.5px;color:var(--muted);margin-top:6px">' + esc(c.contextNote || c.remediation) + '</div>' +
        '</div>'
      ).join("");

      const items = REPORT.findings.filter((f) => {
        if (activeSev !== "all" && f.severity !== activeSev) return false;
        if (activeHarness && f.harness !== activeHarness) return false;
        if (query) {
          const hay = (f.ruleId+" "+f.title+" "+f.component+" "+f.relativePath+" "+f.evidence+" "+(f.decodedPayload||"")+" "+f.owasp).toLowerCase();
          if (!hay.includes(query)) return false;
        }
        return true;
      });
      document.getElementById("visibleCount").textContent = items.length + " / " + REPORT.findings.length + " shown";
      document.getElementById("findingsList").innerHTML = items.length
        ? items.map(renderFindingCard).join("")
        : '<div class="empty">' + (REPORT.findings.length === 0 ? '✅ Clean scan — no security threats detected.' : 'No findings match current filter.') + '</div>';
    }

    async function loadInitial() {
      const [repRes, rulesRes] = await Promise.all([fetch("/api/report"), fetch("/api/rules")]);
      REPORT = await repRes.json();
      RULES = await rulesRes.json();
      renderOverview();
      renderRules();
    }

    function renderRules() {
      const q = (document.getElementById("ruleSearch").value || "").trim().toLowerCase();
      const filtered = RULES.filter((r) => !q || (r.id+" "+r.title+" "+r.category+" "+r.owasp+" "+r.cwe+" "+r.description).toLowerCase().includes(q));
      document.getElementById("rulesList").innerHTML = filtered.map((r) =>
        '<div class="finding ' + esc(r.severity) + '">' +
          '<div class="f-head"><div class="f-left">' +
            '<span class="sev ' + esc(r.severity) + '">' + esc(r.severity) + '</span>' +
            '<strong>' + esc(r.id) + ' · ' + esc(r.title) + '</strong>' +
            '<span class="pill">' + esc(r.category) + '</span>' +
          '</div><span class="pill">' + esc(r.owasp) + ' · ' + esc(r.cwe) + '</span></div>' +
          '<div style="font-size:13px;color:var(--muted);margin-top:6px">' + esc(r.description) + '</div>' +
          '<div style="font-size:12px;color:var(--ok);margin-top:6px"><strong>Remediation:</strong> ' + esc(r.remediation) + '</div>' +
        '</div>'
      ).join("");
    }

    // Event bindings
    document.querySelectorAll(".tab").forEach((t) => {
      t.onclick = () => {
        document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
        document.querySelectorAll(".view").forEach((x) => x.classList.remove("active"));
        t.classList.add("active");
        document.getElementById("view-" + t.dataset.tab).classList.add("active");
      };
    });
    document.querySelectorAll(".chip").forEach((c) => {
      c.onclick = () => {
        document.querySelectorAll(".chip").forEach((x) => x.classList.remove("active"));
        c.classList.add("active");
        activeSev = c.dataset.sev;
        renderOverview();
      };
    });
    document.getElementById("searchInput").oninput = (e) => { query = e.target.value.trim().toLowerCase(); renderOverview(); };
    document.getElementById("ruleSearch").oninput = renderRules;
    document.getElementById("clearHarnessBtn").onclick = () => { activeHarness = null; renderOverview(); };
    document.getElementById("themeBtn").onclick = () => {
      document.documentElement.dataset.theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    };
    document.getElementById("exportBtn").onclick = () => {
      if (!REPORT) return;
      const blob = new Blob([JSON.stringify(REPORT, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a"); a.href = url; a.download = "agent-xray-report.json"; a.click();
      URL.revokeObjectURL(url);
    };
    document.getElementById("rescanBtn").onclick = async () => {
      const btn = document.getElementById("rescanBtn");
      btn.disabled = true; btn.textContent = "Scanning…";
      try {
        const res = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        REPORT = await res.json();
        renderOverview();
        toast("Re-scanned " + REPORT.summary.totalFiles + " files in " + REPORT.summary.durationMs + "ms");
      } finally {
        btn.disabled = false; btn.textContent = "↻ Re-scan Local";
      }
    };
    document.getElementById("gateBtn").onclick = async () => {
      const target = document.getElementById("gateInput").value.trim();
      if (!target) return toast("Enter a GitHub repo, npm:<pkg>, URL, or local path");
      const btn = document.getElementById("gateBtn");
      const out = document.getElementById("gateResult");
      btn.disabled = true; btn.textContent = "X-Raying…";
      out.innerHTML = '<div class="empty">Downloading &amp; inspecting safely (0 lines executed)…</div>';
      try {
        const res = await fetch("/api/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Check failed");
        const heroDiv = document.createElement("div");
        heroDiv.className = "hero";
        renderHeroInto(heroDiv, data);
        out.innerHTML = "";
        out.appendChild(heroDiv);
        const listDiv = document.createElement("div");
        listDiv.style.marginTop = "16px";
        listDiv.innerHTML = data.findings.length
          ? data.findings.map(renderFindingCard).join("")
          : '<div class="empty">✅ Clean target — safe to install.</div>';
        out.appendChild(listDiv);
      } catch (err) {
        out.innerHTML = '<div class="empty" style="color:var(--crit)">Error: ' + esc(err.message) + '</div>';
      } finally {
        btn.disabled = false; btn.textContent = "⚡ X-Ray Target";
      }
    };
    document.getElementById("lockBtn").onclick = async () => {
      const res = await fetch("/api/lock", { method: "POST" });
      const data = await res.json();
      document.getElementById("lockResult").innerHTML =
        '<div class="card"><strong style="color:var(--ok)">✓ Baseline Lock Created</strong>' +
        '<div style="margin-top:6px;font-size:13px;color:var(--muted)">Hashed <strong>' + data.entries + '</strong> artifacts into <code>' + esc(data.lockPath) + '</code> at ' + esc(data.createdAt) + '</div></div>';
      toast("Baseline locked (" + data.entries + " artifacts)");
    };
    document.getElementById("verifyBtn").onclick = async () => {
      const res = await fetch("/api/verify", { method: "POST" });
      const data = await res.json();
      if (!res.ok) {
        document.getElementById("lockResult").innerHTML = '<div class="empty">' + esc(data.error) + '</div>';
        return;
      }
      const totalChanges = data.added.length + data.modified.length + data.removed.length;
      document.getElementById("lockResult").innerHTML =
        '<div class="card">' +
          '<strong style="color:' + (data.rugPullSuspected ? 'var(--crit)' : totalChanges ? 'var(--med)' : 'var(--ok)') + '">' +
            (data.rugPullSuspected ? '⚠ POTENTIAL RUG PULL DETECTED' : totalChanges ? 'DRIFT DETECTED' : '✓ INTEGRITY VERIFIED') +
          '</strong>' +
          '<div style="margin-top:8px;font-size:13px;color:var(--muted)">Unchanged: <strong>' + data.unchangedCount + '</strong> · Added: <strong>' + data.added.length + '</strong> · Modified: <strong>' + data.modified.length + '</strong> · Removed: <strong>' + data.removed.length + '</strong></div>' +
        '</div>';
    };

    loadInitial();
  </script>
</body>
</html>`;
}

/**
 * Starts the local zero-dependency interactive Web UI (`agent-xray ui`) bound strictly to 127.0.0.1.
 */
export async function startUiServer(options: UiServerOptions = {}): Promise<UiServerHandle> {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4319;
  let currentReport: ScanReport = options.initialReport ?? (await scan(options.scanOptions ?? { mode: "local" }));

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", `http://${host}`);
    const pathname = url.pathname;
    const method = req.method ?? "GET";

    try {
      if (method === "GET" && pathname === "/") {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(renderLiveUiHtml());
        return;
      }
      if (method === "GET" && pathname === "/api/health") {
        sendJson(res, 200, { ok: true, version: TOOL_VERSION });
        return;
      }
      if (method === "GET" && pathname === "/api/report") {
        sendJson(res, 200, currentReport);
        return;
      }
      if (method === "GET" && pathname === "/api/rules") {
        sendJson(res, 200, getAllRules());
        return;
      }
      if (method === "POST" && pathname === "/api/scan") {
        currentReport = await scan(options.scanOptions ?? { mode: "local" });
        sendJson(res, 200, currentReport);
        return;
      }
      if (method === "POST" && pathname === "/api/check") {
        const body = await readJsonBody(req);
        const target = typeof body.target === "string" ? body.target.trim() : "";
        if (!target) {
          sendJson(res, 400, { error: "Missing required `target` field." });
          return;
        }
        const checkReport = await checkTarget(target);
        sendJson(res, 200, checkReport);
        return;
      }
      if (method === "POST" && pathname === "/api/lock") {
        const { lockPath, snapshot } = createLockfile({
          paths: options.scanOptions?.paths,
          cwd: options.scanOptions?.cwd,
          includeGlobal: options.scanOptions?.includeGlobal,
          harnesses: options.scanOptions?.harnesses,
        });
        sendJson(res, 200, {
          lockPath,
          entries: snapshot.entries.length,
          createdAt: snapshot.createdAt,
        });
        return;
      }
      if (method === "POST" && pathname === "/api/verify") {
        const verifyReport = verifyLockfile({
          lockPath: getDefaultLockPath(),
          paths: options.scanOptions?.paths,
          cwd: options.scanOptions?.cwd,
          includeGlobal: options.scanOptions?.includeGlobal,
          harnesses: options.scanOptions?.harnesses,
        });
        sendJson(res, 200, verifyReport);
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    url: `http://${host}:${actualPort}`,
    port: actualPort,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
