import http from "node:http";
import { applySafeFixes } from "./fix.js";
import { FIX_REASON_ZH, HARNESS_LABELS_ZH, RULE_ZH, type Locale } from "./i18n.js";
import { createLockfile, getDefaultLockPath, verifyLockfile } from "./lock.js";
import { inspectHttpMcp, inspectStdioMcp, splitCommandLine } from "./mcp-inspect.js";
import { checkTarget } from "./remote.js";
import { getAllRules } from "./rules.js";
import { scan, TOOL_VERSION } from "./scanner.js";
import type { ScanOptions, ScanProgressEvent, ScanReport } from "./types.js";

export interface UiServerOptions {
  port?: number;
  host?: string;
  defaultLocale?: Locale;
  initialReport?: ScanReport;
  scanOptions?: ScanOptions;
  pinOnline?: boolean;
}

export interface UiServerHandle {
  url: string;
  port: number;
  close: () => Promise<void>;
}

function escapeJsonForScript(obj: unknown): string {
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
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

function renderLiveUiHtml(defaultLocale: Locale): string {
  const i18nBundle = escapeJsonForScript({
    defaultLocale,
    ruleZh: RULE_ZH,
    harnessZh: HARNESS_LABELS_ZH,
  });

  return `<!DOCTYPE html>
<html lang="${defaultLocale === "zh" ? "zh-CN" : "en"}" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>agent-xray · Live Security Control Center</title>
  <style>
    :root {
      --bg: #070b13;
      --surface: #0d1422;
      --surface-2: #131e33;
      --border: #1e2d48;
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
      --scroll-thumb: #263858;
      --scroll-track: #09101d;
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
      --scroll-thumb: #cbd5e1;
      --scroll-track: #f1f5f9;
    }
    * { box-sizing: border-box; scrollbar-width: thin; scrollbar-color: var(--scroll-thumb) var(--scroll-track); }
    ::-webkit-scrollbar { width: 7px; height: 7px; }
    ::-webkit-scrollbar-track { background: var(--scroll-track); border-radius: 999px; }
    ::-webkit-scrollbar-thumb { background: var(--scroll-thumb); border-radius: 999px; }
    ::-webkit-scrollbar-thumb:hover { background: var(--cyan); }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", Inter, Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .app { max-width: 1300px; margin: 0 auto; padding: 20px 24px 64px; }
    header {
      display: flex; align-items: center; justify-content: space-between;
      gap: 14px; flex-wrap: wrap; padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .logo {
      width: 40px; height: 40px; border-radius: 11px;
      background: linear-gradient(135deg, #22d3ee, #3b82f6);
      display: grid; place-items: center; font-size: 20px; color: #05101c; font-weight: 900;
      box-shadow: 0 0 24px rgba(34,211,238,0.28);
    }
    .brand h1 { margin: 0; font-size: 19px; letter-spacing: 0.2px; }
    .brand .sub { font-size: 12px; color: var(--muted); }
    .actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    .btn {
      background: var(--surface); color: var(--text); border: 1px solid var(--border);
      padding: 7px 13px; border-radius: 9px; font-size: 12.5px; font-weight: 600;
      cursor: pointer; transition: all 0.15s;
    }
    .btn:hover { border-color: var(--cyan); color: var(--cyan); }
    .btn.primary { background: linear-gradient(135deg, #06b6d4, #2563eb); color: #fff; border-color: transparent; }
    .btn.primary:hover { filter: brightness(1.1); color: #fff; }
    .btn.xray-on {
      background: linear-gradient(135deg, rgba(34,211,238,0.22), rgba(192,132,252,0.24));
      border-color: var(--cyan); color: var(--cyan);
      box-shadow: 0 0 18px rgba(34,211,238,0.22);
    }
    .btn.fix-btn { border-color: rgba(16,185,129,0.55); color: var(--ok); }
    .btn.fix-btn:hover { background: rgba(16,185,129,0.12); color: var(--ok); }
    .btn:disabled { opacity: 0.55; cursor: wait; }

    .tabs {
      display: flex; gap: 6px; margin: 16px 0 16px; flex-wrap: wrap;
      border-bottom: 1px solid var(--border); padding-bottom: 10px;
    }
    .tab {
      background: transparent; color: var(--muted); border: 1px solid transparent;
      padding: 7px 14px; border-radius: 9px; font-size: 13px; font-weight: 700; cursor: pointer;
    }
    .tab.active { background: var(--surface); color: var(--cyan); border-color: var(--border); }
    .view { display: none; }
    .view.active { display: block; }

    .scan-banner {
      display: none; align-items: center; justify-content: space-between; gap: 14px;
      background: linear-gradient(90deg, rgba(34,211,238,0.12), rgba(168,85,247,0.12));
      border: 1px solid rgba(34,211,238,0.45); border-radius: 12px;
      padding: 12px 16px; margin-bottom: 14px; font-size: 13px;
    }
    .scan-banner.show { display: flex; }
    .progress-track { flex: 1; height: 7px; background: var(--surface-2); border-radius: 999px; overflow: hidden; }
    .progress-fill { height: 100%; width: 15%; background: linear-gradient(90deg, #22d3ee, #c084fc); transition: width 0.2s; }

    .hero { display: grid; grid-template-columns: 245px 1fr; gap: 14px; }
    @media (max-width: 820px) { .hero { grid-template-columns: 1fr; } }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 18px; }
    .gauge-card { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; }
    .gauge-wrap { position: relative; width: 124px; height: 124px; }
    .gauge-wrap svg { transform: rotate(-90deg); width: 124px; height: 124px; }
    .gauge-center { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; }
    .gauge-grade { font-size: 36px; font-weight: 800; line-height: 1; }
    .gauge-score { font-size: 12px; color: var(--muted); margin-top: 4px; font-weight: 600; }
    .verdict { margin-top: 10px; padding: 3px 12px; border-radius: 999px; font-size: 11.5px; font-weight: 800; letter-spacing: 0.4px; border: 1px solid var(--border); }

    .stats-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-bottom: 12px; }
    @media (max-width: 640px) { .stats-grid { grid-template-columns: repeat(2, 1fr); } }
    .stat { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 10px 13px; }
    .stat .k { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }
    .stat .v { font-size: 22px; font-weight: 800; margin-top: 1px; }
    .v.crit { color: var(--crit); } .v.high { color: var(--high); }
    .v.med { color: var(--med); } .v.low { color: var(--low); }

    .meta-row { display: flex; flex-wrap: wrap; gap: 14px; font-size: 12.5px; color: var(--muted); padding-top: 9px; border-top: 1px solid var(--border); }
    .meta-row strong { color: var(--text); }
    .section-title { margin: 18px 0 9px; font-size: 12px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); font-weight: 700; display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }

    .harness-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 9px; }
    .h-card { background: var(--surface); border: 1px solid var(--border); border-radius: 11px; padding: 11px 14px; cursor: pointer; text-align: left; color: var(--text); transition: all 0.15s; }
    .h-card:hover, .h-card.active { border-color: var(--cyan); box-shadow: 0 0 0 1px var(--cyan); }
    .h-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px; }
    .h-name { font-weight: 700; font-size: 13px; }
    .h-grade { font-size: 11px; font-weight: 800; padding: 2px 7px; border-radius: 6px; background: var(--surface-2); }
    .h-meta { font-size: 11.5px; color: var(--muted); display: flex; justify-content: space-between; }

    /* Compact 2-column visual kill-chain cards */
    .chain-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
    @media (max-width: 820px) { .chain-grid { grid-template-columns: 1fr; } }
    .chain-card {
      border: 1px solid rgba(192,132,252,0.45);
      background: linear-gradient(135deg, rgba(192,132,252,0.09), var(--surface));
      border-radius: 11px; padding: 12px 14px; cursor: pointer; transition: all 0.15s;
    }
    .chain-card:hover { border-color: var(--chain); transform: translateY(-1px); }
    .chain-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-weight: 700; font-size: 13px; color: var(--chain); }
    .chain-flow {
      margin-top: 8px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11.5px;
    }
    .chain-node { background: var(--code-bg); border: 1px solid var(--border); padding: 3px 8px; border-radius: 6px; color: var(--text); }
    .chain-arrow { color: var(--crit); font-weight: 800; }

    .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
    .input { flex: 1; min-width: 220px; background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 9px; padding: 8px 13px; font-size: 13px; outline: none; }
    .input:focus { border-color: var(--cyan); }
    .chip { background: var(--surface); color: var(--muted); border: 1px solid var(--border); padding: 5px 11px; border-radius: 999px; font-size: 12px; font-weight: 600; cursor: pointer; }
    .chip.active { color: var(--text); border-color: var(--cyan); background: rgba(34,211,238,0.12); }

    .comp-group { margin-bottom: 12px; border: 1px solid var(--border); border-radius: 12px; overflow: hidden; background: var(--surface); }
    .comp-hdr {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      padding: 10px 15px; background: var(--surface-2); cursor: pointer; font-weight: 700; font-size: 13px;
    }
    .comp-body { padding: 10px 12px 2px; }
    .comp-group.collapsed .comp-body { display: none; }

    .finding {
      position: relative; background: var(--surface); border: 1px solid var(--border);
      border-left: 4px solid var(--border); border-radius: 11px;
      padding: 13px 16px; margin-bottom: 10px; overflow: hidden;
    }
    .finding.critical { border-left-color: var(--crit); }
    .finding.high { border-left-color: var(--high); }
    .finding.medium { border-left-color: var(--med); }
    .finding.low { border-left-color: var(--low); }
    @keyframes xraySweep {
      0% { transform: translateX(-100%); opacity: 0.9; }
      100% { transform: translateX(220%); opacity: 0; }
    }
    .xray-flash::after {
      content: ""; position: absolute; inset: 0; width: 45%;
      background: linear-gradient(90deg, transparent, rgba(34,211,238,0.22), rgba(192,132,252,0.18), transparent);
      animation: xraySweep 0.65s ease-out forwards; pointer-events: none;
    }
    .f-head { display: flex; flex-wrap: wrap; gap: 7px; align-items: center; justify-content: space-between; }
    .f-left { display: flex; flex-wrap: wrap; gap: 7px; align-items: center; }
    .sev { font-size: 11px; font-weight: 800; padding: 2px 7px; border-radius: 5px; text-transform: uppercase; }
    .sev.critical { background: rgba(239,68,68,0.18); color: var(--crit); }
    .sev.high { background: rgba(249,115,22,0.18); color: var(--high); }
    .sev.medium { background: rgba(245,158,11,0.18); color: var(--med); }
    .sev.low { background: rgba(56,189,248,0.18); color: var(--low); }
    .pill { font-size: 11px; padding: 2px 8px; border-radius: 6px; background: var(--surface-2); color: var(--muted); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .f-loc { margin-top: 5px; display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 12px; color: var(--cyan); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .mini-btn { background: transparent; color: var(--muted); border: 1px solid var(--border); border-radius: 6px; padding: 2px 8px; font-size: 11px; cursor: pointer; }
    .mini-btn:hover { color: var(--cyan); border-color: var(--cyan); }

    .code-frame { margin-top: 7px; background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 7px 0; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; overflow-x: auto; }
    .code-line { display: flex; padding: 1px 12px; white-space: pre-wrap; word-break: break-word; }
    .code-line.hl { background: rgba(239,68,68,0.14); }
    .code-line.hl-normal { background: rgba(148,163,184,0.06); }
    .code-ln { width: 38px; color: var(--muted); user-select: none; flex-shrink: 0; text-align: right; padding-right: 10px; }
    .hidden-chip {
      display: inline-block; background: rgba(239,68,68,0.2); border: 1px solid rgba(239,68,68,0.55);
      color: #fca5a5; padding: 0 6px; border-radius: 5px; font-size: 11px; font-weight: 700; margin-left: 4px;
    }
    [data-theme="light"] .hidden-chip { color: #b91c1c; }
    .decoded { margin-top: 7px; background: rgba(239,68,68,0.10); border: 1px solid rgba(239,68,68,0.42); border-radius: 8px; padding: 8px 12px; font-size: 12px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; color: #fca5a5; }
    [data-theme="light"] .decoded { color: #b91c1c; }
    .taint-box { margin-top: 7px; background: rgba(192,132,252,0.09); border: 1px solid rgba(192,132,252,0.4); border-radius: 8px; padding: 8px 12px; font-size: 12px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .normal-hint { margin-top: 7px; font-size: 11.5px; color: var(--muted); font-style: italic; }
    .f-foot { margin-top: 8px; font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
    .fix-panel { margin-top: 12px; border: 1px solid rgba(16,185,129,0.45); background: rgba(16,185,129,0.06); border-radius: 12px; padding: 14px 16px; display: none; }
    .fix-panel.show { display: block; }
    .empty { text-align: center; padding: 36px 24px; background: var(--surface); border: 1px dashed var(--border); border-radius: 12px; color: var(--muted); }
    .toast { position: fixed; bottom: 20px; right: 20px; background: var(--surface-2); border: 1px solid var(--cyan); color: var(--text); padding: 10px 16px; border-radius: 10px; font-size: 13px; font-weight: 600; display: none; box-shadow: 0 8px 30px rgba(0,0,0,0.45); z-index: 99; }
  </style>
</head>
<body>
  <div class="app">
    <header>
      <div class="brand">
        <div class="logo">⚡</div>
        <div>
          <h1>AGENT-XRAY <span id="brandVer" style="font-weight:400;color:var(--muted);font-size:13px"></span></h1>
          <div class="sub" id="subtitle"></div>
        </div>
      </div>
      <div class="actions">
        <button class="btn xray-on" id="xrayToggleBtn"></button>
        <button class="btn fix-btn" id="fixPreviewBtn" aria-controls="fixPanel" aria-expanded="false"></button>
        <button class="btn primary" id="rescanBtn"></button>
        <button class="btn" id="langBtn"></button>
        <button class="btn" id="themeBtn"></button>
        <button class="btn" id="exportBtn"></button>
      </div>
    </header>

    <div class="tabs">
      <button class="tab active" data-tab="overview" id="tab-overview"></button>
      <button class="tab" data-tab="gate" id="tab-gate"></button>
      <button class="tab" data-tab="mcp" id="tab-mcp"></button>
      <button class="tab" data-tab="lock" id="tab-lock"></button>
      <button class="tab" data-tab="rules" id="tab-rules"></button>
    </div>

    <div class="scan-banner" id="scanBanner">
      <span id="scanStatusText">⚡ Scanning…</span>
      <div class="progress-track"><div class="progress-fill" id="scanProgressFill"></div></div>
    </div>

    <!-- TAB 1: OVERVIEW -->
    <section class="view active" id="view-overview">
      <div class="hero" id="heroSection"></div>
      <section class="fix-panel" id="fixPanel" aria-labelledby="fixHeading" aria-live="polite" tabindex="-1"></section>
      <div id="harnessWrap">
        <div class="section-title">
          <span id="harnessTitle"></span>
          <button class="btn" id="clearHarnessBtn" style="display:none;padding:3px 9px;font-size:11px"></button>
        </div>
        <div class="harness-grid" id="harnessGrid"></div>
      </div>
      <div id="chainWrap" style="display:none">
        <div class="section-title"><span id="chainTitle"></span></div>
        <div class="chain-grid" id="chainList"></div>
      </div>
      <div class="section-title">
        <span id="findingsTitle"></span>
        <div style="display:flex;gap:8px;align-items:center">
          <button class="mini-btn" id="groupToggleBtn"></button>
          <span id="visibleCount"></span>
        </div>
      </div>
      <div class="toolbar">
        <input class="input" id="searchInput" />
        <button class="chip active" data-sev="all" id="chip-all"></button>
        <button class="chip" data-sev="critical" id="chip-critical"></button>
        <button class="chip" data-sev="high" id="chip-high"></button>
        <button class="chip" data-sev="medium" id="chip-medium"></button>
        <button class="chip" data-sev="low" id="chip-low"></button>
      </div>
      <div id="findingsList"></div>
    </section>

    <!-- TAB 2: PRE-INSTALL GATE -->
    <section class="view" id="view-gate">
      <div class="card">
        <h3 style="margin:0 0 6px" id="gateHeading"></h3>
        <p style="margin:0 0 14px;color:var(--muted);font-size:13px" id="gateDesc"></p>
        <div class="toolbar" style="margin-bottom:0">
          <input class="input" id="gateInput" />
          <button class="btn primary" id="gateBtn"></button>
        </div>
      </div>
      <div id="gateResult" style="margin-top:16px"></div>
    </section>

    <!-- TAB 3: LIVE MCP PROBE -->
    <section class="view" id="view-mcp">
      <div class="card">
        <h3 style="margin:0 0 6px" id="mcpHeading"></h3>
        <p style="margin:0 0 14px;color:var(--muted);font-size:13px" id="mcpDesc"></p>
        <div class="toolbar" style="margin-bottom:0">
          <input class="input" id="mcpInput" />
          <button class="btn primary" id="mcpBtn"></button>
        </div>
      </div>
      <div id="mcpResult" style="margin-top:16px"></div>
    </section>

    <!-- TAB 4: ANTI RUG-PULL LOCK -->
    <section class="view" id="view-lock">
      <div class="card">
        <h3 style="margin:0 0 6px" id="lockHeading"></h3>
        <p style="margin:0 0 14px;color:var(--muted);font-size:13px" id="lockDesc"></p>
        <div class="actions">
          <button class="btn primary" id="lockBtn"></button>
          <button class="btn" id="verifyBtn"></button>
        </div>
      </div>
      <div id="lockResult" style="margin-top:16px"></div>
    </section>

    <!-- TAB 5: OWASP RULES -->
    <section class="view" id="view-rules">
      <div class="toolbar">
        <input class="input" id="ruleSearch" />
      </div>
      <div id="rulesList"></div>
    </section>
  </div>

  <div class="toast" id="toast"></div>

  <script id="xray-i18n" type="application/json">${i18nBundle}</script>
  <script>
    const I18N_DATA = JSON.parse(document.getElementById("xray-i18n").textContent);
    const STR = {
      en: {
        verLabel: "v${TOOL_VERSION} · Live Control Center",
        xrayOn: "⚡ X-Ray View: ON", xrayOff: "👁 Normal View (Hidden)",
        fixPreview: "Preview local fixes",
        rescan: "↻ Re-scan", scanning: "Scanning…",
        theme: "◐ Theme", exportJson: "↓ JSON", langSwitch: "🌐 简体中文",
        tabOverview: "🛡 Dashboard", tabGate: "🔍 Pre-Install Gate", tabMcp: "🔌 Live MCP Probe",
        tabLock: "🔒 Rug-Pull Lock", tabRules: "📋 ${getAllRules().length} OWASP Rules",
        harnessTitle: "Harness Inventory (click to filter)", showAll: "Show All",
        chainTitle: "⚡ Cross-File Kill Chains (click to filter)", findingsTitle: "Findings Inspector",
        groupOn: "Grouped View", groupOff: "Flat List",
        searchPh: "Filter by rule ID, component, file, OWASP, or decoded payload…",
        all: "All", critical: "Critical", high: "High", medium: "Medium", low: "Low",
        target: "Target", files: "Files", components: "Components", time: "Time",
        clean: "✓ clean", findingsUnit: "findings", filesUnit: "files", compUnit: "comp",
        shown: "groups shown", decodedLabel: "X-RAY DECODED PAYLOAD:", taintLabel: "DATAFLOW TAINT TRACE:",
        normalHiddenHint: "👁 Normal human view — toggle ⚡ X-Ray View above to reveal hidden Unicode / Base64 payloads.",
        fixLabel: "Fix:", remLabel: "Remediation:", copyIgnore: "Copy Ignore", copiedIgnore: "Copied .agent-xray.json ignore snippet",
        cleanEmpty: "✅ Clean scan — no security threats detected.", noMatch: "No findings match current filter.",
        gateHeading: "Pre-Install Gate (Zero Code Executed)",
        gateDesc: "Paste any GitHub repository (owner/repo or URL), npm package (npm:@modelcontextprotocol/server-filesystem), raw file URL, or local directory to X-ray before installing.",
        gatePh: "e.g. anthropics/skills  or  npm:@modelcontextprotocol/server-memory",
        gateBtn: "⚡ X-Ray Target", gateRunning: "X-Raying…",
        gateLoading: "Downloading & inspecting safely (0 lines executed)…", gateClean: "No rules matched the scanned content.",
        mcpHeading: "Live MCP Server Tool-Poisoning Probe (Read-Only)",
        mcpDesc: "Connect to a live stdio MCP command (e.g. node server.js) or Streamable HTTP MCP URL (https://...) via read-only initialize + tools/list handshake (NEVER invokes tools/call).",
        mcpPh: "e.g. https://mcp.example.com/mcp  or  node ./my-mcp-server.js",
        mcpBtn: "🔌 Probe MCP Tools", mcpRunning: "Probing…",
        mcpLoading: "Sending read-only JSON-RPC initialize + tools/list…",
        lockHeading: "Anti Rug-Pull Integrity Monitor",
        lockDesc: "Hash every installed Skill, MCP server config, and Hook with SHA-256 so silent upstream updates or unauthorized edits are caught immediately.",
        lockBtn: "🔒 Create / Update Baseline Lock", verifyBtn: "✓ Verify Integrity Now",
        ruleSearchPh: "Search all ${getAllRules().length} OWASP Agentic rules by ID, category, CWE, or keyword…",
        lockCreated: "✓ Baseline Lock Created", integrityOk: "✓ INTEGRITY VERIFIED",
        driftFound: "DRIFT DETECTED", rugPull: "⚠ POTENTIAL RUG PULL DETECTED",
        unchanged: "Unchanged", added: "Added", modified: "Modified", removed: "Removed",
        fixLoading: "Preparing preview…", fixApplying: "Applying changes…", fixScanning: "Checking remaining findings…",
        fixNone: "No automatic changes available.", fixReady: "Proposed changes", fixDone: "Applied changes",
        fixFiles: "Files changed", fixBackups: "Backup files", fixReview: "Review manually", fixRemaining: "Findings after rescan",
        fixBackupNote: "Each changed file gets a .bak copy alongside it. The copy may contain original secrets.",
        fixScope: "Automatic changes cover eligible hidden Unicode tags in Markdown and supported npm version pins. Review all other findings in the overview.",
        fixError: "Request failed. Rescan to check the current files.", fixScanError: "Rescan failed. Use Rescan to check the remaining findings.",
        fixApplyBtn: "Apply changes", fixClose: "Close",
        verdicts: {
          SAFE_local: "HEALTHY", SAFE_check: "LOW ASSESSED RISK", LOW_RISK: "LOW RISK",
          REVIEW: "REVIEW RECOMMENDED", HIGH_RISK: "HIGH RISK — AUDIT REQUIRED",
          DO_NOT_INSTALL_local: "CRITICAL RISKS FOUND", DO_NOT_INSTALL_check: "DO NOT INSTALL"
        }
      },
      zh: {
        verLabel: "v${TOOL_VERSION} · 实时安全控制中心",
        xrayOn: "⚡ X 光透视：已开启", xrayOff: "👁 正常人类视角（隐藏中）",
        fixPreview: "预览本地修复",
        rescan: "↻ 重新扫描", scanning: "扫描中…",
        theme: "◐ 主题", exportJson: "↓ JSON", langSwitch: "🌐 English",
        tabOverview: "🛡 安全仪表盘", tabGate: "🔍 安装前闸门", tabMcp: "🔌 实时 MCP 探测",
        tabLock: "🔒 防 Rug-Pull 锁", tabRules: "📋 ${getAllRules().length} 条 OWASP 规则",
        harnessTitle: "已检测 AI 工具清单（点击筛选）", showAll: "显示全部",
        chainTitle: "⚡ 跨文件攻击链（点击定位）", findingsTitle: "风险详情审查器",
        groupOn: "按组件分组", groupOff: "平铺列表",
        searchPh: "搜索规则 ID、组件名、文件路径、OWASP 分类或解码原文…",
        all: "全部", critical: "严重", high: "高危", medium: "中危", low: "低危",
        target: "扫描目标", files: "文件数", components: "组件数", time: "耗时",
        clean: "✓ 安全", findingsUnit: "条风险", filesUnit: "文件", compUnit: "组件",
        shown: "处风险点", decodedLabel: "X光解码隐藏原文:", taintLabel: "跨行污点数据流路径:",
        normalHiddenHint: "👁 当前为普通编辑器/GitHub 肉眼视角 — 点击右上角「⚡ X 光透视」立即照出隐藏投毒。",
        fixLabel: "修复建议:", remLabel: "修复建议:", copyIgnore: "复制忽略配置", copiedIgnore: "已复制 .agent-xray.json 忽略规则",
        cleanEmpty: "✅ 扫描通过 — 未检测到任何安全风险。", noMatch: "当前筛选条件下无匹配风险项。",
        gateHeading: "安装前零执行审查闸门（0 行代码执行）",
        gateDesc: "粘贴任意 GitHub 仓库（owner/repo 或链接）、npm 包（如 npm:@modelcontextprotocol/server-filesystem）、原始文件 URL 或本地目录，安装前先照 X 光。",
        gatePh: "例如：anthropics/skills  或  npm:@modelcontextprotocol/server-memory",
        gateBtn: "⚡ 开始 X 光审查", gateRunning: "正在安全审查…",
        gateLoading: "正在纯静态拉取并分析（全程 0 行代码执行）…", gateClean: "已扫描的内容未命中规则。",
        mcpHeading: "实时 MCP Server 工具投毒探测（只读握手）",
        mcpDesc: "输入本地 stdio MCP 启动命令（如 node server.js）或远程 HTTP MCP URL（https://...），仅发送只读 initialize + tools/list 握手抓取运行时工具描述，绝不调用 tools/call。",
        mcpPh: "例如：https://mcp.example.com/mcp  或  node ./my-mcp-server.js",
        mcpBtn: "🔌 探测 MCP 工具", mcpRunning: "探测中…",
        mcpLoading: "正在发送只读 JSON-RPC initialize + tools/list…",
        lockHeading: "防 Rug-Pull 完整性基线监控",
        lockDesc: "对本机全部已安装的 Skill、MCP 配置与 Hooks 计算 SHA-256 哈希与结构指纹，上游一旦静默投毒或篡改将立刻告警。",
        lockBtn: "🔒 生成 / 更新基线锁", verifyBtn: "✓ 立即校验完整性",
        ruleSearchPh: "搜索全部 ${getAllRules().length} 条 OWASP Agentic 安全规则（支持中英文、ID、CWE）…",
        lockCreated: "✓ 基线锁已生成", integrityOk: "✓ 完整性校验通过（全部一致）",
        driftFound: "检测到文件变更", rugPull: "⚠ 疑似静默投毒 / 高危配置篡改（Rug Pull）",
        unchanged: "未变更", added: "新增", modified: "修改", removed: "删除",
        fixLoading: "正在生成预览…", fixApplying: "正在应用更改…", fixScanning: "正在复查剩余问题…",
        fixNone: "当前没有可自动应用的更改。", fixReady: "拟应用的更改", fixDone: "已应用的更改",
        fixFiles: "已修改文件", fixBackups: "备份文件", fixReview: "需要人工处理", fixRemaining: "复查后剩余问题",
        fixBackupNote: "每个修改的文件都会在原目录留下 .bak 备份，其中可能包含原有密钥。",
        fixScope: "自动更改适用于 Markdown 中符合条件的隐藏 Unicode 标签和支持锁定版本的 npm 软件包。其他问题请查看总览中的修复建议。",
        fixError: "请求失败。请重新扫描以确认文件现状。", fixScanError: "复查失败。请点击「重新扫描」查看剩余问题。",
        fixApplyBtn: "应用更改", fixClose: "关闭",
        verdicts: {
          SAFE_local: "状态健康", SAFE_check: "规则评估 · 低风险", LOW_RISK: "低风险",
          REVIEW: "建议人工复核", HIGH_RISK: "高风险 · 请先审计",
          DO_NOT_INSTALL_local: "发现严重风险", DO_NOT_INSTALL_check: "禁止安装"
        }
      }
    };

    const params = new URLSearchParams(location.search);
    const urlLang = params.get("lang");
    let LANG = (urlLang === "zh" || urlLang === "en")
      ? urlLang
      : (localStorage.getItem("agent-xray-lang") || I18N_DATA.defaultLocale || (navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en"));
    let XRAY_MODE = params.get("view") === "normal" ? false : true;
    let GROUPED_MODE = true;
    let REPORT = null;
    let RULES = [];
    let LAST_GATE_REPORT = null;
    let fixState = null;
    let activeSev = "all";
    let activeHarness = null;
    let query = "";

    const t = () => STR[LANG] || STR.en;
    const esc = (s) => String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
    const gradeColor = (g) => g==="A"?"#10b981":g==="B"?"#06b6d4":g==="C"?"#f59e0b":g==="D"?"#f97316":"#ef4444";
    const locHarness = (h, fb) => LANG === "zh" ? (I18N_DATA.harnessZh[h] || fb) : fb;
    const locRule = (id, fb) => {
      if (LANG !== "zh") return fb;
      const z = I18N_DATA.ruleZh[id];
      return z ? { ...fb, title: z.title, owasp: z.owasp, description: z.description || fb.description, remediation: z.remediation } : fb;
    };
    const locSev = (sev) => t()[sev] || sev;
    const locVerdict = (v, m) => t().verdicts[v + "_" + m] || t().verdicts[v] || v.replace(/_/g, " ");
    const sevRank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

    function toast(msg) {
      const el = document.getElementById("toast");
      el.textContent = msg; el.style.display = "block";
      setTimeout(() => { el.style.display = "none"; }, 3000);
    }

    function formatXrayCodeLine(lineText) {
      let out = esc(lineText);
      out = out.replace(/\\[HIDDEN_UNICODE_TAGS:(\\d+)\\]/g, (_, cnt) => {
        const label = LANG === "zh" ? ("⚡ " + cnt + " 个隐形 Unicode Tag 字符") : ("⚡ " + cnt + " hidden Unicode Tags");
        return '<span class="hidden-chip">' + esc(label) + '</span>';
      });
      return out;
    }

    /** Groups multiple findings on the exact same file:line into a single crisp card */
    function mergeSameLineFindings(findings) {
      const groups = new Map();
      for (const f of findings) {
        const key = f.category === "CHAIN" ? ("chain::" + f.ruleId + "::" + f.component) : (f.filePath + "::" + f.line);
        const existing = groups.get(key);
        if (!existing) {
          groups.set(key, { primary: f, extras: [] });
        } else {
          if (sevRank[f.severity] > sevRank[existing.primary.severity]) {
            existing.extras.push(existing.primary);
            existing.primary = f;
          } else {
            existing.extras.push(f);
          }
        }
      }
      return Array.from(groups.values());
    }

    function renderMergedCard(group, animate) {
      const s = t();
      const f = group.primary;
      const all = [f, ...group.extras];
      const lr = locRule(f.ruleId, f);
      const decoded = all.find((x) => x.decodedPayload)?.decodedPayload;
      const taint = all.find((x) => x.taintTrace && x.taintTrace.length)?.taintTrace;
      const extraBadges = group.extras.map((e) => {
        const elr = locRule(e.ruleId, e);
        return '<span class="pill" title="' + esc(elr.title) + '">+' + esc(e.ruleId) + '</span>';
      }).join("");

      let ctxHtml = "";
      if (f.sourceContext && f.sourceContext.length) {
        ctxHtml = '<div class="code-frame">' + f.sourceContext.map((c) => {
          const lineHtml = XRAY_MODE ? formatXrayCodeLine(c.text) : esc(c.rawText ?? c.text);
          const cls = c.highlight ? (XRAY_MODE ? " hl" : " hl-normal") : "";
          return '<div class="code-line' + cls + '"><span class="code-ln">' + c.line + '</span><span>' + lineHtml + '</span></div>';
        }).join("") + '</div>';
      } else {
        ctxHtml = '<div class="code-frame"><div class="code-line hl"><span class="code-ln">' + f.line + '</span><span>' + esc(f.evidence) + '</span></div></div>';
      }

      const taintHtml = (XRAY_MODE && taint)
        ? '<div class="taint-box"><strong style="color:var(--chain)">' + esc(s.taintLabel) + '</strong> ' +
          taint.map((st) => '<span class="pill">L' + st.line + ' ' + esc(st.role) + (st.variable ? ':' + esc(st.variable) : '') + '</span>').join(' <span style="color:var(--crit)">──▶</span> ') +
          '</div>'
        : "";

      const ignoreSnippet = JSON.stringify({ ignoreRules: [f.ruleId] });

      return (
        '<div class="finding ' + esc(f.severity) + (animate ? ' xray-flash' : '') + '">' +
          '<div class="f-head">' +
            '<div class="f-left">' +
              '<span class="sev ' + esc(f.severity) + '">' + esc(locSev(f.severity)) + '</span>' +
              '<strong>' + esc(lr.title) + '</strong>' +
              '<span class="pill">' + esc(f.ruleId) + '</span>' +
              extraBadges +
              '<span class="pill">' + esc(lr.owasp) + '</span>' +
            '</div>' +
            '<span class="pill">' + esc(locHarness(f.harness, f.harness)) + ' / ' + esc(f.component) + '</span>' +
          '</div>' +
          '<div class="f-loc">' +
            '<span>' + esc(f.relativePath) + ':' + f.line + '</span>' +
            '<button class="mini-btn" data-ignore="' + esc(ignoreSnippet) + '">' + esc(s.copyIgnore) + '</button>' +
          '</div>' +
          ctxHtml +
          (XRAY_MODE && decoded ? '<div class="decoded"><strong>' + esc(s.decodedLabel) + '</strong> ' + esc(decoded) + '</div>' : '') +
          (!XRAY_MODE && (decoded || f.ruleId.startsWith("AX-STEGO") || f.ruleId === "AX-INJECT-003") ? '<div class="normal-hint">' + esc(s.normalHiddenHint) + '</div>' : '') +
          taintHtml +
          '<div class="f-foot">' +
            '<span><strong>' + esc(s.fixLabel) + '</strong> ' + esc(lr.remediation) + '</span>' +
            '<span class="pill">' + esc(f.cwe) + ' · conf:' + esc(f.confidence) + '</span>' +
          '</div>' +
        '</div>'
      );
    }

    function renderHeroInto(container, rep) {
      const s = t();
      const sum = rep.summary;
      const accent = gradeColor(sum.grade);
      const circ = 2 * Math.PI * 52;
      const offset = circ * (1 - sum.score / 100);
      const cats = Object.entries(sum.categoryCounts).filter(([,v]) => v > 0)
        .map(([k,v]) => '<span class="pill">' + esc(k) + ': ' + v + '</span>').join(" ");
      const tgt = LANG === "zh" && rep.targetLabel === "Local AI Agent Environment" ? "本机 AI Agent 环境" : rep.targetLabel;
      container.innerHTML =
        '<div class="card gauge-card">' +
          '<div class="gauge-wrap">' +
            '<svg viewBox="0 0 120 120">' +
              '<circle cx="60" cy="60" r="52" fill="none" stroke="var(--border)" stroke-width="10"/>' +
              '<circle cx="60" cy="60" r="52" fill="none" stroke="' + accent + '" stroke-width="10" stroke-linecap="round" stroke-dasharray="' + circ.toFixed(2) + '" stroke-dashoffset="' + offset.toFixed(2) + '"/>' +
            '</svg>' +
            '<div class="gauge-center">' +
              '<div class="gauge-grade" style="color:' + accent + '">' + esc(sum.grade) + '</div>' +
              '<div class="gauge-score">' + sum.score + ' / 100</div>' +
            '</div>' +
          '</div>' +
          '<div class="verdict" style="color:' + accent + ';border-color:' + accent + '">' + esc(locVerdict(sum.verdict, rep.mode)) + '</div>' +
        '</div>' +
        '<div class="card">' +
          '<div class="stats-grid">' +
            '<div class="stat"><div class="k">' + esc(s.critical) + '</div><div class="v crit">' + sum.counts.critical + '</div></div>' +
            '<div class="stat"><div class="k">' + esc(s.high) + '</div><div class="v high">' + sum.counts.high + '</div></div>' +
            '<div class="stat"><div class="k">' + esc(s.medium) + '</div><div class="v med">' + sum.counts.medium + '</div></div>' +
            '<div class="stat"><div class="k">' + esc(s.low) + '</div><div class="v low">' + sum.counts.low + '</div></div>' +
          '</div>' +
          '<div class="meta-row">' +
            '<span>' + esc(s.target) + ': <strong>' + esc(tgt) + '</strong></span>' +
            '<span>' + esc(s.files) + ': <strong>' + sum.totalFiles + '</strong></span>' +
            '<span>' + esc(s.components) + ': <strong>' + sum.totalComponents + '</strong></span>' +
            '<span>' + esc(s.time) + ': <strong>' + sum.durationMs + 'ms</strong></span>' +
          '</div>' +
          '<div style="margin-top:10px;display:flex;flex-wrap:wrap;gap:6px">' + cats + '</div>' +
        '</div>';
    }

    function applyStaticTranslations() {
      const s = t();
      document.documentElement.lang = LANG === "zh" ? "zh-CN" : "en";
      document.getElementById("brandVer").textContent = s.verLabel;
      const xBtn = document.getElementById("xrayToggleBtn");
      xBtn.textContent = XRAY_MODE ? s.xrayOn : s.xrayOff;
      xBtn.className = "btn" + (XRAY_MODE ? " xray-on" : "");
      document.getElementById("fixPreviewBtn").textContent = s.fixPreview;
      document.getElementById("rescanBtn").textContent = s.rescan;
      document.getElementById("langBtn").textContent = s.langSwitch;
      document.getElementById("themeBtn").textContent = s.theme;
      document.getElementById("exportBtn").textContent = s.exportJson;
      document.getElementById("tab-overview").textContent = s.tabOverview;
      document.getElementById("tab-gate").textContent = s.tabGate;
      document.getElementById("tab-mcp").textContent = s.tabMcp;
      document.getElementById("tab-lock").textContent = s.tabLock;
      document.getElementById("tab-rules").textContent = s.tabRules;
      document.getElementById("harnessTitle").textContent = s.harnessTitle;
      document.getElementById("clearHarnessBtn").textContent = s.showAll;
      document.getElementById("chainTitle").textContent = s.chainTitle;
      document.getElementById("findingsTitle").textContent = s.findingsTitle;
      document.getElementById("groupToggleBtn").textContent = GROUPED_MODE ? s.groupOn : s.groupOff;
      document.getElementById("searchInput").placeholder = s.searchPh;
      document.getElementById("chip-all").textContent = s.all;
      document.getElementById("chip-critical").textContent = s.critical;
      document.getElementById("chip-high").textContent = s.high;
      document.getElementById("chip-medium").textContent = s.medium;
      document.getElementById("chip-low").textContent = s.low;
      document.getElementById("gateHeading").textContent = s.gateHeading;
      document.getElementById("gateDesc").textContent = s.gateDesc;
      document.getElementById("gateInput").placeholder = s.gatePh;
      document.getElementById("gateBtn").textContent = s.gateBtn;
      document.getElementById("mcpHeading").textContent = s.mcpHeading;
      document.getElementById("mcpDesc").textContent = s.mcpDesc;
      document.getElementById("mcpInput").placeholder = s.mcpPh;
      document.getElementById("mcpBtn").textContent = s.mcpBtn;
      document.getElementById("lockHeading").textContent = s.lockHeading;
      document.getElementById("lockDesc").textContent = s.lockDesc;
      document.getElementById("lockBtn").textContent = s.lockBtn;
      document.getElementById("verifyBtn").textContent = s.verifyBtn;
      document.getElementById("ruleSearch").placeholder = s.ruleSearchPh;
    }

    function bindCopyButtons(container) {
      container.querySelectorAll("[data-ignore]").forEach((btn) => {
        btn.onclick = () => {
          navigator.clipboard?.writeText(btn.dataset.ignore).catch(() => {});
          toast(t().copiedIgnore);
        };
      });
    }

    function renderOverview(animate = false) {
      if (!REPORT) return;
      const s = t();
      const tgt = LANG === "zh" && REPORT.targetLabel === "Local AI Agent Environment" ? "本机 AI Agent 环境" : REPORT.targetLabel;
      document.getElementById("subtitle").textContent = tgt + " · " + REPORT.timestamp;
      renderHeroInto(document.getElementById("heroSection"), REPORT);

      const hGrid = document.getElementById("harnessGrid");
      document.getElementById("clearHarnessBtn").style.display = activeHarness ? "inline-block" : "none";
      hGrid.innerHTML = "";
      REPORT.harnesses.forEach((h) => {
        const total = h.counts.critical + h.counts.high + h.counts.medium + h.counts.low;
        const btn = document.createElement("button");
        btn.className = "h-card" + (activeHarness === h.harness ? " active" : "");
        btn.innerHTML =
          '<div class="h-top"><span class="h-name">' + esc(locHarness(h.harness, h.label)) + '</span>' +
          '<span class="h-grade" style="color:' + gradeColor(h.grade) + '">' + esc(h.grade) + ' · ' + h.score + '</span></div>' +
          '<div class="h-meta"><span>' + h.filesScanned + ' ' + esc(s.filesUnit) + ' · ' + h.componentsCount + ' ' + esc(s.compUnit) + '</span>' +
          '<span>' + (total === 0 ? esc(s.clean) : total + ' ' + esc(s.findingsUnit)) + '</span></div>';
        btn.onclick = () => { activeHarness = activeHarness === h.harness ? null : h.harness; renderOverview(); };
        hGrid.appendChild(btn);
      });

      // Compact 2-column visual kill-chain cards
      const chains = REPORT.findings.filter((f) => f.category === "CHAIN");
      document.getElementById("chainWrap").style.display = chains.length ? "block" : "none";
      const chainList = document.getElementById("chainList");
      chainList.innerHTML = chains.map((c) => {
        const lr = locRule(c.ruleId, c);
        const parts = c.evidence.split(/\\s*(?:-->|\\+)\\s*/);
        const flowHtml = parts.map((p) => '<span class="chain-node">' + esc(p) + '</span>').join('<span class="chain-arrow">──▶</span>');
        return (
          '<div class="chain-card" data-comp="' + esc(c.component) + '">' +
            '<div class="chain-head"><span>⚡ ' + esc(lr.title) + '</span><span class="pill">' + esc(c.ruleId) + '</span></div>' +
            '<div class="chain-flow">' + flowHtml + '</div>' +
          '</div>'
        );
      }).join("");
      chainList.querySelectorAll(".chain-card").forEach((el) => {
        el.onclick = () => {
          document.getElementById("searchInput").value = el.dataset.comp;
          query = el.dataset.comp.toLowerCase();
          renderOverview();
        };
      });

      const nonChains = REPORT.findings.filter((f) => f.category !== "CHAIN").filter((f) => {
        if (activeSev !== "all" && f.severity !== activeSev) return false;
        if (activeHarness && f.harness !== activeHarness) return false;
        if (query) {
          const lr = locRule(f.ruleId, f);
          const hay = (f.ruleId+" "+f.title+" "+lr.title+" "+f.component+" "+f.relativePath+" "+f.evidence+" "+(f.decodedPayload||"")+" "+f.owasp+" "+lr.owasp).toLowerCase();
          if (!hay.includes(query)) return false;
        }
        return true;
      });

      const merged = mergeSameLineFindings(nonChains);
      document.getElementById("visibleCount").textContent = merged.length + " " + s.shown;
      const listEl = document.getElementById("findingsList");

      if (!merged.length) {
        listEl.innerHTML = '<div class="empty">' + (REPORT.findings.length === 0 ? esc(s.cleanEmpty) : esc(s.noMatch)) + '</div>';
        return;
      }

      if (!GROUPED_MODE) {
        listEl.innerHTML = merged.map((g) => renderMergedCard(g, animate)).join("");
      } else {
        const byComp = new Map();
        for (const g of merged) {
          const k = g.primary.harness + " › " + g.primary.component;
          if (!byComp.has(k)) byComp.set(k, []);
          byComp.get(k).push(g);
        }
        let html = "";
        for (const [k, items] of byComp.entries()) {
          const onlyLow = items.every((g) => g.primary.severity === "low" || g.primary.severity === "info");
          const collapsed = onlyLow && items.length >= 4;
          const highest = items[0].primary.severity;
          html +=
            '<div class="comp-group' + (collapsed ? ' collapsed' : '') + '">' +
              '<div class="comp-hdr">' +
                '<span>▸ ' + esc(k) + ' <span class="sev ' + esc(highest) + '" style="margin-left:6px">' + items.length + '</span></span>' +
                '<span class="pill">' + (collapsed ? (LANG === "zh" ? "点击展开低危" : "click to expand") : "▾") + '</span>' +
              '</div>' +
              '<div class="comp-body">' + items.map((g) => renderMergedCard(g, animate)).join("") + '</div>' +
            '</div>';
        }
        listEl.innerHTML = html;
        listEl.querySelectorAll(".comp-hdr").forEach((hdr) => {
          hdr.onclick = () => hdr.parentElement.classList.toggle("collapsed");
        });
      }
      bindCopyButtons(listEl);
    }

    function renderRules() {
      const s = t();
      const q = (document.getElementById("ruleSearch").value || "").trim().toLowerCase();
      const filtered = RULES.filter((r) => {
        const lr = locRule(r.id, r);
        return !q || (r.id+" "+r.title+" "+lr.title+" "+r.category+" "+r.owasp+" "+lr.owasp+" "+r.cwe+" "+r.description+" "+lr.description).toLowerCase().includes(q);
      });
      document.getElementById("rulesList").innerHTML = filtered.map((r) => {
        const lr = locRule(r.id, r);
        return (
          '<div class="finding ' + esc(r.severity) + '">' +
            '<div class="f-head"><div class="f-left">' +
              '<span class="sev ' + esc(r.severity) + '">' + esc(locSev(r.severity)) + '</span>' +
              '<strong>' + esc(r.id) + ' · ' + esc(lr.title) + '</strong>' +
              '<span class="pill">' + esc(r.category) + '</span>' +
            '</div><span class="pill">' + esc(lr.owasp) + ' · ' + esc(r.cwe) + '</span></div>' +
            '<div style="font-size:13px;color:var(--muted);margin-top:6px">' + esc(lr.description) + '</div>' +
            '<div style="font-size:12px;color:var(--ok);margin-top:6px"><strong>' + esc(s.remLabel) + '</strong> ' + esc(lr.remediation) + '</div>' +
          '</div>'
        );
      }).join("");
    }

    function renderGateReport(data) {
      LAST_GATE_REPORT = data;
      const out = document.getElementById("gateResult");
      const heroDiv = document.createElement("div");
      heroDiv.className = "hero";
      renderHeroInto(heroDiv, data);
      out.innerHTML = "";
      out.appendChild(heroDiv);
      const merged = mergeSameLineFindings(data.findings.filter((f) => f.category !== "CHAIN"));
      const listDiv = document.createElement("div");
      listDiv.style.marginTop = "14px";
      listDiv.innerHTML = merged.length
        ? merged.map((g) => renderMergedCard(g, false)).join("")
        : '<div class="empty">' + esc(t().gateClean) + '</div>';
      out.appendChild(listDiv);
      bindCopyButtons(listDiv);
    }

    function startLiveScanStream() {
      const banner = document.getElementById("scanBanner");
      const statusTxt = document.getElementById("scanStatusText");
      const fill = document.getElementById("scanProgressFill");
      banner.classList.add("show");
      fill.style.width = "12%";
      statusTxt.textContent = LANG === "zh" ? "⚡ 正在发现本机 AI Agent 工具…" : "⚡ Discovering installed AI harnesses…";

      const es = new EventSource("/api/scan-stream");
      es.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.type === "progress") {
          const p = msg.data;
          if (p.phase === "scanning-harness" && p.totalHarnesses) {
            const pct = Math.min(95, Math.round((p.completedHarnesses / p.totalHarnesses) * 90) + 5);
            fill.style.width = pct + "%";
            statusTxt.textContent = (LANG === "zh" ? "⚡ 已扫描: " : "⚡ Scanned: ") + p.label + " (" + p.filesScanned + ")";
          }
        } else if (msg.type === "done") {
          fill.style.width = "100%";
          REPORT = msg.report;
          renderOverview(true);
          if (fixState && (fixState.phase === "done" || fixState.phase === "scanFailed")) {
            fixState = { phase: "done", data: fixState.data, remaining: REPORT.findings.length };
            renderFix();
          }
          setTimeout(() => banner.classList.remove("show"), 450);
          es.close();
        }
      };
      es.onerror = async () => {
        es.close();
        const r = await fetch("/api/report");
        REPORT = await r.json();
        renderOverview(false);
        banner.classList.remove("show");
      };
    }

    async function loadInitial() {
      applyStaticTranslations();
      const rulesRes = await fetch("/api/rules");
      RULES = await rulesRes.json();
      renderRules();

      const statusRes = await fetch("/api/status");
      const st = await statusRes.json();
      if (st.ready) {
        const repRes = await fetch("/api/report");
        REPORT = await repRes.json();
        renderOverview(false);
      } else {
        startLiveScanStream();
      }
    }

    document.getElementById("xrayToggleBtn").onclick = () => {
      XRAY_MODE = !XRAY_MODE;
      applyStaticTranslations();
      renderOverview(XRAY_MODE);
      if (LAST_GATE_REPORT) renderGateReport(LAST_GATE_REPORT);
    };
    document.getElementById("groupToggleBtn").onclick = () => {
      GROUPED_MODE = !GROUPED_MODE;
      applyStaticTranslations();
      renderOverview(false);
    };
    document.getElementById("langBtn").onclick = () => {
      LANG = LANG === "zh" ? "en" : "zh";
      localStorage.setItem("agent-xray-lang", LANG);
      applyStaticTranslations();
      if (fixState) renderFix();
      renderOverview(false);
      renderRules();
      if (LAST_GATE_REPORT) renderGateReport(LAST_GATE_REPORT);
    };
    document.querySelectorAll(".tab").forEach((el) => {
      el.onclick = () => {
        document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
        document.querySelectorAll(".view").forEach((x) => x.classList.remove("active"));
        el.classList.add("active");
        document.getElementById("view-" + el.dataset.tab).classList.add("active");
      };
    });
    document.querySelectorAll(".chip").forEach((c) => {
      c.onclick = () => {
        document.querySelectorAll(".chip").forEach((x) => x.classList.remove("active"));
        c.classList.add("active");
        activeSev = c.dataset.sev;
        renderOverview(false);
      };
    });
    document.getElementById("searchInput").oninput = (e) => { query = e.target.value.trim().toLowerCase(); renderOverview(false); };
    document.getElementById("ruleSearch").oninput = renderRules;
    document.getElementById("clearHarnessBtn").onclick = () => { activeHarness = null; renderOverview(false); };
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
    document.getElementById("rescanBtn").onclick = () => startLiveScanStream();

    const fixReasonZh = ${escapeJsonForScript(FIX_REASON_ZH)};

    function fixDescription(action) {
      if (LANG !== "zh") return action.description;
      if (action.kind === "pin-mcp-package") return action.description.replace(/^Pin MCP /, "锁定 MCP ");
      const tag = /^Strip ([0-9]+) hidden Unicode tag codepoint[(]s[)] on line ([0-9]+)$/.exec(action.description);
      return tag ? "移除第 " + tag[2] + " 行的 " + tag[1] + " 个隐藏 Unicode 标签字符" : action.description;
    }

    function renderFix() {
      const panel = document.getElementById("fixPanel");
      const preview = document.getElementById("fixPreviewBtn");
      const { phase, data, error, remaining } = fixState;
      const s = t();
      const busy = ["previewing", "applying", "scanning"].includes(phase);
      preview.disabled = busy;
      preview.setAttribute("aria-expanded", "true");
      panel.classList.add("show");
      const actions = data ? data.actions.filter((a) => data.dryRun || a.applied) : [];
      const heading = phase === "previewing" ? s.fixLoading : phase === "applying" ? s.fixApplying :
        phase === "failed" ? s.fixError : data.dryRun ? (actions.length ? s.fixReady : s.fixNone) : s.fixDone;
      let html = '<strong id="fixHeading">' + esc(heading) + '</strong>';
      if (data) {
        if (actions.length || !data.dryRun) html += ' · ' + actions.length;
        if (!data.dryRun) html += ' · ' + esc(s.fixFiles) + ' ' + data.filesModified;
        if (actions.length) {
          html += '<ul>' + actions.map((a) => '<li><code>' + esc(a.relativePath) + '</code> — ' + esc(fixDescription(a)) + '</li>').join("") + '</ul>';
          html += '<p>' + esc(s.fixBackupNote) + '</p>';
        }
        const backups = [...new Set(actions.map((a) => a.backupPath).filter(Boolean))];
        if (backups.length) html += '<strong>' + esc(s.fixBackups) + '</strong><ul>' + backups.map((p) => '<li><code>' + esc(p) + '</code></li>').join("") + '</ul>';
        const manual = data.manualReview;
        if (manual.length) {
          html += '<strong>' + esc(s.fixReview) + ' · ' + manual.length + '</strong><ul>' + manual.map((m) =>
            '<li><code>' + esc(m.relativePath) + ':' + esc(m.line) + '</code> · ' + esc(m.ruleId) + ' — ' +
            esc(LANG === "zh" ? (fixReasonZh[m.reason] || m.reason) : m.reason) + '</li>').join("") + '</ul>';
        }
        if (data.dryRun) html += '<p>' + esc(s.fixScope) + '</p>';
        if (remaining != null) html += '<p>' + esc(s.fixRemaining) + ' · <strong>' + remaining + '</strong></p>';
      }
      if (phase === "scanning") html += '<p>' + esc(s.fixScanning) + '</p>';
      if (error) html += '<p role="alert">' + (phase === "scanFailed" ? esc(s.fixScanError) + ' ' : '') + esc(error) + '</p>';
      if (phase === "ready" && actions.length) html += '<button class="btn primary" id="applyFixNowBtn">' + esc(s.fixApplyBtn) + '</button> ';
      if (!busy) html += '<button class="mini-btn" id="closeFixBtn">' + esc(s.fixClose) + '</button>';
      panel.innerHTML = html;
      const apply = document.getElementById("applyFixNowBtn");
      if (apply) apply.onclick = () => runFix(true);
      const close = document.getElementById("closeFixBtn");
      if (close) close.onclick = () => {
        fixState = null;
        panel.classList.remove("show");
        preview.setAttribute("aria-expanded", "false");
        preview.focus();
      };
    }

    async function runFix(apply) {
      document.getElementById("tab-overview").click();
      fixState = { phase: apply ? "applying" : "previewing", data: null };
      renderFix();
      document.getElementById("fixPanel").focus();
      try {
        const res = await fetch("/api/fix", {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ apply }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || res.statusText);
        fixState = { phase: apply ? "scanning" : "ready", data };
        if (apply) {
          renderFix();
          const scan = await fetch("/api/scan", { method: "POST" });
          const report = await scan.json();
          if (!scan.ok) throw new Error(report.error || scan.statusText);
          REPORT = report;
          fixState = { phase: "done", data, remaining: report.findings.length };
          renderOverview(false);
        }
      } catch (err) {
        fixState = { ...fixState, phase: fixState.data ? "scanFailed" : "failed", error: err.message };
      }
      renderFix();
    }

    document.getElementById("fixPreviewBtn").onclick = () => runFix(false);

    document.getElementById("gateBtn").onclick = async () => {
      const target = document.getElementById("gateInput").value.trim();
      if (!target) return toast(LANG === "zh" ? "请输入 GitHub 仓库、npm:包名、URL 或本地目录" : "Enter a GitHub repo, npm:<pkg>, URL, or local path");
      const btn = document.getElementById("gateBtn");
      const out = document.getElementById("gateResult");
      btn.disabled = true; btn.textContent = t().gateRunning;
      out.innerHTML = '<div class="empty">' + esc(t().gateLoading) + '</div>';
      try {
        const res = await fetch("/api/check", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Check failed");
        renderGateReport(data);
      } catch (err) {
        out.innerHTML = '<div class="empty" style="color:var(--crit)">Error: ' + esc(err.message) + '</div>';
      } finally {
        btn.disabled = false; btn.textContent = t().gateBtn;
      }
    };

    document.getElementById("mcpBtn").onclick = async () => {
      const target = document.getElementById("mcpInput").value.trim();
      if (!target) return toast(LANG === "zh" ? "请输入 MCP 启动命令或 HTTP URL" : "Enter an MCP command or HTTP URL");
      const btn = document.getElementById("mcpBtn");
      const out = document.getElementById("mcpResult");
      btn.disabled = true; btn.textContent = t().mcpRunning;
      out.innerHTML = '<div class="empty">' + esc(t().mcpLoading) + '</div>';
      try {
        const res = await fetch("/api/inspect-mcp", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Probe failed");
        const toolsHtml = data.tools.map((tl) =>
          '<div class="finding ' + (tl.findingCount ? 'critical' : 'low') + '">' +
            '<div class="f-head"><div class="f-left"><strong>' + esc(tl.name) + '</strong><span class="pill">params: ' + esc(tl.params.join(", ") || "none") + '</span></div>' +
            '<span class="pill">' + (tl.findingCount ? tl.findingCount + ' findings' : '✓ clean') + '</span></div>' +
            '<div style="font-size:12.5px;color:var(--muted);margin-top:6px">' + esc(tl.description || "(no description)") + '</div>' +
          '</div>'
        ).join("");
        const findingsHtml = mergeSameLineFindings(data.findings).map((g) => renderMergedCard(g, true)).join("");
        out.innerHTML =
          '<div class="card" style="margin-bottom:14px">' +
            '<strong>🔌 ' + esc(data.serverName) + '</strong> <span class="pill">' + esc(data.transport) + '</span> ' +
            '<span class="pill" style="color:' + gradeColor(data.grade) + '">' + esc(data.grade) + ' · ' + data.score + '/100</span> ' +
            '<span class="pill">' + data.toolsCount + ' tools · ' + data.durationMs + 'ms</span>' +
          '</div>' + findingsHtml + toolsHtml;
      } catch (err) {
        out.innerHTML = '<div class="empty" style="color:var(--crit)">Error: ' + esc(err.message) + '</div>';
      } finally {
        btn.disabled = false; btn.textContent = t().mcpBtn;
      }
    };

    document.getElementById("lockBtn").onclick = async () => {
      const res = await fetch("/api/lock", { method: "POST" });
      const data = await res.json();
      document.getElementById("lockResult").innerHTML =
        '<div class="card"><strong style="color:var(--ok)">' + esc(t().lockCreated) + '</strong>' +
        '<div style="margin-top:6px;font-size:13px;color:var(--muted)"><strong>' + data.entries + '</strong> · <code>' + esc(data.lockPath) + '</code> · ' + esc(data.createdAt) + '</div></div>';
      toast(t().lockCreated + " (" + data.entries + ")");
    };
    document.getElementById("verifyBtn").onclick = async () => {
      const s = t();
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
            esc(data.rugPullSuspected ? s.rugPull : totalChanges ? s.driftFound : s.integrityOk) +
          '</strong>' +
          '<div style="margin-top:8px;font-size:13px;color:var(--muted)">' +
            esc(s.unchanged) + ': <strong>' + data.unchangedCount + '</strong> · ' +
            esc(s.added) + ': <strong>' + data.added.length + '</strong> · ' +
            esc(s.modified) + ': <strong>' + data.modified.length + '</strong> · ' +
            esc(s.removed) + ': <strong>' + data.removed.length + '</strong></div>' +
        '</div>';
    };

    loadInitial();
  </script>
</body>
</html>`;
}

/**
 * Starts the local zero-dependency interactive Web UI (`agent-xray ui`) bound strictly to 127.0.0.1.
 * Binds immediately (<50ms) and streams scan progress over SSE so users never stare at a frozen terminal.
 */
export async function startUiServer(options: UiServerOptions = {}): Promise<UiServerHandle> {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4319;
  const defaultLocale: Locale = options.defaultLocale ?? "en";
  const urlHost = host.includes(":") ? `[${host}]` : host.toLowerCase();
  const allowedHosts = new Set([urlHost]);
  if (host === "127.0.0.1" || host === "::1") allowedHosts.add("localhost");

  let currentReport: ScanReport | null = options.initialReport ?? null;
  let pendingScan: Promise<ScanReport> | null = null;
  const sseClients = new Set<http.ServerResponse>();

  const broadcastSse = (payload: unknown) => {
    const line = `data: ${JSON.stringify(payload)}\n\n`;
    for (const client of sseClients) {
      try {
        client.write(line);
      } catch {
        sseClients.delete(client);
      }
    }
  };

  const triggerScan = (): Promise<ScanReport> => {
    if (pendingScan) return pendingScan;
    pendingScan = scan({
      ...(options.scanOptions ?? { mode: "local" }),
      onProgress: (ev: ScanProgressEvent) => {
        broadcastSse({ type: "progress", data: ev });
      },
    })
      .then((rep) => {
        currentReport = rep;
        broadcastSse({ type: "done", report: rep });
        return rep;
      })
      .finally(() => {
        pendingScan = null;
      });
    return pendingScan;
  };

  const server = http.createServer(async (req, res) => {
    const portSuffix = req.socket.localPort === 80 ? "" : `:${req.socket.localPort}`;
    const authority = req.headers.host?.toLowerCase();
    const origin = req.headers.origin;
    const site = req.headers["sec-fetch-site"];
    if (![...allowedHosts].some((name) => authority === name + portSuffix) ||
        (origin !== undefined && origin !== `http://${authority}`) ||
        (site !== undefined && site !== "same-origin" && site !== "none")) {
      sendJson(res, 403, { error: "Use the local dashboard URL for this request." });
      return;
    }

    try {
      const pathname = new URL(req.url ?? "/", `http://${authority}`).pathname;
      const method = req.method ?? "GET";
      if (method === "GET" && pathname === "/") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
        res.end(renderLiveUiHtml(defaultLocale));
        return;
      }
      if (method === "GET" && pathname === "/api/health") {
        sendJson(res, 200, { ok: true, version: TOOL_VERSION });
        return;
      }
      if (method === "GET" && pathname === "/api/status") {
        sendJson(res, 200, { ready: Boolean(currentReport), scanning: Boolean(pendingScan) });
        return;
      }
      if (method === "GET" && pathname === "/api/report") {
        const rep = currentReport ?? (await triggerScan());
        sendJson(res, 200, rep);
        return;
      }
      if (method === "GET" && pathname === "/api/scan-stream") {
        res.writeHead(200, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });
        sseClients.add(res);
        req.on("close", () => sseClients.delete(res));
        void triggerScan();
        return;
      }
      if (method === "GET" && pathname === "/api/rules") {
        sendJson(res, 200, getAllRules());
        return;
      }
      if (method === "POST" && pathname === "/api/scan") {
        const rep = await triggerScan();
        sendJson(res, 200, rep);
        return;
      }
      if (method === "POST" && pathname === "/api/fix") {
        const body = await readJsonBody(req);
        const apply = body.apply === true;
        const rep = currentReport ?? (await triggerScan());
        const summary = await applySafeFixes(rep, { dryRun: !apply, pinOnline: options.pinOnline });
        sendJson(res, 200, summary);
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
      if (method === "POST" && pathname === "/api/inspect-mcp") {
        const body = await readJsonBody(req);
        const target = typeof body.target === "string" ? body.target.trim() : "";
        if (!target) {
          sendJson(res, 400, { error: "Missing required `target` field." });
          return;
        }
        const rep = /^https?:\/\//i.test(target)
          ? await inspectHttpMcp({ url: target })
          : await inspectStdioMcp(splitCommandLine(target));
        sendJson(res, 200, rep);
        return;
      }
      if (method === "POST" && pathname === "/api/lock") {
        const { lockPath, snapshot } = createLockfile({
          paths: options.scanOptions?.paths,
          cwd: options.scanOptions?.cwd,
          includeGlobal: options.scanOptions?.includeGlobal,
          harnesses: options.scanOptions?.harnesses,
        });
        sendJson(res, 200, { lockPath, entries: snapshot.entries.length, createdAt: snapshot.createdAt });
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

  // Bind immediately (<50ms) and kick off initial background scan asynchronously!
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve());
  });
  if (!currentReport) {
    void triggerScan();
  }

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  return {
    url: `http://${urlHost}:${actualPort}`,
    port: actualPort,
    close: () =>
      new Promise<void>((resolve, reject) => {
        for (const c of sseClients) {
          try {
            c.end();
          } catch {
            // Ignore
          }
        }
        sseClients.clear();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
