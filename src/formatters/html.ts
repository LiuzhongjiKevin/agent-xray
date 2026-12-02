import { HARNESS_LABELS_ZH, RULE_ZH, type Locale } from "../i18n.js";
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
 * Generates a self-contained, zero-dependency, offline interactive HTML X-Ray Security Dashboard
 * with instant English / Simplified Chinese switching.
 */
export function formatHtmlReport(report: ScanReport, defaultLocale: Locale = "en"): string {
  const s = report.summary;
  const embedded = escapeJsonForScript(report);
  const embeddedI18n = escapeJsonForScript({
    defaultLocale,
    ruleZh: RULE_ZH,
    harnessZh: HARNESS_LABELS_ZH,
  });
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
<html lang="${defaultLocale === "zh" ? "zh-CN" : "en"}" data-theme="dark">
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
    * { box-sizing: border-box; scrollbar-width: thin; scrollbar-color: #263858 #09101d; }
    ::-webkit-scrollbar { width: 7px; height: 7px; }
    ::-webkit-scrollbar-track { background: #09101d; border-radius: 999px; }
    ::-webkit-scrollbar-thumb { background: #263858; border-radius: 999px; }
    ::-webkit-scrollbar-thumb:hover { background: var(--cyan); }
    .hidden-chip { display: inline-block; background: rgba(239,68,68,0.2); border: 1px solid rgba(239,68,68,0.55); color: #fca5a5; padding: 0 6px; border-radius: 5px; font-size: 11px; font-weight: 700; margin-left: 4px; }
    [data-theme="light"] .hidden-chip { color: #b91c1c; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", Inter, Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }
    .wrap { max-width: 1220px; margin: 0 auto; padding: 28px 24px 64px; }
    header { display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap; padding-bottom: 20px; border-bottom: 1px solid var(--border); }
    .brand { display: flex; align-items: center; gap: 12px; }
    .logo { width: 38px; height: 38px; border-radius: 10px; background: linear-gradient(135deg, #06b6d4, #3b82f6); display: grid; place-items: center; font-weight: 800; color: #05101c; box-shadow: 0 0 24px rgba(34,211,238,0.28); font-size: 18px; }
    .brand h1 { margin: 0; font-size: 20px; letter-spacing: 0.4px; }
    .brand .sub { font-size: 12.5px; color: var(--muted); }
    .hdr-actions { display: flex; gap: 10px; align-items: center; }
    .btn { background: var(--surface); color: var(--text); border: 1px solid var(--border); padding: 7px 13px; border-radius: 8px; font-size: 12.5px; font-weight: 600; cursor: pointer; transition: all 0.15s; }
    .btn:hover { border-color: var(--cyan); color: var(--cyan); }
    .hero { margin-top: 22px; display: grid; grid-template-columns: 270px 1fr; gap: 18px; }
    @media (max-width: 820px) { .hero { grid-template-columns: 1fr; } }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px; }
    .gauge-card { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; }
    .gauge-wrap { position: relative; width: 132px; height: 132px; }
    .gauge-wrap svg { transform: rotate(-90deg); width: 132px; height: 132px; }
    .gauge-center { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; }
    .gauge-grade { font-size: 36px; font-weight: 800; line-height: 1; color: var(--accent); }
    .gauge-score { font-size: 12.5px; color: var(--muted); margin-top: 4px; font-weight: 600; }
    .verdict { margin-top: 14px; padding: 4px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: 0.6px; background: color-mix(in srgb, var(--accent) 16%, transparent); color: var(--accent); border: 1px solid color-mix(in srgb, var(--accent) 45%, transparent); }
    .stats-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
    @media (max-width: 640px) { .stats-grid { grid-template-columns: repeat(2, 1fr); } }
    .stat { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
    .stat .k { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }
    .stat .v { font-size: 24px; font-weight: 800; margin-top: 2px; }
    .v.crit { color: var(--crit); } .v.high { color: var(--high); } .v.med { color: var(--med); } .v.low { color: var(--low); }
    .meta-row { display: flex; flex-wrap: wrap; gap: 18px; font-size: 12.5px; color: var(--muted); padding-top: 10px; border-top: 1px solid var(--border); }
    .meta-row strong { color: var(--text); }
    .section-title { margin: 28px 0 12px; font-size: 13px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); font-weight: 700; display: flex; align-items: center; justify-content: space-between; }
    .harness-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 12px; }
    .h-card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; cursor: pointer; transition: all 0.15s; text-align: left; color: var(--text); }
    .h-card:hover, .h-card.active { border-color: var(--cyan); box-shadow: 0 0 0 1px var(--cyan); }
    .h-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }
    .h-name { font-weight: 700; font-size: 13.5px; }
    .h-grade { font-size: 11.5px; font-weight: 800; padding: 2px 8px; border-radius: 6px; background: var(--surface-2); }
    .h-meta { font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; }
    .chain-box { border: 1px solid color-mix(in srgb, var(--chain) 55%, var(--border)); background: linear-gradient(135deg, color-mix(in srgb, var(--chain) 10%, var(--surface)), var(--surface)); border-radius: 12px; padding: 16px 18px; margin-bottom: 12px; }
    .chain-title { font-weight: 700; color: var(--chain); font-size: 14px; display: flex; gap: 10px; align-items: center; }
    .toolbar { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
    .search { flex: 1; min-width: 220px; background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 9px; padding: 8px 13px; font-size: 13px; outline: none; }
    .search:focus { border-color: var(--cyan); }
    .chip { background: var(--surface); color: var(--muted); border: 1px solid var(--border); padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; cursor: pointer; transition: all 0.15s; }
    .chip.active { color: var(--text); border-color: var(--cyan); background: color-mix(in srgb, var(--cyan) 14%, var(--surface)); }
    .finding { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--border); border-radius: 11px; padding: 15px 18px; margin-bottom: 10px; }
    .finding.critical { border-left-color: var(--crit); } .finding.high { border-left-color: var(--high); }
    .finding.medium { border-left-color: var(--med); } .finding.low { border-left-color: var(--low); }
    .f-head { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; }
    .f-left { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .sev { font-size: 11px; font-weight: 800; padding: 2px 7px; border-radius: 5px; text-transform: uppercase; letter-spacing: 0.4px; }
    .sev.critical { background: rgba(239,68,68,0.18); color: var(--crit); }
    .sev.high { background: rgba(249,115,22,0.18); color: var(--high); }
    .sev.medium { background: rgba(245,158,11,0.18); color: var(--med); }
    .sev.low { background: rgba(56,189,248,0.18); color: var(--low); }
    .f-title { font-weight: 700; font-size: 14px; }
    .pill { font-size: 11px; padding: 2px 8px; border-radius: 6px; background: var(--surface-2); color: var(--muted); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .f-loc { margin-top: 6px; font-size: 12.5px; color: var(--cyan); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .code { margin-top: 8px; background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 8px 0; font-size: 12px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .decoded { margin-top: 8px; background: rgba(239,68,68,0.09); border: 1px solid rgba(239,68,68,0.38); border-radius: 8px; padding: 9px 12px; font-size: 12.5px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; color: #fca5a5; }
    [data-theme="light"] .decoded { color: #b91c1c; }
    .f-foot { margin-top: 10px; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; font-size: 12px; color: var(--muted); }
    .empty { text-align: center; padding: 48px 24px; background: var(--surface); border: 1px dashed var(--border); border-radius: 14px; color: var(--muted); }
    footer { margin-top: 40px; padding-top: 18px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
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
        <button class="btn" id="xrayBtn" style="border-color:var(--cyan);color:var(--cyan)"></button>
        <button class="btn" id="langBtn"></button>
        <button class="btn" id="themeBtn"></button>
        <button class="btn" id="exportBtn"></button>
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
        <div class="verdict" id="verdictPill"></div>
      </div>

      <div class="card">
        <div class="stats-grid">
          <div class="stat"><div class="k" id="lbl-crit"></div><div class="v crit">${s.counts.critical}</div></div>
          <div class="stat"><div class="k" id="lbl-high"></div><div class="v high">${s.counts.high}</div></div>
          <div class="stat"><div class="k" id="lbl-med"></div><div class="v med">${s.counts.medium}</div></div>
          <div class="stat"><div class="k" id="lbl-low"></div><div class="v low">${s.counts.low}</div></div>
        </div>
        <div class="meta-row" id="metaRow"></div>
        <div id="catBar" style="margin-top:14px;display:flex;flex-wrap:wrap;gap:8px;"></div>
      </div>
    </section>

    <div id="harnessSection">
      <div class="section-title">
        <span id="harnessTitle"></span>
        <button class="btn" id="clearHarnessBtn" style="display:none;padding:3px 9px;font-size:11px"></button>
      </div>
      <div class="harness-grid" id="harnessGrid"></div>
    </div>

    <div id="chainSection" style="display:none">
      <div class="section-title"><span id="chainTitle"></span></div>
      <div id="chainList"></div>
    </div>

    <div class="section-title">
      <span id="findingsTitle"></span>
      <span id="visibleCount" style="font-weight:500"></span>
    </div>
    <div class="toolbar">
      <input class="search" id="searchInput" />
      <button class="chip active" data-sev="all" id="chip-all"></button>
      <button class="chip" data-sev="critical" id="chip-critical"></button>
      <button class="chip" data-sev="high" id="chip-high"></button>
      <button class="chip" data-sev="medium" id="chip-medium"></button>
      <button class="chip" data-sev="low" id="chip-low"></button>
    </div>
    <div id="findingsList"></div>

    <footer id="footerBar"></footer>
  </div>

  <script id="xray-data" type="application/json">${embedded}</script>
  <script id="xray-i18n" type="application/json">${embeddedI18n}</script>
  <script>
    const REPORT = JSON.parse(document.getElementById("xray-data").textContent);
    const I18N = JSON.parse(document.getElementById("xray-i18n").textContent);
    const STR = {
      en: {
        langBtn: "🌐 简体中文", themeBtn: "Toggle Theme", exportBtn: "Download JSON",
        critical: "Critical", high: "High", medium: "Medium", low: "Low", all: "All",
        filesScanned: "Files scanned", components: "Components", harnesses: "Harnesses", scanTime: "Scan time", mode: "Mode",
        harnessTitle: "Harness Inventory (click to filter)", showAll: "Show All Harnesses",
        chainTitle: "Cross-File Kill Chains Detected", findingsTitle: "Findings Inspector",
        searchPh: "Search rule ID, component, file path, OWASP, or evidence...",
        clean: "✓ clean", findingsUnit: "findings", shown: "shown",
        decodedLabel: "X-RAY DECODED PAYLOAD:", remLabel: "Remediation:",
        cleanEmpty: "✅ Clean scan — no security findings detected.",
        noMatch: "No findings match the current filter.",
        footerL: "Generated offline by agent-xray · Zero telemetry · Zero execution during inspection",
        footerR: "OWASP Agentic Top 10 (2026) aligned",
        verdicts: {
          SAFE_local: "HEALTHY", SAFE_check: "LOW ASSESSED RISK", LOW_RISK: "LOW RISK",
          REVIEW: "REVIEW RECOMMENDED", HIGH_RISK: "HIGH RISK — AUDIT REQUIRED",
          DO_NOT_INSTALL_local: "CRITICAL RISKS FOUND", DO_NOT_INSTALL_check: "DO NOT INSTALL"
        }
      },
      zh: {
        langBtn: "🌐 English", themeBtn: "切换主题", exportBtn: "下载 JSON",
        critical: "严重", high: "高危", medium: "中危", low: "低危", all: "全部",
        filesScanned: "已扫描文件", components: "组件数", harnesses: "AI 工具数", scanTime: "耗时", mode: "模式",
        harnessTitle: "已检测 AI 工具清单（点击筛选）", showAll: "显示全部工具",
        chainTitle: "跨文件攻击链（Kill Chain）", findingsTitle: "风险详情审查器",
        searchPh: "搜索规则 ID、组件名、文件路径、OWASP 分类或解码内容…",
        clean: "✓ 安全", findingsUnit: "条风险", shown: "已显示",
        decodedLabel: "X光解码隐藏原文:", remLabel: "修复建议:",
        cleanEmpty: "✅ 扫描通过 — 未检测到任何安全风险。",
        noMatch: "当前筛选条件下无匹配风险项。",
        footerL: "由 agent-xray 纯离线生成 · 零数据上报 · 全程零代码执行",
        footerR: "对齐 OWASP Agentic Top 10 (2026)",
        verdicts: {
          SAFE_local: "状态健康", SAFE_check: "规则评估 · 低风险", LOW_RISK: "低风险",
          REVIEW: "建议人工复核", HIGH_RISK: "高风险 · 请先审计",
          DO_NOT_INSTALL_local: "发现严重风险", DO_NOT_INSTALL_check: "禁止安装"
        }
      }
    };

    let LANG = I18N.defaultLocale || (navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en");
    let XRAY = true;
    let activeSev = "all";
    let activeHarness = null;
    let query = "";

    const t = () => STR[LANG] || STR.en;
    const esc = (str) => String(str ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
    const fmtXray = (lineText) => {
      return esc(lineText).replace(/\\[HIDDEN_UNICODE_TAGS:(\\d+)\\]/g, (_, cnt) => {
        return '<span class="hidden-chip">' + esc(LANG === "zh" ? ("⚡ " + cnt + " 个隐形 Unicode Tag 字符") : ("⚡ " + cnt + " hidden Unicode Tags")) + '</span>';
      });
    };
    const locHarness = (h, fb) => LANG === "zh" ? (I18N.harnessZh[h] || fb) : fb;
    const locRule = (id, fb) => {
      if (LANG !== "zh") return fb;
      const z = I18N.ruleZh[id];
      return z ? { ...fb, title: z.title, owasp: z.owasp, remediation: z.remediation } : fb;
    };

    const catBar = document.getElementById("catBar");
    Object.entries(REPORT.summary.categoryCounts).forEach(([k, v]) => {
      if (!v) return;
      const el = document.createElement("span");
      el.className = "pill";
      el.textContent = k + ": " + v;
      catBar.appendChild(el);
    });

    function renderAll() {
      const s = t();
      const sum = REPORT.summary;
      document.documentElement.lang = LANG === "zh" ? "zh-CN" : "en";
      document.getElementById("xrayBtn").textContent = XRAY
        ? (LANG === "zh" ? "⚡ X 光透视：已开" : "⚡ X-Ray: ON")
        : (LANG === "zh" ? "👁 正常视角" : "👁 Normal View");
      document.getElementById("langBtn").textContent = s.langBtn;
      document.getElementById("themeBtn").textContent = s.themeBtn;
      document.getElementById("exportBtn").textContent = s.exportBtn;
      document.getElementById("lbl-crit").textContent = s.critical;
      document.getElementById("lbl-high").textContent = s.high;
      document.getElementById("lbl-med").textContent = s.medium;
      document.getElementById("lbl-low").textContent = s.low;
      document.getElementById("verdictPill").textContent =
        s.verdicts[sum.verdict + "_" + REPORT.mode] || s.verdicts[sum.verdict] || sum.verdict.replace(/_/g, " ");
      document.getElementById("metaRow").innerHTML =
        '<span>' + esc(s.filesScanned) + ': <strong>' + sum.totalFiles + '</strong></span>' +
        '<span>' + esc(s.components) + ': <strong>' + sum.totalComponents + '</strong></span>' +
        '<span>' + esc(s.harnesses) + ': <strong>' + sum.harnessesDetected + '</strong></span>' +
        '<span>' + esc(s.scanTime) + ': <strong>' + sum.durationMs + 'ms</strong></span>' +
        '<span>' + esc(s.mode) + ': <strong>' + esc(REPORT.mode) + '</strong></span>';
      document.getElementById("harnessTitle").textContent = s.harnessTitle;
      document.getElementById("clearHarnessBtn").textContent = s.showAll;
      document.getElementById("chainTitle").textContent = s.chainTitle;
      document.getElementById("findingsTitle").textContent = s.findingsTitle;
      document.getElementById("searchInput").placeholder = s.searchPh;
      document.getElementById("chip-all").textContent = s.all;
      document.getElementById("chip-critical").textContent = s.critical;
      document.getElementById("chip-high").textContent = s.high;
      document.getElementById("chip-medium").textContent = s.medium;
      document.getElementById("chip-low").textContent = s.low;
      document.getElementById("footerBar").innerHTML = '<span>' + esc(s.footerL) + '</span><span>' + esc(s.footerR) + '</span>';

      // Harnesses
      const hGrid = document.getElementById("harnessGrid");
      const clearHBtn = document.getElementById("clearHarnessBtn");
      hGrid.innerHTML = "";
      if (!REPORT.harnesses.length) {
        document.getElementById("harnessSection").style.display = "none";
      } else {
        clearHBtn.style.display = activeHarness ? "inline-block" : "none";
        REPORT.harnesses.forEach((h) => {
          const btn = document.createElement("button");
          btn.className = "h-card" + (activeHarness === h.harness ? " active" : "");
          const total = h.counts.critical + h.counts.high + h.counts.medium + h.counts.low;
          const gColor = h.grade === "A" ? "var(--ok)" : h.grade === "B" ? "var(--cyan)" : h.grade === "C" ? "var(--med)" : "var(--crit)";
          btn.innerHTML =
            '<div class="h-top"><span class="h-name">' + esc(locHarness(h.harness, h.label)) + '</span>' +
            '<span class="h-grade" style="color:' + gColor + '">' + esc(h.grade) + ' · ' + h.score + '</span></div>' +
            '<div class="h-meta"><span>' + h.filesScanned + ' · ' + h.componentsCount + '</span>' +
            '<span>' + (total === 0 ? esc(s.clean) : total + ' ' + esc(s.findingsUnit)) + '</span></div>';
          btn.onclick = () => { activeHarness = activeHarness === h.harness ? null : h.harness; renderAll(); };
          hGrid.appendChild(btn);
        });
      }

      // Kill Chains
      const chains = REPORT.findings.filter((f) => f.category === "CHAIN");
      document.getElementById("chainSection").style.display = chains.length ? "block" : "none";
      document.getElementById("chainList").innerHTML = chains.map((c) => {
        const lr = locRule(c.ruleId, c);
        return (
          '<div class="chain-box">' +
          '<div class="chain-title"><span>⚡ ' + esc(lr.title) + '</span><span class="pill">' + esc(c.ruleId) + '</span><span class="pill">' + esc(c.component) + '</span></div>' +
          '<div class="code" style="padding:10px 12px">' + esc(c.evidence) + '</div>' +
          '<div style="font-size:12.5px;color:var(--muted);margin-top:8px">' + esc(LANG === "zh" ? lr.remediation : (c.contextNote || c.remediation)) + '</div>' +
          '</div>'
        );
      }).join("");

      // Findings
      const list = document.getElementById("findingsList");
      const items = REPORT.findings.filter((f) => {
        if (activeSev !== "all" && f.severity !== activeSev) return false;
        if (activeHarness && f.harness !== activeHarness) return false;
        if (query) {
          const lr = locRule(f.ruleId, f);
          const hay = (f.ruleId+" "+f.title+" "+lr.title+" "+f.component+" "+f.relativePath+" "+f.evidence+" "+(f.decodedPayload||"")+" "+f.owasp+" "+lr.owasp).toLowerCase();
          if (!hay.includes(query)) return false;
        }
        return true;
      });
      document.getElementById("visibleCount").textContent = items.length + " / " + REPORT.findings.length + " " + s.shown;
      if (!items.length) {
        list.innerHTML = '<div class="empty">' + (REPORT.findings.length === 0 ? esc(s.cleanEmpty) : esc(s.noMatch)) + '</div>';
        return;
      }
      list.innerHTML = items.map((f) => {
        const lr = locRule(f.ruleId, f);
        return (
          '<div class="finding ' + esc(f.severity) + '">' +
            '<div class="f-head">' +
              '<div class="f-left">' +
                '<span class="sev ' + esc(f.severity) + '">' + esc(s[f.severity] || f.severity) + '</span>' +
                '<span class="f-title">' + esc(lr.title) + '</span>' +
                '<span class="pill">' + esc(f.ruleId) + '</span>' +
                '<span class="pill">' + esc(lr.owasp) + '</span>' +
              '</div>' +
              '<span class="pill">' + esc(locHarness(f.harness, f.harness)) + ' / ' + esc(f.component) + '</span>' +
            '</div>' +
            '<div class="f-loc">' + esc(f.relativePath) + ':' + f.line + '</div>' +
            (f.sourceContext && f.sourceContext.length
              ? '<div class="code">' + f.sourceContext.map((c) =>
                  '<div style="display:flex;padding:1px 12px;' + (c.highlight && XRAY ? 'background:rgba(239,68,68,0.14);' : '') + '">' +
                  '<span style="width:40px;text-align:right;padding-right:10px;color:var(--muted);user-select:none">' + c.line + '</span>' +
                  '<span>' + (XRAY ? fmtXray(c.text) : esc(c.rawText ?? c.text)) + '</span></div>'
                ).join('') + '</div>'
              : '<div class="code" style="padding:10px 12px">' + esc(f.evidence) + '</div>') +
            (XRAY && f.decodedPayload ? '<div class="decoded"><strong>' + esc(s.decodedLabel) + '</strong> ' + esc(f.decodedPayload) + '</div>' : '') +
            '<div class="f-foot">' +
              '<span><strong>' + esc(s.remLabel) + '</strong> ' + esc(lr.remediation) + '</span>' +
              '<span class="pill">' + esc(f.cwe) + ' · conf:' + esc(f.confidence) + '</span>' +
            '</div>' +
          '</div>'
        );
      }).join("");
    }

    document.getElementById("xrayBtn").onclick = () => { XRAY = !XRAY; renderAll(); };
    document.getElementById("langBtn").onclick = () => { LANG = LANG === "zh" ? "en" : "zh"; renderAll(); };
    document.getElementById("clearHarnessBtn").onclick = () => { activeHarness = null; renderAll(); };
    document.querySelectorAll(".chip").forEach((el) => {
      el.onclick = () => {
        document.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
        el.classList.add("active");
        activeSev = el.dataset.sev;
        renderAll();
      };
    });
    document.getElementById("searchInput").oninput = (e) => { query = e.target.value.trim().toLowerCase(); renderAll(); };
    document.getElementById("themeBtn").onclick = () => {
      const root = document.documentElement;
      root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    };
    document.getElementById("exportBtn").onclick = () => {
      const blob = new Blob([JSON.stringify(REPORT, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = "agent-xray-report.json"; a.click();
      URL.revokeObjectURL(url);
    };

    renderAll();
  </script>
</body>
</html>
`;
}
