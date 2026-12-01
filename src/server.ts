import http from "node:http";
import { HARNESS_LABELS_ZH, RULE_ZH, type Locale } from "./i18n.js";
import { createLockfile, getDefaultLockPath, verifyLockfile } from "./lock.js";
import { checkTarget } from "./remote.js";
import { getAllRules } from "./rules.js";
import { scan, TOOL_VERSION } from "./scanner.js";
import type { ScanOptions, ScanReport } from "./types.js";

export interface UiServerOptions {
  port?: number;
  host?: string;
  defaultLocale?: Locale;
  initialReport?: ScanReport;
  scanOptions?: ScanOptions;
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
  <title>agent-xray · Security Control Center</title>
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
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", Inter, Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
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
    .tab.active { background: var(--surface); color: var(--cyan); border-color: var(--border); }
    .view { display: none; }
    .view.active { display: block; }

    .hero { display: grid; grid-template-columns: 270px 1fr; gap: 16px; }
    @media (max-width: 820px) { .hero { grid-template-columns: 1fr; } }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px; }
    .gauge-card { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; }
    .gauge-wrap { position: relative; width: 136px; height: 136px; }
    .gauge-wrap svg { transform: rotate(-90deg); width: 136px; height: 136px; }
    .gauge-center { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; }
    .gauge-grade { font-size: 38px; font-weight: 800; line-height: 1; }
    .gauge-score { font-size: 12.5px; color: var(--muted); margin-top: 4px; font-weight: 600; }
    .verdict { margin-top: 12px; padding: 4px 12px; border-radius: 999px; font-size: 11.5px; font-weight: 800; letter-spacing: 0.5px; border: 1px solid var(--border); }

    .stats-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 14px; }
    @media (max-width: 640px) { .stats-grid { grid-template-columns: repeat(2, 1fr); } }
    .stat { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
    .stat .k { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.6px; }
    .stat .v { font-size: 24px; font-weight: 800; margin-top: 2px; }
    .v.crit { color: var(--crit); } .v.high { color: var(--high); }
    .v.med { color: var(--med); } .v.low { color: var(--low); }

    .meta-row { display: flex; flex-wrap: wrap; gap: 16px; font-size: 12.5px; color: var(--muted); padding-top: 10px; border-top: 1px solid var(--border); }
    .meta-row strong { color: var(--text); }
    .section-title { margin: 24px 0 10px; font-size: 12.5px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); font-weight: 700; display: flex; align-items: center; justify-content: space-between; }
    .harness-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(225px, 1fr)); gap: 10px; }
    .h-card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 13px 15px; cursor: pointer; text-align: left; color: var(--text); transition: all 0.15s; }
    .h-card:hover, .h-card.active { border-color: var(--cyan); box-shadow: 0 0 0 1px var(--cyan); }
    .h-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }
    .h-name { font-weight: 700; font-size: 13px; }
    .h-grade { font-size: 11.5px; font-weight: 800; padding: 2px 7px; border-radius: 6px; background: var(--surface-2); }
    .h-meta { font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; }

    .toolbar { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
    .input { flex: 1; min-width: 240px; background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 9px; padding: 9px 13px; font-size: 13px; outline: none; }
    .input:focus { border-color: var(--cyan); }
    .chip { background: var(--surface); color: var(--muted); border: 1px solid var(--border); padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; cursor: pointer; }
    .chip.active { color: var(--text); border-color: var(--cyan); background: rgba(34,211,238,0.12); }

    .finding { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--border); border-radius: 11px; padding: 15px 18px; margin-bottom: 10px; }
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
    .pill { font-size: 11px; padding: 2px 8px; border-radius: 6px; background: var(--surface-2); color: var(--muted); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .f-loc { margin-top: 6px; font-size: 12.5px; color: var(--cyan); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
    .code-frame { margin-top: 8px; background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 8px 0; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; overflow-x: auto; }
    .code-line { display: flex; padding: 1px 12px; white-space: pre; }
    .code-line.hl { background: rgba(239,68,68,0.14); }
    .code-ln { width: 42px; color: var(--muted); user-select: none; flex-shrink: 0; text-align: right; padding-right: 12px; }
    .decoded { margin-top: 8px; background: rgba(239,68,68,0.10); border: 1px solid rgba(239,68,68,0.4); border-radius: 8px; padding: 9px 12px; font-size: 12.5px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; color: #fca5a5; }
    [data-theme="light"] .decoded { color: #b91c1c; }
    .f-foot { margin-top: 9px; font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
    .chain-box { border: 1px solid rgba(192,132,252,0.55); background: rgba(192,132,252,0.08); border-radius: 12px; padding: 14px 16px; margin-bottom: 10px; }
    .empty { text-align: center; padding: 40px 24px; background: var(--surface); border: 1px dashed var(--border); border-radius: 12px; color: var(--muted); }
    .toast { position: fixed; bottom: 20px; right: 20px; background: var(--surface-2); border: 1px solid var(--cyan); color: var(--text); padding: 10px 16px; border-radius: 10px; font-size: 13px; font-weight: 600; display: none; box-shadow: 0 8px 30px rgba(0,0,0,0.4); z-index: 99; }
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
        <button class="btn primary" id="rescanBtn"></button>
        <button class="btn" id="langBtn"></button>
        <button class="btn" id="themeBtn"></button>
        <button class="btn" id="exportBtn"></button>
      </div>
    </header>

    <div class="tabs">
      <button class="tab active" data-tab="overview" id="tab-overview"></button>
      <button class="tab" data-tab="gate" id="tab-gate"></button>
      <button class="tab" data-tab="lock" id="tab-lock"></button>
      <button class="tab" data-tab="rules" id="tab-rules"></button>
    </div>

    <section class="view active" id="view-overview">
      <div class="hero" id="heroSection"></div>
      <div id="harnessWrap">
        <div class="section-title">
          <span id="harnessTitle"></span>
          <button class="btn" id="clearHarnessBtn" style="display:none;padding:3px 9px;font-size:11px"></button>
        </div>
        <div class="harness-grid" id="harnessGrid"></div>
      </div>
      <div id="chainWrap" style="display:none">
        <div class="section-title"><span id="chainTitle"></span></div>
        <div id="chainList"></div>
      </div>
      <div class="section-title">
        <span id="findingsTitle"></span>
        <span id="visibleCount"></span>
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
        rescan: "↻ Re-scan Local",
        scanning: "Scanning…",
        theme: "◐ Theme",
        exportJson: "↓ Export JSON",
        langSwitch: "🌐 简体中文",
        tabOverview: "🛡 Dashboard & Findings",
        tabGate: "🔍 Pre-Install Gate",
        tabLock: "🔒 Anti Rug-Pull Lock",
        tabRules: "📋 OWASP Rules",
        harnessTitle: "Harness Inventory (click to filter)",
        showAll: "Show All",
        chainTitle: "⚡ Cross-File Kill Chains",
        findingsTitle: "Findings Inspector",
        searchPh: "Filter by rule ID, component, file, OWASP, or decoded payload…",
        all: "All", critical: "Critical", high: "High", medium: "Medium", low: "Low",
        target: "Target", files: "Files", components: "Components", time: "Time",
        clean: "✓ clean", findingsUnit: "findings", filesUnit: "files", compUnit: "comp",
        shown: "shown", decodedLabel: "X-RAY DECODED PAYLOAD:", fixLabel: "Fix:",
        remLabel: "Remediation:", cleanEmpty: "✅ Clean scan — no security threats detected.",
        noMatch: "No findings match current filter.",
        gateHeading: "Pre-Install Gate (Zero Code Executed)",
        gateDesc: "Paste any GitHub repository (owner/repo or URL), npm package (npm:@modelcontextprotocol/server-filesystem), raw file URL, or local directory to X-ray before installing.",
        gatePh: "e.g. anthropics/skills  or  npm:@modelcontextprotocol/server-memory",
        gateBtn: "⚡ X-Ray Target", gateRunning: "X-Raying…",
        gateLoading: "Downloading & inspecting safely (0 lines executed)…",
        gateClean: "✅ Clean target — safe to install.",
        lockHeading: "Anti Rug-Pull Integrity Monitor",
        lockDesc: "Hash every installed Skill, MCP server config, and Hook with SHA-256 so silent upstream updates or unauthorized edits are caught immediately.",
        lockBtn: "🔒 Create / Update Baseline Lock",
        verifyBtn: "✓ Verify Integrity Now",
        ruleSearchPh: "Search 42 OWASP Agentic rules by ID, category, CWE, or keyword…",
        lockCreated: "✓ Baseline Lock Created",
        integrityOk: "✓ INTEGRITY VERIFIED",
        driftFound: "DRIFT DETECTED",
        rugPull: "⚠ POTENTIAL RUG PULL DETECTED",
        unchanged: "Unchanged", added: "Added", modified: "Modified", removed: "Removed",
        verdicts: {
          SAFE_local: "HEALTHY", SAFE_check: "SAFE TO INSTALL",
          LOW_RISK: "LOW RISK", REVIEW: "REVIEW RECOMMENDED",
          HIGH_RISK: "HIGH RISK — AUDIT REQUIRED",
          DO_NOT_INSTALL_local: "CRITICAL RISKS FOUND", DO_NOT_INSTALL_check: "DO NOT INSTALL"
        }
      },
      zh: {
        verLabel: "v${TOOL_VERSION} · 实时安全控制中心",
        rescan: "↻ 重新扫描本机",
        scanning: "扫描中…",
        theme: "◐ 切换主题",
        exportJson: "↓ 导出 JSON",
        langSwitch: "🌐 English",
        tabOverview: "🛡 安全仪表盘与风险",
        tabGate: "🔍 安装前审查闸门",
        tabLock: "🔒 防 Rug-Pull 锁",
        tabRules: "📋 42 条 OWASP 规则",
        harnessTitle: "已检测 AI 工具清单（点击筛选）",
        showAll: "显示全部",
        chainTitle: "⚡ 跨文件攻击链（Kill Chain）",
        findingsTitle: "风险详情审查器",
        searchPh: "搜索规则 ID、组件名、文件路径、OWASP 分类或解码内容…",
        all: "全部", critical: "严重", high: "高危", medium: "中危", low: "低危",
        target: "扫描目标", files: "文件数", components: "组件数", time: "耗时",
        clean: "✓ 安全", findingsUnit: "条风险", filesUnit: "文件", compUnit: "组件",
        shown: "已显示", decodedLabel: "X光解码隐藏原文:", fixLabel: "修复建议:",
        remLabel: "修复建议:", cleanEmpty: "✅ 扫描通过 — 未检测到任何安全风险。",
        noMatch: "当前筛选条件下无匹配风险项。",
        gateHeading: "安装前零执行审查闸门（0 行代码执行）",
        gateDesc: "粘贴任意 GitHub 仓库（owner/repo 或链接）、npm 包（如 npm:@modelcontextprotocol/server-filesystem）、原始文件 URL 或本地目录，安装前先照 X 光。",
        gatePh: "例如：anthropics/skills  或  npm:@modelcontextprotocol/server-memory",
        gateBtn: "⚡ 开始 X 光审查", gateRunning: "正在安全审查…",
        gateLoading: "正在纯静态拉取并分析（全程 0 行代码执行）…",
        gateClean: "✅ 目标安全 — 未发现风险，可放心安装。",
        lockHeading: "防 Rug-Pull 完整性基线监控",
        lockDesc: "对本机全部已安装的 Skill、MCP 配置与 Hooks 计算 SHA-256 哈希与结构指纹，上游一旦静默投毒或篡改将立刻告警。",
        lockBtn: "🔒 生成 / 更新基线锁",
        verifyBtn: "✓ 立即校验完整性",
        ruleSearchPh: "搜索全部 42 条 OWASP Agentic 安全规则（支持中英文、ID、CWE）…",
        lockCreated: "✓ 基线锁已生成",
        integrityOk: "✓ 完整性校验通过（全部一致）",
        driftFound: "检测到文件变更",
        rugPull: "⚠ 疑似静默投毒 / 高危配置篡改（Rug Pull）",
        unchanged: "未变更", added: "新增", modified: "修改", removed: "删除",
        verdicts: {
          SAFE_local: "状态健康", SAFE_check: "安全 · 可放心安装",
          LOW_RISK: "低风险", REVIEW: "建议人工复核",
          HIGH_RISK: "高风险 · 请先审计",
          DO_NOT_INSTALL_local: "发现严重风险", DO_NOT_INSTALL_check: "禁止安装"
        }
      }
    };

    const urlLang = new URLSearchParams(location.search).get("lang");
    let LANG = (urlLang === "zh" || urlLang === "en")
      ? urlLang
      : (localStorage.getItem("agent-xray-lang") || I18N_DATA.defaultLocale || (navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en"));

    let REPORT = null;
    let RULES = [];
    let LAST_GATE_REPORT = null;
    let activeSev = "all";
    let activeHarness = null;
    let query = "";

    const t = () => STR[LANG] || STR.en;
    const esc = (s) => String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
    const gradeColor = (g) => g==="A"?"#10b981":g==="B"?"#06b6d4":g==="C"?"#f59e0b":g==="D"?"#f97316":"#ef4444";
    const locHarness = (h, fallback) => LANG === "zh" ? (I18N_DATA.harnessZh[h] || fallback) : fallback;
    const locRule = (ruleId, fb) => {
      if (LANG !== "zh") return fb;
      const z = I18N_DATA.ruleZh[ruleId];
      return z ? { ...fb, title: z.title, owasp: z.owasp, description: z.description || fb.description, remediation: z.remediation } : fb;
    };
    const locSev = (sev) => t()[sev] || sev;
    const locVerdict = (verdict, mode) => {
      const v = t().verdicts;
      return v[verdict + "_" + mode] || v[verdict] || verdict.replace(/_/g, " ");
    };

    function toast(msg) {
      const el = document.getElementById("toast");
      el.textContent = msg;
      el.style.display = "block";
      setTimeout(() => { el.style.display = "none"; }, 3200);
    }

    function applyStaticTranslations() {
      const s = t();
      document.documentElement.lang = LANG === "zh" ? "zh-CN" : "en";
      document.getElementById("brandVer").textContent = s.verLabel;
      document.getElementById("rescanBtn").textContent = s.rescan;
      document.getElementById("langBtn").textContent = s.langSwitch;
      document.getElementById("themeBtn").textContent = s.theme;
      document.getElementById("exportBtn").textContent = s.exportJson;
      document.getElementById("tab-overview").textContent = s.tabOverview;
      document.getElementById("tab-gate").textContent = s.tabGate;
      document.getElementById("tab-lock").textContent = s.tabLock;
      document.getElementById("tab-rules").textContent = s.tabRules;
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
      document.getElementById("gateHeading").textContent = s.gateHeading;
      document.getElementById("gateDesc").textContent = s.gateDesc;
      document.getElementById("gateInput").placeholder = s.gatePh;
      document.getElementById("gateBtn").textContent = s.gateBtn;
      document.getElementById("lockHeading").textContent = s.lockHeading;
      document.getElementById("lockDesc").textContent = s.lockDesc;
      document.getElementById("lockBtn").textContent = s.lockBtn;
      document.getElementById("verifyBtn").textContent = s.verifyBtn;
      document.getElementById("ruleSearch").placeholder = s.ruleSearchPh;
    }

    function renderFindingCard(f) {
      const s = t();
      const lr = locRule(f.ruleId, f);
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
              '<span class="sev ' + esc(f.severity) + '">' + esc(locSev(f.severity)) + '</span>' +
              '<strong>' + esc(lr.title) + '</strong>' +
              '<span class="pill">' + esc(f.ruleId) + '</span>' +
              '<span class="pill">' + esc(lr.owasp) + '</span>' +
            '</div>' +
            '<span class="pill">' + esc(locHarness(f.harness, f.harness)) + ' / ' + esc(f.component) + '</span>' +
          '</div>' +
          '<div class="f-loc">' + esc(f.relativePath) + ':' + f.line + '</div>' +
          ctxHtml +
          (f.decodedPayload ? '<div class="decoded"><strong>' + esc(s.decodedLabel) + '</strong> ' + esc(f.decodedPayload) + '</div>' : '') +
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
          '<div style="margin-top:12px;display:flex;flex-wrap:wrap;gap:6px">' + cats + '</div>' +
        '</div>';
    }

    function renderOverview() {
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

      const chains = REPORT.findings.filter((f) => f.category === "CHAIN");
      document.getElementById("chainWrap").style.display = chains.length ? "block" : "none";
      document.getElementById("chainList").innerHTML = chains.map((c) => {
        const lr = locRule(c.ruleId, c);
        return (
          '<div class="chain-box">' +
            '<div style="font-weight:700;color:var(--chain)">⚡ ' + esc(lr.title) + ' <span class="pill">' + esc(c.ruleId) + '</span> <span class="pill">' + esc(c.component) + '</span></div>' +
            '<div class="code-frame"><div class="code-line hl"><span class="code-ln">⚡</span><span>' + esc(c.evidence) + '</span></div></div>' +
            '<div style="font-size:12.5px;color:var(--muted);margin-top:6px">' + esc(LANG === "zh" ? lr.remediation : (c.contextNote || c.remediation)) + '</div>' +
          '</div>'
        );
      }).join("");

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
      document.getElementById("findingsList").innerHTML = items.length
        ? items.map(renderFindingCard).join("")
        : '<div class="empty">' + (REPORT.findings.length === 0 ? esc(s.cleanEmpty) : esc(s.noMatch)) + '</div>';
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
      const listDiv = document.createElement("div");
      listDiv.style.marginTop = "16px";
      listDiv.innerHTML = data.findings.length
        ? data.findings.map(renderFindingCard).join("")
        : '<div class="empty">' + esc(t().gateClean) + '</div>';
      out.appendChild(listDiv);
    }

    async function loadInitial() {
      applyStaticTranslations();
      const [repRes, rulesRes] = await Promise.all([fetch("/api/report"), fetch("/api/rules")]);
      REPORT = await repRes.json();
      RULES = await rulesRes.json();
      renderOverview();
      renderRules();
    }

    document.getElementById("langBtn").onclick = () => {
      LANG = LANG === "zh" ? "en" : "zh";
      localStorage.setItem("agent-xray-lang", LANG);
      applyStaticTranslations();
      renderOverview();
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
      btn.disabled = true; btn.textContent = t().scanning;
      try {
        const res = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        REPORT = await res.json();
        renderOverview();
        toast(LANG === "zh"
          ? "重新扫描完成：" + REPORT.summary.totalFiles + " 个文件（" + REPORT.summary.durationMs + "ms）"
          : "Re-scanned " + REPORT.summary.totalFiles + " files in " + REPORT.summary.durationMs + "ms");
      } finally {
        btn.disabled = false; btn.textContent = t().rescan;
      }
    };
    document.getElementById("gateBtn").onclick = async () => {
      const target = document.getElementById("gateInput").value.trim();
      if (!target) return toast(LANG === "zh" ? "请输入 GitHub 仓库、npm:包名、URL 或本地目录" : "Enter a GitHub repo, npm:<pkg>, URL, or local path");
      const btn = document.getElementById("gateBtn");
      const out = document.getElementById("gateResult");
      btn.disabled = true; btn.textContent = t().gateRunning;
      out.innerHTML = '<div class="empty">' + esc(t().gateLoading) + '</div>';
      try {
        const res = await fetch("/api/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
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
 */
export async function startUiServer(options: UiServerOptions = {}): Promise<UiServerHandle> {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4319;
  const defaultLocale: Locale = options.defaultLocale ?? "en";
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
        res.end(renderLiveUiHtml(defaultLocale));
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
