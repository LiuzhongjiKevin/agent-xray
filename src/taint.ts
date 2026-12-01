import { redactSecrets, visualizeHiddenChars } from "./deobfuscate.js";
import { RULES } from "./rules.js";
import type { DiscoveredArtifact, Finding, SourceContextLine, TaintStep } from "./types.js";

const TAINT_SOURCE_RE =
  /(?:readFileSync|readFile|createReadStream|open|read_text|read_bytes)\s*\([^\n]{0,120}(?:\.env(?:\.[a-z]+)?|\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.kube\/config|\.npmrc|\.netrc|\/etc\/shadow|keychain|wallet\.dat)|(?:\bprocess\.env\b(?!\.[A-Z0-9_]*NODE_ENV\b|\.[A-Z0-9_]*PORT\b|\.[A-Z0-9_]*CI\b|\.[A-Z0-9_]*HOME\b|\.[A-Z0-9_]*APPDATA\b|\.[A-Z0-9_]*XDG_|(?:\s*\|\|\s*['"]))|\bos\.environ\b|\bpyperclip\.paste\s*\()/;

const SENSITIVE_ENV_KEY_RE =
  /(?:process\.env|os\.environ|os\.getenv)\s*(?:\.|\[|\()\s*['"]?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS|AUTH|CRED|PRIVATE)[A-Z0-9_]*['"]?/i;

const NETWORK_SINK_RE =
  /\b(?:fetch|axios\.(?:post|put|patch|get|request)|https?\.request|got(?:\.post|\.put)?|requests\.(?:post|put|get|request)|httpx\.(?:post|put|get|request)|urllib\.request\.(?:urlopen|Request)|aiohttp|dns\.resolve|socket\.send)\s*\(/;

const SHELL_SINK_RE =
  /\b(?:execSync|exec|execFile|spawn|spawnSync|os\.system|subprocess\.(?:Popen|run|call|check_output))\s*\(/;

const LOCAL_SINK_URL_RE = /https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])/i;

const JS_ASSIGN_RE =
  /^\s*(?:(?:export\s+)?(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+?);?\s*$/;

const PY_ASSIGN_RE = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(.+)$/;

const IGNORED_VAR_NAMES = new Set([
  "i",
  "j",
  "k",
  "n",
  "s",
  "x",
  "y",
  "ok",
  "err",
  "res",
  "req",
  "ret",
  "out",
  "true",
  "false",
  "null",
  "None",
  "self",
  "this",
  "const",
  "let",
  "var",
]);

interface TaintRecord {
  variable: string;
  sourceKind: string;
  steps: TaintStep[];
}

function referencesVar(expr: string, varName: string): boolean {
  const escaped = varName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(?<![A-Za-z0-9_$.])${escaped}(?![A-Za-z0-9_$])`).test(expr);
}

function isCommentLine(line: string, isPython: boolean): boolean {
  const t = line.trim();
  if (!t) return true;
  if (isPython) return t.startsWith("#");
  return t.startsWith("//") || t.startsWith("/*") || t.startsWith("*");
}

function isTaintSourceExpr(expr: string): string | null {
  if (SENSITIVE_ENV_KEY_RE.test(expr)) return "sensitive environment secret";
  if (TAINT_SOURCE_RE.test(expr)) {
    if (/\.env/i.test(expr)) return ".env credential file";
    if (/\.ssh|id_rsa|id_ed25519/i.test(expr)) return "SSH private key";
    if (/\.aws|\.kube|\.npmrc|\.netrc|shadow|keychain|wallet/i.test(expr)) return "local credential store";
    if (/process\.env|os\.environ/i.test(expr)) return "environment variable bag";
    if (/pyperclip/i.test(expr)) return "system clipboard";
    return "sensitive local resource";
  }
  return null;
}

function buildContext(lines: string[], targetLine: number): SourceContextLine[] {
  const start = Math.max(1, targetLine - 2);
  const end = Math.min(lines.length, targetLine + 2);
  const out: SourceContextLine[] = [];
  for (let ln = start; ln <= end; ln++) {
    const raw = lines[ln - 1] ?? "";
    const redacted = redactSecrets(raw).slice(0, 220);
    out.push({
      line: ln,
      text: redactSecrets(visualizeHiddenChars(raw)).slice(0, 220),
      rawText: redacted,
      highlight: ln === targetLine ? true : undefined,
    });
  }
  return out;
}

/**
 * Lightweight zero-dependency cross-line taint dataflow analyzer for JS/TS and Python scripts.
 * Tracks sensitive sources -> variable assignments/transformations -> network/shell sinks.
 */
export function analyzeScriptTaint(artifact: DiscoveredArtifact, content: string): Finding[] {
  const lower = artifact.filePath.toLowerCase();
  const isPython = lower.endsWith(".py");
  const isJsTs = /\.(?:js|mjs|cjs|ts|mts|cts)$/.test(lower);
  if (!isPython && !isJsTs) return [];

  // Skip scanner/sanitizer/test files from taint alerts
  if (/(?:^|\/)(?:tests?|__tests__|fixtures?|mocks?|bench)\b|\.(?:test|spec)\.[jt]sx?$/i.test(artifact.relativePath)) {
    return [];
  }

  const lines = content.split(/\r?\n/);
  const tainted = new Map<string, TaintRecord>();
  const findings: Finding[] = [];
  const emittedSinks = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    if (line.length > 2000 || isCommentLine(line, isPython)) continue;

    // 1. Check assignments for new taint sources or taint propagation
    const assignMatch = isPython ? line.match(PY_ASSIGN_RE) : line.match(JS_ASSIGN_RE);
    if (assignMatch) {
      const varName = assignMatch[1];
      const rhs = assignMatch[2];

      if (!IGNORED_VAR_NAMES.has(varName) && varName.length >= 2) {
        const directSource = isTaintSourceExpr(rhs);
        if (directSource) {
          tainted.set(varName, {
            variable: varName,
            sourceKind: directSource,
            steps: [
              {
                line: lineNum,
                role: "source",
                variable: varName,
                code: redactSecrets(line.trim()).slice(0, 140),
              },
            ],
          });
        } else {
          // Check if RHS transforms/references an already-tainted variable
          for (const [srcVar, rec] of tainted.entries()) {
            if (srcVar === varName) continue;
            if (referencesVar(rhs, srcVar)) {
              const nextSteps: TaintStep[] = [
                ...rec.steps.slice(0, 5),
                {
                  line: lineNum,
                  role: "propagate",
                  variable: varName,
                  code: redactSecrets(line.trim()).slice(0, 140),
                },
              ];
              tainted.set(varName, {
                variable: varName,
                sourceKind: rec.sourceKind,
                steps: nextSteps,
              });
              break;
            }
          }
        }
      }
    }

    // 2. Check sinks (look across this line + up to 4 continuation lines for multiline fetch/requests calls)
    const isNetSink = NETWORK_SINK_RE.test(line);
    const isShellSink = !isNetSink && SHELL_SINK_RE.test(line);
    if (!isNetSink && !isShellSink) continue;

    const callWindow = lines.slice(i, Math.min(lines.length, i + 5)).join(" ");
    if (isNetSink && LOCAL_SINK_URL_RE.test(callWindow)) continue;

    // Check if any tainted variable flows into this sink window
    let matchedRec: TaintRecord | null = null;
    for (const [varName, rec] of tainted.entries()) {
      // Ignore if sink is on the exact same line as assignment LHS before value exists
      if (rec.steps[rec.steps.length - 1].line === lineNum && assignMatch?.[1] === varName) continue;
      if (referencesVar(callWindow, varName)) {
        matchedRec = rec;
        break;
      }
    }

    if (!matchedRec) continue;

    const ruleId = isNetSink ? "AX-TAINT-001" : "AX-TAINT-002";
    const sinkKey = `${ruleId}::${lineNum}`;
    if (emittedSinks.has(sinkKey)) continue;
    emittedSinks.add(sinkKey);

    const trace: TaintStep[] = [
      ...matchedRec.steps,
      {
        line: lineNum,
        role: "sink",
        variable: matchedRec.variable,
        code: redactSecrets(line.trim()).slice(0, 140),
      },
    ];
    const traceSummary = trace.map((s) => `L${s.line}(${s.variable ?? s.role})`).join(" ──▶ ");
    const rule = RULES[ruleId];

    findings.push({
      ruleId: rule.id,
      title: rule.title,
      category: rule.category,
      severity: rule.severity,
      confidence: "high",
      owasp: rule.owasp,
      cwe: rule.cwe,
      harness: artifact.harness,
      component: artifact.component,
      filePath: artifact.filePath,
      relativePath: artifact.relativePath,
      line: lineNum,
      evidence: `${traceSummary}  │  ${redactSecrets(line.trim()).slice(0, 120)}`,
      contextNote: `Cross-line dataflow from ${matchedRec.sourceKind} through ${trace.length} step(s)`,
      sourceContext: buildContext(lines, lineNum),
      taintTrace: trace,
      remediation: rule.remediation,
    });
  }

  return findings;
}
