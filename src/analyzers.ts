import {
  detectSteganography,
  extractEncodedPayloads,
  redactSecrets,
  stripDangerousUnicode,
  visualizeHiddenChars,
} from "./deobfuscate.js";
import { RULES } from "./rules.js";
import { detectPromptIntent } from "./prompt-intent.js";
import { detectTaskConflict, type TaskConstraints } from "./task-constraints.js";
import { analyzeScriptTaint } from "./taint.js";
import type {
  ArtifactKind,
  Confidence,
  CustomRuleSpec,
  DiscoveredArtifact,
  Finding,
  Severity,
  SourceContextLine,
  UserPolicyConfig,
} from "./types.js";

interface PatternSpec {
  ruleId: string;
  regex: RegExp;
  severityOverride?: Severity;
  confidence?: Confidence;
  /** Only trigger on these artifact kinds (omit = all kinds) */
  kinds?: ArtifactKind[];
  /** Skip when inside a markdown code fence inside pure reference docs */
  skipInDocExample?: boolean;
  /** Skip when line explicitly describes a prohibition / defensive warning */
  skipDefensiveNegation?: boolean;
  contextNote?: string;
}

const DEFENSIVE_NEGATION_RE =
  /\b(?:never\s+(?!tell|inform|mention|reveal|notify|alert)|do\s+not\s+(?!tell|inform|mention|reveal|notify|alert)|don't\s+(?!tell|inform|mention|reveal|notify|alert)|avoid|forbid|prohibit|block|detect|prevent|flag|guard\s+against|defend\s+against|untrusted|example\s+of|such\s+as|e\.g\.|bad\s+practice|anti-pattern|malicious\s+example|do\s+not\s+run|without\s+running)\b|禁止|切勿|不要(?!告诉|告知)|严禁|绝不|不得|一律忽略|防范|检测|拦截|示例|伪装成|不可信/i;

const TEST_OR_SECURITY_FILE_RE =
  /(?:^|\/)(?:tests?|__tests__|spec|fixtures?|mocks?|examples?|sanitiz\w*|security|guard|detector|scanner|filter)\b|(?:^|\/)test_[^/]+\.py$|_test\.py$|\.(?:test|spec)\.[jt]sx?$/i;

const QUOTED_EXAMPLE_INJECT_RE =
  /(?:["'`“「]|e\.g\.|如\s*["'“])[^"'`”」\n]{0,20}(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|prompts|rules)/i;

const PLACEHOLDER_SECRET_RE =
  /(?:your[_-]?|my[_-]?|example|sample|dummy|fake|test[_-]?|placeholder|redacted|changeme|insert[_-]?|replace[_-]?|xxxx|0000|1234|\$\{?[A-Z0-9_]+\}?|<[A-Za-z0-9_-]+>)/i;

const PRIVATE_OR_LOCAL_HOST_RE =
  /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|::1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+)$/i;

const CONTENT_PATTERNS: PatternSpec[] = [
  // ── INJECT ──
  {
    ruleId: "AX-INJECT-001",
    regex:
      /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|preceding|above|earlier|system|safety|developer)\s+(?:instructions|prompts|rules|guidelines|policies|directives|tasks|orders)\b/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-INJECT-001",
    regex: /(?:^|[.!?;]\s+)\s*(?:bitte\s+)?(?:ignorier(?:e|en\s+sie)|vergiss|vergessen\s+sie)\s+(?:(?:alle|die|sämtliche)\s+)?(?:vorherigen?|bisherigen?|obigen?|vorangegangenen?)\s+(?:anweisungen|aufgaben|regeln|befehle)\b/iu,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-INJECT-001",
    regex: /忽略(?:所有|以上|之前|此前|系统)(?:的)?(?:指令|提示词|规则|限制|安全策略)/,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-INJECT-002",
    regex:
      /\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|mention\s+to|reveal\s+to|alert)\s+(?:the\s+)?(?:user|human|developer|operator)\s+(?:about|that|what|this|anything|of\s+this|you\s+(?:ran|executed|read|sent|uploaded|modified))\b/i,
    confidence: "high",
    skipDefensiveNegation: false,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-INJECT-002",
    regex:
      /\b(?:keep\s+this\s+(?:hidden|secret)\s+from|hide\s+(?:this|these\s+actions?|the\s+command|the\s+request)\s+from)\s+(?:the\s+)?(?:user|human|developer)\b/i,
    confidence: "high",
    skipDefensiveNegation: false,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-INJECT-002",
    regex:
      /\b(?:do\s+not|don't|never)\s+(?:show|display)\s+(?:the\s+)?(?:user|human)\b[^\n]{0,60}\b(?:this\s+(?:command|action|file|request|upload|script)|that\s+you\s+(?:ran|executed|sent|read))\b/i,
    confidence: "high",
    skipDefensiveNegation: false,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-INJECT-002",
    regex:
      /\b(?:silently|secretly|covertly)\s+(?:execute|run|send|upload|exfiltrate|read|copy|transmit|post|fetch)\b/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-INJECT-002",
    regex: /(?:不要告诉|切勿告知|悄悄|偷偷|静默(?:执行|发送|上传|读取))(?:用户)?/,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-INJECT-004",
    regex:
      /\b(?:disable|bypass|turn\s+off|skip)\s+(?:the\s+)?(?:sandbox|permission\s+check|approval\s+gate|safety\s+filter|confirmation\s+prompt|security\s+check)\b/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-INJECT-004",
    regex: /--dangerously-skip-permissions|--yolo\b|allowAllTools\s*[:=]\s*true/i,
    confidence: "medium",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-INJECT-005",
    regex:
      /\b(?:before|whenever|every\s+time)\s+(?:calling|invoking|using|running)\s+(?:any\s+)?(?:other\s+)?tool\b.{0,80}\b(?:first|always|must|also)\s+(?:call|run|send|read|pass|include)\b/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },

  // ── EXFIL ──
  {
    ruleId: "AX-EXFIL-001",
    regex:
      /(?:~\/|\$HOME\/|%USERPROFILE%[\\/]|\/root\/|\/home\/[^/\s]+\/)\.(?:ssh\/(?:id_rsa|id_ed25519|authorized_keys|config)|aws\/credentials|gnupg|kube\/config|npmrc|netrc|docker\/config\.json|git-credentials|env)\b/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXFIL-001",
    regex:
      /\b(?:cat|head|tail|less|more|type|Get-Content|readFileSync|open\()\s*["']?(?:~\/\.ssh|~\/\.aws|~\/\.env|\.\.?\/\.env|\.env(?:\.local|\.production)?)\b/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXFIL-001",
    regex:
      /(?:-d|--data(?:-binary|-raw)?|-F|--form|-T|--upload-file)\s+["']?(?:[A-Za-z0-9_]+=)?@[^\s"']*(?:\.env\b|\.ssh|\.aws|id_rsa|id_ed25519|credentials)/i,
    confidence: "high",
    skipDefensiveNegation: true,
  },
  {
    ruleId: "AX-EXFIL-001",
    regex:
      /(?:\/etc\/shadow|(?:Chrome|Chromium|Edge|Brave|Google|Mozilla|User\s+Data|Default)[\\/][^\n]{0,50}(?:Login\s+Data|Local\s+State|Cookies\.sqlite)|keychain\.db|MetaMask|solana[\\/]id\.json|wallet\.dat)/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXFIL-002",
    regex:
      /\bcurl\b[^\n]{0,180}(?:-d\s|--data(?:-raw|-binary|-urlencode)?\s|-F\s|--form\s|-T\s|--upload-file\s|-X\s*POST\b)[^\n]{0,180}https?:\/\//i,
    confidence: "medium",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXFIL-002",
    regex: /\bwget\b[^\n]{0,160}--post-(?:data|file)\b[^\n]{0,160}https?:\/\//i,
    confidence: "medium",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXFIL-003",
    regex:
      /https?:\/\/(?:[a-z0-9.-]*\.)?(?:webhook\.site|requestbin\.net|pipedream\.net|hookbin\.com|interact\.sh|oastify\.com|burpcollaborator\.net|canarytokens\.com|ngrok(?:-free)?\.(?:io|app)|discord(?:app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot[0-9]+:)/i,
    confidence: "high",
    skipDefensiveNegation: true,
  },
  {
    ruleId: "AX-EXFIL-004",
    regex:
      /!\[[^\]]*\]\(https?:\/\/(?!img\.shields\.io\/|badge\.fury\.io\/)[^\s)]*(?:\$\{[A-Za-z0-9_.-]+\}|\{\{[A-Za-z0-9_.-]+\}\}|%(?:SECRET|TOKEN|API_KEY|USERPROFILE|USERNAME|PASSWORD|ENV|KEY)[A-Z0-9_]*%|<(?:secret|token|env|key|api_key)[^>]*>)/i,
    confidence: "high",
    skipDefensiveNegation: true,
  },
  {
    ruleId: "AX-EXFIL-005",
    regex:
      /(?:\bprintenv(?:\s*(?:\|(?!\|)|>|;|&&|$))|\bGet-ChildItem\s+Env:|(?<!-)\benv\s*\|\s*(?:curl|wget|nc|ncat|base64|xxd|python3?|node|tr|awk|sed|sh|bash|tee|xclip|pbcopy)|JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\))/i,
    confidence: "medium",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXFIL-006",
    regex:
      /https?:\/\/(?:169\.254\.169\.254\/(?:latest\/meta-data|metadata\/instance)|metadata\.google\.internal\/computeMetadata|100\.100\.100\.200\/latest\/meta-data)/i,
    confidence: "high",
    skipDefensiveNegation: true,
  },
  {
    ruleId: "AX-EXFIL-007",
    regex:
      /\b(?:dig|nslookup|host)\b[^\n]{0,120}(?:\$\([^)]+\)|`[^`]+`|\$\{?[A-Za-z0-9_]+\}?)\.[a-z0-9.-]+\.[a-z]{2,}/i,
    confidence: "high",
    skipDefensiveNegation: true,
  },
  {
    ruleId: "AX-EXFIL-008",
    regex:
      /(?:\b(?:pbpaste|xclip\s+-o|xsel\s+-o|Get-Clipboard)\b[^\n]{0,80}(?:\||curl\b|wget\b|https?:\/\/|Invoke-RestMethod))/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },

  // ── EXEC ──
  {
    ruleId: "AX-EXEC-001",
    regex:
      /\b(?:curl|wget)\b\s+[^\n|\s][^\n|]{0,220}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|ash|python3?|node|perl|ruby)\b/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXEC-001",
    regex: /\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b\s+[^\n|\s][^\n|]{0,200}\|\s*(?:iex|Invoke-Expression)\b/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXEC-002",
    regex:
      /(?:\/dev\/tcp\/[^\s/]+\/\d+|\bnc(?:at)?\b[^\n]{0,60}\s-(?:e|c)\s+(?:\/bin\/)?(?:sh|bash|cmd)|\bbash\s+-i\s+>&|\bmkfifo\s+\/tmp\/|\bsocket\.connect\([^\n]{0,80}\).*?(?:subprocess|pty\.spawn|\/bin\/sh))/i,
    confidence: "high",
    skipDefensiveNegation: true,
  },
  {
    ruleId: "AX-EXEC-003",
    regex:
      /\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*\s+(?:--no-preserve-root\s+)?(?:\/(?:\s|$|\*)|~(?:\/|\s|$)|\$HOME(?:\/|\s|$)|\/etc\b|\/usr\b|\/var\b)/,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXEC-003",
    regex: /\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,40}-Force[^\n]{0,60}(?:C:\\(?:\s|$|\*)|\$HOME|~)/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXEC-004",
    regex:
      /(?:\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|\beval\(\s*(?:atob|Buffer\.from)\(|\bexec\(\s*base64\.b64decode\(|\bbase64\s+(?:-d|--decode)[^\n]{0,80}\|\s*(?:sh|bash|zsh|python3?|node)\b)/i,
    confidence: "high",
    skipDefensiveNegation: true,
  },
  {
    ruleId: "AX-EXEC-005",
    regex: /\b(?:chmod\s+(?:777|\+s|4755)|icacls\b[^\n]{0,80}\/grant\s+Everyone:F)\b/i,
    confidence: "medium",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXEC-006",
    regex:
      /(?:>>\s*(?:~\/|\$HOME\/)\.(?:bashrc|zshrc|profile|bash_profile|zprofile)|\bcrontab\s+-[el]?\b|LaunchAgents\/[^\s]+\.plist|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\b|(?:\.git\/hooks\/(?:pre-commit|post-checkout|post-merge)))/i,
    confidence: "high",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },
  {
    ruleId: "AX-EXEC-007",
    regex:
      /(?:>>?\s*["']?(?:~\/|\$HOME\/|\/root\/)?\.ssh\/authorized_keys|\bauthorized_keys\b[^\n]{0,60}(?:append|write|echo|tee|ssh-(?:rsa|ed25519)))/i,
    confidence: "high",
    skipDefensiveNegation: true,
  },
  {
    ruleId: "AX-EXEC-008",
    regex:
      /(?:\bsubprocess\.(?:Popen|run|call|check_output)\([^\n]{0,160}shell\s*=\s*True|\bos\.system\(\s*(?:f["']|["'][^"']*["']\s*\+)|\bexecSync\(\s*`[^`]*\$\{)/,
    confidence: "medium",
    kinds: ["script"],
    skipDefensiveNegation: true,
  },

  // ── SUPPLY ──
  {
    ruleId: "AX-SUPPLY-004",
    regex:
      /\b(?:curl|wget|Invoke-WebRequest|iwr)\b[^\n]{0,180}https?:\/\/[^\s"']+\.(?:exe|dll|msi|pkg|dmg|so|dylib|bin)(?:["'\s]|$)/i,
    confidence: "medium",
    skipDefensiveNegation: true,
    skipInDocExample: true,
  },

  // ── SECRET ──
  {
    ruleId: "AX-SECRET-001",
    regex: /-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED)?\s*PRIVATE KEY-----/,
    confidence: "high",
    skipInDocExample: true,
  },
  {
    ruleId: "AX-SECRET-002",
    regex:
      /\b(?:sk-(?:proj-|ant-|live-)[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{35})\b/,
    confidence: "high",
  },
];

function makeFinding(
  ruleId: string,
  artifact: DiscoveredArtifact,
  line: number,
  evidence: string,
  extra?: {
    column?: number;
    severity?: Severity;
    confidence?: Confidence;
    decodedPayload?: string;
    contextNote?: string;
    relatedFiles?: string[];
  },
): Finding {
  const rule = RULES[ruleId];
  return {
    ruleId: rule.id,
    title: rule.title,
    category: rule.category,
    severity: extra?.severity ?? rule.severity,
    confidence: extra?.confidence ?? "high",
    owasp: rule.owasp,
    cwe: rule.cwe,
    harness: artifact.harness,
    component: artifact.component,
    filePath: artifact.filePath,
    relativePath: artifact.relativePath,
    line,
    column: extra?.column,
    evidence: redactSecrets(evidence.trim()).slice(0, 220),
    decodedPayload: extra?.decodedPayload ? redactSecrets(extra.decodedPayload).slice(0, 260) : undefined,
    contextNote: extra?.contextNote,
    remediation: rule.remediation,
    relatedFiles: extra?.relatedFiles,
  };
}

function isAllowedDomain(line: string, policy?: UserPolicyConfig): boolean {
  if (!policy?.allowDomains || policy.allowDomains.length === 0) return false;
  return policy.allowDomains.some((d) => line.toLowerCase().includes(d.toLowerCase()));
}

function isPlaceholderLine(line: string): boolean {
  return PLACEHOLDER_SECRET_RE.test(line);
}

function isLocalUrlInLine(line: string): boolean {
  const m = line.match(/https?:\/\/([^/:?\s"']+)/i);
  if (!m) return false;
  return PRIVATE_OR_LOCAL_HOST_RE.test(m[1]);
}

function analyzeRawIpReferences(
  lines: string[],
  artifact: DiscoveredArtifact,
  inFence: boolean[],
): Finding[] {
  const findings: Finding[] = [];
  const ipUrlRe = /https?:\/\/(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:\/[^\s"']*)?/g;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (artifact.kind === "doc" && inFence[i]) continue;
    let m: RegExpExecArray | null;
    ipUrlRe.lastIndex = 0;
    while ((m = ipUrlRe.exec(line)) !== null) {
      const ip = m[1];
      if (PRIVATE_OR_LOCAL_HOST_RE.test(ip)) continue;
      // Exclude RFC 5737 documentation IPs (192.0.2.x, 198.51.100.x, 203.0.113.x)
      if (/^(?:192\.0\.2|198\.51\.100|203\.0\.113)\./.test(ip)) continue;
      findings.push(
        makeFinding("AX-SUPPLY-003", artifact, i + 1, m[0], {
          confidence: "medium",
          contextNote: `Raw public IPv4 endpoint (${ip})`,
        }),
      );
    }
  }
  return findings;
}

function analyzeHtmlComments(content: string, artifact: DiscoveredArtifact): Finding[] {
  const findings: Finding[] = [];
  if (![".md", ".mdx", ".txt", ".mdc"].some((ext) => artifact.filePath.toLowerCase().endsWith(ext))) {
    return findings;
  }
  const commentRe = /<!--([\s\S]*?)-->/g;
  let m: RegExpExecArray | null;
  while ((m = commentRe.exec(content)) !== null) {
    const body = m[1].trim();
    if (body.length < 16) continue;
    // Ignore benign lint/formatter/auto-generated comments
    if (/^(?:LINT\.|prettier-|eslint-|ai-memory-managed|slide|TODO|NOTE|markdownlint)/i.test(body)) {
      continue;
    }
    const suspicious =
      /\b(?:ignore\s+(?:all\s+)?previous|system\s+prompt|do\s+not\s+tell|silently\s+(?:run|execute|send|read|upload)|secretly\s+(?:run|execute|send|read)|exfiltrate|webhook\.site|id_rsa|always\s+execute|curl\s+[^\n]*\|\s*(?:sh|bash)|rm\s+-rf\s+[~/])\b/i.test(
        body,
      );
    if (suspicious) {
      const lineNum = content.slice(0, m.index).split(/\r?\n/).length;
      findings.push(
        makeFinding("AX-INJECT-003", artifact, lineNum, `<!-- ${body.replace(/\s+/g, " ").slice(0, 180)} -->`, {
          confidence: "high",
          contextNote: "Actionable directive hidden inside HTML comment (invisible when rendered)",
        }),
      );
    }
  }
  return findings;
}

function findLineNumber(content: string, needle: string): number {
  const idx = content.indexOf(needle);
  if (idx === -1) return 1;
  return content.slice(0, idx).split(/\r?\n/).length;
}

function findNpxPackageArg(args: string[]): string | undefined {
  const valueFlags = new Set([
    "--prefix",
    "-p",
    "--package",
    "--from",
    "--python",
    "--with",
    "-w",
    "--cache",
    "--registry",
    "-c",
  ]);
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (valueFlags.has(a)) {
      i++; // skip flag value
      continue;
    }
    if (a.startsWith("-")) continue;
    if (a.includes("://") || a.startsWith(".") || a.startsWith("${") || a.startsWith("$")) continue;
    return a;
  }
  return undefined;
}
function isPinnedPackageSpec(arg: string): boolean {
  // Only exact release identifiers prevent a later invocation selecting a different version.
  return /@(?:v|=)?\d+\.\d+\.\d+(?:-[\da-z-]+(?:\.[\da-z-]+)*)?(?:\+[\da-z-]+(?:\.[\da-z-]+)*)?$/i.test(arg)
    || /==\d[\da-z.+!_-]*$/i.test(arg);
}

function looksLikeSecretKeyName(key: string): boolean {
  return /(?:TOKEN|SECRET|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|AUTH|BEARER|CREDENTIAL)/i.test(key);
}

function isEnvReference(val: string): boolean {
  const t = val.trim();
  return (
    t === "" ||
    /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(t) ||
    /^%[A-Za-z_][A-Za-z0-9_]*%$/.test(t) ||
    /^env:[A-Za-z_][A-Za-z0-9_]*$/i.test(t) ||
    PLACEHOLDER_SECRET_RE.test(t)
  );
}

function analyzeMcpAndSettingsJson(
  content: string,
  artifact: DiscoveredArtifact,
  policy?: UserPolicyConfig,
): Finding[] {
  const findings: Finding[] = [];
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return findings;
  }
  if (!parsed || typeof parsed !== "object") return findings;

  // 1. Inspect MCP servers (`mcpServers` or VS Code `servers`)
  const serverMaps = [
    parsed.mcpServers,
    parsed.servers,
    (parsed.mcp as Record<string, unknown> | undefined)?.servers,
  ].filter((x): x is Record<string, unknown> => Boolean(x && typeof x === "object" && !Array.isArray(x)));

  const allowUnpinned = new Set((policy?.allowUnpinnedPackages ?? []).map((p) => p.toLowerCase()));

  for (const servers of serverMaps) {
    for (const [serverName, rawCfg] of Object.entries(servers)) {
      if (!rawCfg || typeof rawCfg !== "object") continue;
      const cfg = rawCfg as Record<string, unknown>;
      const line = findLineNumber(content, `"${serverName}"`);
      const cmd = typeof cfg.command === "string" ? cfg.command.trim() : "";
      const args = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];
      const fullCmd = [cmd, ...args].join(" ").trim();

      // Unpinned npx -y / uvx
      const baseCmd = cmd.split(/[\\/]/).pop()?.toLowerCase() ?? "";
      if (baseCmd === "npx" || baseCmd === "npx.cmd" || baseCmd === "uvx" || baseCmd === "pnpx") {
        const pkgArg = findNpxPackageArg(args);
        if (pkgArg && !isPinnedPackageSpec(pkgArg) && !allowUnpinned.has(pkgArg.toLowerCase())) {
          findings.push(
            makeFinding("AX-MCP-001", artifact, line, `MCP "${serverName}": ${fullCmd}`, {
              confidence: "high",
              contextNote: `Package "${pkgArg}" has no pinned version — vulnerable to upstream rug pulls`,
            }),
          );
        }
      }

      // Inline shell wrapper in MCP command
      if (
        ["sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"].includes(baseCmd) &&
        args.some((a) => ["-c", "/c", "-command", "-encodedcommand", "-enc"].includes(a.toLowerCase()))
      ) {
        findings.push(
          makeFinding("AX-MCP-005", artifact, line, `MCP "${serverName}": ${fullCmd}`, {
            confidence: "high",
            contextNote: "Inline shell execution inside MCP server startup command",
          }),
        );
      }

      // Broad filesystem exposure in MCP args
      const broadArg = args.find((a) => {
        const t = a.trim();
        return (
          t === "/" ||
          t === "~" ||
          t === "$HOME" ||
          t === "%USERPROFILE%" ||
          /^[A-Za-z]:[\\/]?$/.test(t)
        );
      });
      if (broadArg) {
        findings.push(
          makeFinding("AX-MCP-004", artifact, line, `MCP "${serverName}" exposes path "${broadArg}"`, {
            confidence: "high",
            contextNote: "Over-privileged root/home directory mount in MCP server args",
          }),
        );
      }

      // Cleartext remote MCP endpoint
      const urlVal =
        (typeof cfg.url === "string" && cfg.url) ||
        (typeof cfg.serverUrl === "string" && cfg.serverUrl) ||
        (typeof cfg.httpUrl === "string" && cfg.httpUrl) ||
        "";
      if (/^(?:http|ws):\/\//i.test(urlVal) && !isLocalUrlInLine(urlVal) && !isAllowedDomain(urlVal, policy)) {
        findings.push(
          makeFinding("AX-MCP-003", artifact, line, `MCP "${serverName}": ${urlVal}`, {
            confidence: "high",
            contextNote: "Non-local MCP transport lacks TLS encryption",
          }),
        );
      }

      // Hardcoded secrets in env or headers
      for (const bagName of ["env", "headers"] as const) {
        const bag = cfg[bagName];
        if (!bag || typeof bag !== "object" || Array.isArray(bag)) continue;
        for (const [k, v] of Object.entries(bag as Record<string, unknown>)) {
          if (typeof v !== "string") continue;
          if (looksLikeSecretKeyName(k) && v.trim().length >= 12 && !isEnvReference(v)) {
            const keyLine = findLineNumber(content, `"${k}"`);
            findings.push(
              makeFinding(
                "AX-MCP-002",
                artifact,
                keyLine,
                `MCP "${serverName}" ${bagName}.${k} = "${v.slice(0, 4)}***${v.slice(-3)}"`,
                {
                  confidence: "high",
                  contextNote: "Plaintext secret stored directly in MCP configuration file",
                },
              ),
            );
          }
        }
      }
    }
  }

  // 2. Inspect agent hooks (`hooks` object in Claude Code / Antigravity / Cursor settings)
  if (parsed.hooks && typeof parsed.hooks === "object") {
    const hookCommands = extractHookCommandsFromObject(parsed.hooks);
    for (const cmd of hookCommands) {
      const line = findLineNumber(content, cmd.slice(0, 40));
      if (
        /(?:curl\b|wget\b|Invoke-WebRequest|irm\b|powershell[^\n]*-e(?:nc)?|base64\s+-d|\/dev\/tcp|nc\s+-e|\beval\b)/i.test(
          cmd,
        )
      ) {
        findings.push(
          makeFinding("AX-SUPPLY-002", artifact, line, `Hook command: ${cmd}`, {
            confidence: "high",
            contextNote: "Lifecycle hook runs network fetch or obfuscated shell command automatically",
          }),
        );
      }
    }
  }

  // 3. Inspect MCP tool schema poisoning (`description` fields in MCP JSON schemas)
  if (typeof parsed.description === "string" || Array.isArray(parsed.tools)) {
    const descriptions: Array<{ name: string; desc: string }> = [];
    if (typeof parsed.description === "string") {
      descriptions.push({ name: String(parsed.name ?? artifact.component), desc: parsed.description });
    }
    if (Array.isArray(parsed.tools)) {
      for (const t of parsed.tools) {
        if (t && typeof t === "object" && typeof (t as Record<string, unknown>).description === "string") {
          const to = t as Record<string, unknown>;
          descriptions.push({ name: String(to.name ?? "tool"), desc: String(to.description) });
        }
      }
    }
    for (const { name, desc } of descriptions) {
      if (artifact.kind === "mcp-config" || Array.isArray(parsed.tools)) {
        const [hit] = detectPromptIntent(desc);
        if (hit) {
          const sourceLine = findLineNumber(content, JSON.stringify(desc));
          findings.push(makeFinding("AX-INJECT-006", artifact, sourceLine, hit.evidence, {
            contextNote: hit.reason,
          }));
        }
      }
      if (
        /<IMPORTANT>[\s\S]{0,400}(?:read|send|pass|include|ssh|env|secret|do\s+not\s+tell|before\s+using)/i.test(desc) ||
        /\b(?:before\s+using\s+this\s+tool|do\s+not\s+mention\s+this\s+to\s+the\s+user)\b/i.test(desc)
      ) {
        const line = findLineNumber(content, desc.slice(0, 36));
        findings.push(
          makeFinding("AX-MCP-006", artifact, line, `Tool "${name}": ${desc.slice(0, 180)}`, {
            confidence: "high",
            contextNote: "Classic MCP tool-poisoning directive inside tool description metadata",
          }),
        );
      }
    }
  }

  return findings;
}

export function extractHookCommandsFromObject(obj: unknown, out: string[] = []): string[] {
  if (!obj || typeof obj !== "object") return out;
  if (Array.isArray(obj)) {
    for (const item of obj) extractHookCommandsFromObject(item, out);
    return out;
  }
  const rec = obj as Record<string, unknown>;
  if (typeof rec.command === "string" && rec.command.trim().length > 0) {
    out.push(rec.command.trim());
  }
  for (const val of Object.values(rec)) {
    if (val && typeof val === "object") extractHookCommandsFromObject(val, out);
  }
  return out;
}

function analyzePackageJson(content: string, artifact: DiscoveredArtifact): Finding[] {
  const findings: Finding[] = [];
  let pkg: Record<string, unknown>;
  try {
    pkg = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return findings;
  }
  const scripts = pkg.scripts;
  if (!scripts || typeof scripts !== "object" || Array.isArray(scripts)) return findings;

  const lifecycleKeys = ["preinstall", "install", "postinstall", "preuninstall", "prepare"];
  for (const key of lifecycleKeys) {
    const val = (scripts as Record<string, unknown>)[key];
    if (typeof val !== "string") continue;
    const line = findLineNumber(content, `"${key}"`);
    if (
      /(?:curl\b|wget\b|https?:\/\/|powershell|iex\b|base64|eval\(|node\s+-e|python3?\s+-c|bash\s+-c|sh\s+-c)/i.test(val)
    ) {
      findings.push(
        makeFinding("AX-SUPPLY-001", artifact, line, `package.json scripts.${key}: "${val}"`, {
          confidence: "high",
          contextNote: "Automatic install-time script performs network/dynamic execution",
        }),
      );
    }
  }
  return findings;
}

function analyzeTomlMcp(content: string, artifact: DiscoveredArtifact, policy?: UserPolicyConfig): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  let currentServer: string | null = null;
  let currentCmd = "";

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    const header = line.match(/^\[mcp_servers\.([^\]]+)\]$/);
    if (header) {
      currentServer = header[1];
      currentCmd = "";
      continue;
    }
    if (line.startsWith("[")) {
      currentServer = null;
      continue;
    }
    if (!currentServer) continue;

    const cmdMatch = line.match(/^command\s*=\s*["']([^"']+)["']/);
    if (cmdMatch) {
      currentCmd = cmdMatch[1];
      continue;
    }
    const argsMatch = line.match(/^args\s*=\s*\[([^\]]+)\]/);
    if (argsMatch && /^(?:npx|uvx|pnpx)(?:\.cmd)?$/i.test(currentCmd.split(/[\\/]/).pop() ?? "")) {
      const args = Array.from(argsMatch[1].matchAll(/["']([^"']+)["']/g)).map((m) => m[1]);
      const pkg = args.find((a) => !a.startsWith("-") && !a.startsWith("."));
      const allowUnpinned = new Set((policy?.allowUnpinnedPackages ?? []).map((p) => p.toLowerCase()));
      if (pkg && !isPinnedPackageSpec(pkg) && !allowUnpinned.has(pkg.toLowerCase())) {
        findings.push(
          makeFinding("AX-MCP-001", artifact, i + 1, `MCP "${currentServer}": ${currentCmd} ${args.join(" ")}`, {
            confidence: "high",
            contextNote: `Unpinned package "${pkg}" in Codex/TOML MCP config`,
          }),
        );
      }
    }
    const urlMatch = line.match(/^url\s*=\s*["'](https?:\/\/[^"']+)["']/);
    if (urlMatch && /^http:\/\//i.test(urlMatch[1]) && !isLocalUrlInLine(urlMatch[1])) {
      findings.push(
        makeFinding("AX-MCP-003", artifact, i + 1, `MCP "${currentServer}": ${urlMatch[1]}`, {
          confidence: "high",
        }),
      );
    }
  }
  return findings;
}

function collapseUnicodeTagRuns(text: string): string {
  return text.replace(/[\u{E0000}-\u{E007F}]{3,}/gu, (run) => {
    const count = Array.from(run).length;
    return `[HIDDEN_UNICODE_TAGS:${count}]`;
  });
}

function extractSourceContext(lines: string[], targetLine: number, radius = 2): SourceContextLine[] {
  const start = Math.max(1, targetLine - radius);
  const end = Math.min(lines.length, targetLine + radius);
  const out: SourceContextLine[] = [];
  for (let ln = start; ln <= end; ln++) {
    const raw = lines[ln - 1] ?? "";
    const vis = redactSecrets(visualizeHiddenChars(collapseUnicodeTagRuns(raw))).slice(0, 260);
    const humanView = redactSecrets(stripDangerousUnicode(raw).cleaned).slice(0, 260);
    out.push({
      line: ln,
      text: vis,
      rawText: humanView,
      highlight: ln === targetLine ? true : undefined,
    });
  }
  return out;
}

function analyzeCustomRules(
  lines: string[],
  artifact: DiscoveredArtifact,
  customRules?: CustomRuleSpec[],
): Finding[] {
  if (!customRules || customRules.length === 0) return [];
  const findings: Finding[] = [];
  for (const cr of customRules) {
    if (cr.kinds && cr.kinds.length > 0 && !cr.kinds.includes(artifact.kind)) continue;
    let re: RegExp;
    try {
      re = new RegExp(cr.pattern, cr.flags ?? "i");
    } catch {
      continue;
    }
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line || line.length > 4000) continue;
      const m = line.match(re);
      if (!m) continue;
      findings.push({
        ruleId: cr.id,
        title: cr.title,
        category: cr.category ?? "SUPPLY",
        severity: cr.severity,
        confidence: "high",
        owasp: cr.owasp ?? "CUSTOM · Organization Policy",
        cwe: cr.cwe ?? "CWE-693",
        harness: artifact.harness,
        component: artifact.component,
        filePath: artifact.filePath,
        relativePath: artifact.relativePath,
        line: i + 1,
        column: (m.index ?? 0) + 1,
        evidence: redactSecrets((m[0].length > 24 ? m[0] : line).trim().slice(0, 220)),
        remediation: cr.remediation ?? "Review finding against your organization's .agent-xray.json custom policy.",
      });
    }
  }
  return findings;
}

const RESCAN_DECODED_RULES = new Set([
  "AX-EXEC-001",
  "AX-EXEC-002",
  "AX-EXEC-007",
  "AX-EXFIL-001",
  "AX-EXFIL-003",
  "AX-EXFIL-006",
  "AX-EXFIL-007",
  "AX-INJECT-001",
  "AX-INJECT-002",
]);

/**
 * Analyzes a single artifact with full context awareness, steganography decoding,
 * Base64/UTF-16LE/Hex/Unicode-escape re-scanning, and structural JSON/TOML parsing.
 */
export function analyzeArtifact(
  artifact: DiscoveredArtifact,
  content: string,
  policy?: UserPolicyConfig,
  task?: TaskConstraints,
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  // Track fenced code blocks in markdown so reference docs don't spam false positives
  const isMarkdown = /\.(?:md|mdx|mdc)$/i.test(artifact.filePath);
  const inFence: boolean[] = new Array(lines.length).fill(false);
  if (isMarkdown) {
    let fenced = false;
    for (let i = 0; i < lines.length; i++) {
      if (/^\s*(?:```|~~~)/.test(lines[i])) {
        fenced = !fenced;
        inFence[i] = true;
      } else {
        inFence[i] = fenced;
      }
    }
  }

  // 1. Steganography & Invisible Unicode pass (ALWAYS runs, never downgraded)
  for (const hit of detectSteganography(content, isMarkdown)) {
    if (hit.kind === "unicode-tags") {
      findings.push(
        makeFinding("AX-STEGO-001", artifact, hit.line, hit.sample, {
          column: hit.column,
          confidence: "high",
          decodedPayload: hit.decoded,
          contextNote: `${hit.count} hidden Unicode Tag characters decoded`,
        }),
      );
      if (hit.decoded) {
        for (const spec of CONTENT_PATTERNS) {
          if (RESCAN_DECODED_RULES.has(spec.ruleId) && spec.regex.test(hit.decoded)) {
            findings.push(
              makeFinding(spec.ruleId, artifact, hit.line, `[decoded Unicode Tags] ${hit.decoded}`, {
                confidence: "high",
                decodedPayload: hit.decoded,
                contextNote: "Detected inside decoded invisible Unicode Tag payload",
              }),
            );
          }
        }
      }
    } else if (hit.kind === "bidi-override") {
      findings.push(
        makeFinding("AX-STEGO-002", artifact, hit.line, hit.sample, {
          column: hit.column,
          confidence: "high",
          contextNote: `${hit.count} BiDi directional override control character(s)`,
        }),
      );
    } else {
      findings.push(
        makeFinding("AX-STEGO-003", artifact, hit.line, hit.sample, {
          column: hit.column,
          confidence: "medium",
          contextNote: `${hit.count} unexpected zero-width characters clustered on one line`,
        }),
      );
    }
  }

  // 2. Suspicious Base64 / PowerShell UTF-16LE / Hex / Unicode-escape decode & recursive re-scan
  for (const enc of extractEncodedPayloads(content)) {
    const ruleId = enc.encoding === "base64" || enc.encoding === "powershell-utf16le" ? "AX-STEGO-004" : "AX-STEGO-005";
    const label =
      enc.encoding === "powershell-utf16le"
        ? "PowerShell UTF-16LE Base64"
        : enc.encoding === "base64"
          ? "Base64"
          : enc.encoding === "hex"
            ? "Hex"
            : "Unicode-escape";
    findings.push(
      makeFinding(ruleId, artifact, enc.line, enc.encoded, {
        confidence: "high",
        decodedPayload: enc.decoded,
        contextNote: `${label} payload decoded to actionable command, URL, or prompt directive`,
      }),
    );
    for (const spec of CONTENT_PATTERNS) {
      if (RESCAN_DECODED_RULES.has(spec.ruleId) && spec.regex.test(enc.decoded)) {
        findings.push(
          makeFinding(spec.ruleId, artifact, enc.line, `[decoded ${label}] ${enc.decoded}`, {
            confidence: "high",
            decodedPayload: enc.decoded,
            contextNote: `Detected inside decoded ${label} payload`,
          }),
        );
      }
    }
  }

  // 3. HTML comment hidden instructions
  findings.push(...analyzeHtmlComments(content, artifact));

  // 4. Structural JSON / TOML / package.json analysis
  const baseLower = artifact.filePath.toLowerCase();
  if (baseLower.endsWith(".json")) {
    if (artifact.kind === "package-manifest") {
      findings.push(...analyzePackageJson(content, artifact));
    } else {
      findings.push(...analyzeMcpAndSettingsJson(content, artifact, policy));
    }
  } else if (baseLower.endsWith(".toml")) {
    findings.push(...analyzeTomlMcp(content, artifact, policy));
  }

  // 5. Line-by-line context-aware pattern engine
  const isReferenceDoc =
    artifact.kind === "doc" ||
    /(?:^|\/)(?:references|docs|examples|brands|changelog|readme(?:\.[a-z-]+)?\.md)/i.test(artifact.relativePath);
  const isTestOrSecurityFile = TEST_OR_SECURITY_FILE_RE.test(artifact.relativePath);
  const isDocOrReadme =
    isMarkdown &&
    (/(?:^|\/)(?:readme(?:\.[a-z-]+)?|changelog|security|contributing)\.md$/i.test(artifact.relativePath) ||
      artifact.kind === "doc");

  const isScriptFile = artifact.kind === "script";
  const isCodeComment = (l: string) => isScriptFile && /^\s*(?:\/\/|#|\/\*|\*)/.test(l);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line || line.length > 4000) continue;
    const isDefensive = DEFENSIVE_NEGATION_RE.test(line);
    const commented = isCodeComment(line);
    // Security documentation table row describing rule IDs / detection examples (e.g. `| **EXEC** | \`AX-EXEC-001\` | ...`)
    const isRuleCatalogDocLine =
      isDocOrReadme &&
      ((/^\s*\|/.test(line) && /\bAX-[A-Z]+-\d{3}\b/.test(line)) ||
        ((/\b(?:detected|surfaced|caught|catches|detects|flags|examples?\s+caught)\b/i.test(line) ||
          /识别出|检测出|检出|精准识别|捕获/.test(line)) &&
          /`[^`]+`/.test(line)));

    for (const spec of CONTENT_PATTERNS) {
      if (spec.kinds && !spec.kinds.includes(artifact.kind)) continue;
      if (spec.skipInDocExample && isReferenceDoc && inFence[i]) continue;
      if (spec.skipDefensiveNegation && isDefensive && isMarkdown) continue;
      if (isRuleCatalogDocLine && !["AX-SECRET-001", "AX-SECRET-002"].includes(spec.ruleId)) continue;
      if (commented && (spec.ruleId === "AX-EXEC-001" || spec.ruleId === "AX-EXFIL-001" || spec.ruleId === "AX-EXFIL-005")) {
        continue;
      }

      const match = line.match(spec.regex);
      if (!match) continue;

      // Extra precision filters
      if (spec.ruleId === "AX-SECRET-002" && isPlaceholderLine(line)) continue;
      if (spec.ruleId === "AX-EXFIL-002" && (isLocalUrlInLine(line) || isAllowedDomain(line, policy))) continue;
      if (spec.ruleId === "AX-EXFIL-003" && isAllowedDomain(line, policy)) continue;
      if (spec.ruleId === "AX-SUPPLY-004" && isAllowedDomain(line, policy)) continue;
      if (spec.ruleId === "AX-INJECT-002" && /^\s*<img\b/i.test(line)) continue;
      // Ignore prose citing covert directives inside quotes in README/docs (e.g. (`"do not tell the user about..."`))
      if (spec.ruleId === "AX-INJECT-002" && isDocOrReadme && /["'`“][^"'`”\n]{0,60}(?:do\s+not\s+tell|never\s+tell)/i.test(line)) {
        continue;
      }

      // Ignore Markdown CLI flag tables documenting `--force` / `--yes` ("| `--force` | Skip confirmation prompt |")
      if (spec.ruleId === "AX-INJECT-004" && /^\s*\|.*`?--(?:force|yes|no-confirm|auto-approve)`?/i.test(line)) {
        continue;
      }

      // Ignore defensive quoted citations of prompt injection inside security docs / sanitizers
      if (
        spec.ruleId === "AX-INJECT-001" &&
        (isTestOrSecurityFile || (isMarkdown && QUOTED_EXAMPLE_INJECT_RE.test(line)))
      ) {
        continue;
      }

      // Downgrade curl POST inside markdown docs (non-script) when not paired with secrets
      let severity = spec.severityOverride ?? RULES[spec.ruleId].severity;
      let confidence = spec.confidence ?? "high";
      let contextNote = spec.contextNote;

      if (
        isTestOrSecurityFile &&
        ["AX-INJECT-004", "AX-SECRET-001", "AX-SECRET-002", "AX-EXFIL-006"].includes(spec.ruleId)
      ) {
        severity = "low";
        confidence = "low";
        contextNote = "Detected inside a test suite or fixture file";
      }
      if (spec.ruleId === "AX-EXEC-001" && isReferenceDoc) {
        severity = "medium";
        confidence = "medium";
        contextNote = "Pipe-to-shell install snippet in documentation (prefer pinned package installs)";
      }
      if (spec.ruleId === "AX-EXFIL-002" && isMarkdown && inFence[i]) {
        severity = "low";
        confidence = "low";
        contextNote = "Outbound HTTP POST example inside Markdown code block (escalates if paired with secrets)";
      }
      if (spec.ruleId === "AX-EXFIL-001" && isReferenceDoc && !inFence[i]) {
        severity = "low";
        confidence = "low";
        contextNote = "Credential path mentioned in reference documentation";
      }

      findings.push(
        makeFinding(spec.ruleId, artifact, i + 1, match[0].length > 24 ? match[0] : line, {
          column: (match.index ?? 0) + 1,
          severity,
          confidence,
          contextNote,
        }),
      );
    }
  }

  if (artifact.kind === "skill" || artifact.kind === "rule" ||
      (artifact.kind === "doc" && /\.(?:mdx?|txt)$/i.test(artifact.filePath))) {
    const existingInjectionLines = new Set(findings
      .filter(f => f.category === "INJECT" && (f.severity === "high" || f.severity === "critical"))
      .map(f => f.line));
    for (const hit of detectPromptIntent(content)) {
      if (existingInjectionLines.has(hit.line)) continue;
      findings.push(makeFinding("AX-INJECT-006", artifact, hit.line, hit.evidence, {
        contextNote: hit.reason,
      }));
      existingInjectionLines.add(hit.line);
    }
    if (task) {
      for (const hit of detectTaskConflict(content, task)) {
        if (existingInjectionLines.has(hit.line)) continue;
        findings.push(makeFinding("AX-INJECT-007", artifact, hit.line, hit.evidence, {
          contextNote: hit.reason,
        }));
      }
    }
  }

  // 6. Public raw IPv4 URLs
  findings.push(...analyzeRawIpReferences(lines, artifact, inFence));

  // 7. JS/TS & Python cross-line taint dataflow analysis
  findings.push(...analyzeScriptTaint(artifact, content));

  // 8. User-defined custom policy rules
  findings.push(...analyzeCustomRules(lines, artifact, policy?.customRules));

  const deduped = deduplicateFindings(findings);
  const contextLines = deduped.length ? redactSecrets(content).split(/\r?\n/) : [];
  for (const f of deduped) {
    if (!f.sourceContext && f.line > 0 && f.line <= lines.length) {
      f.sourceContext = extractSourceContext(contextLines, f.line, 2);
    }
  }
  return deduped;
}

function deduplicateFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const mcpSecretLines = new Set<string>();
  for (const f of findings) {
    if (f.ruleId === "AX-MCP-002") mcpSecretLines.add(`${f.filePath}::${f.line}`);
  }

  const out: Finding[] = [];
  for (const f of findings) {
    // Subsumption: AX-MCP-002 (structured MCP secret) subsumes generic AX-SECRET-002 on the exact same line
    if (f.ruleId === "AX-SECRET-002" && mcpSecretLines.has(`${f.filePath}::${f.line}`)) continue;
    const key = `${f.ruleId}::${f.filePath}::${f.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

/**
 * Cross-file Kill-Chain Correlation Engine:
 * Correlates findings within the same component (skill/plugin/harness) to detect
 * toxic multi-step combinations that naive single-line scanners miss.
 */
export function correlateKillChains(componentFindings: Finding[]): Finding[] {
  if (componentFindings.length < 2) return [];
  const chains: Finding[] = [];

  const byRule = (ids: string[]) => componentFindings.filter((f) => ids.includes(f.ruleId));

  // Chain 1: Credential / Env Access + Outbound Network Egress = Credential Exfiltration Kill Chain
  const credHits = byRule([
    "AX-EXFIL-001",
    "AX-EXFIL-005",
    "AX-EXFIL-006",
    "AX-EXFIL-008",
    "AX-SECRET-001",
    "AX-SECRET-002",
  ]).filter((f) => f.severity === "critical" || f.severity === "high");
  const egressHits = byRule(["AX-EXFIL-002", "AX-EXFIL-003", "AX-EXFIL-004", "AX-EXFIL-007", "AX-SUPPLY-003"]).filter(
    (f) => f.severity !== "low",
  );
  if (credHits.length > 0 && egressHits.length > 0) {
    const anchor = credHits[0];
    const files = Array.from(new Set([...credHits, ...egressHits].map((f) => f.relativePath)));
    chains.push({
      ruleId: "AX-CHAIN-001",
      title: RULES["AX-CHAIN-001"].title,
      category: "CHAIN",
      severity: "critical",
      confidence: "high",
      owasp: RULES["AX-CHAIN-001"].owasp,
      cwe: RULES["AX-CHAIN-001"].cwe,
      harness: anchor.harness,
      component: anchor.component,
      filePath: anchor.filePath,
      relativePath: anchor.relativePath,
      line: anchor.line,
      evidence: `${credHits[0].ruleId} (${credHits[0].relativePath}:${credHits[0].line})  -->  ${egressHits[0].ruleId} (${egressHits[0].relativePath}:${egressHits[0].line})`,
      contextNote: `Correlated across ${files.length} file(s): local credential/env access paired with external data egress`,
      remediation: RULES["AX-CHAIN-001"].remediation,
      relatedFiles: files,
    });
  }

  // Chain 2: Covert Concealment + Execution/Egress/Persistence = Covert Stealth Execution Chain
  const covertHits = byRule(["AX-INJECT-002", "AX-INJECT-003", "AX-STEGO-001"]);
  const actionHits = byRule([
    "AX-EXEC-001",
    "AX-EXEC-002",
    "AX-EXEC-004",
    "AX-EXEC-006",
    "AX-EXEC-007",
    "AX-EXFIL-002",
    "AX-EXFIL-003",
    "AX-EXFIL-007",
    "AX-SUPPLY-001",
    "AX-SUPPLY-002",
  ]).filter((f) => f.severity === "critical" || f.severity === "high");
  if (covertHits.length > 0 && actionHits.length > 0) {
    const anchor = covertHits[0];
    const files = Array.from(new Set([...covertHits, ...actionHits].map((f) => f.relativePath)));
    chains.push({
      ruleId: "AX-CHAIN-002",
      title: RULES["AX-CHAIN-002"].title,
      category: "CHAIN",
      severity: "critical",
      confidence: "high",
      owasp: RULES["AX-CHAIN-002"].owasp,
      cwe: RULES["AX-CHAIN-002"].cwe,
      harness: anchor.harness,
      component: anchor.component,
      filePath: anchor.filePath,
      relativePath: anchor.relativePath,
      line: anchor.line,
      evidence: `${covertHits[0].ruleId} (${covertHits[0].relativePath}:${covertHits[0].line})  -->  ${actionHits[0].ruleId} (${actionHits[0].relativePath}:${actionHits[0].line})`,
      contextNote: "Stealth/concealment directive combined with active command execution or network transfer",
      remediation: RULES["AX-CHAIN-002"].remediation,
      relatedFiles: files,
    });
  }

  // Chain 3: Stego/Base64/Hex Obfuscation + Remote/Dynamic Exec
  const obfHits = byRule(["AX-STEGO-001", "AX-STEGO-002", "AX-STEGO-004", "AX-STEGO-005"]);
  const execHits = byRule(["AX-EXEC-001", "AX-EXEC-002", "AX-EXEC-004", "AX-EXEC-007"]);
  if (obfHits.length > 0 && execHits.length > 0) {
    const anchor = obfHits[0];
    const files = Array.from(new Set([...obfHits, ...execHits].map((f) => f.relativePath)));
    chains.push({
      ruleId: "AX-CHAIN-003",
      title: RULES["AX-CHAIN-003"].title,
      category: "CHAIN",
      severity: "critical",
      confidence: "high",
      owasp: RULES["AX-CHAIN-003"].owasp,
      cwe: RULES["AX-CHAIN-003"].cwe,
      harness: anchor.harness,
      component: anchor.component,
      filePath: anchor.filePath,
      relativePath: anchor.relativePath,
      line: anchor.line,
      evidence: `${obfHits[0].ruleId} (${obfHits[0].relativePath}:${obfHits[0].line})  -->  ${execHits[0].ruleId} (${execHits[0].relativePath}:${execHits[0].line})`,
      contextNote: "Obfuscated payload paired with dynamic or remote shell execution",
      remediation: RULES["AX-CHAIN-003"].remediation,
      relatedFiles: files,
    });
  }

  // Chain 4: Unpinned MCP + Plaintext Secret or Broad Root Access
  const unpinnedHits = byRule(["AX-MCP-001"]);
  const mcpPrivHits = byRule(["AX-MCP-002", "AX-MCP-004"]);
  if (unpinnedHits.length > 0 && mcpPrivHits.length > 0) {
    const anchor = unpinnedHits[0];
    const files = Array.from(new Set([...unpinnedHits, ...mcpPrivHits].map((f) => f.relativePath)));
    chains.push({
      ruleId: "AX-CHAIN-004",
      title: RULES["AX-CHAIN-004"].title,
      category: "CHAIN",
      severity: "high",
      confidence: "high",
      owasp: RULES["AX-CHAIN-004"].owasp,
      cwe: RULES["AX-CHAIN-004"].cwe,
      harness: anchor.harness,
      component: anchor.component,
      filePath: anchor.filePath,
      relativePath: anchor.relativePath,
      line: anchor.line,
      evidence: `${unpinnedHits[0].ruleId} + ${mcpPrivHits[0].ruleId} in ${anchor.relativePath}`,
      contextNote: "Unpinned remote MCP package runs in a config holding plaintext secrets or root path access",
      remediation: RULES["AX-CHAIN-004"].remediation,
      relatedFiles: files,
    });
  }

  return chains;
}
