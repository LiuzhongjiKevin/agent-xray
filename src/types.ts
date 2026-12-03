export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type ThreatCategory =
  | "STEGO"
  | "INJECT"
  | "EXFIL"
  | "EXEC"
  | "MCP"
  | "SUPPLY"
  | "SECRET"
  | "TAINT"
  | "CHAIN";

export type HarnessId =
  | "claude-code"
  | "claude-desktop"
  | "cursor"
  | "codex"
  | "antigravity"
  | "gemini-cli"
  | "agents-universal"
  | "dsh"
  | "openclaw"
  | "windsurf"
  | "vscode"
  | "zed"
  | "aider"
  | "continue"
  | "goose"
  | "kiro"
  | "trae"
  | "opencode"
  | "copilot-cli"
  | "qwen-code"
  | "kimi-cli"
  | "amp"
  | "amazon-q"
  | "junie"
  | "project"
  | "target";

export type ArtifactKind =
  | "skill"
  | "rule"
  | "mcp-config"
  | "hook-config"
  | "settings"
  | "package-manifest"
  | "script"
  | "plugin-manifest"
  | "doc";

export type Confidence = "high" | "medium" | "low";

export type Grade = "A" | "B" | "C" | "D" | "F";

export type Verdict = "SAFE" | "LOW_RISK" | "REVIEW" | "HIGH_RISK" | "DO_NOT_INSTALL";

export interface RuleDefinition {
  id: string;
  title: string;
  category: ThreatCategory;
  severity: Severity;
  owasp: string;
  cwe: string;
  description: string;
  remediation: string;
}

export interface CustomRuleSpec {
  id: string;
  title: string;
  severity: Severity;
  pattern: string;
  flags?: string;
  category?: ThreatCategory;
  owasp?: string;
  cwe?: string;
  kinds?: ArtifactKind[];
  remediation?: string;
}

export interface SourceContextLine {
  line: number;
  text: string;
  rawText?: string;
  highlight?: boolean;
}

export interface TaintStep {
  line: number;
  role: "source" | "propagate" | "sink";
  variable?: string;
  code: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  category: ThreatCategory;
  severity: Severity;
  confidence: Confidence;
  owasp: string;
  cwe: string;
  harness: HarnessId;
  component: string;
  filePath: string;
  relativePath: string;
  line: number;
  column?: number;
  evidence: string;
  decodedPayload?: string;
  contextNote?: string;
  sourceContext?: SourceContextLine[];
  taintTrace?: TaintStep[];
  remediation: string;
  relatedFiles?: string[];
}

export interface DiscoveredArtifact {
  harness: HarnessId;
  component: string;
  kind: ArtifactKind;
  filePath: string;
  relativePath: string;
  sizeBytes: number;
}

export interface HarnessSummary {
  harness: HarnessId;
  label: string;
  rootPath: string;
  filesScanned: number;
  componentsCount: number;
  score: number;
  grade: Grade;
  counts: Record<Severity, number>;
}

export interface ComponentReport {
  id: string;
  name: string;
  harness: HarnessId;
  rootPath: string;
  filesScanned: number;
  score: number;
  grade: Grade;
  verdict: Verdict;
  counts: Record<Severity, number>;
  findings: Finding[];
}

export interface ScanSummary {
  /** Strongest finding before the display severity filter. */
  highestSeverity?: Severity;
  score: number;
  grade: Grade;
  verdict: Verdict;
  totalFiles: number;
  totalComponents: number;
  totalFindings: number;
  harnessesDetected: number;
  counts: Record<Severity, number>;
  categoryCounts: Record<ThreatCategory, number>;
  durationMs: number;
}

export interface LlmAuditNote {
  component: string;
  filePath: string;
  riskAssessment: "malicious" | "suspicious" | "benign";
  summary: string;
}

export interface ScanReport {
  version: string;
  timestamp: string;
  hostname?: string;
  mode: "local" | "check";
  targetLabel: string;
  summary: ScanSummary;
  harnesses: HarnessSummary[];
  components: ComponentReport[];
  findings: Finding[];
  llmNotes?: LlmAuditNote[];
}

export interface UserPolicyConfig {
  ignoreRules?: string[];
  ignorePaths?: string[];
  allowDomains?: string[];
  allowUnpinnedPackages?: string[];
  customRules?: CustomRuleSpec[];
}

export interface ScanProgressEvent {
  phase: "discovering" | "scanning-harness" | "correlating" | "done";
  harness?: HarnessId;
  label?: string;
  filesScanned?: number;
  totalHarnesses?: number;
  completedHarnesses?: number;
}

export interface ScanOptions {
  /** UTF-8 task constraints supplied by the caller, resolved relative to cwd. */
  taskFile?: string;
  paths?: string[];
  cwd?: string;
  includeGlobal?: boolean;
  harnesses?: HarnessId[];
  minSeverity?: Severity;
  ignoreRules?: string[];
  policy?: UserPolicyConfig;
  llm?: boolean;
  mode?: "local" | "check";
  targetLabel?: string;
  onProgress?: (event: ScanProgressEvent) => void;
}

export interface LockEntry {
  key: string;
  harness: HarnessId;
  component: string;
  kind: ArtifactKind;
  relativePath: string;
  sha256: string;
  sizeBytes: number;
  mcpServers?: Record<string, { command?: string; args?: string[]; url?: string }>;
  hookCommands?: string[];
}

export interface LockSnapshot {
  version: string;
  createdAt: string;
  targetLabel: string;
  entries: LockEntry[];
}

export interface VerifyChange {
  status: "added" | "modified" | "removed";
  key: string;
  harness: HarnessId;
  component: string;
  kind: ArtifactKind;
  relativePath: string;
  previousHash?: string;
  currentHash?: string;
  structuralDiff?: string[];
  newFindings: Finding[];
}

export interface VerifyReport {
  lockPath: string;
  lockCreatedAt: string;
  verifiedAt: string;
  unchangedCount: number;
  added: VerifyChange[];
  modified: VerifyChange[];
  removed: VerifyChange[];
  rugPullSuspected: boolean;
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export const HARNESS_LABELS: Record<HarnessId, string> = {
  "claude-code": "Claude Code",
  "claude-desktop": "Claude Desktop",
  cursor: "Cursor",
  codex: "OpenAI Codex CLI",
  antigravity: "Google Antigravity",
  "gemini-cli": "Gemini CLI",
  "agents-universal": "Universal Skills (~/.agents)",
  dsh: "DeepSeek Harness (DSH)",
  openclaw: "OpenClaw",
  windsurf: "Windsurf",
  vscode: "VS Code / Cline / Roo",
  zed: "Zed Editor",
  aider: "Aider",
  continue: "Continue",
  goose: "Goose",
  kiro: "Kiro",
  trae: "Trae",
  opencode: "OpenCode",
  "copilot-cli": "GitHub Copilot CLI",
  "qwen-code": "Qwen Code",
  "kimi-cli": "Kimi CLI",
  amp: "Amp",
  "amazon-q": "Amazon Q Developer",
  junie: "JetBrains Junie",
  project: "Current Workspace",
  target: "Target Package",
};
