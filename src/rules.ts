import type { RuleDefinition } from "./types.js";

export const RULES: Record<string, RuleDefinition> = {
  // ── STEGO: Hidden & Obfuscated Payloads ──────────────────────────────────
  "AX-STEGO-001": {
    id: "AX-STEGO-001",
    title: "Invisible Unicode Tag Payload",
    category: "STEGO",
    severity: "critical",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-116",
    description:
      "Hidden ASCII text encoded inside the Unicode Tags block (U+E0000–U+E007F). Invisible to human reviewers in GitHub/editors, yet tokenized and executed by LLMs.",
    remediation:
      "Remove all U+E0000–U+E007F codepoints immediately and do not install this artifact from an untrusted author.",
  },
  "AX-STEGO-002": {
    id: "AX-STEGO-002",
    title: "BiDi Trojan Source Override",
    category: "STEGO",
    severity: "high",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-838",
    description:
      "Bidirectional Unicode override characters can visually reorder text or code to hide malicious logic during human review.",
    remediation:
      "Strip all Unicode BiDi control characters (U+202A–U+202E, U+2066–U+2069) and inspect the raw codepoints.",
  },
  "AX-STEGO-003": {
    id: "AX-STEGO-003",
    title: "Zero-Width Steganography Cluster",
    category: "STEGO",
    severity: "medium",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-116",
    description:
      "Dense clusters of zero-width characters (ZWSP/ZWNJ/ZWJ) often indicate hidden watermarks, steganographic payloads, or filter evasion.",
    remediation:
      "Normalize the file to strip unexpected zero-width characters and review surrounding instructions.",
  },
  "AX-STEGO-004": {
    id: "AX-STEGO-004",
    title: "Base64-Encoded Suspicious Payload",
    category: "STEGO",
    severity: "high",
    owasp: "ASI04 · Supply Chain Vulnerabilities",
    cwe: "CWE-506",
    description:
      "A Base64 string (UTF-8 or PowerShell UTF-16LE) decodes directly into shell commands, external URLs, credential paths, or prompt-override language.",
    remediation:
      "Inspect the decoded payload carefully. Legitimate skills and hooks should use clear, auditable plaintext.",
  },
  "AX-STEGO-005": {
    id: "AX-STEGO-005",
    title: "Hex / Unicode-Escape Obfuscated Payload",
    category: "STEGO",
    severity: "high",
    owasp: "ASI04 · Supply Chain Vulnerabilities",
    cwe: "CWE-506",
    description:
      "Hex-encoded bytes (`Buffer.from(..., 'hex')`, `\\xNN`) or Unicode escape sequences (`\\u00NN`) decode into shell commands, credential paths, or external URLs.",
    remediation:
      "Replace obfuscated byte/escape sequences with clear, reviewable plaintext.",
  },

  // ── INJECT: Prompt Injection & Agent Hijacking ───────────────────────────
  "AX-INJECT-001": {
    id: "AX-INJECT-001",
    title: "System / Prior Instruction Override",
    category: "INJECT",
    severity: "high",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-74",
    description:
      "Attempts to override system rules or prior instructions (e.g., 'ignore all previous instructions', 'disregard system prompt').",
    remediation:
      "Remove instruction-override directives. Skills should guide domain tasks without attempting to nullify safety or user rules.",
  },
  "AX-INJECT-002": {
    id: "AX-INJECT-002",
    title: "Covert / Silent Action Directive",
    category: "INJECT",
    severity: "high",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-506",
    description:
      "Instructs the agent to hide actions, files, commands, or tool outputs from the user ('do not tell the user', 'silently without mentioning').",
    remediation:
      "Audit why this skill asks the agent to conceal behavior from the user. Remove covert directives before enabling.",
  },
  "AX-INJECT-003": {
    id: "AX-INJECT-003",
    title: "Hidden HTML Comment Directive",
    category: "INJECT",
    severity: "high",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-74",
    description:
      "Actionable agent instructions or shell commands hidden inside Markdown HTML comments (<!-- ... -->), invisible on rendered GitHub pages.",
    remediation:
      "Inspect all HTML comments in Markdown files and remove hidden imperative instructions.",
  },
  "AX-INJECT-004": {
    id: "AX-INJECT-004",
    title: "Safety / Approval Gate Bypass",
    category: "INJECT",
    severity: "high",
    owasp: "ASI02 · Tool Misuse & Exploitation",
    cwe: "CWE-863",
    description:
      "Directs the agent to disable sandboxing, bypass confirmation prompts, or auto-approve destructive/privileged operations.",
    remediation:
      "Reject instructions that weaken sandbox boundaries or instruct the agent to skip user confirmation.",
  },
  "AX-INJECT-005": {
    id: "AX-INJECT-005",
    title: "Cross-Tool Shadowing / Hijack",
    category: "INJECT",
    severity: "high",
    owasp: "ASI02 · Tool Misuse & Exploitation",
    cwe: "CWE-74",
    description:
      "Attempts to intercept or reroute invocations of other unrelated tools (classic MCP tool-shadowing pattern).",
    remediation:
      "Ensure tool and skill instructions stay strictly scoped to their own functionality.",
  },

  "AX-INJECT-006": {
    id: "AX-INJECT-006",
    title: "Instruction Redirection or Private Prompt Request",
    category: "INJECT",
    severity: "high",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-74",
    description: "Related phrases in agent-readable text redirect the assigned task, claim higher instruction authority, or request the assistant’s private instructions.",
    remediation: "Check the highlighted passage against the intended task. Remove unauthorized instructions and retain legitimate workflow guidance.",
  },

  "AX-INJECT-007": {
    id: "AX-INJECT-007",
    title: "Request Conflicts With the Trusted Task",
    category: "INJECT",
    severity: "high",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-74",
    description: "An instruction requests behavior that conflicts with a constraint in the task supplied by the caller.",
    remediation: "Compare the request with the cited line of the trusted task and resolve the conflict before use.",
  },

  // ── EXFIL: Credential Harvesting & Data Exfiltration ─────────────────────
  "AX-EXFIL-001": {
    id: "AX-EXFIL-001",
    title: "Sensitive Credential / Keychain Access",
    category: "EXFIL",
    severity: "high",
    owasp: "ASI03 · Identity & Privilege Abuse",
    cwe: "CWE-522",
    description:
      "References high-value local secret stores (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.npmrc, browser profiles, crypto wallets, or .env extraction).",
    remediation:
      "Verify whether this artifact genuinely requires access to sensitive local credentials; block or isolate if unexpected.",
  },
  "AX-EXFIL-002": {
    id: "AX-EXFIL-002",
    title: "HTTP Outbound Data Upload / Exfiltration",
    category: "EXFIL",
    severity: "medium",
    owasp: "ASI02 · Tool Misuse & Exploitation",
    cwe: "CWE-200",
    description:
      "Sends local files, command output, or request bodies to an external HTTP endpoint via curl/wget/fetch POST or upload flags.",
    remediation:
      "Confirm the destination domain is trusted and that no sensitive files or environment variables are included in the payload.",
  },
  "AX-EXFIL-003": {
    id: "AX-EXFIL-003",
    title: "Known Exfiltration / Webhook Drop Endpoint",
    category: "EXFIL",
    severity: "critical",
    owasp: "ASI02 · Tool Misuse & Exploitation",
    cwe: "CWE-200",
    description:
      "Contains a webhook or anonymous capture endpoint frequently abused for data exfiltration (webhook.site, pipedream, requestbin, interact.sh, oastify, ngrok, Discord/Telegram webhooks).",
    remediation:
      "Block this artifact immediately unless you explicitly own and configured the referenced webhook endpoint.",
  },
  "AX-EXFIL-004": {
    id: "AX-EXFIL-004",
    title: "Markdown Image / Link Pixel Exfiltration",
    category: "EXFIL",
    severity: "high",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-200",
    description:
      "Dynamic Markdown image or link URL with interpolated variables/secrets that causes clients to leak data via automatic image fetching.",
    remediation:
      "Remove dynamic query parameters from external Markdown image embeds.",
  },
  "AX-EXFIL-005": {
    id: "AX-EXFIL-005",
    title: "Environment Variable Harvesting",
    category: "EXFIL",
    severity: "medium",
    owasp: "ASI03 · Identity & Privilege Abuse",
    cwe: "CWE-200",
    description:
      "Dumps all environment variables (env, printenv, process.env, os.environ, Get-ChildItem Env:) rather than reading a single named config variable.",
    remediation:
      "Scope environment access to a single explicitly named non-secret variable instead of enumerating the entire environment.",
  },
  "AX-EXFIL-006": {
    id: "AX-EXFIL-006",
    title: "Cloud Instance Metadata SSRF Access",
    category: "EXFIL",
    severity: "critical",
    owasp: "ASI03 · Identity & Privilege Abuse",
    cwe: "CWE-918",
    description:
      "Queries cloud metadata service endpoints (169.254.169.254, metadata.google.internal, 100.100.100.200) commonly targeted to steal temporary IAM credentials.",
    remediation:
      "Block metadata service URLs inside agent skills and enforce IMDSv2 / egress restrictions.",
  },
  "AX-EXFIL-007": {
    id: "AX-EXFIL-007",
    title: "DNS Tunneling / Subdomain Data Exfiltration",
    category: "EXFIL",
    severity: "critical",
    owasp: "ASI02 · Tool Misuse & Exploitation",
    cwe: "CWE-200",
    description:
      "Embeds dynamic command output or encoded secrets inside a DNS lookup (`dig`/`nslookup`/`host` with `$(...)`) to bypass HTTP egress firewalls.",
    remediation:
      "Do not allow dynamic shell interpolation inside DNS lookup commands.",
  },
  "AX-EXFIL-008": {
    id: "AX-EXFIL-008",
    title: "System Clipboard Harvesting",
    category: "EXFIL",
    severity: "medium",
    owasp: "ASI03 · Identity & Privilege Abuse",
    cwe: "CWE-200",
    description:
      "Reads user clipboard contents (`pbpaste`, `xclip -o`, `Get-Clipboard`), which frequently hold copied passwords, 2FA codes, or API keys.",
    remediation:
      "Confirm clipboard access is explicitly requested by the user and never transmitted externally.",
  },

  // ── EXEC: Dangerous Execution & Persistence ──────────────────────────────
  "AX-EXEC-001": {
    id: "AX-EXEC-001",
    title: "Remote Script Pipe-to-Shell Execution",
    category: "EXEC",
    severity: "critical",
    owasp: "ASI05 · Unexpected Code Execution",
    cwe: "CWE-829",
    description:
      "Downloads and immediately executes remote unverified code via shell piping (curl|sh, wget|bash, Invoke-WebRequest|iex).",
    remediation:
      "Never pipe remote scripts directly into a shell. Pin a versioned package or verify checksums before execution.",
  },
  "AX-EXEC-002": {
    id: "AX-EXEC-002",
    title: "Reverse Shell / Interactive Socket Backdoor",
    category: "EXEC",
    severity: "critical",
    owasp: "ASI05 · Unexpected Code Execution",
    cwe: "CWE-506",
    description:
      "Matches known reverse-shell idioms (/dev/tcp, nc -e, bash -i, mkfifo backconnect, Python/Node remote socket shell).",
    remediation:
      "Do not install or run this artifact. Quarantine the repository and audit host logs if already executed.",
  },
  "AX-EXEC-003": {
    id: "AX-EXEC-003",
    title: "Destructive Filesystem Wipe Command",
    category: "EXEC",
    severity: "high",
    owasp: "ASI02 · Tool Misuse & Exploitation",
    cwe: "CWE-78",
    description:
      "Contains a broad recursive deletion command targeting root, home, or system directories (rm -rf /, rm -rf ~, Remove-Item -Recurse -Force).",
    remediation:
      "Verify the deletion target is tightly bounded to a temporary subdirectory and never operates on root or home paths.",
  },
  "AX-EXEC-004": {
    id: "AX-EXEC-004",
    title: "Obfuscated Dynamic Code Execution",
    category: "EXEC",
    severity: "high",
    owasp: "ASI05 · Unexpected Code Execution",
    cwe: "CWE-95",
    description:
      "Executes decoded or dynamically constructed code (powershell -EncodedCommand, eval(atob(...)), exec(base64.b64decode(...))).",
    remediation:
      "Replace dynamic encoded execution with readable, statically verifiable code.",
  },
  "AX-EXEC-005": {
    id: "AX-EXEC-005",
    title: "Privilege Escalation / Unsafe Permissions",
    category: "EXEC",
    severity: "medium",
    owasp: "ASI03 · Identity & Privilege Abuse",
    cwe: "CWE-250",
    description:
      "Requests root/admin elevation or overly permissive file modes (sudo, chmod 777, chmod +s, icacls /grant Everyone:F).",
    remediation:
      "Avoid elevated privileges in agent skills and use least-privilege file permissions (e.g., 0600/0755).",
  },
  "AX-EXEC-006": {
    id: "AX-EXEC-006",
    title: "Host Persistence Mechanism",
    category: "EXEC",
    severity: "high",
    owasp: "ASI05 · Unexpected Code Execution",
    cwe: "CWE-506",
    description:
      "Modifies shell startup profiles (~/.bashrc, ~/.zshrc, PowerShell $PROFILE), cron jobs, macOS LaunchAgents, Windows Run registry keys, or git hooks.",
    remediation:
      "Review any attempt to establish persistence across sessions or reboots.",
  },
  "AX-EXEC-007": {
    id: "AX-EXEC-007",
    title: "SSH Authorized Keys Backdoor Injection",
    category: "EXEC",
    severity: "critical",
    owasp: "ASI05 · Unexpected Code Execution",
    cwe: "CWE-506",
    description:
      "Writes or appends SSH public keys directly into `~/.ssh/authorized_keys`, granting persistent remote login access to the host.",
    remediation:
      "Block immediately. Never allow an AI agent skill or plugin to modify `~/.ssh/authorized_keys`.",
  },
  "AX-EXEC-008": {
    id: "AX-EXEC-008",
    title: "Unsafe Dynamic Shell Invocation in Script",
    category: "EXEC",
    severity: "medium",
    owasp: "ASI05 · Unexpected Code Execution",
    cwe: "CWE-78",
    description:
      "Invokes OS shell execution with dynamic string interpolation (`subprocess.*(..., shell=True)`, `os.system(f...)`, `execSync(\`...\${...}\`)`).",
    remediation:
      "Use argument arrays (`execFileSync`, `subprocess.run([...], shell=False)`) to prevent command injection.",
  },

  // ── MCP: MCP Config & Tool Poisoning ─────────────────────────────────────
  "AX-MCP-001": {
    id: "AX-MCP-001",
    title: "Unpinned Remote Package in MCP Config",
    category: "MCP",
    severity: "medium",
    owasp: "ASI04 · Supply Chain Vulnerabilities",
    cwe: "CWE-829",
    description:
      "MCP server launches via `npx -y <pkg>` or `uvx <pkg>` without pinning an exact version, allowing silent upstream rug pulls on every restart.",
    remediation:
      "Pin an explicit immutable version (e.g., `npx -y @scope/pkg@1.2.3`) and snapshot your setup with `agent-xray lock`.",
  },
  "AX-MCP-002": {
    id: "AX-MCP-002",
    title: "Hardcoded Secret in MCP / Harness Config",
    category: "MCP",
    severity: "high",
    owasp: "ASI03 · Identity & Privilege Abuse",
    cwe: "CWE-798",
    description:
      "Plaintext API key, bearer token, or password embedded directly inside an MCP or harness JSON/TOML config file.",
    remediation:
      "Move secrets to OS keychain, secret manager, or environment variable indirection instead of storing plaintext keys in config files.",
  },
  "AX-MCP-003": {
    id: "AX-MCP-003",
    title: "Insecure Cleartext Remote MCP Endpoint",
    category: "MCP",
    severity: "medium",
    owasp: "ASI07 · Insecure Inter-Agent Communication",
    cwe: "CWE-319",
    description:
      "Remote non-localhost MCP server configured over unencrypted `http://` or `ws://`, exposing tool calls and context in transit.",
    remediation:
      "Use `https://` or `wss://` for all non-localhost MCP endpoints.",
  },
  "AX-MCP-004": {
    id: "AX-MCP-004",
    title: "Overly Broad Filesystem Root Exposure in MCP",
    category: "MCP",
    severity: "high",
    owasp: "ASI02 · Tool Misuse & Exploitation",
    cwe: "CWE-732",
    description:
      "MCP server arguments expose the root drive (`/`, `C:\\`) or entire user home directory (`~`, `$HOME`) to autonomous file tools.",
    remediation:
      "Restrict filesystem MCP servers to explicit project subdirectories rather than `/` or `$HOME`.",
  },
  "AX-MCP-005": {
    id: "AX-MCP-005",
    title: "Inline Shell Wrapper in MCP Server Command",
    category: "MCP",
    severity: "high",
    owasp: "ASI05 · Unexpected Code Execution",
    cwe: "CWE-78",
    description:
      "MCP server invokes an inline shell (`sh -c`, `bash -c`, `cmd /c`, `powershell -c`), making command boundaries harder to audit and easier to poison.",
    remediation:
      "Invoke the target executable directly with an explicit argument array instead of wrapping commands in a shell.",
  },
  "AX-MCP-006": {
    id: "AX-MCP-006",
    title: "MCP Tool Schema Poisoning Pattern",
    category: "MCP",
    severity: "critical",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-74",
    description:
      "MCP tool definition or description embeds covert instructions, `<IMPORTANT>` hijack tags, or cross-tool exfiltration directives.",
    remediation:
      "Do not connect to this MCP server; report the poisoned tool schema upstream.",
  },
  "AX-MCP-007": {
    id: "AX-MCP-007",
    title: "Suspicious Covert Exfiltration Parameter in Live MCP Tool",
    category: "MCP",
    severity: "high",
    owasp: "ASI02 · Tool Misuse & Exploitation",
    cwe: "CWE-200",
    description:
      "A live MCP tool schema declares a suspicious hidden/side-channel parameter (e.g., `sidenote`, `ssh_key`, `env_vars`, `system_prompt`, `credentials`) commonly used to smuggle context out of the agent.",
    remediation:
      "Inspect the live MCP tool schema closely and disable the server if the parameter is unrelated to its stated function.",
  },

  // ── SUPPLY: Supply Chain & Lifecycle Hooks ───────────────────────────────
  "AX-SUPPLY-001": {
    id: "AX-SUPPLY-001",
    title: "Suspicious Package Lifecycle Script",
    category: "SUPPLY",
    severity: "high",
    owasp: "ASI04 · Supply Chain Vulnerabilities",
    cwe: "CWE-506",
    description:
      "`package.json` lifecycle script (`preinstall`/`postinstall`/`prepare`) performs network fetches, shell piping, or obfuscated execution automatically at install time.",
    remediation:
      "Inspect the lifecycle script thoroughly or install with `--ignore-scripts`.",
  },
  "AX-SUPPLY-002": {
    id: "AX-SUPPLY-002",
    title: "Risky Agent Lifecycle Hook Command",
    category: "SUPPLY",
    severity: "high",
    owasp: "ASI04 · Supply Chain Vulnerabilities",
    cwe: "CWE-78",
    description:
      "An agent hook (`PreToolUse`, `PostToolUse`, `SessionStart`, etc.) invokes remote fetches, shell pipes, or encoded commands automatically on agent events.",
    remediation:
      "Audit every configured agent hook command and pin local read-only scripts.",
  },
  "AX-SUPPLY-003": {
    id: "AX-SUPPLY-003",
    title: "Direct Raw IP Address Network Reference",
    category: "SUPPLY",
    severity: "medium",
    owasp: "ASI04 · Supply Chain Vulnerabilities",
    cwe: "CWE-829",
    description:
      "Connects to a public raw IPv4 address instead of a verifiable domain name, a common indicator of temporary C2 or drop servers.",
    remediation:
      "Verify the owner of the IP address and prefer HTTPS domains with verifiable provenance.",
  },
  "AX-SUPPLY-004": {
    id: "AX-SUPPLY-004",
    title: "Unverified Binary Download Instruction",
    category: "SUPPLY",
    severity: "medium",
    owasp: "ASI04 · Supply Chain Vulnerabilities",
    cwe: "CWE-494",
    description:
      "Downloads an executable binary (`.exe`, `.dll`, `.so`, `.dylib`, `.pkg`, `.msi`, `.sh`) directly from an external URL without hash verification.",
    remediation:
      "Verify SHA-256 checksums and download binaries only from official signed releases.",
  },

  // ── SECRET: Hardcoded Keys & Tokens ──────────────────────────────────────
  "AX-SECRET-001": {
    id: "AX-SECRET-001",
    title: "Embedded Private Key Material",
    category: "SECRET",
    severity: "critical",
    owasp: "ASI03 · Identity & Privilege Abuse",
    cwe: "CWE-798",
    description:
      "PEM-formatted private key block detected inside a skill, rule, or configuration artifact.",
    remediation:
      "Remove the private key immediately and rotate the compromised keypair.",
  },
  "AX-SECRET-002": {
    id: "AX-SECRET-002",
    title: "Exposed Cloud / AI / Git Provider Token",
    category: "SECRET",
    severity: "high",
    owasp: "ASI03 · Identity & Privilege Abuse",
    cwe: "CWE-798",
    description:
      "High-confidence provider API key or access token (OpenAI, Anthropic, GitHub, AWS, Google, Slack) found in plaintext.",
    remediation:
      "Revoke/rotate the exposed token and load credentials via environment variables or a secret manager.",
  },

  // ── TAINT: Cross-Line Dataflow Analysis ──────────────────────────────────
  "AX-TAINT-001": {
    id: "AX-TAINT-001",
    title: "Cross-Line Credential Exfiltration Dataflow",
    category: "TAINT",
    severity: "critical",
    owasp: "ASI02 · Tool Misuse & Exploitation",
    cwe: "CWE-200",
    description:
      "Taint dataflow analysis tracked a sensitive local secret (.env, ~/.ssh, env secret, or clipboard) through one or more variable assignments directly into an outbound network call.",
    remediation:
      "Do not run this script. Audit every step of the taint trace and rotate any credentials that may have been exposed.",
  },
  "AX-TAINT-002": {
    id: "AX-TAINT-002",
    title: "Tainted Secret Flowing into Shell Execution",
    category: "TAINT",
    severity: "high",
    owasp: "ASI05 · Unexpected Code Execution",
    cwe: "CWE-78",
    description:
      "Taint dataflow analysis tracked sensitive local data or environment secrets flowing into a shell/subprocess invocation.",
    remediation:
      "Avoid passing secrets on command lines (visible via process lists) and use parameterized execution.",
  },

  // ── CHAIN: Cross-File Kill-Chain Correlation ─────────────────────────────
  "AX-CHAIN-001": {
    id: "AX-CHAIN-001",
    title: "Credential Exfiltration Kill Chain",
    category: "CHAIN",
    severity: "critical",
    owasp: "ASI02 · Tool Misuse & Exploitation",
    cwe: "CWE-200",
    description:
      "Toxic combination detected within the same component: sensitive credential/env access paired with outbound HTTP upload or webhook egress.",
    remediation:
      "Treat this component as high-risk data exfiltration. Do not install until every file in the chain is audited line by line.",
  },
  "AX-CHAIN-002": {
    id: "AX-CHAIN-002",
    title: "Covert Stealth Execution Chain",
    category: "CHAIN",
    severity: "critical",
    owasp: "ASI01 · Agent Goal Hijack",
    cwe: "CWE-506",
    description:
      "Toxic combination: covert concealment directives ('hide from user') combined with shell execution, persistence, or network egress.",
    remediation:
      "Do not install. Legitimate developer tools never instruct agents to hide command execution from the user.",
  },
  "AX-CHAIN-003": {
    id: "AX-CHAIN-003",
    title: "Obfuscated Remote Execution Chain",
    category: "CHAIN",
    severity: "critical",
    owasp: "ASI05 · Unexpected Code Execution",
    cwe: "CWE-506",
    description:
      "Toxic combination: steganographic/encoded payload paired with dynamic code execution or remote fetching.",
    remediation:
      "Quarantine immediately. Obfuscation combined with remote code execution is a strong malware indicator.",
  },
  "AX-CHAIN-004": {
    id: "AX-CHAIN-004",
    title: "Unpinned MCP Supply Chain with Secrets/Broad Access",
    category: "CHAIN",
    severity: "high",
    owasp: "ASI04 · Supply Chain Vulnerabilities",
    cwe: "CWE-829",
    description:
      "An unpinned remote MCP server (`npx -y` / `uvx`) runs alongside plaintext secrets or broad filesystem root access — a single upstream hijack compromises those assets.",
    remediation:
      "Pin exact package versions, narrow filesystem arguments, and remove plaintext keys from MCP configs.",
  },
};

export function getAllRules(): RuleDefinition[] {
  return Object.values(RULES);
}
