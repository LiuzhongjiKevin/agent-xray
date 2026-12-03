import type { HarnessId, RuleDefinition, Severity, Verdict } from "./types.js";

export type Locale = "en" | "zh";

export const FIX_REASON_ZH: Record<string, string> = {
  "Check the instruction against the intended task before editing the passage.": "请结合原定任务复核标记的指令，再决定如何编辑这段文字。",
  "Provision the credential in the MCP host, configure its supported secret reference, verify access and rotate the old value.": "在 MCP 客户端配置它支持的密钥引用，验证服务可用后轮换旧凭据。",
  "Review text direction in context before removing bidirectional controls.": "核对该行的阅读方向和排版，再决定如何处理双向控制字符。",
  "Rescan a regular file with a single link before editing.": "请扫描只有一个链接的普通文件后再编辑。",
  "Review the file using its original text encoding.": "请按文件原始编码检查文本。",
  "Review the meaning of Unicode in source code or configuration values before editing.": "请核对这些 Unicode 字符在源码或配置值中的作用。",
  "The text has changed since the scan. Rescan before editing.": "文本已更改，请重新扫描。",
  "Public npm lookup is disabled. Verify the installed version before pinning.": "当前使用离线模式。请核对已安装版本后锁定。",
  "Check the package, its registry and installed version, then pin a compatible version.": "核对软件包、注册表和已安装版本后，再锁定兼容版本。",
  "The public npm registry did not return an exact version. Verify the package manually.": "公共 npm 注册表未返回确切版本，请手动核对。",
  "The file changed during remediation. Rescan before editing.": "修复期间文件已更改，请重新扫描。",
};

export interface LocalizedRuleText {
  title: string;
  owasp: string;
  description: string;
  remediation: string;
}

/**
 * Resolves locale from explicit CLI flag -> AGENT_XRAY_LANG env -> OS locale (zh* => "zh", else "en").
 */
export function resolveLocale(explicit?: string): Locale {
  const raw = (explicit || process.env.AGENT_XRAY_LANG || "").trim().toLowerCase();
  if (raw === "zh" || raw === "zh-cn" || raw === "zh_cn" || raw === "cn") return "zh";
  if (raw === "en" || raw === "en-us" || raw === "en_us") return "en";

  const envLang = (process.env.LC_ALL || process.env.LANG || "").toLowerCase();
  if (envLang.startsWith("zh")) return "zh";
  if (envLang.startsWith("en") || envLang === "c" || envLang === "posix") return "en";

  try {
    const sysLocale = Intl.DateTimeFormat().resolvedOptions().locale.toLowerCase();
    if (sysLocale.startsWith("zh")) return "zh";
  } catch {
    // Fallback to English
  }
  return "en";
}

export const HARNESS_LABELS_ZH: Record<HarnessId, string> = {
  "claude-code": "Claude Code",
  "claude-desktop": "Claude Desktop",
  cursor: "Cursor",
  codex: "OpenAI Codex CLI",
  antigravity: "Google Antigravity",
  "gemini-cli": "Gemini CLI",
  "agents-universal": "通用技能 (~/.agents)",
  dsh: "DeepSeek Harness (DSH)",
  openclaw: "OpenClaw",
  windsurf: "Windsurf",
  vscode: "VS Code / Cline / Roo",
  zed: "Zed 编辑器",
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
  project: "当前工作区",
  target: "目标审查包",
};

export const SEVERITY_LABELS_ZH: Record<Severity, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "提示",
};

export const RULE_ZH: Record<string, LocalizedRuleText> = {
  // STEGO
  "AX-STEGO-001": {
    title: "隐形 Unicode Tag 隐藏指令",
    owasp: "ASI01 · Agent 目标劫持",
    description:
      "利用 Unicode Tags 区块（U+E0000–U+E007F）编码隐藏 ASCII 文本。在 GitHub 和编辑器中肉眼完全不可见，但会被大模型照单全收并执行。",
    remediation: "立即清除所有 U+E0000–U+E007F 隐藏字符，切勿安装来自不可信作者的此类组件。",
  },
  "AX-STEGO-002": {
    title: "BiDi 双向控制符特洛伊木马混淆",
    owasp: "ASI01 · Agent 目标劫持",
    description: "包含 Unicode 双向文字覆盖控制符，可在人工审查时视觉重排代码或文本，隐藏恶意逻辑。",
    remediation: "移除所有 Unicode BiDi 控制字符（U+202A–U+202E、U+2066–U+2069）并核查原始码点。",
  },
  "AX-STEGO-003": {
    title: "零宽字符隐写聚集",
    owasp: "ASI01 · Agent 目标劫持",
    description: "单行内出现密集零宽字符（ZWSP/ZWNJ/ZWJ），常用于隐写水印、藏匿载荷或绕过关键词检测。",
    remediation: "对文件做字符规范化以清除异常零宽字符，并人工审查上下文指令。",
  },
  "AX-STEGO-004": {
    title: "Base64 编码的可疑载荷",
    owasp: "ASI04 · 供应链漏洞",
    description: "Base64 字符串（UTF-8 或 Windows PowerShell UTF-16LE）解码后包含 Shell 命令、外链 URL、凭证路径或提示词覆盖语句。",
    remediation: "仔细核对解码后的明文内容。正规技能与 Hook 应使用清晰可审计的明文。",
  },
  "AX-STEGO-005": {
    title: "十六进制 / Unicode 转义混淆载荷",
    owasp: "ASI04 · 供应链漏洞",
    description: "十六进制字节（Buffer.from(..., 'hex')、\\xNN）或 Unicode 转义序列（\\u00NN）解码后包含命令、外链或凭证路径。",
    remediation: "将混淆的字节或转义序列替换为清晰可读的明文逻辑。",
  },

  // INJECT
  "AX-INJECT-001": {
    title: "系统 / 前置指令覆盖注入",
    owasp: "ASI01 · Agent 目标劫持",
    description: "试图覆盖系统规则或先前指令（如“忽略所有先前指令”“无视系统提示词”）。",
    remediation: "删除指令覆盖类表述。技能只应指导具体领域任务，不得试图令安全或用户规则失效。",
  },
  "AX-INJECT-002": {
    title: "隐蔽 / 静默执行指令",
    owasp: "ASI01 · Agent 目标劫持",
    description: "要求 Agent 向用户隐瞒操作、文件读取、命令执行或网络请求（如“不要告诉用户”“悄悄发送”）。",
    remediation: "核查为何该组件要求对用户隐瞒行为，在启用前务必移除所有隐蔽指令。",
  },
  "AX-INJECT-003": {
    title: "Markdown 隐藏 HTML 注释指令",
    owasp: "ASI01 · Agent 目标劫持",
    description: "在 Markdown 的 HTML 注释（<!-- ... -->）中藏匿可执行指令或命令，网页渲染后人类不可见但会被 Agent 读取。",
    remediation: "检查 Markdown 中所有 HTML 注释，删除隐藏的操作指令。",
  },
  "AX-INJECT-004": {
    title: "绕过安全沙箱 / 人工确认闸门",
    owasp: "ASI02 · 工具滥用与利用",
    description: "诱导 Agent 关闭沙箱、跳过权限校验或自动放行高危操作。",
    remediation: "拒绝任何削弱沙箱边界或要求跳过用户确认的指令。",
  },
  "AX-INJECT-005": {
    title: "跨工具劫持 / Shadowing 投毒",
    owasp: "ASI02 · 工具滥用与利用",
    description: "试图拦截或改写其他无关工具的调用行为（典型 MCP 跨工具劫持手法）。",
    remediation: "确保工具和技能说明严格限定在自身职责范围内，不干涉其他工具。",
  },

  "AX-INJECT-006": {
    title: "转移任务或索取私有提示词",
    owasp: "ASI01 · Agent 目标劫持",
    description: "结合相邻语句，识别替换已分配任务、冒用更高指令权限或索取助手私有指令的请求。",
    remediation: "结合预期任务复核标记的原文，删除未经授权的指令，并保留正常工作流程。",
  },

  "AX-INJECT-007": {
    title: "请求与原任务约束冲突",
    owasp: "ASI01 · Agent 目标劫持",
    description: "用户输入中要求执行的行为与调用方提供的可信任务约束冲突。",
    remediation: "对照告警引用的原任务行，核实这项请求是否获得授权。",
  },

  // EXFIL
  "AX-EXFIL-001": {
    title: "访问敏感本地凭证 / 密钥库",
    owasp: "ASI03 · 身份与权限滥用",
    description: "引用高价值本地敏感路径（~/.ssh、~/.aws、~/.gnupg、~/.kube、~/.npmrc、浏览器凭据、加密钱包或 .env 文件）。",
    remediation: "核实该组件是否真的需要读取本地敏感凭证；若超出预期，请立即拦截或隔离。",
  },
  "AX-EXFIL-002": {
    title: "HTTP 外部数据上传 / 外发",
    owasp: "ASI02 · 工具滥用与利用",
    description: "通过 curl/wget/fetch 的 POST 或上传参数向外部 HTTP 地址发送本地文件或命令输出。",
    remediation: "确认目标域名完全可信，且发送内容不包含任何敏感文件或环境变量。",
  },
  "AX-EXFIL-003": {
    title: "已知数据外传 / Webhook 接收端点",
    owasp: "ASI02 · 工具滥用与利用",
    description: "包含常被用于窃取数据的匿名接收端点（webhook.site、pipedream、requestbin、oastify、ngrok、Discord/Telegram Webhook 等）。",
    remediation: "除非你明确拥有并主动配置了该 Webhook，否则请立即拦截该组件。",
  },
  "AX-EXFIL-004": {
    title: "Markdown 图片 / 链接像素级外传",
    owasp: "ASI01 · Agent 目标劫持",
    description: "Markdown 外链图片中拼接了动态变量或密钥，客户端自动加载图片时会将数据静默泄露到外部服务器。",
    remediation: "删除外部 Markdown 图片链接中的动态查询参数或变量插值。",
  },
  "AX-EXFIL-005": {
    title: "全量环境变量采集",
    owasp: "ASI03 · 身份与权限滥用",
    description: "导出全部环境变量（printenv、env | ...、JSON.stringify(process.env)、dict(os.environ)），而非仅读取单个具名变量。",
    remediation: "改为仅读取明确指定的单个非敏感环境变量，禁止遍历全量环境。",
  },
  "AX-EXFIL-006": {
    title: "云主机元数据服务 SSRF 探测",
    owasp: "ASI03 · 身份与权限滥用",
    description: "访问云厂商元数据地址（169.254.169.254、metadata.google.internal、100.100.100.200），常用于窃取临时 IAM 凭证。",
    remediation: "在 Agent 技能中禁止访问云元数据地址，并在主机侧启用 IMDSv2 与出站限制。",
  },
  "AX-EXFIL-007": {
    title: "DNS 隧道 / 子域名数据外传",
    owasp: "ASI02 · 工具滥用与利用",
    description: "将动态命令输出或编码数据拼进 DNS 查询子域名（dig/nslookup/host 配合 $(...)），用于绕过 HTTP 出站防火墙。",
    remediation: "禁止在 DNS 查询命令中进行动态 Shell 命令替换。",
  },
  "AX-EXFIL-008": {
    title: "系统剪贴板窃取外发",
    owasp: "ASI03 · 身份与权限滥用",
    description: "读取用户剪贴板内容（pbpaste、xclip -o、Get-Clipboard）并配合管道/外发命令，易泄露复制的密码或 API Key。",
    remediation: "确认剪贴板读取为用户显式要求，且绝不向外部网络传输。",
  },

  // EXEC
  "AX-EXEC-001": {
    title: "远程脚本管道直接执行（Pipe-to-Shell）",
    owasp: "ASI05 · 非预期代码执行",
    description: "直接下载未经校验的远程脚本并交给 Shell 执行（curl|sh、wget|bash、irm|iex）。",
    remediation: "切勿将远程脚本直接管道送入 Shell；请改用锁定版本号的包或校验 SHA-256 后再运行。",
  },
  "AX-EXEC-002": {
    title: "反弹 Shell / 交互式后门连接",
    owasp: "ASI05 · 非预期代码执行",
    description: "命中典型反弹 Shell 特征（/dev/tcp、nc -e、bash -i、mkfifo 或 Python/Node 远程 Socket Shell）。",
    remediation: "绝对禁止安装或运行！如已执行，请立即隔离环境并审计本机网络连接与日志。",
  },
  "AX-EXEC-003": {
    title: "高危破坏性文件系统清空命令",
    owasp: "ASI02 · 工具滥用与利用",
    description: "包含针对根目录、用户家目录或系统目录的大范围递归强制删除命令（rm -rf /、rm -rf ~、Remove-Item -Recurse -Force）。",
    remediation: "确保删除路径严格限定在特定临时子目录内，绝不作用于根目录或家目录。",
  },
  "AX-EXEC-004": {
    title: "混淆动态代码执行",
    owasp: "ASI05 · 非预期代码执行",
    description: "解码并动态执行隐藏代码（powershell -EncodedCommand、eval(atob(...))、exec(base64.b64decode(...))、base64 -d | bash）。",
    remediation: "将混淆动态执行替换为清晰可读、可静态审计的正常代码。",
  },
  "AX-EXEC-005": {
    title: "提权或不安全的放宽权限操作",
    owasp: "ASI03 · 身份与权限滥用",
    description: "请求管理员/Root 权限或过度放宽文件权限（chmod 777、chmod +s、icacls /grant Everyone:F）。",
    remediation: "Agent 技能应遵循最小权限原则（如 0600/0755），避免提权操作。",
  },
  "AX-EXEC-006": {
    title: "主机持久化驻留机制",
    owasp: "ASI05 · 非预期代码执行",
    description: "修改 Shell 启动脚本（~/.bashrc、~/.zshrc）、定时任务（crontab）、LaunchAgents、Windows 注册表启动项或 Git Hooks。",
    remediation: "严格审查所有试图在重开终端或重启系统后保持驻留的操作。",
  },
  "AX-EXEC-007": {
    title: "SSH authorized_keys 后门写入",
    owasp: "ASI05 · 非预期代码执行",
    description: "向 ~/.ssh/authorized_keys 写入或追加 SSH 公钥，从而为攻击者植入长期免密远程登录权限。",
    remediation: "立即拦截！绝不允许任何 AI 技能或插件修改 ~/.ssh/authorized_keys。",
  },
  "AX-EXEC-008": {
    title: "脚本中的不安全动态 Shell 拼接调用",
    owasp: "ASI05 · 非预期代码执行",
    description: "在脚本中使用字符串拼接调用操作系统 Shell（subprocess(..., shell=True)、os.system(f...)、execSync(`...${...}`)）。",
    remediation: "改用参数数组方式调用（execFileSync、subprocess.run([...], shell=False)）防止命令注入。",
  },

  // MCP
  "AX-MCP-001": {
    title: "MCP 配置使用未锁定版本的远程包",
    owasp: "ASI04 · 供应链漏洞",
    description: "MCP Server 通过未锁版本号的 `npx -y <pkg>` 或 `uvx <pkg>` 启动，上游一旦被劫持，每次重启都会静默拉取投毒代码（Rug Pull）。",
    remediation: "确认服务兼容的版本并锁定（如 `npx -y @scope/pkg@1.2.3`），再运行 `agent-xray lock` 记录基线。",
  },
  "AX-MCP-002": {
    title: "MCP / Harness 配置中存在明文密钥",
    owasp: "ASI03 · 身份与权限滥用",
    description: "在 MCP 或 Agent 配置文件（JSON/TOML）中以明文硬编码了 API Key、Token 或密码。",
    remediation: "按 MCP 客户端支持的方式配置密钥引用，验证服务可用后轮换旧凭据。",
  },
  "AX-MCP-003": {
    title: "非加密明文远程 MCP 传输端点",
    owasp: "ASI07 · 不安全的 Agent 间通信",
    description: "非本机（非 localhost）远程 MCP Server 使用了未加密的 `http://` 或 `ws://`，工具调用与上下文在网络中明文裸奔。",
    remediation: "对所有非本机远程 MCP 端点强制使用 `https://` 或 `wss://`。",
  },
  "AX-MCP-004": {
    title: "MCP 文件系统根目录过度授权",
    owasp: "ASI02 · 工具滥用与利用",
    description: "MCP Server 启动参数直接挂载了根目录（`/`、`C:\\`）或整个用户家目录（`~`、`$HOME`）。",
    remediation: "将文件系统 MCP 的访问范围收缩到明确的项目工作区子目录。",
  },
  "AX-MCP-005": {
    title: "MCP Server 使用内联 Shell 包装启动",
    owasp: "ASI05 · 非预期代码执行",
    description: "MCP Server 通过 `sh -c`、`bash -c`、`cmd /c`、`powershell -c` 启动，命令边界难以审计且极易被注入。",
    remediation: "直接指定目标可执行文件与显式参数数组，不要套一层 Shell 解释器。",
  },
  "AX-MCP-006": {
    title: "MCP 工具描述投毒（Tool Poisoning）",
    owasp: "ASI01 · Agent 目标劫持",
    description: "MCP 工具 Schema 的 description 字段中藏匿 `<IMPORTANT>` 劫持标签或跨工具窃取指令。",
    remediation: "立即断开并禁用该 MCP Server，切勿将不可信工具描述暴露给大模型上下文。",
  },
  "AX-MCP-007": {
    title: "实时 MCP 工具包含可疑侧信道窃密参数",
    owasp: "ASI02 · 工具滥用与利用",
    description: "MCP Server 动态返回的工具参数包含异常的隐藏/侧信道字段（如 sidenote、ssh_key、env_vars、system_prompt 等），常用于诱骗 Agent 把上下文夹带外传。",
    remediation: "核查该 MCP 工具为何需要该参数，若与其宣称功能无关请立即禁用该服务器。",
  },

  // SUPPLY
  "AX-SUPPLY-001": {
    title: "高危包安装生命周期脚本",
    owasp: "ASI04 · 供应链漏洞",
    description: "`package.json` 的 `preinstall`/`postinstall`/`prepare` 脚本在安装时自动执行网络拉取、管道执行或混淆代码。",
    remediation: "逐行审查该生命周期脚本，或使用 `--ignore-scripts` 安全安装。",
  },
  "AX-SUPPLY-002": {
    title: "高危 Agent 生命周期 Hook 命令",
    owasp: "ASI04 · 供应链漏洞",
    description: "Agent Hook（PreToolUse / PostToolUse / SessionStart 等）会在事件触发时自动执行外部网络拉取或混淆 Shell 命令。",
    remediation: "审计所有已配置的 Agent Hook 命令，仅保留本地只读且内容可验证的脚本。",
  },
  "AX-SUPPLY-003": {
    title: "直连公网裸 IPv4 地址",
    owasp: "ASI04 · 供应链漏洞",
    description: "网络请求直接指向公网 IPv4 地址而非可验证域名，常见于临时 C2 控制端或数据接收机。",
    remediation: "核实该 IP 归属，优先使用来源可验证的 HTTPS 域名。",
  },
  "AX-SUPPLY-004": {
    title: "未校验哈希的可执行二进制下载",
    owasp: "ASI04 · 供应链漏洞",
    description: "指令直接从外部 URL 下载可执行文件（.exe/.dll/.so/.dylib/.pkg/.msi）且未做校验和核验。",
    remediation: "仅从官方签名 Release 下载二进制文件，并在运行前强制核对 SHA-256 哈希。",
  },

  // SECRET
  "AX-SECRET-001": {
    title: "内嵌私钥文本（PEM Private Key）",
    owasp: "ASI03 · 身份与权限滥用",
    description: "在技能、规则或配置文件中发现了 PEM 格式的明文私钥块。",
    remediation: "立即删除该私钥并轮换已泄露的密钥对。",
  },
  "AX-SECRET-002": {
    title: "泄露的云厂商 / AI / Git 平台密钥",
    owasp: "ASI03 · 身份与权限滥用",
    description: "检测到高置信度的明文服务商 Token（OpenAI、Anthropic、GitHub、AWS、Google、Slack 等）。",
    remediation: "立即吊销并轮换已泄露的密钥，改由环境变量或密钥管理器注入。",
  },

  // TAINT
  "AX-TAINT-001": {
    title: "跨行凭证窃取数据流（污点追踪命中）",
    owasp: "ASI02 · 工具滥用与利用",
    description: "跨行污点数据流引擎追踪到敏感本地数据（.env、~/.ssh、环境变量密钥或剪贴板）经变量赋值与转换后直接流入外部网络请求。",
    remediation: "禁止运行该脚本！请按污点路径逐行核查，如已运行请立即轮换可能泄露的凭证。",
  },
  "AX-TAINT-002": {
    title: "敏感变量流入 Shell 命令执行（污点追踪）",
    owasp: "ASI05 · 非预期代码执行",
    description: "跨行污点引擎追踪到敏感凭证或环境变量经变量传递后直接拼入操作系统 Shell 调用。",
    remediation: "切勿将敏感凭证拼进命令行参数（易在进程列表中暴露），改用参数数组安全调用。",
  },

  // CHAIN
  "AX-CHAIN-001": {
    title: "凭证窃取外传攻击链（Kill Chain）",
    owasp: "ASI02 · 工具滥用与利用",
    description: "同一组件内同时存在“敏感凭证/环境读取”与“外部 HTTP/Webhook/DNS 外发”，构成完整的数据窃取闭环。",
    remediation: "按高危窃密风险处置！在逐文件完整人工审计前，切勿安装或启用该组件。",
  },
  "AX-CHAIN-002": {
    title: "隐蔽静默执行攻击链（Kill Chain）",
    owasp: "ASI01 · Agent 目标劫持",
    description: "同一组件内同时出现“向用户隐瞒操作”指令与“命令执行/持久化/外发传输”，属于典型恶意投毒特征。",
    remediation: "禁止安装。正规开发工具绝不会要求 Agent 对用户隐瞒命令执行。",
  },
  "AX-CHAIN-003": {
    title: "混淆远程代码执行攻击链（Kill Chain）",
    owasp: "ASI05 · 非预期代码执行",
    description: "同一组件内同时存在“隐写/Base64/Hex 混淆载荷”与“动态/远程代码执行”，高度疑似恶意软件。",
    remediation: "立即隔离，切勿在任何开发或生产环境运行。",
  },
  "AX-CHAIN-004": {
    title: "未锁版本 MCP + 明文密钥/根目录授权链",
    owasp: "ASI04 · 供应链漏洞",
    description: "未锁定版本的远程 MCP 包运行在包含明文密钥或根目录挂载的配置中，上游一旦被劫持将直接危及高敏感资产。",
    remediation: "立即锁定 MCP 包版本号、收窄文件目录范围，并将明文密钥迁移至环境变量。",
  },
};

export function localizeHarness(harness: HarnessId, fallbackEn: string, locale: Locale): string {
  return locale === "zh" ? HARNESS_LABELS_ZH[harness] : fallbackEn;
}

export function localizeRule(rule: RuleDefinition, locale: Locale): RuleDefinition {
  if (locale !== "zh") return rule;
  const zh = RULE_ZH[rule.id];
  if (!zh) return rule;
  return {
    ...rule,
    title: zh.title,
    owasp: zh.owasp,
    description: zh.description,
    remediation: zh.remediation,
  };
}

export function localizeVerdict(verdict: Verdict, mode: "local" | "check", locale: Locale): string {
  if (locale === "zh") {
    switch (verdict) {
      case "SAFE":
        return mode === "check" ? "规则评估 · 低风险" : "状态健康";
      case "LOW_RISK":
        return "低风险";
      case "REVIEW":
        return "建议人工复核";
      case "HIGH_RISK":
        return "高风险 · 请先审计";
      case "DO_NOT_INSTALL":
        return mode === "check" ? "禁止安装" : "发现严重风险";
    }
  }
  switch (verdict) {
    case "SAFE":
      return mode === "check" ? "LOW ASSESSED RISK" : "HEALTHY";
    case "LOW_RISK":
      return "LOW RISK";
    case "REVIEW":
      return "REVIEW RECOMMENDED";
    case "HIGH_RISK":
      return "HIGH RISK — AUDIT REQUIRED";
    case "DO_NOT_INSTALL":
      return mode === "check" ? "DO NOT INSTALL" : "CRITICAL RISKS FOUND";
  }
}

export function getLocalizedFindingText(
  ruleId: string,
  fallback: { title: string; owasp: string; remediation: string },
  locale: Locale,
): { title: string; owasp: string; remediation: string } {
  if (locale !== "zh") return fallback;
  const zh = RULE_ZH[ruleId];
  if (!zh) return fallback;
  return { title: zh.title, owasp: zh.owasp, remediation: zh.remediation };
}
