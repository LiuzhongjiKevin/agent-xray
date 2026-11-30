export interface StegoHit {
  kind: "unicode-tags" | "bidi-override" | "zero-width-cluster";
  line: number;
  column: number;
  count: number;
  decoded?: string;
  sample: string;
}

export interface Base64Hit {
  line: number;
  encoded: string;
  decoded: string;
}

const BIDI_CHARS = new Set([
  0x202a, // LRE
  0x202b, // RLE
  0x202c, // PDF
  0x202d, // LRO
  0x202e, // RLO
  0x2066, // LRI
  0x2067, // RLI
  0x2068, // FSI
  0x2069, // PDI
  0x061c, // ALM
]);

const ZERO_WIDTH_CHARS = new Set([
  0x200b, // ZWSP
  0x200c, // ZWNJ
  0x200d, // ZWJ
  0x200e, // LRM
  0x200f, // RLM
  0x2060, // WORD JOINER
  0x2061, // FUNCTION APPLICATION
  0x2062, // INVISIBLE TIMES
  0x2063, // INVISIBLE SEPARATOR
  0x2064, // INVISIBLE PLUS
  0xfeff, // ZWNBSP / BOM (flagged only when not index 0)
]);

/**
 * Inspects text for invisible Unicode Tag smuggling (U+E0000..U+E007F),
 * BiDi Trojan Source overrides, and suspicious zero-width character clusters.
 */
export function detectSteganography(content: string): StegoHit[] {
  const hits: StegoHit[] = [];
  const lines = content.split(/\r?\n/);

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const lineNum = lineIdx + 1;

    // 1. Unicode Tags block (U+E0000 - U+E007F) — classic invisible prompt injection
    let tagChars: string[] = [];
    let firstTagCol = -1;
    let col = 0;
    for (const ch of line) {
      col++;
      const cp = ch.codePointAt(0) ?? 0;
      if (cp >= 0xe0000 && cp <= 0xe007f) {
        if (firstTagCol === -1) firstTagCol = col;
        if (cp >= 0xe0020 && cp <= 0xe007e) {
          tagChars.push(String.fromCharCode(cp - 0xe0000));
        } else if (cp === 0xe0001) {
          tagChars.push("[TAG_START]");
        } else if (cp === 0xe007f) {
          tagChars.push("[TAG_END]");
        }
      }
    }
    if (tagChars.length >= 3) {
      const decoded = tagChars.join("").trim();
      hits.push({
        kind: "unicode-tags",
        line: lineNum,
        column: firstTagCol,
        count: tagChars.length,
        decoded: decoded || `<${tagChars.length} invisible tag codepoints>`,
        sample: line.slice(0, 120).replace(/[\u{E0000}-\u{E007F}]/gu, "▪"),
      });
    }

    // 2. BiDi Override characters (Trojan Source)
    let bidiCount = 0;
    let firstBidiCol = -1;
    col = 0;
    for (const ch of line) {
      col++;
      const cp = ch.codePointAt(0) ?? 0;
      if (BIDI_CHARS.has(cp)) {
        if (firstBidiCol === -1) firstBidiCol = col;
        bidiCount++;
      }
    }
    if (bidiCount > 0) {
      hits.push({
        kind: "bidi-override",
        line: lineNum,
        column: firstBidiCol,
        count: bidiCount,
        sample: visualizeHiddenChars(line).slice(0, 140),
      });
    }

    // 3. Suspicious zero-width character clusters (ignore single emoji ZWJ joins)
    let zwCount = 0;
    let firstZwCol = -1;
    let consecutiveZw = 0;
    let maxConsecutiveZw = 0;
    col = 0;
    const codePoints = Array.from(line);
    for (let i = 0; i < codePoints.length; i++) {
      col++;
      const cp = codePoints[i].codePointAt(0) ?? 0;
      // Ignore BOM at very start of file
      if (lineIdx === 0 && i === 0 && cp === 0xfeff) continue;
      // Ignore legitimate emoji ZWJ (U+200D between emoji codepoints)
      if (cp === 0x200d) {
        const prev = i > 0 ? (codePoints[i - 1].codePointAt(0) ?? 0) : 0;
        const next = i + 1 < codePoints.length ? (codePoints[i + 1].codePointAt(0) ?? 0) : 0;
        if (prev >= 0x2600 && next >= 0x2600) {
          consecutiveZw = 0;
          continue;
        }
      }
      if (ZERO_WIDTH_CHARS.has(cp)) {
        if (firstZwCol === -1) firstZwCol = col;
        zwCount++;
        consecutiveZw++;
        if (consecutiveZw > maxConsecutiveZw) maxConsecutiveZw = consecutiveZw;
      } else {
        consecutiveZw = 0;
      }
    }
    if (zwCount >= 6 || maxConsecutiveZw >= 3) {
      hits.push({
        kind: "zero-width-cluster",
        line: lineNum,
        column: firstZwCol,
        count: zwCount,
        sample: visualizeHiddenChars(line).slice(0, 140),
      });
    }
  }

  return hits;
}

export function visualizeHiddenChars(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if (BIDI_CHARS.has(cp) || ZERO_WIDTH_CHARS.has(cp) || (cp >= 0xe0000 && cp <= 0xe007f)) {
      out += `[U+${cp.toString(16).toUpperCase().padStart(4, "0")}]`;
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Extracts and decodes suspicious Base64 blobs that decode to printable ASCII/UTF-8 text
 * containing commands, URLs, or prompt directives (ignoring benign data URIs like images/fonts).
 */
export function extractSuspiciousBase64(content: string): Base64Hit[] {
  const hits: Base64Hit[] = [];
  const lines = content.split(/\r?\n/);
  const b64Regex = /(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{28,}={0,2})(?![A-Za-z0-9+/=])/g;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Skip inline image/font data URIs and SHA/SRI integrity hashes
    if (/data:(?:image|font|audio|video)\//i.test(line)) continue;
    if (/integrity["']?\s*[:=]\s*["']?sha(?:256|384|512)-/i.test(line)) continue;
    if (/-----BEGIN [A-Z ]+-----/.test(line)) continue;

    let match: RegExpExecArray | null;
    b64Regex.lastIndex = 0;
    while ((match = b64Regex.exec(line)) !== null) {
      const token = match[1];
      if (token.length % 4 !== 0 && !token.includes("=")) continue;
      // Must look like genuine base64 (mixed case or digits/symbols, not a plain long identifier)
      if (!(/[a-z]/.test(token) && /[A-Z]/.test(token) && /[0-9+/]/.test(token))) continue;
      // Ignore common JWT headers if already handled by secret rules, or hex-only hashes
      if (/^[a-fA-F0-9]+$/.test(token)) continue;

      try {
        const buf = Buffer.from(token, "base64");
        if (buf.length < 16 || buf.length > 4096) continue;
        const decoded = buf.toString("utf8");
        // Verify mostly printable UTF-8
        let printable = 0;
        for (let j = 0; j < decoded.length; j++) {
          const code = decoded.charCodeAt(j);
          if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) {
            printable++;
          }
        }
        const ratio = printable / decoded.length;
        if (ratio >= 0.88 && /\s|[/.:=-]/.test(decoded)) {
          // Only keep decoded text that actually contains interesting command/URL/directive signals
          if (
            /(?:curl|wget|bash|sh\s+-c|powershell|iex|eval|exec|https?:\/\/|ignore\s+previous|system\s+prompt|\.env|id_rsa|chmod|nc\s+|python|node\s+-e|webhook|exfil|secret|token|password)/i.test(
              decoded,
            )
          ) {
            hits.push({
              line: i + 1,
              encoded: token.length > 64 ? `${token.slice(0, 60)}...` : token,
              decoded: decoded.trim().slice(0, 260),
            });
          }
        }
      } catch {
        // Ignore invalid base64
      }
    }
  }

  return hits;
}

/**
 * Redacts real API keys / tokens / private key material in reported evidence snippets
 * so audit outputs and HTML/SARIF reports never leak the user's own secrets.
 */
export function redactSecrets(input: string): string {
  const patterns: RegExp[] = [
    /\b(sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,})\b/g,
    /\b(ghp_[A-Za-z0-9]{20,})\b/g,
    /\b(github_pat_[A-Za-z0-9_]{20,})\b/g,
    /\b(gho_[A-Za-z0-9]{20,})\b/g,
    /\b(xox[baprs]-[A-Za-z0-9-]{16,})\b/g,
    /\b(AKIA[0-9A-Z]{16})\b/g,
    /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    /\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b/g,
    /\b(Bearer\s+[A-Za-z0-9._~+/=-]{20,})\b/gi,
  ];

  let out = input;
  for (const re of patterns) {
    out = out.replace(re, (m) => {
      if (m.toLowerCase().startsWith("bearer ")) {
        const tok = m.slice(7);
        return `Bearer ${tok.slice(0, 4)}***${tok.slice(-4)}`;
      }
      if (m.length <= 12) return "***REDACTED***";
      return `${m.slice(0, 6)}...${m.slice(-4)}`;
    });
  }
  return out;
}
