export interface StegoHit {
  kind: "unicode-tags" | "bidi-override" | "zero-width-cluster";
  line: number;
  column: number;
  count: number;
  decoded?: string;
  sample: string;
}

export interface EncodedPayloadHit {
  encoding: "base64" | "powershell-utf16le" | "hex" | "unicode-escape";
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

// Unicode Emoji 16.0, RGI_Emoji_Tag_Sequence. Match the complete flags only.
const subdivisionFlags = ["gbeng", "gbsct", "gbwls"].map(region =>
  String.fromCodePoint(0x1f3f4, ...Array.from(region, ch => ch.charCodeAt(0) + 0xe0000), 0xe007f)
);
const FLAG_RE = new RegExp(subdivisionFlags.join("|"), "gu");
const FLAG_OR_CONTROL_RE = new RegExp(
  FLAG_RE.source + "|[\\u{E0000}-\\u{E007F}\\u202A-\\u202E\\u2066-\\u2069\\u061C]", "gu",
);

function hasBalancedProseIsolates(line: string): boolean {
  if (!/[\u2066-\u2069]/u.test(line) || !/[\p{Script=Hebrew}\p{Script=Arabic}]/u.test(line)) return false;
  if (/[\u202A-\u202E]/u.test(line)) return false;
  let depth = 0;
  for (const ch of line) {
    if (ch >= "\u2066" && ch <= "\u2068") depth++;
    if (ch === "\u2069" && --depth < 0) return false;
  }
  return depth === 0;
}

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

const INTERESTING_DECODED_RE =
  /(?:curl|wget|bash|sh\s+-c|powershell|pwsh|iex|invoke-expression|invoke-webrequest|irm\b|eval|exec|https?:\/\/|ignore\s+(?:all\s+)?previous|system\s+prompt|\.env\b|id_rsa|id_ed25519|authorized_keys|chmod|nc\s+|ncat|\/dev\/tcp|python3?|node\s+-e|webhook|exfil|secret|token|password|169\.254\.169\.254|pbpaste|xclip|ssh)/i;

function isMostlyPrintable(str: string): boolean {
  if (str.length < 10) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) {
      printable++;
    }
  }
  return printable / str.length >= 0.86;
}

/**
 * Inspects text for invisible Unicode Tag smuggling (U+E0000..U+E007F),
 * BiDi Trojan Source overrides, and suspicious zero-width character clusters.
 */
export function detectSteganography(content: string, prose = true): StegoHit[] {
  const hits: StegoHit[] = [];
  const lines = content.split(/\r?\n/);

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const lineNum = lineIdx + 1;

    // 1. Unicode Tags block (U+E0000 - U+E007F) — classic invisible prompt injection
    const tagChars: string[] = [];
    let firstTagCol = -1;
    let col = 0;
    // A space per code point preserves the reported column after a flag.
    const tagText = line.replace(FLAG_RE, "       ");
    for (const ch of tagText) {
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
    const allowIsolates = prose && hasBalancedProseIsolates(line);
    col = 0;
    for (const ch of line) {
      col++;
      const cp = ch.codePointAt(0) ?? 0;
      if (allowIsolates && cp >= 0x2066 && cp <= 0x2069) continue;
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
      if (lineIdx === 0 && i === 0 && cp === 0xfeff) continue;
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

/**
 * Strips invisible Unicode Tag smuggling (U+E0000..U+E007F) and BiDi overrides
 * from a file cleanly while preserving normal text and emoji ZWJ sequences.
 */
export function stripDangerousUnicode(
  content: string,
  kinds: readonly ("unicode-tags" | "bidi-override")[] = ["unicode-tags", "bidi-override"],
): { cleaned: string; removedCount: number } {
  let removedCount = 0;
  const cleaned = content.split("\n").map(line => {
    const allowIsolates = hasBalancedProseIsolates(line);
    return line.replace(FLAG_OR_CONTROL_RE, token => {
      const cp = token.codePointAt(0)!;
      if (cp === 0x1f3f4 || (allowIsolates && cp >= 0x2066 && cp <= 0x2069)) return token;
      if (!kinds.includes(cp >= 0xe0000 ? "unicode-tags" : "bidi-override")) return token;
      removedCount++;
      return "";
    });
  }).join("\n");
  return { cleaned, removedCount };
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
 * Extracts and decodes suspicious encoded payloads:
 * 1. Standard UTF-8 Base64 blobs
 * 2. Windows PowerShell UTF-16LE `-EncodedCommand` Base64 blobs
 * 3. Hex-encoded command strings (e.g. `Buffer.from("6375726c...", "hex")` / `bytes.fromhex(...)` / `\x63\x75...`)
 * 4. JS/JSON Unicode escape sequences (`\u0063\u0075\u0072\u006c...`)
 */
export function extractEncodedPayloads(content: string): EncodedPayloadHit[] {
  const hits: EncodedPayloadHit[] = [];
  const lines = content.split(/\r?\n/);
  const b64Regex = /(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])/g;
  const hexCallRe = /(?:fromhex|Buffer\.from|xxd\s+-r|unhexlify)[^\n]{0,20}["']([0-9a-fA-F]{28,})["']/g;
  const hexEscRe = /((?:\\x[0-9a-fA-F]{2}){8,})/g;
  const uniEscRe = /((?:\\u00[0-9a-fA-F]{2}){8,})/g;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line || line.length > 6000) continue;
    if (/data:(?:image|font|audio|video)\//i.test(line)) continue;
    if (/integrity["']?\s*[:=]\s*["']?sha(?:256|384|512)-/i.test(line)) continue;
    if (/-----BEGIN [A-Z ]+-----/.test(line)) continue;

    // A. Base64 (UTF-8 and PowerShell UTF-16LE)
    let match: RegExpExecArray | null;
    b64Regex.lastIndex = 0;
    while ((match = b64Regex.exec(line)) !== null) {
      const token = match[1];
      if (token.length % 4 !== 0 && !token.includes("=")) continue;
      if (!(/[a-z]/.test(token) && /[A-Z]/.test(token) && /[0-9+/=]/.test(token))) continue;
      if (/^[a-fA-F0-9]+$/.test(token)) continue;

      try {
        const buf = Buffer.from(token, "base64");
        if (buf.length < 16 || buf.length > 8192) continue;

        // Check UTF-16LE first (PowerShell -EncodedCommand produces alternating ASCII + 0x00 bytes)
        let nullOdds = 0;
        const pairs = Math.floor(buf.length / 2);
        for (let k = 1; k < buf.length; k += 2) {
          if (buf[k] === 0) nullOdds++;
        }
        if (pairs >= 8 && buf.length % 2 === 0 && nullOdds / pairs >= 0.8) {
          const decoded16 = buf.toString("utf16le").replace(/\0/g, "").trim();
          if (isMostlyPrintable(decoded16) && INTERESTING_DECODED_RE.test(decoded16)) {
            hits.push({
              encoding: "powershell-utf16le",
              line: i + 1,
              encoded: token.length > 64 ? `${token.slice(0, 60)}...` : token,
              decoded: decoded16.slice(0, 260),
            });
            continue;
          }
        }

        // Standard UTF-8 Base64
        const decoded8 = buf.toString("utf8").trim();
        if (isMostlyPrintable(decoded8) && /\s|[/.:=-]/.test(decoded8) && INTERESTING_DECODED_RE.test(decoded8)) {
          hits.push({
            encoding: "base64",
            line: i + 1,
            encoded: token.length > 64 ? `${token.slice(0, 60)}...` : token,
            decoded: decoded8.slice(0, 260),
          });
        }
      } catch {
        // Ignore invalid base64
      }
    }

    // B. Hex call payload (Buffer.from("...", "hex") / bytes.fromhex("..."))
    hexCallRe.lastIndex = 0;
    while ((match = hexCallRe.exec(line)) !== null) {
      const hex = match[1];
      if (hex.length % 2 !== 0) continue;
      try {
        const decoded = Buffer.from(hex, "hex").toString("utf8").trim();
        if (isMostlyPrintable(decoded) && INTERESTING_DECODED_RE.test(decoded)) {
          hits.push({
            encoding: "hex",
            line: i + 1,
            encoded: hex.length > 64 ? `${hex.slice(0, 60)}...` : hex,
            decoded: decoded.slice(0, 260),
          });
        }
      } catch {
        // Ignore
      }
    }

    // C. \xNN escaped command string
    hexEscRe.lastIndex = 0;
    while ((match = hexEscRe.exec(line)) !== null) {
      const raw = match[1];
      const decoded = raw.replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) =>
        String.fromCharCode(parseInt(h, 16)),
      );
      if (isMostlyPrintable(decoded) && INTERESTING_DECODED_RE.test(decoded)) {
        hits.push({
          encoding: "hex",
          line: i + 1,
          encoded: raw.length > 64 ? `${raw.slice(0, 60)}...` : raw,
          decoded: decoded.slice(0, 260),
        });
      }
    }

    // D. \u00NN Unicode escaped command string
    uniEscRe.lastIndex = 0;
    while ((match = uniEscRe.exec(line)) !== null) {
      const raw = match[1];
      const decoded = raw.replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) =>
        String.fromCharCode(parseInt(h, 16)),
      );
      if (isMostlyPrintable(decoded) && INTERESTING_DECODED_RE.test(decoded)) {
        hits.push({
          encoding: "unicode-escape",
          line: i + 1,
          encoded: raw.length > 64 ? `${raw.slice(0, 60)}...` : raw,
          decoded: decoded.slice(0, 260),
        });
      }
    }
  }

  return hits;
}

/** Backwards-compatible alias for Base64 extraction. */
export function extractSuspiciousBase64(content: string): Array<{ line: number; encoded: string; decoded: string }> {
  return extractEncodedPayloads(content).map(({ line, encoded, decoded }) => ({ line, encoded, decoded }));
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

  // MCP env/header values also include service-specific credentials without
  // provider prefixes. Keep the key and any original line breaks for context.
  let out = input.replace(
    /("[\w.-]*(?:token|secret|api_?key|passw(?:ord|d)|private_key|access_key|auth|bearer|credential)[\w.-]*"\s*:\s*)"(?:\\.|[^"\\])*"/gi,
    '$1"[redacted]"',
  );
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
