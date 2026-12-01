import type { Locale } from "../i18n.js";
import type { Grade, ScanReport } from "../types.js";

function gradeColor(grade: Grade): { hex: string; shieldsColor: string } {
  switch (grade) {
    case "A":
      return { hex: "#10b981", shieldsColor: "brightgreen" };
    case "B":
      return { hex: "#06b6d4", shieldsColor: "blue" };
    case "C":
      return { hex: "#f59e0b", shieldsColor: "yellow" };
    case "D":
      return { hex: "#f97316", shieldsColor: "orange" };
    case "F":
      return { hex: "#ef4444", shieldsColor: "red" };
  }
}

/**
 * Generates a crisp, self-contained SVG Trust Badge for repository READMEs.
 */
export function formatSvgBadge(report: ScanReport, locale: Locale = "en"): string {
  const { grade, score } = report.summary;
  const { hex } = gradeColor(grade);
  const leftText = "agent-xray";
  const rightText = locale === "zh" ? `${grade} 级 · ${score}/100` : `Grade ${grade} · ${score}/100`;
  const leftWidth = 86;
  const rightWidth = 116;
  const totalWidth = leftWidth + rightWidth;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="24" role="img" aria-label="${leftText}: ${rightText}">
  <title>${leftText}: ${rightText}</title>
  <defs>
    <linearGradient id="g" x2="0" y2="100%">
      <stop offset="0" stop-color="#fff" stop-opacity=".12"/>
      <stop offset="1" stop-opacity=".12"/>
    </linearGradient>
    <clipPath id="r">
      <rect width="${totalWidth}" height="24" rx="5" fill="#fff"/>
    </clipPath>
  </defs>
  <g clip-path="url(#r)">
    <rect width="${leftWidth}" height="24" fill="#0f172a"/>
    <rect x="${leftWidth}" width="${rightWidth}" height="24" fill="${hex}"/>
    <rect width="${totalWidth}" height="24" fill="url(#g)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,PingFang SC,Microsoft YaHei,Helvetica,Arial,sans-serif" font-size="11" font-weight="600">
    <text x="${leftWidth / 2}" y="16" fill="#e2e8f0">${leftText}</text>
    <text x="${leftWidth + rightWidth / 2}" y="16" fill="#0b1120">${rightText}</text>
  </g>
</svg>
`;
}

/**
 * Generates a Shields.io dynamic endpoint JSON payload.
 */
export function formatShieldsJson(report: ScanReport, locale: Locale = "en"): string {
  const { grade, score } = report.summary;
  const { shieldsColor } = gradeColor(grade);
  return JSON.stringify(
    {
      schemaVersion: 1,
      label: "agent-xray",
      message: locale === "zh" ? `${grade} 级 (${score}/100)` : `Grade ${grade} (${score}/100)`,
      color: shieldsColor,
    },
    null,
    2,
  );
}
