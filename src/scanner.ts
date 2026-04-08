import fs from "node:fs";
import path from "node:path";

export interface Finding {
  file: string;
  line: number;
  type: string;
  severity: "high" | "medium" | "low";
  match: string;
  context: string;
}

interface Pattern {
  name: string;
  pattern: RegExp;
  severity: "high" | "medium" | "low";
}

const PATTERNS: Pattern[] = [
  // AWS
  { name: "AWS Access Key ID", pattern: /AKIA[0-9A-Z]{16}/g, severity: "high" },
  { name: "AWS Secret Access Key", pattern: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['"]?[A-Za-z0-9/+=]{40}/gi, severity: "high" },
  // GitHub
  { name: "GitHub Token", pattern: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}/g, severity: "high" },
  { name: "GitHub OAuth", pattern: /(?:github_pat|github_oauth)[_a-zA-Z0-9]{20,}/g, severity: "high" },
  // Generic API Keys
  { name: "API Key", pattern: /(?:api[_-]?key|apikey)\s*[:=]\s*['"]?[A-Za-z0-9_\-]{20,}/gi, severity: "high" },
  { name: "Bearer Token", pattern: /(?:bearer|authorization)\s*[:=]\s*['"]?[A-Za-z0-9_\-.]{20,}/gi, severity: "high" },
  { name: "Private Key", pattern: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/g, severity: "high" },
  // Cloud providers
  { name: "Google API Key", pattern: /AIza[0-9A-Za-z\-_]{35}/g, severity: "high" },
  { name: "Google OAuth", pattern: /[0-9]+-[a-z0-9_]{32}\.apps\.googleusercontent\.com/g, severity: "medium" },
  { name: "Azure Key", pattern: /(?:azure|Microsoft)\s*(?:storage|account)\s*key\s*[:=]\s*['"]?[A-Za-z0-9+/=]{40,}/gi, severity: "high" },
  { name: "Heroku API Key", pattern: /(?:heroku[a-z]*|HEK)[-_][A-Za-z0-9]{30,}/g, severity: "high" },
  { name: "Stripe Secret Key", pattern: /sk_live_[0-9a-zA-Z]{24,}/g, severity: "high" },
  { name: "Stripe Publishable Key", pattern: /pk_live_[0-9a-zA-Z]{24,}/g, severity: "medium" },
  { name: "Twilio Key", pattern: /SK[0-9a-fA-F]{32}/g, severity: "high" },
  { name: "SendGrid Key", pattern: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g, severity: "high" },
  { name: "Slack Token", pattern: /xox[baprs]-[0-9a-zA-Z-]{10,}/g, severity: "medium" },
  { name: "Slack Webhook", pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g, severity: "medium" },
  { name: "Discord Token", pattern: /[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27}/g, severity: "high" },
  { name: "Slack Webhook", pattern: /https:\/\/discord\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+/g, severity: "medium" },
  // Database
  { name: "MongoDB URI", pattern: /mongodb(?:\+srv)?:\/\/[^:]+:[^@]+@/g, severity: "high" },
  { name: "PostgreSQL URI", pattern: /postgresql?:\/\/[^:]+:[^@]+@/g, severity: "high" },
  { name: "MySQL URI", pattern: /mysql:\/\/[^:]+:[^@]+@/g, severity: "high" },
  { name: "Redis URI", pattern: /redis(?:\+srv)?:\/\/[^:]+:[^@]+@/g, severity: "high" },
  // Auth
  { name: "Password Assignment", pattern: /(?:password|passwd|pwd)\s*[:=]\s*['"][^'"]{8,}['"]/gi, severity: "high" },
  { name: "Secret Token", pattern: /(?:secret[_-]?token|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"][A-Za-z0-9_\-]{20,}/gi, severity: "high" },
  { name: "JWT Secret", pattern: /(?:jwt[_-]?secret)\s*[:=]\s*['"][A-Za-z0-9_\-!@#$%^&*]{16,}/gi, severity: "high" },
  { name: "Encryption Key", pattern: /(?:encrypt(?:ion)?[_-]?key|aes[_-]?key)\s*[:=]\s*['"][A-Za-z0-9+/=]{16,}/gi, severity: "high" },
  // NPM / Auth tokens
  { name: "NPM Token", pattern: /\/\/(?:registry\.)?npmjs\.org\/:_authToken\s*=\s*[A-Za-z0-9_-]+/g, severity: "high" },
  { name: "NPMRC Auth", pattern: /_auth\s*=\s*[A-Za-z0-9_-]{20,}/g, severity: "high" },
  // Misc
  { name: "Firebase URL", pattern: /https:\/\/[a-z0-9-]+\.firebaseio\.com/g, severity: "low" },
  { name: "Telegram Token", pattern: /[0-9]{8,10}:[A-Za-z0-9_-]{35}/g, severity: "high" },
  { name: "Mailgun Key", pattern: /key-[a-f0-9]{32}/g, severity: "high" },
  { name: "Twitch Token", pattern: /oauth:[a-z0-9]{30}/g, severity: "medium" },
];

const BINARY_EXTENSIONS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".svg", ".woff", ".woff2",
  ".ttf", ".eot", ".wasm", ".br", ".gz", ".zip", ".tar", ".7z", ".rar",
  ".exe", ".dll", ".so", ".dylib", ".bin", ".dat", ".pdf", ".doc", ".docx",
]);

const SKIP_EXTENSIONS = new Set([
  ".d.ts", ".d.mts", ".d.cts", // TypeScript declaration files — documentation only
  ".map", ".txt", ".md", ".markdown", ".html",
]);

const DEFAULT_IGNORE = new Set([
  ".git", ".next", ".nuxt", "dist", "build", "coverage", ".cache",
]);

function shouldIgnoreFile(filePath: string, ignorePatterns: string[]): boolean {
  const parts = filePath.split(/[/\\]/);
  for (const part of parts) {
    if (DEFAULT_IGNORE.has(part)) return true;
    for (const pattern of ignorePatterns) {
      if (part.toLowerCase().includes(pattern.toLowerCase())) return true;
    }
  }
  return false;
}

function isBinaryFile(filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  return BINARY_EXTENSIONS.has(ext);
}

function getContext(line: string, matchStart: number, matchEnd: number): string {
  const start = Math.max(0, matchStart - 20);
  const end = Math.min(line.length, matchEnd + 20);
  return (start > 0 ? "..." : "") + line.slice(start, end) + (end < line.length ? "..." : "");
}

export function scanDir(
  dir: string,
  options: { ignore?: string[]; severity?: string; ignorePatterns?: string[] }
): Finding[] {
  const findings: Finding[] = [];
  const ignorePatterns = options.ignorePatterns || [];
  const severityFilter = options.severity;
  const severityLevels = new Set(["high", "medium", "low"]);
  if (severityFilter && severityLevels.has(severityFilter)) {
    // only scan patterns at this severity or higher
  }

  walkDir(dir, findings, ignorePatterns, severityFilter);
  return findings;
}

function walkDir(
  dir: string,
  findings: Finding[],
  ignorePatterns: string[],
  severityFilter?: string
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }

  // Sort for deterministic output
  entries = entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    const relativePath = fullPath;

    if (entry.name === "." || entry.name === "..") continue;
    if (shouldIgnoreFile(relativePath, ignorePatterns)) continue;

    if (entry.isDirectory()) {
      walkDir(fullPath, findings, ignorePatterns, severityFilter);
    } else if (entry.isFile()) {
      scanFile(fullPath, findings, ignorePatterns, severityFilter);
    }
  }
}

function scanFile(
  filePath: string,
  findings: Finding[],
  _ignorePatterns: string[],
  severityFilter?: string
): void {
  if (isBinaryFile(filePath)) return;

  // Skip declaration files, maps, docs — not real code
  const ext = path.extname(filePath).toLowerCase();
  if (SKIP_EXTENSIONS.has(ext)) return;
  const doubleExt = path.extname(path.basename(filePath, ext)).toLowerCase() + ext;
  if (SKIP_EXTENSIONS.has(doubleExt)) return;

  let content: string;
  try {
    content = fs.readFileSync(filePath, "utf-8");
  } catch {
    return;
  }

  // Skip large files (>5MB)
  if (content.length > 5 * 1024 * 1024) return;

  const lines = content.split("\n");

  for (const p of PATTERNS) {
    if (severityFilter) {
      const sevOrder: Record<string, number> = { high: 3, medium: 2, low: 1 };
      if ((sevOrder[p.severity] || 0) < (sevOrder[severityFilter] || 0)) continue;
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];

      // Skip pure comment lines (JSDoc, block, inline)
      const trimmed = line.trim();
      if (trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*") || trimmed.startsWith("# ")) continue;
      const regex = new RegExp(p.pattern.source, p.pattern.flags);
      let match: RegExpExecArray | null;

      while ((match = regex.exec(line)) !== null) {
        findings.push({
          file: filePath,
          line: i + 1,
          type: p.name,
          severity: p.severity,
          match: match[0],
          context: getContext(line, match.index, match.index + match[0].length),
        });
      }
    }
  }
}

export function formatFindings(findings: Finding[], json: boolean): string {
  if (json) {
    return JSON.stringify(
      {
        total: findings.length,
        high: findings.filter((f) => f.severity === "high").length,
        medium: findings.filter((f) => f.severity === "medium").length,
        low: findings.filter((f) => f.severity === "low").length,
        findings: findings.map((f) => ({
          file: f.file,
          line: f.line,
          type: f.type,
          severity: f.severity,
          match: f.match,
        })),
      },
      null,
      2
    );
  }

  if (findings.length === 0) {
    return "\x1b[32m✓ No secrets found in node_modules\x1b[0m\n";
  }

  const lines: string[] = [];
  const sevColor = { high: "\x1b[31m", medium: "\x1b[33m", low: "\x1b[36m" };
  const sevLabel = { high: "HIGH", medium: "MED", low: "LOW" };

  for (const f of findings) {
    const color = sevColor[f.severity];
    const reset = "\x1b[0m";
    // Make the file path relative to cwd
    const relFile = f.file.replace(process.cwd() + "/", "");
    lines.push(
      `${color}[${sevLabel[f.severity]}]${reset} ${relFile}:${f.line} — ${f.type}`
    );
    lines.push(`  ${f.context}`);
  }

  lines.push("");
  lines.push(`\x1b[31m⚠ ${findings.length} secret(s) found\x1b[0m`);
  lines.push(
    `  \x1b[31m${findings.filter((f) => f.severity === "high").length} high\x1b[0m | ` +
    `\x1b[33m${findings.filter((f) => f.severity === "medium").length} medium\x1b[0m | ` +
    `\x1b[36m${findings.filter((f) => f.severity === "low").length} low\x1b[0m`
  );

  return lines.join("\n") + "\n";
}
