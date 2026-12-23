import fs from 'node:fs';
import path from 'node:path';

const TEXT_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.go', '.rs',
  '.java', '.rb', '.php', '.sh', '.bash', '.yml', '.yaml', '.json', '.env',
]);

const CODE_SINKS = [
  { id: 'VULN-EVAL', severity: 'high', re: /\b(?:eval|new Function)\s*\(/ },
  { id: 'VULN-EXEC-INTERP', severity: 'high', re: /\b(?:exec|execSync|spawnSync)\s*\(\s*`[^`]*\$\{/ },
  { id: 'VULN-DOM-HTML', severity: 'medium', re: /\bdangerouslySetInnerHTML\b|\binnerHTML\s*=/ },
  { id: 'VULN-TLS-INSECURE', severity: 'high', re: /NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['"]?0['"]?/ },
];

const SECRET_PATTERNS = [
  { id: 'SEC-AWS-KEY', severity: 'critical', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'SEC-PRIVATE-KEY', severity: 'critical', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { id: 'SEC-BEARER-TOKEN', severity: 'high', re: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b/ },
];

export function scanFileContents(relPath, content) {
  const findings = [];
  const ext = path.extname(relPath).toLowerCase();
  if (!TEXT_EXTS.has(ext) && !path.basename(relPath).startsWith('.env')) {
    return findings;
  }

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    for (const rule of [...CODE_SINKS, ...SECRET_PATTERNS]) {
      if (rule.re.test(line)) {
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          file: relPath,
          line: i + 1,
          mode: 'full-scan',
        });
      }
    }
  }
  return findings;
}

export function inspectManifests(repoRoot) {
  const notes = [];
  const pkgPath = path.join(repoRoot, 'package.json');
  if (!fs.existsSync(pkgPath)) return notes;

  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    const scripts = pkg.scripts || {};
    for (const [name, cmd] of Object.entries(scripts)) {
      if (typeof cmd === 'string' && /(?:curl|wget|Invoke-WebRequest).*\|\s*(?:sh|bash|pwsh)/i.test(cmd)) {
        notes.push({
          ruleId: 'PKG-PIPE-SHELL',
          severity: 'high',
          file: 'package.json',
          script: name,
          mode: 'full-scan',
        });
      }
    }
  } catch {
    notes.push({
      ruleId: 'PKG-INVALID-JSON',
      severity: 'low',
      file: 'package.json',
      mode: 'full-scan',
    });
  }
  return notes;
}
