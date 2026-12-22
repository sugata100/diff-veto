import path from 'node:path';
import { redactSecrets } from './riskScanner.js';

export const SUPPLY_CHAIN_RULES = Object.freeze([
  'SC_LIFECYCLE_HOOK_ADDED',
  'SC_INSTALL_SCRIPT_ADDED',
  'SC_LOCKFILE_DRIFT',
  'SC_UNSAFE_DEP_SOURCE',
]);

const LIFECYCLE_HOOKS = new Set(['preinstall', 'install', 'postinstall', 'prepare']);

function normalizePath(filePath) {
  return String(filePath || '').replace(/\\/g, '/');
}

function makeScFinding({ file, line = 1, ruleId, severity, message, snippet = '' }) {
  return {
    file,
    line,
    ruleId,
    severity,
    message,
    snippet: redactSecrets(String(snippet || '').trim()).slice(0, 160),
    source: 'supply-chain',
  };
}

/**
 * Analyze diff entries and changed file lists for npm supply-chain & lockfile risks.
 *
 * @param {{ diffs?: Array<object>, files?: Array<object> }} input
 * @returns {Array<object>}
 */
export function scanSupplyChainDiffs({ diffs = [], files = [] } = {}) {
  const findings = [];
  const diffList = Array.isArray(diffs) ? diffs : [];
  const fileList = Array.isArray(files) ? files : [];

  const touchedPaths = new Set();
  for (const d of diffList) {
    const p = normalizePath(d?.path || d?.newPath || d?.file);
    if (p) touchedPaths.add(p);
  }
  for (const f of fileList) {
    const p = normalizePath(f?.path || f?.file);
    if (p) touchedPaths.add(p);
  }

  for (const d of diffList) {
    const file = normalizePath(d?.path || d?.newPath || d?.file);
    if (!file) continue;
    const base = path.posix.basename(file);
    const dir = path.posix.dirname(file);

    const addedLines = Array.isArray(d?.addedLines) ? d.addedLines : [];
    const hunks = Array.isArray(d?.hunks) ? d.hunks : [];
    const lines = addedLines.length > 0
      ? addedLines
      : hunks.flatMap((h) =>
          (h?.lines || [])
            .filter((l) => l?.type === 'add' || l?.startsWith?.('+'))
            .map((l, idx) => ({
              line: l?.newLine ?? l?.line ?? idx + 1,
              text: typeof l === 'string' ? l.slice(1) : (l?.text ?? l?.content ?? ''),
            })),
        );

    if (base === 'package.json') {
      for (const entry of lines) {
        const text = typeof entry === 'string' ? entry : (entry?.text ?? '');
        const lineNo = typeof entry === 'object' ? (entry?.line ?? 1) : 1;
        const hookMatch = text.match(
          /^\s*"(preinstall|install|postinstall|prepare)"\s*:\s*"([^"]+)"/,
        );
        if (hookMatch && LIFECYCLE_HOOKS.has(hookMatch[1])) {
          findings.push(
            makeScFinding({
              file,
              line: lineNo,
              ruleId: 'SC_LIFECYCLE_HOOK_ADDED',
              severity: 'HIGH',
              message: `Added/modified npm lifecycle script "${hookMatch[1]}" in ${file}`,
              snippet: text,
            }),
          );
        }
      }
    }

    if (base === 'package-lock.json') {
      const manifestInSameDir =
        dir === '.'
          ? touchedPaths.has('package.json')
          : touchedPaths.has(`${dir}/package.json`);

      if (!manifestInSameDir && lines.length > 0) {
        findings.push(
          makeScFinding({
            file,
            line: 1,
            ruleId: 'SC_LOCKFILE_DRIFT',
            severity: 'MEDIUM',
            message: `${file} changed without a corresponding package.json edit`,
            snippet: file,
          }),
        );
      }

      let lastResolved = '';
      let lastLine = 1;
      for (const entry of lines) {
        const text = typeof entry === 'string' ? entry : (entry?.text ?? '');
        const lineNo = typeof entry === 'object' ? (entry?.line ?? 1) : 1;

        if (/"hasInstallScript"\s*:\s*true/.test(text)) {
          findings.push(
            makeScFinding({
              file,
              line: lineNo,
              ruleId: 'SC_INSTALL_SCRIPT_ADDED',
              severity: 'HIGH',
              message: `Lockfile entry declares hasInstallScript: true in ${file}`,
              snippet: text,
            }),
          );
        }

        const resolvedMatch = text.match(/"resolved"\s*:\s*"([^"]+)"/);
        if (resolvedMatch) {
          lastResolved = resolvedMatch[1];
          lastLine = lineNo;
          if (/^(git(\+|ssh|http|https)?:|http:\/\/)/i.test(lastResolved)) {
            findings.push(
              makeScFinding({
                file,
                line: lineNo,
                ruleId: 'SC_UNSAFE_DEP_SOURCE',
                severity: 'HIGH',
                message: `Unpinned or non-HTTPS resolved source in ${file}: ${lastResolved}`,
                snippet: text,
              }),
            );
          }
        }

        if (lastResolved && /"version"\s*:\s*"[^"]+"/.test(text) && !text.includes('integrity')) {
          // Keep conservative: only flag explicit resolved without integrity if next lines omit it
        }
      }
    }
  }

  return findings;
}
