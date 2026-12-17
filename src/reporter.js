const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
};

function paint(text, code, enabled) {
  if (!enabled) {
    return text;
  }
  return `${code}${text}${ANSI.reset}`;
}

function formatRiskBadge(risk, color, strict) {
  if (risk === 'BLOCKED') {
    return paint('BLOCKED (DENIED)', ANSI.red, color);
  }
  if (risk === 'HIGH') {
    return paint('HIGH (APPROVAL REQUIRED)', ANSI.yellow, color);
  }
  if (risk === 'MEDIUM') {
    return paint(
      strict ? 'MEDIUM (STRICT FAILURE)' : 'MEDIUM (WARNING)',
      ANSI.cyan,
      color,
    );
  }
  return paint('LOW (ALLOW)', ANSI.green, color);
}

function formatSeverityTag(severity, color) {
  if (severity === 'BLOCKED') {
    return paint('[BLOCKED]', ANSI.red, color);
  }
  if (severity === 'HIGH') {
    return paint('[HIGH]   ', ANSI.yellow, color);
  }
  return paint('[MEDIUM] ', ANSI.cyan, color);
}

function formatFindingLocation(finding) {
  if (finding.file && typeof finding.line === 'number') {
    return `${finding.file}:${finding.line}`;
  }
  if (finding.file) {
    return finding.file;
  }
  return 'limits';
}

/**
 * Format a `diff-veto check` report for stdout.
 *
 * @param {object} report
 * @param {{ json?: boolean, color?: boolean }} [options]
 * @returns {string}
 */
export function formatCheckReport(report, { json = false, color = false } = {}) {
  if (json) {
    return JSON.stringify(report, null, 2);
  }

  const lines = [];
  const { summary } = report;

  lines.push(paint(`diff-veto v${report.version}`, ANSI.bold, color));
  lines.push(`Repository: ${report.repoRoot}`);
  lines.push(
    report.policySource === 'file'
      ? `Policy:     ${report.policyPath}`
      : 'Policy:     built-in defaults (run "diff-veto init" to customize)',
  );
  lines.push('');
  lines.push(`Status:  ${formatRiskBadge(report.risk, color, Boolean(report.strict))}`);
  lines.push(
    `Changes: ${summary.filesChanged} file${summary.filesChanged === 1 ? '' : 's'} ` +
      `(+${summary.linesAdded} / -${summary.linesDeleted}, ${summary.linesChanged} total lines) ` +
      `[staged: ${summary.stagedFiles}, unstaged: ${summary.unstagedFiles}, untracked: ${summary.untrackedFiles}]`,
  );

  if (report.findings.length === 0) {
    lines.push('');
    lines.push(paint('No policy violations found.', ANSI.green, color));
    return lines.join('\n');
  }

  lines.push('');
  lines.push(paint(`Findings (${report.findings.length}):`, ANSI.bold, color));

  for (const finding of report.findings) {
    const tag = formatSeverityTag(finding.severity, color);
    const location = formatFindingLocation(finding);
    const meta = finding.pattern
      ? `(${finding.ruleId}: "${finding.pattern}")`
      : `(${finding.ruleId})`;

    lines.push(`  ${tag} ${location} ${paint(meta, ANSI.dim, color)}`);
    lines.push(`            ${finding.message}`);
    if (finding.snippet) {
      lines.push(`            ${paint(`> ${finding.snippet}`, ANSI.dim, color)}`);
    }
  }

  return lines.join('\n');
}

/**
 * Format a `diff-veto init` result for stdout.
 *
 * @param {{ policyPath: string, overwritten: boolean }} result
 * @returns {string}
 */
export function formatInitReport(result) {
  const action = result.overwritten ? 'Overwrote' : 'Created';
  return `${action} policy file: ${result.policyPath}`;
}

/**
 * Format an error message for stderr.
 *
 * @param {unknown} err
 * @returns {string}
 */
export function formatError(err) {
  const message = err instanceof Error ? err.message : String(err);
  return `Error: ${message}`;
}
