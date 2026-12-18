import { redactSecrets } from './riskScanner.js';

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
  if (severity === 'HIGH' || severity === 'block') {
    return paint('[HIGH]   ', ANSI.yellow, color);
  }
  return paint('[MEDIUM] ', ANSI.cyan, color);
}

function formatFindingLocation(finding) {
  const fileName = finding.file || finding.filePath;
  if (fileName && typeof finding.line === 'number') {
    return `${fileName}:${finding.line}`;
  }
  if (fileName) {
    return fileName;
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
    const symbolSuffix = finding.symbol ? ` [${redactSecrets(finding.symbol)}]` : '';
    const meta = finding.pattern
      ? `(${finding.ruleId}: "${finding.pattern}")`
      : `(${finding.ruleId})`;

    lines.push(`  ${tag} ${location}${symbolSuffix} ${paint(meta, ANSI.dim, color)}`);
    lines.push(`            ${redactSecrets(finding.message || '')}`);
    if (finding.remediation) {
      lines.push(`            ${paint(`Remediation: ${redactSecrets(finding.remediation)}`, ANSI.dim, color)}`);
    }
    if (finding.snippet) {
      lines.push(`            ${paint(`> ${redactSecrets(finding.snippet)}`, ANSI.dim, color)}`);
    }
  }

  return lines.join('\n');
}

/**
 * Format the outcome of an interactive approval prompt.
 *
 * @param {{ approved: boolean, note: string, overridden: boolean }} result
 * @param {{ color?: boolean }} [options]
 * @returns {string}
 */
export function formatApprovalOutcome(result, { color = false } = {}) {
  const lines = [];
  if (result.approved) {
    const headline = result.overridden
      ? 'Override approved for BLOCKED findings.'
      : 'High-risk changes approved.';
    lines.push(paint(headline, ANSI.green, color));
    if (result.note) {
      lines.push(`Approval note: ${redactSecrets(result.note)}`);
    }
  } else {
    lines.push(paint('Changes not approved.', ANSI.red, color));
  }
  return lines.join('\n');
}

/**
 * Format a `diff-veto init` result for stdout.
 *
 * @param {{ policyPath: string, overwritten: boolean, gitignoreUpdated?: boolean }} result
 * @returns {string}
 */
export function formatInitReport(result) {
  const action = result.overwritten ? 'Overwrote' : 'Created';
  const lines = [`${action} policy file: ${result.policyPath}`];
  if (result.gitignoreUpdated) {
    lines.push('Added .diff-veto/ to .gitignore');
  }
  return lines.join('\n');
}

/**
 * Format a `diff-veto install-hook` result for stdout.
 *
 * @param {{ hookPath: string, backupPath: string | null }} result
 * @returns {string}
 */
export function formatInstallHookReport(result) {
  const lines = [];
  if (result.backupPath) {
    lines.push(`Backed up existing pre-commit hook: ${result.backupPath}`);
  }
  lines.push(`Installed pre-commit hook: ${result.hookPath}`);
  return lines.join('\n');
}

/**
 * Format a `diff-veto checkpoint` result for stdout.
 *
 * @param {{
 *   checkpointId: string,
 *   ref: string,
 *   reason: string | null,
 *   agent: string | null
 * }} result
 * @returns {string}
 */
export function formatCheckpointReport(result) {
  const lines = [
    `Created checkpoint: ${result.checkpointId}`,
    `Ref:                ${result.ref}`,
  ];
  if (result.agent) {
    lines.push(`Agent:              ${redactSecrets(result.agent)}`);
  }
  if (result.reason) {
    lines.push(`Reason:             ${redactSecrets(result.reason)}`);
  }
  lines.push(`Rollback command:   diff-veto rollback ${result.checkpointId}`);
  return lines.join('\n');
}

/**
 * Format a `diff-veto rollback` result for stdout.
 *
 * @param {{
 *   checkpointId: string,
 *   mode: 'file' | 'full',
 *   file: string | null,
 *   fileAction: 'restored' | 'removed' | null,
 *   restoredFiles: string[],
 *   removedFiles: string[]
 * }} result
 * @returns {string}
 */
export function formatRollbackReport(result) {
  if (result.mode === 'file') {
    if (result.fileAction === 'restored') {
      return `Restored file "${result.file}" from checkpoint ${result.checkpointId}`;
    }
    return `Removed post-checkpoint file "${result.file}" (not present in ${result.checkpointId})`;
  }

  return [
    `Rolled back repository to checkpoint: ${result.checkpointId}`,
    `Restored files: ${result.restoredFiles.length}`,
    `Removed files:  ${result.removedFiles.length}`,
  ].join('\n');
}

/**
 * Format a `diff-veto explain` timeline report for stdout.
 *
 * @param {object | null} entry
 * @param {{ json?: boolean, color?: boolean }} [options]
 * @returns {string}
 */
export function formatExplainReport(entry, { json = false, color = false } = {}) {
  if (json) {
    return JSON.stringify(entry, null, 2);
  }

  if (!entry) {
    return 'No audit entries found in .diff-veto/audit.jsonl.';
  }

  const lines = [
    paint('diff-veto audit timeline', ANSI.bold, color),
    `ID:         ${entry.id}`,
    `Timestamp:  ${entry.timestamp}`,
    `Action:     ${entry.action}`,
    `Agent:      ${entry.agent ? redactSecrets(entry.agent) : 'none'}`,
    `Reason:     ${entry.reason ? redactSecrets(entry.reason) : 'none'}`,
  ];

  if (entry.tier) {
    lines.push(`Tier:       ${entry.tier}`);
  }
  if (entry.decision) {
    lines.push(`Decision:   ${entry.decision}`);
  }
  if (typeof entry.rolledBack === 'boolean') {
    lines.push(`Rolled back:${entry.rolledBack ? ' yes' : ' no'}`);
  }
  if (entry.approvalNote) {
    lines.push(`Note:       ${redactSecrets(entry.approvalNote)}`);
  }
  if (entry.checkpointId) {
    lines.push(`Checkpoint: ${entry.checkpointId}`);
    lines.push(`Rollback:   diff-veto rollback ${entry.checkpointId}`);
  }

  const files = Array.isArray(entry.files) ? entry.files : [];
  lines.push('');
  if (files.length === 0) {
    lines.push('Files touched: none');
  } else {
    lines.push(paint(`Files touched (${files.length}):`, ANSI.bold, color));
    for (const file of files) {
      lines.push(`  - ${redactSecrets(file)}`);
    }
  }

  const findings = Array.isArray(entry.findings) ? entry.findings : [];
  lines.push('');
  if (findings.length === 0) {
    lines.push('Findings: none');
  } else {
    lines.push(paint(`Findings (${findings.length}):`, ANSI.bold, color));
    for (const finding of findings) {
      const tag = formatSeverityTag(finding.severity || 'MEDIUM', color);
      const location = formatFindingLocation(finding);
      const symbolSuffix = finding.symbol ? ` [${redactSecrets(finding.symbol)}]` : '';
      lines.push(`  ${tag} ${location}${symbolSuffix} (${finding.ruleId})`);
      lines.push(`            ${redactSecrets(finding.message || '')}`);
      if (finding.remediation) {
        lines.push(`            ${paint(`Remediation: ${redactSecrets(finding.remediation)}`, ANSI.dim, color)}`);
      }
      if (finding.snippet) {
        lines.push(`            ${paint(`> ${redactSecrets(finding.snippet)}`, ANSI.dim, color)}`);
      }
    }
  }

  return lines.join('\n');
}

/**
 * Format an error message for stderr.
 *
 * @param {unknown} err
 * @returns {string}
 */
export function formatError(err) {
  const message = err instanceof Error ? err.message : String(err);
  return `Error: ${redactSecrets(message)}`;
}
