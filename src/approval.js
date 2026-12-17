import { createInterface } from 'node:readline/promises';
import { redactSecrets } from './riskScanner.js';

const HIGH_PROMPT = 'Approve these high-risk changes? [y/N] ';
const BLOCKED_OVERRIDE_PROMPT = 'Override BLOCKED findings? [y/N] ';
const NOTE_PROMPT = 'Approval note (optional): ';

/**
 * Determine whether the interactive approval gate is eligible to prompt.
 *
 * @param {{ risk: string }} report
 * @param {{
 *   allowOverride?: boolean,
 *   nonInteractive?: boolean,
 *   json?: boolean,
 *   stdin?: { isTTY?: boolean },
 *   stdout?: { isTTY?: boolean }
 * }} [options]
 * @returns {boolean}
 */
export function shouldPromptForApproval(report, options = {}) {
  if (!report || typeof report.risk !== 'string') {
    return false;
  }

  const {
    allowOverride = false,
    nonInteractive = false,
    json = false,
    stdin = process.stdin,
    stdout = process.stdout,
  } = options;

  if (nonInteractive || json) {
    return false;
  }

  if (!stdin?.isTTY || !stdout?.isTTY) {
    return false;
  }

  if (report.risk === 'HIGH') {
    return true;
  }

  if (report.risk === 'BLOCKED' && allowOverride) {
    return true;
  }

  return false;
}

/**
 * Extract only the findings that triggered the approval or override gate.
 *
 * @param {{ risk: string, findings?: Array<object> }} report
 * @returns {Array<object>}
 */
function getTriggeringFindings(report) {
  const all = Array.isArray(report?.findings) ? report.findings : [];
  const triggering = all.filter(
    (finding) => finding.severity === 'BLOCKED' || finding.severity === 'HIGH',
  );

  return triggering.sort((a, b) => {
    if (a.severity === b.severity) {
      return 0;
    }
    return a.severity === 'BLOCKED' ? -1 : 1;
  });
}

function formatLocation(finding) {
  if (finding.file && typeof finding.line === 'number') {
    return `${finding.file}:${finding.line}`;
  }
  if (finding.file) {
    return finding.file;
  }
  return 'limits';
}

/**
 * Format a concise summary containing only triggering findings with redacted snippets.
 *
 * @param {{ risk: string, findings?: Array<object> }} report
 * @returns {string}
 */
export function formatApprovalSummary(report) {
  const triggering = getTriggeringFindings(report);
  const header =
    report.risk === 'BLOCKED'
      ? 'BLOCKED findings requiring explicit override:'
      : 'High-risk findings requiring approval:';

  const lines = ['', header];

  for (const finding of triggering) {
    const location = formatLocation(finding);
    const safeMessage = redactSecrets(finding.message || '');
    lines.push(`  [${finding.severity}] ${location} (${finding.ruleId}) - ${safeMessage}`);
    if (finding.snippet) {
      const safeSnippet = redactSecrets(finding.snippet);
      lines.push(`          > ${safeSnippet}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}

function isAffirmative(answer) {
  const normalized = String(answer ?? '').trim().toLowerCase();
  return normalized === 'y' || normalized === 'yes';
}

/**
 * Run the interactive approval gate for HIGH or overridable BLOCKED check results.
 * Always fails closed in non-TTY, --non-interactive, --json, or unoverridable BLOCKED cases.
 *
 * @param {{ risk: string, findings?: Array<object> }} report
 * @param {{
 *   allowOverride?: boolean,
 *   nonInteractive?: boolean,
 *   json?: boolean,
 *   stdin?: NodeJS.ReadableStream & { isTTY?: boolean },
 *   stdout?: NodeJS.WritableStream & { isTTY?: boolean },
 *   promptFn?: (question: string) => Promise<string> | string
 * }} [options]
 * @returns {Promise<{ prompted: boolean, approved: boolean, note: string, overridden: boolean }>}
 */
export async function runApprovalGate(report, options = {}) {
  const {
    allowOverride = false,
    nonInteractive = false,
    json = false,
    stdin = process.stdin,
    stdout = process.stdout,
    promptFn = null,
  } = options;

  if (
    !shouldPromptForApproval(report, {
      allowOverride,
      nonInteractive,
      json,
      stdin,
      stdout,
    })
  ) {
    return {
      prompted: false,
      approved: false,
      note: '',
      overridden: false,
    };
  }

  const isBlockedOverride = report.risk === 'BLOCKED';
  const promptText = isBlockedOverride ? BLOCKED_OVERRIDE_PROMPT : HIGH_PROMPT;

  stdout.write(formatApprovalSummary(report));

  if (typeof promptFn === 'function') {
    try {
      const decisionAnswer = await promptFn(promptText);
      if (!isAffirmative(decisionAnswer)) {
        return {
          prompted: true,
          approved: false,
          note: '',
          overridden: false,
        };
      }

      const noteAnswer = await promptFn(NOTE_PROMPT);
      return {
        prompted: true,
        approved: true,
        note: String(noteAnswer ?? '').trim(),
        overridden: isBlockedOverride,
      };
    } catch {
      return {
        prompted: true,
        approved: false,
        note: '',
        overridden: false,
      };
    }
  }

  const rl = createInterface({
    input: stdin,
    output: stdout,
  });
  const lines = rl[Symbol.asyncIterator]();

  const readAnswer = async (prompt) => {
    stdout.write(prompt);
    const next = await lines.next();
    if (next.done) {
      return null;
    }
    return next.value;
  };

  try {
    const decisionAnswer = await readAnswer(promptText);
    if (decisionAnswer === null || !isAffirmative(decisionAnswer)) {
      return {
        prompted: true,
        approved: false,
        note: '',
        overridden: false,
      };
    }

    const noteAnswer = await readAnswer(NOTE_PROMPT);
    return {
      prompted: true,
      approved: true,
      note: noteAnswer == null ? '' : String(noteAnswer).trim(),
      overridden: isBlockedOverride,
    };
  } catch {
    return {
      prompted: true,
      approved: false,
      note: '',
      overridden: false,
    };
  } finally {
    rl.close();
  }
}
