import { randomBytes } from 'node:crypto';
import { appendFile, mkdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { redactSecrets } from './riskScanner.js';

export const AUDIT_DIRNAME = '.diff-veto';
export const AUDIT_FILENAME = 'audit.jsonl';

export class AuditError extends Error {
  constructor(message, { cause, code } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'AuditError';
    this.code = code || 'AUDIT_ERROR';
  }
}

/**
 * Format a UTC timestamp free of colons (`:`) for cross-platform safety.
 *
 * @param {Date} [date]
 * @returns {string}
 */
export function formatAuditTimestamp(date = new Date()) {
  const pad = (value, width = 2) => String(value).padStart(width, '0');
  const yyyy = date.getUTCFullYear();
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const min = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  const ms = pad(date.getUTCMilliseconds(), 3);
  return `${yyyy}-${mm}-${dd}T${hh}-${min}-${ss}.${ms}Z`;
}

/**
 * Generate a unique colon-free audit event ID.
 *
 * @param {Date} [date]
 * @returns {string}
 */
export function generateAuditId(date = new Date()) {
  const pad = (value, width = 2) => String(value).padStart(width, '0');
  const yyyy = date.getUTCFullYear();
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const min = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  const hex = randomBytes(2).toString('hex');
  return `evt_${yyyy}${mm}${dd}_${hh}${min}${ss}_${hex}`;
}

function redactDeep(value) {
  if (typeof value === 'string') {
    return redactSecrets(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactDeep(item));
  }
  if (typeof value === 'object' && value !== null) {
    const out = {};
    for (const [key, val] of Object.entries(value)) {
      out[key] = redactDeep(val);
    }
    return out;
  }
  return value;
}

function sanitizeAuditFindings(findings) {
  if (!Array.isArray(findings)) {
    return [];
  }
  return findings.map((finding) => {
    const entry = {
      ruleId: finding.ruleId ?? null,
      severity: finding.severity ?? null,
      category: finding.category ?? null,
      file: finding.file ?? finding.filePath ?? null,
      line:
        typeof finding.line === 'number'
          ? finding.line
          : typeof finding.lineNumber === 'number'
            ? finding.lineNumber
            : null,
      pattern: finding.pattern ?? null,
      message: finding.message ?? '',
      snippet: finding.snippet ?? '',
    };
    if (typeof finding.symbol === 'string' && finding.symbol.length > 0) {
      entry.symbol = finding.symbol;
    }
    if (typeof finding.remediation === 'string' && finding.remediation.length > 0) {
      entry.remediation = finding.remediation;
    }
    if (typeof finding.evidence === 'string' && finding.evidence.length > 0) {
      entry.evidence = finding.evidence;
    }
    return redactDeep(entry);
  });
}

function sanitizeFiles(files) {
  if (!Array.isArray(files)) {
    return [];
  }
  return files
    .map((item) => {
      if (typeof item === 'string') {
        return redactSecrets(item);
      }
      if (item && typeof item.path === 'string') {
        return redactSecrets(item.path);
      }
      return '';
    })
    .filter((item) => item.length > 0);
}

export function getAuditLogPath(repoRoot) {
  return path.join(path.resolve(repoRoot), AUDIT_DIRNAME, AUDIT_FILENAME);
}

/**
 * Append a redacted audit event entry to `.diff-veto/audit.jsonl`.
 *
 * @param {string} repoRoot
 * @param {Record<string, unknown>} entry
 */
export async function appendAuditEntry(repoRoot, entry = {}) {
  const auditDir = path.join(path.resolve(repoRoot), AUDIT_DIRNAME);
  const auditPath = path.join(auditDir, AUDIT_FILENAME);

  const rawTimestamp =
    typeof entry.timestamp === 'string' &&
    entry.timestamp.trim().length > 0 &&
    !entry.timestamp.includes(':')
      ? entry.timestamp.trim()
      : formatAuditTimestamp();

  const record = {
    id:
      typeof entry.id === 'string' && entry.id.trim().length > 0
        ? entry.id.trim()
        : generateAuditId(),
    timestamp: rawTimestamp,
    action: typeof entry.action === 'string' && entry.action.trim() ? entry.action.trim() : 'unknown',
    agent:
      typeof entry.agent === 'string' && entry.agent.trim().length > 0
        ? redactSecrets(entry.agent.trim())
        : null,
    reason:
      typeof entry.reason === 'string' && entry.reason.trim().length > 0
        ? redactSecrets(entry.reason.trim())
        : null,
    checkpointId:
      typeof entry.checkpointId === 'string' && entry.checkpointId.trim().length > 0
        ? entry.checkpointId.trim()
        : null,
    tier: typeof entry.tier === 'string' && entry.tier.trim().length > 0 ? entry.tier.trim() : null,
    decision:
      typeof entry.decision === 'string' && entry.decision.trim().length > 0
        ? entry.decision.trim()
        : null,
    approvalNote:
      typeof entry.approvalNote === 'string' && entry.approvalNote.trim().length > 0
        ? redactSecrets(entry.approvalNote.trim())
        : null,
    files: sanitizeFiles(entry.files),
    findings: sanitizeAuditFindings(entry.findings),
  };

  if (typeof entry.rolledBack === 'boolean') {
    record.rolledBack = entry.rolledBack;
  }

  await mkdir(auditDir, { recursive: true });
  await appendFile(auditPath, `${JSON.stringify(record)}\n`, 'utf8');
  return record;
}

/**
 * Read all JSONL audit entries from `.diff-veto/audit.jsonl`.
 * Never throws if the audit log file does not exist yet.
 *
 * @param {string} repoRoot
 * @returns {Promise<Array<object>>}
 */
export async function readAuditEntries(repoRoot) {
  const auditPath = getAuditLogPath(repoRoot);
  let raw;
  try {
    raw = await readFile(auditPath, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return [];
    }
    throw new AuditError(`Unable to read audit log ${auditPath}: ${err.message}`, {
      cause: err,
      code: 'AUDIT_READ_ERROR',
    });
  }

  const entries = [];
  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) {
      continue;
    }
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        entries.push(redactDeep(parsed));
      }
    } catch (err) {
      throw new AuditError(`Invalid JSON on line ${i + 1} of ${auditPath}: ${err.message}`, {
        cause: err,
        code: 'AUDIT_INVALID_JSON',
      });
    }
  }

  return entries;
}

/**
 * Return the most recent checkpoint ID recorded in `.diff-veto/audit.jsonl`, or `null`.
 *
 * @param {string} repoRoot
 * @returns {Promise<string | null>}
 */
export async function getLatestCheckpointId(repoRoot) {
  const entries = await readAuditEntries(repoRoot);
  for (let i = entries.length - 1; i >= 0; i -= 1) {
    if (entries[i].action === 'checkpoint' && entries[i].checkpointId) {
      return entries[i].checkpointId;
    }
  }
  return null;
}

/**
 * Resolve an audit entry by explicit `id` (matching `entry.id` or `entry.checkpointId`),
 * or return the latest entry when `id` is omitted.
 *
 * @param {string} repoRoot
 * @param {string | null} [id]
 * @returns {Promise<object | null>}
 */
export async function resolveAuditEntry(repoRoot, id = null) {
  const entries = await readAuditEntries(repoRoot);

  if (!id) {
    return entries.length > 0 ? entries[entries.length - 1] : null;
  }

  for (let i = entries.length - 1; i >= 0; i -= 1) {
    if (entries[i].id === id) {
      return entries[i];
    }
  }

  for (let i = entries.length - 1; i >= 0; i -= 1) {
    if (entries[i].checkpointId === id && entries[i].action === 'checkpoint') {
      return entries[i];
    }
  }

  for (let i = entries.length - 1; i >= 0; i -= 1) {
    if (entries[i].checkpointId === id) {
      return entries[i];
    }
  }

  throw new AuditError(`No audit entry found matching "${id}".`, {
    code: 'AUDIT_NOT_FOUND',
  });
}
