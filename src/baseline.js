import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

export const BASELINE_DIRNAME = '.diff-veto';
export const BASELINE_FILENAME = 'baseline.json';

const BASELINE_VERSION = 1;
const ALLOWED_ROOT_KEYS = new Set(['version', 'entries']);
const ALLOWED_STATUSES = new Set([
  'false_positive',
  'internal_tool',
  'mitigated_by_waf',
  'accepted_risk',
]);

const SECRET_PATTERNS = Object.freeze([
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bsk_live_[0-9A-Za-z]{16,}\b/g,
  /\bsk_test_[0-9A-Za-z]{16,}\b/g,
  /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g,
  /\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{16,}\b/g,
  /(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  /\bhf_[A-Za-z0-9]{20,}\b/g,
  /\bgsk_[A-Za-z0-9]{20,}\b/g,
  /\bxai-[A-Za-z0-9]{20,}\b/g,
]);

const COLON_FREE_UTC_RE = /^(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2}(?:\.\d{1,3})?)Z$/;

/**
 * Error thrown when baseline JSON, schema, or status validation fails.
 */
export class BaselineError extends Error {
  /**
   * @param {string} message
   * @param {{ cause?: unknown, code?: string }} [options]
   */
  constructor(message, { cause, code } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'BaselineError';
    this.code = code || 'BASELINE_ERROR';
  }
}

/**
 * Mask secret tokens in untrusted text as `[REDACTED]`.
 *
 * @param {unknown} value
 * @returns {string}
 */
function redactSecrets(value) {
  if (typeof value !== 'string' || value.length === 0) {
    return '';
  }

  let output = value;
  for (const pattern of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    output = output.replace(pattern, '[REDACTED]');
  }
  return output;
}

/**
 * Normalize a path to POSIX `/` separators without leading `./` or `/`.
 *
 * @param {unknown} input
 * @returns {string}
 */
function normalizePosixPath(input) {
  if (typeof input !== 'string') {
    return '';
  }

  let normalized = input.trim().replaceAll('\\', '/').replace(/\/+/g, '/');
  while (normalized.startsWith('./') || normalized.startsWith('/')) {
    normalized = normalized.startsWith('./') ? normalized.slice(2) : normalized.slice(1);
  }
  return normalized;
}

/**
 * Collapse consecutive whitespace into single spaces and trim.
 *
 * @param {string} text
 * @returns {string}
 */
function normalizeWhitespace(text) {
  return text.replace(/\s+/g, ' ').trim();
}

/**
 * Parse a standard ISO-8601 or colon-free UTC timestamp string into epoch milliseconds.
 *
 * @param {unknown} value
 * @returns {number | null}
 */
function parseTimestampMs(value) {
  if (value instanceof Date) {
    const ms = value.getTime();
    return Number.isFinite(ms) ? ms : null;
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value !== 'string') {
    return null;
  }

  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }

  const colonFreeMatch = COLON_FREE_UTC_RE.exec(trimmed);
  const candidate = colonFreeMatch
    ? `${colonFreeMatch[1]}T${colonFreeMatch[2]}:${colonFreeMatch[3]}:${colonFreeMatch[4]}Z`
    : trimmed;

  const parsed = Date.parse(candidate);
  return Number.isFinite(parsed) ? parsed : null;
}

/**
 * Resolve `.diff-veto/baseline.json` path relative to `repoRoot`.
 *
 * @param {string} repoRoot
 * @returns {string}
 */
function getBaselinePath(repoRoot) {
  if (typeof repoRoot !== 'string' || repoRoot.trim().length === 0) {
    throw new BaselineError('Repository root path must be a non-empty string.', {
      code: 'BASELINE_INVALID_PATH',
    });
  }
  return path.join(path.resolve(repoRoot), BASELINE_DIRNAME, BASELINE_FILENAME);
}

/**
 * Validate and normalize a single baseline entry object.
 *
 * @param {unknown} raw
 * @param {number} [index]
 * @returns {{
 *   fingerprint: string,
 *   ruleId: string,
 *   filePath: string,
 *   status: 'false_positive' | 'internal_tool' | 'mitigated_by_waf' | 'accepted_risk',
 *   reason: string,
 *   note?: string,
 *   expiresAt: string | null,
 *   updatedAt: string
 * }}
 */
function normalizeEntry(raw, index = 0) {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new BaselineError(`Baseline entry at index ${index} must be a JSON object.`, {
      code: 'BASELINE_INVALID_SCHEMA',
    });
  }

  if (typeof raw.fingerprint !== 'string' || raw.fingerprint.trim().length === 0) {
    throw new BaselineError(
      `Baseline entry at index ${index} requires a non-empty string "fingerprint".`,
      { code: 'BASELINE_INVALID_SCHEMA' },
    );
  }

  if (typeof raw.ruleId !== 'string' || raw.ruleId.trim().length === 0) {
    throw new BaselineError(
      `Baseline entry at index ${index} requires a non-empty string "ruleId".`,
      { code: 'BASELINE_INVALID_SCHEMA' },
    );
  }

  if (typeof raw.status !== 'string' || !ALLOWED_STATUSES.has(raw.status)) {
    throw new BaselineError(
      `Invalid baseline status "${String(raw.status)}". Allowed: ${Array.from(ALLOWED_STATUSES).join(', ')}.`,
      { code: 'BASELINE_INVALID_STATUS' },
    );
  }

  if (raw.filePath !== undefined && raw.filePath !== null && typeof raw.filePath !== 'string') {
    throw new BaselineError(
      `Baseline entry at index ${index} field "filePath" must be a string.`,
      { code: 'BASELINE_INVALID_SCHEMA' },
    );
  }

  if (raw.reason !== undefined && raw.reason !== null && typeof raw.reason !== 'string') {
    throw new BaselineError(
      `Baseline entry at index ${index} field "reason" must be a string.`,
      { code: 'BASELINE_INVALID_SCHEMA' },
    );
  }

  if (raw.note !== undefined && raw.note !== null && typeof raw.note !== 'string') {
    throw new BaselineError(
      `Baseline entry at index ${index} field "note" must be a string.`,
      { code: 'BASELINE_INVALID_SCHEMA' },
    );
  }

  let expiresAt = null;
  if (raw.expiresAt !== undefined && raw.expiresAt !== null) {
    if (typeof raw.expiresAt !== 'string' || parseTimestampMs(raw.expiresAt) === null) {
      throw new BaselineError(
        `Baseline entry at index ${index} field "expiresAt" must be a valid timestamp string or null.`,
        { code: 'BASELINE_INVALID_SCHEMA' },
      );
    }
    expiresAt = raw.expiresAt.trim();
  }

  let updatedAt = new Date().toISOString();
  if (raw.updatedAt !== undefined && raw.updatedAt !== null) {
    if (typeof raw.updatedAt !== 'string' || parseTimestampMs(raw.updatedAt) === null) {
      throw new BaselineError(
        `Baseline entry at index ${index} field "updatedAt" must be a valid timestamp string.`,
        { code: 'BASELINE_INVALID_SCHEMA' },
      );
    }
    updatedAt = raw.updatedAt.trim();
  }

  const normalized = {
    fingerprint: raw.fingerprint.trim().toLowerCase(),
    ruleId: raw.ruleId.trim(),
    filePath: normalizePosixPath(raw.filePath || ''),
    status: /** @type {'false_positive' | 'internal_tool' | 'mitigated_by_waf' | 'accepted_risk'} */ (
      raw.status
    ),
    reason: redactSecrets((raw.reason || '').trim()),
    expiresAt,
    updatedAt,
  };

  if (typeof raw.note === 'string' && raw.note.trim().length > 0) {
    normalized.note = redactSecrets(raw.note.trim());
  }

  return normalized;
}

/**
 * Compute a deterministic SHA-256 hex digest over normalized
 * `(ruleId, filePath, normalizedSnippetOrLineBand)` so minor line shifts
 * preserve triage identity while code or rule changes produce a new fingerprint.
 *
 * @param {object | null | undefined} finding
 * @returns {string}
 */
export function computeFindingFingerprint(finding) {
  const safeFinding =
    typeof finding === 'object' && finding !== null ? finding : {};

  const ruleId =
    typeof safeFinding.ruleId === 'string' ? safeFinding.ruleId.trim() : '';
  const filePath = normalizePosixPath(safeFinding.filePath ?? safeFinding.file ?? '');

  let anchor;
  if (typeof safeFinding.snippet === 'string' && safeFinding.snippet.trim().length > 0) {
    anchor = `snippet:${normalizeWhitespace(redactSecrets(safeFinding.snippet))}`;
  } else if (typeof safeFinding.pattern === 'string' && safeFinding.pattern.trim().length > 0) {
    anchor = `pattern:${normalizePosixPath(safeFinding.pattern)}`;
  } else if (typeof safeFinding.symbol === 'string' && safeFinding.symbol.trim().length > 0) {
    const safeMsg =
      typeof safeFinding.message === 'string'
        ? normalizeWhitespace(redactSecrets(safeFinding.message))
        : '';
    anchor = `symbol:${safeFinding.symbol.trim()}|msg:${safeMsg}`;
  } else {
    const rawLine =
      typeof safeFinding.line === 'number'
        ? safeFinding.line
        : typeof safeFinding.lineNumber === 'number'
          ? safeFinding.lineNumber
          : 0;
    const lineBand =
      Number.isInteger(rawLine) && rawLine > 0 ? Math.floor((rawLine - 1) / 5) : 0;
    const safeMsg =
      typeof safeFinding.message === 'string'
        ? normalizeWhitespace(redactSecrets(safeFinding.message))
        : '';
    anchor = `lineband:${lineBand}|msg:${safeMsg}`;
  }

  const payload = JSON.stringify([ruleId, filePath, anchor]);
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

/**
 * Read and validate `.diff-veto/baseline.json` if present.
 * Returns `{ exists: false, entries: [] }` when the file does not exist.
 *
 * @param {string} repoRoot
 * @returns {Promise<{ exists: boolean, entries: Array<ReturnType<typeof normalizeEntry>> }>}
 */
export async function loadBaseline(repoRoot) {
  const baselinePath = getBaselinePath(repoRoot);
  let rawText;

  try {
    rawText = await readFile(baselinePath, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { exists: false, entries: [] };
    }
    throw new BaselineError(`Unable to read baseline file ${baselinePath}: ${err.message}`, {
      cause: err,
      code: 'BASELINE_READ_ERROR',
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new BaselineError(`Invalid JSON in baseline file ${baselinePath}: ${err.message}`, {
      cause: err,
      code: 'BASELINE_INVALID_JSON',
    });
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new BaselineError('Baseline root must be a JSON object.', {
      code: 'BASELINE_INVALID_SCHEMA',
    });
  }

  for (const key of Object.keys(parsed)) {
    if (!ALLOWED_ROOT_KEYS.has(key)) {
      throw new BaselineError(`Unknown baseline root field: "${key}".`, {
        code: 'BASELINE_INVALID_SCHEMA',
      });
    }
  }

  if (parsed.version !== BASELINE_VERSION) {
    throw new BaselineError(
      `Unsupported baseline version "${String(parsed.version)}": expected ${BASELINE_VERSION}.`,
      { code: 'BASELINE_INVALID_VERSION' },
    );
  }

  if (!Array.isArray(parsed.entries)) {
    throw new BaselineError('Baseline field "entries" must be an array.', {
      code: 'BASELINE_INVALID_SCHEMA',
    });
  }

  const entries = parsed.entries.map((entry, idx) => normalizeEntry(entry, idx));
  return { exists: true, entries };
}

/**
 * Validate and atomically write `{ version: 1, entries }` to `.diff-veto/baseline.json`
 * with secrets redacted in `reason` and `note`.
 *
 * @param {string} repoRoot
 * @param {Array<object>} entries
 * @returns {Promise<{
 *   path: string,
 *   version: 1,
 *   entries: Array<ReturnType<typeof normalizeEntry>>
 * }>}
 */
export async function saveBaseline(repoRoot, entries) {
  if (!Array.isArray(entries)) {
    throw new BaselineError('Baseline "entries" must be an array.', {
      code: 'BASELINE_INVALID_SCHEMA',
    });
  }

  const targetPath = getBaselinePath(repoRoot);
  const dirPath = path.dirname(targetPath);
  const normalizedEntries = entries.map((entry, idx) => normalizeEntry(entry, idx));

  const payload = {
    version: BASELINE_VERSION,
    entries: normalizedEntries,
  };
  const serialized = `${JSON.stringify(payload, null, 2)}\n`;

  await mkdir(dirPath, { recursive: true });
  const tempPath = path.join(
    dirPath,
    `${BASELINE_FILENAME}.tmp.${process.pid}.${Date.now()}.${randomBytes(4).toString('hex')}`,
  );

  try {
    await writeFile(tempPath, serialized, 'utf8');
    await rename(tempPath, targetPath);
  } catch (err) {
    await rm(tempPath, { force: true }).catch(() => {});
    throw new BaselineError(`Unable to save baseline file ${targetPath}: ${err.message}`, {
      cause: err,
      code: 'BASELINE_WRITE_ERROR',
    });
  }

  return {
    path: targetPath,
    version: BASELINE_VERSION,
    entries: normalizedEntries,
  };
}

/**
 * Insert or update a baseline triage entry matched by `fingerprint`.
 * Redacts any secrets inside `reason` and `note` before persisting.
 *
 * @param {string} repoRoot
 * @param {{
 *   fingerprint: string,
 *   ruleId: string,
 *   filePath?: string,
 *   status: 'false_positive' | 'internal_tool' | 'mitigated_by_waf' | 'accepted_risk',
 *   reason?: string,
 *   note?: string,
 *   expiresAt?: string | null
 * }} entryInput
 * @returns {Promise<ReturnType<typeof normalizeEntry>>}
 */
export async function upsertBaselineEntry(
  repoRoot,
  { fingerprint, ruleId, filePath = '', status, reason = '', note, expiresAt = null } = {},
) {
  const candidate = normalizeEntry({
    fingerprint,
    ruleId,
    filePath,
    status,
    reason,
    note,
    expiresAt,
    updatedAt: new Date().toISOString(),
  });

  const loaded = await loadBaseline(repoRoot);
  const nextEntries = [...loaded.entries];
  const existingIndex = nextEntries.findIndex(
    (entry) => entry.fingerprint === candidate.fingerprint,
  );

  if (existingIndex !== -1) {
    nextEntries[existingIndex] = candidate;
  } else {
    nextEntries.push(candidate);
  }

  await saveBaseline(repoRoot, nextEntries);
  return candidate;
}

/**
 * Partition findings into active and baseline-suppressed lists while skipping expired entries.
 * Never suppresses `BLOCKED` or `path.deny` findings unless explicitly triaged as
 * `accepted_risk` with a non-empty `reason`.
 *
 * @param {Array<object> | null | undefined} findings
 * @param {Array<object> | null | undefined} baselineEntries
 * @param {{ now?: Date | number | string }} [options]
 * @returns {{
 *   activeFindings: Array<object>,
 *   suppressedFindings: Array<object>,
 *   expiredCount: number
 * }}
 */
export function applyBaselineFilter(findings, baselineEntries, { now = new Date() } = {}) {
  if (!Array.isArray(findings) || findings.length === 0) {
    let expiredCount = 0;
    const nowMs = parseTimestampMs(now) ?? Date.now();
    if (Array.isArray(baselineEntries)) {
      for (const entry of baselineEntries) {
        if (!entry || typeof entry !== 'object') continue;
        const expiryMs = parseTimestampMs(entry.expiresAt);
        if (expiryMs !== null && expiryMs <= nowMs) {
          expiredCount += 1;
        }
      }
    }
    return { activeFindings: [], suppressedFindings: [], expiredCount };
  }

  const nowMs = parseTimestampMs(now) ?? Date.now();
  const activeByFingerprint = new Map();
  let expiredCount = 0;

  if (Array.isArray(baselineEntries)) {
    for (const rawEntry of baselineEntries) {
      if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
        continue;
      }
      if (typeof rawEntry.fingerprint !== 'string' || rawEntry.fingerprint.trim().length === 0) {
        continue;
      }
      if (typeof rawEntry.status !== 'string' || !ALLOWED_STATUSES.has(rawEntry.status)) {
        continue;
      }

      const expiryMs = parseTimestampMs(rawEntry.expiresAt);
      if (expiryMs !== null && expiryMs <= nowMs) {
        expiredCount += 1;
        continue;
      }

      const key = rawEntry.fingerprint.trim().toLowerCase();
      activeByFingerprint.set(key, {
        fingerprint: key,
        status: rawEntry.status,
        reason: typeof rawEntry.reason === 'string' ? redactSecrets(rawEntry.reason.trim()) : '',
        expiresAt: typeof rawEntry.expiresAt === 'string' ? rawEntry.expiresAt.trim() : null,
      });
    }
  }

  const activeFindings = [];
  const suppressedFindings = [];

  for (const finding of findings) {
    if (!finding || typeof finding !== 'object') {
      continue;
    }

    const fingerprint =
      typeof finding.fingerprint === 'string' && finding.fingerprint.trim().length > 0
        ? finding.fingerprint.trim().toLowerCase()
        : computeFindingFingerprint(finding);

    const matched = activeByFingerprint.get(fingerprint);
    if (!matched) {
      activeFindings.push(finding);
      continue;
    }

    const isBlockedPathDeny =
      finding.severity === 'BLOCKED' ||
      String(finding.ruleId || '') === 'path.deny';

    const hasExplicitAcceptance =
      matched.status === 'accepted_risk' && matched.reason.length > 0;

    if (isBlockedPathDeny && !hasExplicitAcceptance) {
      activeFindings.push(finding);
      continue;
    }

    suppressedFindings.push({
      ...finding,
      baseline: {
        fingerprint: matched.fingerprint,
        status: matched.status,
        reason: matched.reason,
        expiresAt: matched.expiresAt,
      },
    });
  }

  return {
    activeFindings,
    suppressedFindings,
    expiredCount,
  };
}
