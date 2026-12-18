import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { AUDIT_DIRNAME, formatAuditTimestamp } from './audit.js';
import { findMatchingPattern, matchGlob, normalizePath } from './glob.js';
import { redactSecrets } from './riskScanner.js';

export const CONTRACT_SCHEMA_VERSION = 1;
export const CONTRACT_FILENAME = 'contract.json';

export const CONTRACT_RULES = Object.freeze([
  'CONTRACT_LOCKED_ZONE_TOUCHED',
  'CONTRACT_SCOPE_DRIFT',
  'CONTRACT_FROZEN_SYMBOL_MODIFIED',
  'CONTRACT_BLAST_RADIUS_EXCEEDED',
]);

export const DEFAULT_ZONES = Object.freeze({
  locked: Object.freeze([
    '.env',
    '.env.*',
    '**/.env*',
    '.github/workflows/**',
    'migrations/**',
    '**/auth/**',
    '**/payments/**',
  ]),
  guarded: Object.freeze([
    '**/package.json',
    '**/package-lock.json',
    '**/Dockerfile',
    'diff-veto.json',
  ]),
  sandbox: Object.freeze([
    'docs/**',
    '**/*.md',
    'test/**',
    'tests/**',
    '**/__tests__/**',
    '**/*.test.*',
    '**/*.spec.*',
  ]),
});

export const DEFAULT_CONTRACT_LIMITS = Object.freeze({
  maxFilesChanged: 15,
  maxLinesChanged: 500,
  maxLinesDeleted: 200,
  maxDeletionRatio: 0.6,
});

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schemaVersion',
  'taskId',
  'goal',
  'createdAt',
  'allowLockedOverride',
  'allowedFiles',
  'zones',
  'frozenSymbols',
  'limits',
]);

const ALLOWED_ZONE_KEYS = new Set(['locked', 'guarded', 'sandbox']);

const ALLOWED_LIMIT_KEYS = new Set([
  'maxFilesChanged',
  'maxLinesChanged',
  'maxLinesDeleted',
  'maxDeletionRatio',
]);

export class ContractError extends Error {
  constructor(message, { cause, code } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'ContractError';
    this.code = code || 'CONTRACT_ERROR';
  }
}

function cloneDefaultZones() {
  return {
    locked: [...DEFAULT_ZONES.locked],
    guarded: [...DEFAULT_ZONES.guarded],
    sandbox: [...DEFAULT_ZONES.sandbox],
  };
}

function cloneDefaultLimits() {
  return {
    maxFilesChanged: DEFAULT_CONTRACT_LIMITS.maxFilesChanged,
    maxLinesChanged: DEFAULT_CONTRACT_LIMITS.maxLinesChanged,
    maxLinesDeleted: DEFAULT_CONTRACT_LIMITS.maxLinesDeleted,
    maxDeletionRatio: DEFAULT_CONTRACT_LIMITS.maxDeletionRatio,
  };
}

function validateStringList(value, fieldName, { normalizePaths = false } = {}) {
  if (!Array.isArray(value)) {
    throw new ContractError(`Contract field "${fieldName}" must be an array of strings.`, {
      code: 'CONTRACT_INVALID_SCHEMA',
    });
  }

  const output = [];
  for (let i = 0; i < value.length; i += 1) {
    const item = value[i];
    if (typeof item !== 'string' || item.trim().length === 0) {
      throw new ContractError(
        `Contract field "${fieldName}[${i}]" must be a non-empty string.`,
        { code: 'CONTRACT_INVALID_SCHEMA' },
      );
    }
    const trimmed = item.trim();
    output.push(normalizePaths ? normalizePath(trimmed) : trimmed);
  }
  return output;
}

function validateZones(rawZones) {
  const defaults = cloneDefaultZones();
  if (rawZones === undefined) {
    return defaults;
  }

  if (typeof rawZones !== 'object' || rawZones === null || Array.isArray(rawZones)) {
    throw new ContractError('Contract field "zones" must be a JSON object.', {
      code: 'CONTRACT_INVALID_SCHEMA',
    });
  }

  for (const key of Object.keys(rawZones)) {
    if (!ALLOWED_ZONE_KEYS.has(key)) {
      throw new ContractError(`Unknown contract zone: "zones.${key}".`, {
        code: 'CONTRACT_INVALID_SCHEMA',
      });
    }
  }

  return {
    locked:
      rawZones.locked === undefined
        ? defaults.locked
        : validateStringList(rawZones.locked, 'zones.locked', { normalizePaths: true }),
    guarded:
      rawZones.guarded === undefined
        ? defaults.guarded
        : validateStringList(rawZones.guarded, 'zones.guarded', { normalizePaths: true }),
    sandbox:
      rawZones.sandbox === undefined
        ? defaults.sandbox
        : validateStringList(rawZones.sandbox, 'zones.sandbox', { normalizePaths: true }),
  };
}

function validateContractLimits(rawLimits) {
  const limits = cloneDefaultLimits();
  if (rawLimits === undefined) {
    return limits;
  }

  if (typeof rawLimits !== 'object' || rawLimits === null || Array.isArray(rawLimits)) {
    throw new ContractError('Contract field "limits" must be a JSON object.', {
      code: 'CONTRACT_INVALID_SCHEMA',
    });
  }

  for (const [key, value] of Object.entries(rawLimits)) {
    if (!ALLOWED_LIMIT_KEYS.has(key)) {
      throw new ContractError(`Unknown contract limit field: "limits.${key}".`, {
        code: 'CONTRACT_INVALID_SCHEMA',
      });
    }

    if (key === 'maxDeletionRatio') {
      if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) {
        throw new ContractError(
          'Contract field "limits.maxDeletionRatio" must be a finite number between 0 and 1.',
          { code: 'CONTRACT_INVALID_SCHEMA' },
        );
      }
      limits.maxDeletionRatio = value;
      continue;
    }

    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
      throw new ContractError(
        `Contract field "limits.${key}" must be a non-negative integer.`,
        { code: 'CONTRACT_INVALID_SCHEMA' },
      );
    }

    limits[key] = value;
  }

  return limits;
}

/**
 * Strictly validate a parsed execution contract object.
 *
 * @param {unknown} raw
 */
export function validateExecutionContract(raw) {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new ContractError('Execution contract root must be a JSON object.', {
      code: 'CONTRACT_INVALID_SCHEMA',
    });
  }

  for (const key of Object.keys(raw)) {
    if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
      throw new ContractError(`Unknown contract field: "${key}".`, {
        code: 'CONTRACT_INVALID_SCHEMA',
      });
    }
  }

  if (raw.schemaVersion !== CONTRACT_SCHEMA_VERSION) {
    throw new ContractError(
      `Invalid or unsupported contract schemaVersion: expected ${CONTRACT_SCHEMA_VERSION}.`,
      { code: 'CONTRACT_INVALID_SCHEMA' },
    );
  }

  if (typeof raw.taskId !== 'string' || raw.taskId.trim().length === 0) {
    throw new ContractError('Contract field "taskId" must be a non-empty string.', {
      code: 'CONTRACT_INVALID_SCHEMA',
    });
  }

  if (typeof raw.goal !== 'string' || raw.goal.trim().length === 0) {
    throw new ContractError('Contract field "goal" must be a non-empty string.', {
      code: 'CONTRACT_INVALID_SCHEMA',
    });
  }

  let createdAt = formatAuditTimestamp();
  if (raw.createdAt !== undefined) {
    if (typeof raw.createdAt !== 'string' || raw.createdAt.trim().length === 0) {
      throw new ContractError('Contract field "createdAt" must be a non-empty string.', {
        code: 'CONTRACT_INVALID_SCHEMA',
      });
    }
    createdAt = raw.createdAt.trim();
  }

  let allowLockedOverride = false;
  if (raw.allowLockedOverride !== undefined) {
    if (typeof raw.allowLockedOverride !== 'boolean') {
      throw new ContractError('Contract field "allowLockedOverride" must be a boolean.', {
        code: 'CONTRACT_INVALID_SCHEMA',
      });
    }
    allowLockedOverride = raw.allowLockedOverride;
  }

  return {
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    taskId: redactSecrets(raw.taskId.trim()),
    goal: redactSecrets(raw.goal.trim()),
    createdAt,
    allowLockedOverride,
    allowedFiles:
      raw.allowedFiles === undefined
        ? []
        : validateStringList(raw.allowedFiles, 'allowedFiles', { normalizePaths: true }),
    zones: validateZones(raw.zones),
    frozenSymbols:
      raw.frozenSymbols === undefined
        ? []
        : validateStringList(raw.frozenSymbols, 'frozenSymbols'),
    limits: validateContractLimits(raw.limits),
  };
}

/**
 * Create and validate a new Intent-Locked Execution Contract object.
 *
 * @param {{
 *   taskId: string,
 *   goal: string,
 *   allowedFiles?: string[],
 *   zones?: { locked?: string[], guarded?: string[], sandbox?: string[] },
 *   frozenSymbols?: string[],
 *   limits?: {
 *     maxFilesChanged?: number,
 *     maxLinesChanged?: number,
 *     maxLinesDeleted?: number,
 *     maxDeletionRatio?: number
 *   },
 *   allowLockedOverride?: boolean
 * }} params
 */
export function createExecutionContract({
  taskId,
  goal,
  allowedFiles = [],
  zones = DEFAULT_ZONES,
  frozenSymbols = [],
  limits = {},
  allowLockedOverride = false,
} = {}) {
  return validateExecutionContract({
    schemaVersion: CONTRACT_SCHEMA_VERSION,
    taskId,
    goal,
    createdAt: formatAuditTimestamp(),
    allowLockedOverride,
    allowedFiles,
    zones,
    frozenSymbols,
    limits,
  });
}

/**
 * Resolve `.diff-veto/contract.json` inside `repoRoot`.
 *
 * @param {string} repoRoot
 * @returns {string}
 */
export function getContractPath(repoRoot) {
  return path.join(path.resolve(repoRoot), AUDIT_DIRNAME, CONTRACT_FILENAME);
}

/**
 * Validate and persist an execution contract to `.diff-veto/contract.json`.
 *
 * @param {string} repoRoot
 * @param {object} contract
 * @param {{ force?: boolean }} [options]
 * @returns {Promise<{ contractPath: string, contract: object, overwritten: boolean }>}
 */
export async function saveExecutionContract(repoRoot, contract, { force = true } = {}) {
  const validated = validateExecutionContract(contract);
  const contractDir = path.join(path.resolve(repoRoot), AUDIT_DIRNAME);
  const contractPath = path.join(contractDir, CONTRACT_FILENAME);

  let existed = false;
  try {
    const existingStat = await stat(contractPath);
    if (existingStat.isDirectory()) {
      throw new ContractError(
        `Cannot save contract because path is a directory: ${contractPath}`,
        { code: 'CONTRACT_IS_DIR' },
      );
    }
    existed = true;
    if (!force) {
      throw new ContractError(
        `Execution contract already exists: ${contractPath}. Use --force to overwrite.`,
        { code: 'CONTRACT_EXISTS' },
      );
    }
  } catch (err) {
    if (err instanceof ContractError) {
      throw err;
    }
    if (!err || err.code !== 'ENOENT') {
      throw new ContractError(`Unable to inspect contract path ${contractPath}: ${err.message}`, {
        cause: err,
        code: 'CONTRACT_WRITE_ERROR',
      });
    }
  }

  await mkdir(contractDir, { recursive: true });
  await writeFile(contractPath, `${JSON.stringify(validated, null, 2)}\n`, 'utf8');

  return {
    contractPath,
    contract: validated,
    overwritten: existed,
  };
}

/**
 * Load and validate `.diff-veto/contract.json` (or an explicit `contractPath`).
 * Returns `null` when the default `.diff-veto/contract.json` does not exist yet.
 * Throws `ContractError` on invalid JSON/schema or when an explicit `contractPath` is missing.
 *
 * @param {string} repoRoot
 * @param {{ contractPath?: string | null, cwd?: string }} [options]
 */
export async function loadExecutionContract(
  repoRoot,
  { contractPath = null, cwd = process.cwd() } = {},
) {
  const isExplicit = Boolean(contractPath);
  const resolvedPath = isExplicit
    ? path.resolve(cwd, contractPath)
    : getContractPath(repoRoot);

  let rawText;
  try {
    rawText = await readFile(resolvedPath, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      if (isExplicit) {
        throw new ContractError(`Execution contract file not found: ${resolvedPath}`, {
          cause: err,
          code: 'CONTRACT_NOT_FOUND',
        });
      }
      return null;
    }
    throw new ContractError(`Unable to read contract file ${resolvedPath}: ${err.message}`, {
      cause: err,
      code: 'CONTRACT_READ_ERROR',
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new ContractError(`Invalid JSON in execution contract ${resolvedPath}: ${err.message}`, {
      cause: err,
      code: 'CONTRACT_INVALID_JSON',
    });
  }

  return validateExecutionContract(parsed);
}

function classifyFileZone(posixPath, zones) {
  if (findMatchingPattern(posixPath, zones.locked) !== null) {
    return 'locked';
  }
  if (findMatchingPattern(posixPath, zones.guarded) !== null) {
    return 'guarded';
  }
  if (findMatchingPattern(posixPath, zones.sandbox) !== null) {
    return 'sandbox';
  }
  return 'standard';
}

function matchFrozenSymbol(candidateSymbol, frozenPatterns) {
  if (typeof candidateSymbol !== 'string' || candidateSymbol.trim().length === 0) {
    return null;
  }
  const symbol = candidateSymbol.trim();
  if (symbol === '<top-level>') {
    return null;
  }

  for (const pattern of frozenPatterns) {
    if (symbol === pattern) {
      return pattern;
    }
    if (symbol.endsWith(`.${pattern}`)) {
      return pattern;
    }
    if ((pattern.includes('*') || pattern.includes('?')) && matchGlob(symbol, pattern)) {
      return pattern;
    }
  }
  return null;
}

function roundRatio(value) {
  return Number(value.toFixed(4));
}

function extractSessionNumbers(sessionState) {
  if (!sessionState || typeof sessionState !== 'object') {
    return null;
  }
  const src =
    sessionState.totals && typeof sessionState.totals === 'object'
      ? sessionState.totals
      : sessionState;

  const files = Array.isArray(sessionState.files)
    ? sessionState.files
        .map((f) => normalizePath(typeof f === 'string' ? f : String(f?.path || '')))
        .filter(Boolean)
    : null;

  const filesChanged = Number.isFinite(src.filesChanged) ? Math.max(0, src.filesChanged) : 0;
  const linesAdded = Number.isFinite(src.linesAdded) ? Math.max(0, src.linesAdded) : 0;
  const linesDeleted = Number.isFinite(src.linesDeleted) ? Math.max(0, src.linesDeleted) : 0;
  const linesChanged = Number.isFinite(src.linesChanged)
    ? Math.max(0, src.linesChanged)
    : linesAdded + linesDeleted;

  return {
    files,
    filesChanged,
    linesAdded,
    linesDeleted,
    linesChanged,
  };
}

/**
 * Evaluate changed files, AST findings/symbols, and optional cumulative session state
 * against a validated Execution Contract.
 *
 * @param {{
 *   contract: object,
 *   gitChanges: {
 *     files: Array<{ path: string, origPath?: string | null }>,
 *     totals: { filesChanged: number, linesAdded: number, linesDeleted: number, linesChanged: number },
 *     changedSymbols?: Array<{ symbol: string, filePath?: string | null, line?: number | null } | string>
 *   },
 *   astFindings?: Array<{ symbol?: string | null, filePath?: string | null, file?: string | null, line?: number | null }>,
 *   changedSymbols?: Array<{ symbol: string, filePath?: string | null, line?: number | null } | string>,
 *   sessionState?: object | null
 * }} input
 */
export function evaluateExecutionContract({
  contract: rawContract,
  gitChanges,
  astFindings = [],
  changedSymbols = [],
  sessionState = null,
}) {
  const contract = validateExecutionContract(rawContract);
  const files = Array.isArray(gitChanges?.files) ? gitChanges.files : [];
  const totals = gitChanges?.totals || {
    filesChanged: files.length,
    linesAdded: 0,
    linesDeleted: 0,
    linesChanged: 0,
  };

  const violations = [];
  const zoneSummary = {
    locked: [],
    guarded: [],
    sandbox: [],
    standard: [],
  };

  let outOfScopeCount = 0;

  for (const fileEntry of files) {
    const filePath = normalizePath(fileEntry.path || '');
    if (!filePath) {
      continue;
    }

    const origPath = fileEntry.origPath ? normalizePath(fileEntry.origPath) : null;
    const candidatePaths = origPath ? [filePath, origPath] : [filePath];

    const primaryZone = classifyFileZone(filePath, contract.zones);
    zoneSummary[primaryZone].push(filePath);

    // 1. Zone violation: locked zone touched
    let lockedPattern = null;
    let lockedCandidate = null;
    for (const candidate of candidatePaths) {
      const matched = findMatchingPattern(candidate, contract.zones.locked);
      if (matched !== null) {
        lockedPattern = matched;
        lockedCandidate = candidate;
        break;
      }
    }

    if (lockedPattern !== null) {
      const isExplicitlyAllowed =
        contract.allowLockedOverride === true &&
        findMatchingPattern(lockedCandidate, contract.allowedFiles) !== null;

      if (!isExplicitlyAllowed) {
        violations.push({
          ruleId: 'CONTRACT_LOCKED_ZONE_TOUCHED',
          severity: 'BLOCKED',
          category: 'contract',
          file: filePath,
          filePath,
          line: null,
          symbol: null,
          pattern: lockedPattern,
          message:
            lockedCandidate === filePath
              ? `File "${filePath}" is in locked zone ("${lockedPattern}") under contract "${contract.taskId}".`
              : `Renamed file "${filePath}" (from locked "${lockedCandidate}") touches locked zone ("${lockedPattern}").`,
          remediation: `Revert changes to "${filePath}" or explicitly authorize it with allowLockedOverride: true and "${lockedCandidate}" in contract.allowedFiles.`,
          details: {
            zone: 'locked',
            matchedPattern: lockedPattern,
            matchedPath: lockedCandidate,
            allowLockedOverride: contract.allowLockedOverride,
          },
        });
      }
    }

    // 2. Scope drift: file outside allowedFiles and sandbox zones
    if (contract.allowedFiles.length > 0) {
      const inAllowed = findMatchingPattern(filePath, contract.allowedFiles) !== null;
      const inSandbox = primaryZone === 'sandbox';

      if (!inAllowed && !inSandbox) {
        outOfScopeCount += 1;
        violations.push({
          ruleId: 'CONTRACT_SCOPE_DRIFT',
          severity: 'HIGH',
          category: 'contract',
          file: filePath,
          filePath,
          line: null,
          symbol: null,
          pattern: null,
          message: `File "${filePath}" is outside allowedFiles and sandbox zones for task "${contract.taskId}".`,
          remediation: `Revert out-of-scope edits to "${filePath}" or expand allowedFiles in .diff-veto/contract.json.`,
          details: {
            zone: primaryZone,
            allowedFiles: contract.allowedFiles,
          },
        });
      }
    }
  }

  for (const key of Object.keys(zoneSummary)) {
    zoneSummary[key].sort();
  }

  // 3. Frozen symbols cross-check against astFindings and changedSymbols
  if (contract.frozenSymbols.length > 0) {
    const symbolCandidates = [];

    if (Array.isArray(astFindings)) {
      for (const finding of astFindings) {
        if (finding && typeof finding.symbol === 'string' && finding.symbol.trim().length > 0) {
          symbolCandidates.push({
            symbol: finding.symbol.trim(),
            filePath: normalizePath(finding.filePath || finding.file || '') || null,
            line: typeof finding.line === 'number' ? finding.line : null,
            source: 'astFinding',
          });
        }
      }
    }

    const mergedChangedSymbols = [
      ...(Array.isArray(gitChanges?.changedSymbols) ? gitChanges.changedSymbols : []),
      ...(Array.isArray(changedSymbols) ? changedSymbols : []),
    ];

    for (const item of mergedChangedSymbols) {
      if (typeof item === 'string' && item.trim().length > 0) {
        symbolCandidates.push({
          symbol: item.trim(),
          filePath: null,
          line: null,
          source: 'changedSymbol',
        });
      } else if (item && typeof item.symbol === 'string' && item.symbol.trim().length > 0) {
        symbolCandidates.push({
          symbol: item.symbol.trim(),
          filePath: normalizePath(item.filePath || item.file || '') || null,
          line: typeof item.line === 'number' ? item.line : null,
          source: 'changedSymbol',
        });
      }
    }

    const reportedFrozenKeys = new Set();
    for (const candidate of symbolCandidates) {
      const matchedFrozen = matchFrozenSymbol(candidate.symbol, contract.frozenSymbols);
      if (!matchedFrozen) {
        continue;
      }

      const dedupeKey = `${matchedFrozen}\u0000${candidate.symbol}\u0000${candidate.filePath || ''}`;
      if (reportedFrozenKeys.has(dedupeKey)) {
        continue;
      }
      reportedFrozenKeys.add(dedupeKey);

      violations.push({
        ruleId: 'CONTRACT_FROZEN_SYMBOL_MODIFIED',
        severity: 'BLOCKED',
        category: 'contract',
        file: candidate.filePath,
        filePath: candidate.filePath,
        line: candidate.line,
        symbol: candidate.symbol,
        pattern: matchedFrozen,
        message: `Frozen symbol "${candidate.symbol}" (matched "${matchedFrozen}") was modified under contract "${contract.taskId}".`,
        remediation: `Restore "${candidate.symbol}" to its pre-task implementation; it is frozen in .diff-veto/contract.json.`,
        details: {
          frozenSymbol: matchedFrozen,
          matchedSymbol: candidate.symbol,
          source: candidate.source,
        },
      });
    }
  }

  // 4. Blast-radius & deletion ratio across current diff and cumulative session totals
  const currentFilesChanged = totals.filesChanged ?? files.length;
  const currentLinesAdded = totals.linesAdded ?? 0;
  const currentLinesDeleted = totals.linesDeleted ?? 0;
  const currentLinesChanged =
    totals.linesChanged ?? currentLinesAdded + currentLinesDeleted;
  const currentDeletionRatio =
    currentLinesChanged > 0 ? roundRatio(currentLinesDeleted / currentLinesChanged) : 0;

  const sessionNums = extractSessionNumbers(sessionState);

  let cumulativeFilesChanged = currentFilesChanged;
  let cumulativeLinesAdded = currentLinesAdded;
  let cumulativeLinesDeleted = currentLinesDeleted;
  let cumulativeLinesChanged = currentLinesChanged;

  if (sessionNums) {
    if (sessionNums.files) {
      const union = new Set([
        ...sessionNums.files,
        ...files.map((f) => normalizePath(f.path || '')).filter(Boolean),
      ]);
      cumulativeFilesChanged = union.size;
    } else {
      cumulativeFilesChanged = sessionNums.filesChanged + currentFilesChanged;
    }
    cumulativeLinesAdded = sessionNums.linesAdded + currentLinesAdded;
    cumulativeLinesDeleted = sessionNums.linesDeleted + currentLinesDeleted;
    cumulativeLinesChanged = sessionNums.linesChanged + currentLinesChanged;
  }

  const cumulativeDeletionRatio =
    cumulativeLinesChanged > 0
      ? roundRatio(cumulativeLinesDeleted / cumulativeLinesChanged)
      : 0;

  const { limits } = contract;

  const checkBlastMetric = ({ metric, label, currentVal, cumulativeVal, limitVal }) => {
    const currentExceeded = currentVal > limitVal;
    const cumulativeExceeded = Boolean(sessionNums) && cumulativeVal > limitVal;
    if (!currentExceeded && !cumulativeExceeded) {
      return;
    }

    const scope = currentExceeded ? 'current' : 'session';
    const actual = currentExceeded ? currentVal : cumulativeVal;
    const scopeLabel = scope === 'session' ? 'Cumulative session ' : '';

    violations.push({
      ruleId: 'CONTRACT_BLAST_RADIUS_EXCEEDED',
      severity: 'HIGH',
      category: 'contract',
      file: null,
      filePath: null,
      line: null,
      symbol: null,
      pattern: null,
      message: `${scopeLabel}${label} (${actual}) exceeds contract limit ${metric} (${limitVal}).`,
      remediation: `Reduce the diff size or split the change into smaller tasks within contract limits (${metric} <= ${limitVal}).`,
      details: {
        metric,
        scope,
        actual,
        current: currentVal,
        cumulative: cumulativeVal,
        limit: limitVal,
      },
    });
  };

  checkBlastMetric({
    metric: 'maxFilesChanged',
    label: 'files changed',
    currentVal: currentFilesChanged,
    cumulativeVal: cumulativeFilesChanged,
    limitVal: limits.maxFilesChanged,
  });

  checkBlastMetric({
    metric: 'maxLinesChanged',
    label: 'lines changed',
    currentVal: currentLinesChanged,
    cumulativeVal: cumulativeLinesChanged,
    limitVal: limits.maxLinesChanged,
  });

  checkBlastMetric({
    metric: 'maxLinesDeleted',
    label: 'lines deleted',
    currentVal: currentLinesDeleted,
    cumulativeVal: cumulativeLinesDeleted,
    limitVal: limits.maxLinesDeleted,
  });

  checkBlastMetric({
    metric: 'maxDeletionRatio',
    label: 'deletion ratio',
    currentVal: currentDeletionRatio,
    cumulativeVal: cumulativeDeletionRatio,
    limitVal: limits.maxDeletionRatio,
  });

  const blastRadius = {
    current: {
      filesChanged: currentFilesChanged,
      linesAdded: currentLinesAdded,
      linesDeleted: currentLinesDeleted,
      linesChanged: currentLinesChanged,
      deletionRatio: currentDeletionRatio,
    },
    cumulative: {
      filesChanged: cumulativeFilesChanged,
      linesAdded: cumulativeLinesAdded,
      linesDeleted: cumulativeLinesDeleted,
      linesChanged: cumulativeLinesChanged,
      deletionRatio: cumulativeDeletionRatio,
    },
    limits: { ...limits },
  };

  let driftScore = 0;
  if (files.length > 0) {
    if (contract.allowedFiles.length > 0) {
      driftScore = roundRatio(outOfScopeCount / files.length);
    } else {
      driftScore = roundRatio(zoneSummary.locked.length / files.length);
    }
  }

  const ok = violations.length === 0;

  return {
    ok,
    taskId: contract.taskId,
    goal: contract.goal,
    violations,
    zoneSummary,
    blastRadius,
    driftScore,
    exitCode: ok ? 0 : 1,
  };
}
