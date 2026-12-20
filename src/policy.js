import { readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { findMatchingPattern } from './glob.js';

export const DEFAULT_POLICY_FILENAME = 'diff-veto.json';

export const DEFAULT_POLICY = Object.freeze({
  allow: Object.freeze([
    '.env.example',
    '.env.sample',
    '.env.template',
    '**/.env.example',
    '**/.env.sample',
    '**/.env.template',
  ]),
  deny: Object.freeze([
    '.env',
    '.env.*',
    '**/.env*',
    'migrations/**',
    '.github/workflows/**',
  ]),
  requireApproval: Object.freeze([
    '**/package.json',
    '**/package-lock.json',
    '**/Dockerfile',
    '**/auth/**',
    '**/payments/**',
  ]),
  limits: Object.freeze({
    maxFilesChanged: 15,
    maxLinesChanged: 500,
    maxLinesDeleted: 200,
  }),
  disabledRules: Object.freeze([]),
});

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'allow',
  'deny',
  'requireApproval',
  'limits',
  'disabledRules',
]);

const ALLOWED_LIMIT_KEYS = new Set([
  'maxFilesChanged',
  'maxLinesChanged',
  'maxLinesDeleted',
]);

export class PolicyError extends Error {
  constructor(message, { cause, code } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'PolicyError';
    this.code = code || 'POLICY_ERROR';
  }
}

/**
 * Return a fresh mutable deep copy of the default policy object.
 *
 * @returns {{
 *   allow: string[],
 *   deny: string[],
 *   requireApproval: string[],
 *   limits: { maxFilesChanged: number, maxLinesChanged: number, maxLinesDeleted: number },
 *   disabledRules: string[]
 * }}
 */
export function createDefaultPolicy() {
  return {
    allow: [...DEFAULT_POLICY.allow],
    deny: [...DEFAULT_POLICY.deny],
    requireApproval: [...DEFAULT_POLICY.requireApproval],
    limits: {
      maxFilesChanged: DEFAULT_POLICY.limits.maxFilesChanged,
      maxLinesChanged: DEFAULT_POLICY.limits.maxLinesChanged,
      maxLinesDeleted: DEFAULT_POLICY.limits.maxLinesDeleted,
    },
    disabledRules: [...DEFAULT_POLICY.disabledRules],
  };
}

function validateStringArray(value, fieldName) {
  if (!Array.isArray(value)) {
    throw new PolicyError(`Policy field "${fieldName}" must be an array of strings.`, {
      code: 'POLICY_INVALID_SCHEMA',
    });
  }

  for (let i = 0; i < value.length; i += 1) {
    if (typeof value[i] !== 'string' || value[i].trim().length === 0) {
      throw new PolicyError(
        `Policy field "${fieldName}[${i}]" must be a non-empty string.`,
        { code: 'POLICY_INVALID_SCHEMA' },
      );
    }
  }

  return [...value];
}

function validateLimits(rawLimits) {
  const limits = {
    maxFilesChanged: DEFAULT_POLICY.limits.maxFilesChanged,
    maxLinesChanged: DEFAULT_POLICY.limits.maxLinesChanged,
    maxLinesDeleted: DEFAULT_POLICY.limits.maxLinesDeleted,
  };

  if (rawLimits === undefined) {
    return limits;
  }

  if (typeof rawLimits !== 'object' || rawLimits === null || Array.isArray(rawLimits)) {
    throw new PolicyError('Policy field "limits" must be a JSON object.', {
      code: 'POLICY_INVALID_SCHEMA',
    });
  }

  for (const [key, value] of Object.entries(rawLimits)) {
    if (!ALLOWED_LIMIT_KEYS.has(key)) {
      throw new PolicyError(`Unknown policy limit field: "limits.${key}".`, {
        code: 'POLICY_INVALID_SCHEMA',
      });
    }

    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
      throw new PolicyError(
        `Policy field "limits.${key}" must be a non-negative integer.`,
        { code: 'POLICY_INVALID_SCHEMA' },
      );
    }

    limits[key] = value;
  }

  return limits;
}

/**
 * Validate a parsed policy object and fill omitted optional fields with defaults.
 *
 * @param {unknown} raw
 */
export function validatePolicy(raw) {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new PolicyError('Policy root must be a JSON object.', {
      code: 'POLICY_INVALID_SCHEMA',
    });
  }

  for (const key of Object.keys(raw)) {
    if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
      throw new PolicyError(`Unknown policy field: "${key}".`, {
        code: 'POLICY_INVALID_SCHEMA',
      });
    }
  }

  const defaults = createDefaultPolicy();

  return {
    allow:
      raw.allow === undefined ? defaults.allow : validateStringArray(raw.allow, 'allow'),
    deny:
      raw.deny === undefined ? defaults.deny : validateStringArray(raw.deny, 'deny'),
    requireApproval:
      raw.requireApproval === undefined
        ? defaults.requireApproval
        : validateStringArray(raw.requireApproval, 'requireApproval'),
    limits: validateLimits(raw.limits),
    disabledRules:
      raw.disabledRules === undefined
        ? defaults.disabledRules
        : validateStringArray(raw.disabledRules, 'disabledRules'),
  };
}

async function readAndParsePolicyFile(filePath) {
  let content;
  try {
    content = await readFile(filePath, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new PolicyError(`Policy file not found: ${filePath}`, {
        cause: err,
        code: 'POLICY_NOT_FOUND',
      });
    }
    throw new PolicyError(`Unable to read policy file ${filePath}: ${err.message}`, {
      cause: err,
      code: 'POLICY_READ_ERROR',
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    throw new PolicyError(`Invalid JSON in policy file ${filePath}: ${err.message}`, {
      cause: err,
      code: 'POLICY_INVALID_JSON',
    });
  }

  return validatePolicy(parsed);
}

/**
 * Load and validate `diff-veto.json`.
 *
 * @param {{ repoRoot: string, dir?: string, policyPath?: string | null, cwd?: string }} options
 */
export async function loadPolicy({
  repoRoot,
  dir = repoRoot,
  policyPath = null,
  cwd = process.cwd(),
}) {
  if (policyPath) {
    const resolvedExplicit = path.resolve(cwd, policyPath);
    const policy = await readAndParsePolicyFile(resolvedExplicit);
    return {
      policy,
      policyPath: resolvedExplicit,
      source: 'file',
    };
  }

  const resolvedDir = path.resolve(dir);
  const resolvedRepoRoot = path.resolve(repoRoot);
  const candidates = [path.join(resolvedDir, DEFAULT_POLICY_FILENAME)];
  if (resolvedRepoRoot !== resolvedDir) {
    candidates.push(path.join(resolvedRepoRoot, DEFAULT_POLICY_FILENAME));
  }

  for (const candidate of candidates) {
    try {
      const candidateStat = await stat(candidate);
      if (candidateStat.isDirectory()) {
        throw new PolicyError(`Policy path is a directory, expected a file: ${candidate}`, {
          code: 'POLICY_READ_ERROR',
        });
      }
      const policy = await readAndParsePolicyFile(candidate);
      return {
        policy,
        policyPath: candidate,
        source: 'file',
      };
    } catch (err) {
      if (err instanceof PolicyError) {
        throw err;
      }
      if (err && err.code === 'ENOENT') {
        continue;
      }
      throw new PolicyError(`Unable to access policy file ${candidate}: ${err.message}`, {
        cause: err,
        code: 'POLICY_READ_ERROR',
      });
    }
  }

  return {
    policy: createDefaultPolicy(),
    policyPath: null,
    source: 'default',
  };
}

async function ensureDiffVetoGitignored(targetDir) {
  const gitignorePath = path.join(targetDir, '.gitignore');
  let existingContent = '';

  try {
    const giStat = await stat(gitignorePath);
    if (giStat.isDirectory()) {
      return false;
    }
    existingContent = await readFile(gitignorePath, 'utf8');
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      return false;
    }
  }

  const lines = existingContent.split(/\r?\n/);
  const alreadyIgnored = lines.some((line) => {
    const trimmed = line.trim();
    return (
      trimmed === '.diff-veto' ||
      trimmed === '.diff-veto/' ||
      trimmed === '/.diff-veto' ||
      trimmed === '/.diff-veto/'
    );
  });

  if (alreadyIgnored) {
    return false;
  }

  const prefix =
    existingContent.length === 0 || existingContent.endsWith('\n')
      ? existingContent
      : `${existingContent}\n`;
  await writeFile(gitignorePath, `${prefix}.diff-veto/\n`, 'utf8');
  return true;
}

/**
 * Create a default `diff-veto.json` policy file in `targetDir` and ensure `.diff-veto/`
 * is present in `.gitignore`.
 *
 * @param {string} [targetDir]
 * @param {{ force?: boolean }} [options]
 */
export async function initPolicy(targetDir = process.cwd(), { force = false } = {}) {
  const resolvedDir = path.resolve(targetDir);

  let dirStat;
  try {
    dirStat = await stat(resolvedDir);
  } catch (err) {
    throw new PolicyError(`Target directory does not exist: ${resolvedDir}`, {
      cause: err,
      code: 'DIR_NOT_FOUND',
    });
  }

  if (!dirStat.isDirectory()) {
    throw new PolicyError(`Target path is not a directory: ${resolvedDir}`, {
      code: 'NOT_A_DIRECTORY',
    });
  }

  const policyPath = path.join(resolvedDir, DEFAULT_POLICY_FILENAME);
  let existed = false;

  try {
    const existingStat = await stat(policyPath);
    if (existingStat.isDirectory()) {
      throw new PolicyError(
        `Cannot write policy file because path is a directory: ${policyPath}`,
        { code: 'POLICY_IS_DIR' },
      );
    }
    existed = true;
    if (!force) {
      throw new PolicyError(
        `Policy file already exists: ${policyPath}. Use --force to overwrite.`,
        { code: 'POLICY_EXISTS' },
      );
    }
  } catch (err) {
    if (err instanceof PolicyError) {
      throw err;
    }
    if (!err || err.code !== 'ENOENT') {
      throw new PolicyError(
        `Unable to check existing policy file ${policyPath}: ${err.message}`,
        { cause: err, code: 'POLICY_WRITE_ERROR' },
      );
    }
  }

  const policy = createDefaultPolicy();
  const serialized = `${JSON.stringify(policy, null, 2)}\n`;

  try {
    await writeFile(policyPath, serialized, 'utf8');
  } catch (err) {
    throw new PolicyError(`Unable to write policy file ${policyPath}: ${err.message}`, {
      cause: err,
      code: 'POLICY_WRITE_ERROR',
    });
  }

  const gitignoreUpdated = await ensureDiffVetoGitignored(resolvedDir);

  return {
    policyPath,
    policy,
    overwritten: existed,
    gitignoreUpdated,
  };
}

function normalizeFindingForPolicy(diffFinding) {
  if (!diffFinding || typeof diffFinding !== 'object') {
    return null;
  }

  if (diffFinding.severity === 'block' || diffFinding.severity === 'warn') {
    return {
      ...diffFinding,
      file: diffFinding.file || diffFinding.filePath || null,
      astSeverity: diffFinding.astSeverity || diffFinding.severity,
      severity: diffFinding.severity === 'block' ? 'HIGH' : 'MEDIUM',
      category: diffFinding.category || 'ast',
    };
  }

  if (
    diffFinding.severity === 'high' ||
    diffFinding.severity === 'medium' ||
    diffFinding.severity === 'low'
  ) {
    const mappedSeverity =
      diffFinding.severity === 'high'
        ? 'HIGH'
        : diffFinding.severity === 'medium'
          ? 'MEDIUM'
          : 'LOW';
    return {
      ...diffFinding,
      file: diffFinding.file || diffFinding.filePath || null,
      line:
        typeof diffFinding.line === 'number'
          ? diffFinding.line
          : typeof diffFinding.lineNumber === 'number'
            ? diffFinding.lineNumber
            : null,
      aiGuardSeverity: diffFinding.aiGuardSeverity || diffFinding.severity,
      severity: mappedSeverity,
      category: diffFinding.category || 'ai-guard',
    };
  }

  return diffFinding;
}

/**
 * Evaluate collected Git changes, diff/AST/AI-guard scanner findings, and optional
 * execution contract evaluation results against a policy.
 *
 * @param {object} gitChanges
 * @param {ReturnType<typeof createDefaultPolicy>} rawPolicy
 * @param {{ diffFindings?: object[], contractResult?: object | null, strict?: boolean }} [options]
 */
export function evaluatePolicy(
  gitChanges,
  rawPolicy,
  { diffFindings = [], contractResult = null, strict = false } = {},
) {
  const policy = validatePolicy(rawPolicy);
  const disabled = new Set(policy.disabledRules);
  const findings = [];

  for (const file of gitChanges.files) {
    const candidatePaths = file.origPath ? [file.path, file.origPath] : [file.path];

    if (!disabled.has('path.deny')) {
      let matchedPattern = null;
      let matchedPath = null;
      for (const candidate of candidatePaths) {
        if (findMatchingPattern(candidate, policy.allow) !== null) {
          continue;
        }
        const pattern = findMatchingPattern(candidate, policy.deny);
        if (pattern !== null) {
          matchedPattern = pattern;
          matchedPath = candidate;
          break;
        }
      }

      if (matchedPattern !== null) {
        findings.push({
          ruleId: 'path.deny',
          severity: 'BLOCKED',
          category: 'path',
          file: file.path,
          line: null,
          pattern: matchedPattern,
          message:
            matchedPath === file.path
              ? `File "${file.path}" matches deny pattern "${matchedPattern}"`
              : `Renamed file "${file.path}" (from "${matchedPath}") matches deny pattern "${matchedPattern}"`,
          details: {
            matchedPath,
            origPath: file.origPath,
          },
        });
        continue;
      }
    }

    if (!disabled.has('path.require-approval')) {
      let matchedPattern = null;
      let matchedPath = null;
      for (const candidate of candidatePaths) {
        const pattern = findMatchingPattern(candidate, policy.requireApproval);
        if (pattern !== null) {
          matchedPattern = pattern;
          matchedPath = candidate;
          break;
        }
      }

      if (matchedPattern !== null) {
        findings.push({
          ruleId: 'path.require-approval',
          severity: 'HIGH',
          category: 'path',
          file: file.path,
          line: null,
          pattern: matchedPattern,
          message:
            matchedPath === file.path
              ? `File "${file.path}" matches requireApproval pattern "${matchedPattern}"`
              : `Renamed file "${file.path}" (from "${matchedPath}") matches requireApproval pattern "${matchedPattern}"`,
          details: {
            matchedPath,
            origPath: file.origPath,
          },
        });
      }
    }
  }

  const { totals } = gitChanges;
  const { limits } = policy;

  if (
    !disabled.has('limit.max-files-changed') &&
    totals.filesChanged > limits.maxFilesChanged
  ) {
    findings.push({
      ruleId: 'limit.max-files-changed',
      severity: 'HIGH',
      category: 'limit',
      file: null,
      line: null,
      pattern: null,
      message: `Changed files (${totals.filesChanged}) exceeds maxFilesChanged limit (${limits.maxFilesChanged})`,
      details: {
        metric: 'maxFilesChanged',
        actual: totals.filesChanged,
        limit: limits.maxFilesChanged,
      },
    });
  }

  if (
    !disabled.has('limit.max-lines-changed') &&
    totals.linesChanged > limits.maxLinesChanged
  ) {
    findings.push({
      ruleId: 'limit.max-lines-changed',
      severity: 'HIGH',
      category: 'limit',
      file: null,
      line: null,
      pattern: null,
      message: `Total lines changed (${totals.linesChanged}) exceeds maxLinesChanged limit (${limits.maxLinesChanged})`,
      details: {
        metric: 'maxLinesChanged',
        actual: totals.linesChanged,
        limit: limits.maxLinesChanged,
      },
    });
  }

  if (
    !disabled.has('limit.max-lines-deleted') &&
    totals.linesDeleted > limits.maxLinesDeleted
  ) {
    findings.push({
      ruleId: 'limit.max-lines-deleted',
      severity: 'HIGH',
      category: 'limit',
      file: null,
      line: null,
      pattern: null,
      message: `Total lines deleted (${totals.linesDeleted}) exceeds maxLinesDeleted limit (${limits.maxLinesDeleted})`,
      details: {
        metric: 'maxLinesDeleted',
        actual: totals.linesDeleted,
        limit: limits.maxLinesDeleted,
      },
    });
  }

  for (const rawDiffFinding of diffFindings) {
    const normalizedFinding = normalizeFindingForPolicy(rawDiffFinding);
    if (normalizedFinding && !disabled.has(normalizedFinding.ruleId)) {
      findings.push(normalizedFinding);
    }
  }

  if (contractResult && Array.isArray(contractResult.violations)) {
    for (const violation of contractResult.violations) {
      if (violation && !disabled.has(violation.ruleId)) {
        findings.push(violation);
      }
    }
  }

  let blockedCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  for (const finding of findings) {
    if (finding.severity === 'BLOCKED') {
      blockedCount += 1;
    } else if (finding.severity === 'HIGH') {
      highCount += 1;
    } else if (finding.severity === 'MEDIUM') {
      mediumCount += 1;
    } else if (finding.severity === 'LOW') {
      lowCount += 1;
    }
  }

  const risk =
    blockedCount > 0
      ? 'BLOCKED'
      : highCount > 0
        ? 'HIGH'
        : mediumCount > 0
          ? 'MEDIUM'
          : 'LOW';

  const isStrict = Boolean(strict);
  const allowed = risk === 'LOW' || (risk === 'MEDIUM' && !isStrict);
  const exitCode = allowed ? 0 : 1;

  const result = {
    risk,
    allowed,
    exitCode,
    strict: isStrict,
    summary: {
      filesChanged: totals.filesChanged,
      stagedFiles: totals.stagedFiles,
      unstagedFiles: totals.unstagedFiles,
      untrackedFiles: totals.untrackedFiles,
      linesAdded: totals.linesAdded,
      linesDeleted: totals.linesDeleted,
      linesChanged: totals.linesChanged,
      blockedCount,
      highCount,
      mediumCount,
      lowCount,
      totalFindings: findings.length,
    },
    findings,
    files: gitChanges.files,
  };

  if (contractResult) {
    result.contract = contractResult;
  }

  return result;
}
