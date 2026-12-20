import { chmod, mkdir, readFile, realpath, rename, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { appendAuditEntry, getLatestCheckpointId } from './audit.js';
import { findPackageJsonDependencyRanges } from './diffParser.js';
import { assertGitRepo, execGit } from './git.js';
import { findMatchingPattern, normalizePath } from './glob.js';
import { loadPolicy } from './policy.js';
import { redactSecrets, scanDiffs } from './riskScanner.js';

export const MANAGED_BLOCK_START = '# diff-veto:start';
export const MANAGED_BLOCK_END = '# diff-veto:end';
export const SUPPORTED_GIT_HOOKS = Object.freeze(['pre-commit', 'pre-push']);

const DEFAULT_SHEBANG = '#!/usr/bin/env sh';

export class HookError extends Error {
  constructor(message, { cause, code } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'HookError';
    this.code = code || 'HOOK_ERROR';
  }
}

/**
 * Quote a string safely for POSIX sh single-quoted arguments.
 *
 * @param {string} value
 * @returns {string}
 */
export function quotePosixShellArg(value) {
  return `'${String(value).replaceAll("'", "'\\''")}'`;
}

function unquotePosixShellArg(raw) {
  if (raw.startsWith("'") && raw.endsWith("'") && raw.length >= 2) {
    return raw.slice(1, -1).replaceAll("'\\''", "'");
  }
  return raw;
}

function normalizeLineEndings(text) {
  return String(text ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

/**
 * Normalize a requested hook list (e.g. `['pre-commit']`, `['all']`, or empty/default).
 *
 * @param {string[] | string | null | undefined} hooksInput
 * @returns {string[]}
 */
export function normalizeHookNames(hooksInput) {
  if (hooksInput === undefined || hooksInput === null) {
    return [...SUPPORTED_GIT_HOOKS];
  }

  const rawList = Array.isArray(hooksInput) ? hooksInput : [hooksInput];
  if (rawList.length === 0) {
    return [...SUPPORTED_GIT_HOOKS];
  }

  const selected = new Set();
  for (const item of rawList) {
    if (typeof item !== 'string' || item.trim().length === 0) {
      throw new HookError('Hook name must be a non-empty string.', {
        code: 'HOOK_INVALID_NAME',
      });
    }
    const normalized = item.trim().toLowerCase();
    if (normalized === 'all') {
      for (const name of SUPPORTED_GIT_HOOKS) {
        selected.add(name);
      }
      continue;
    }
    if (!SUPPORTED_GIT_HOOKS.includes(normalized)) {
      throw new HookError(
        `Unsupported Git hook "${item}". Supported hooks: ${SUPPORTED_GIT_HOOKS.join(', ')}.`,
        { code: 'HOOK_INVALID_NAME' },
      );
    }
    selected.add(normalized);
  }

  return SUPPORTED_GIT_HOOKS.filter((name) => selected.has(name));
}

/**
 * Build the deterministic managed `# diff-veto:start` ... `# diff-veto:end` shell block.
 * Pure POSIX sh; compatible with Linux, macOS, Git Bash on Windows, and Android Termux.
 * Never uses `exec`, so downstream custom hook logic runs after a passing check.
 *
 * @param {{ hookName: string, strict?: boolean, aiGuard?: boolean, contract?: string | null }} options
 * @returns {string}
 */
export function buildManagedHookBlock({
  hookName,
  strict = false,
  aiGuard = false,
  contract = null,
}) {
  if (!SUPPORTED_GIT_HOOKS.includes(hookName)) {
    throw new HookError(
      `Unsupported Git hook "${hookName}". Supported hooks: ${SUPPORTED_GIT_HOOKS.join(', ')}.`,
      { code: 'HOOK_INVALID_NAME' },
    );
  }

  const checkArgs = ['check', '--non-interactive'];
  if (strict) {
    checkArgs.push('--strict');
  }
  if (aiGuard) {
    checkArgs.push('--ai-guard');
  }
  if (typeof contract === 'string' && contract.trim().length > 0) {
    const posixContract = normalizePath(contract.trim()) || contract.trim();
    checkArgs.push('--contract', quotePosixShellArg(posixContract));
  }
  const argString = checkArgs.join(' ');

  return [
    MANAGED_BLOCK_START,
    `# Managed by @sugata100/diff-veto (${hookName})`,
    '_diff_veto_rc=0',
    'if [ -x "./node_modules/.bin/diff-veto" ] || [ -f "./node_modules/.bin/diff-veto.cmd" ]; then',
    `  npx --no-install diff-veto ${argString} || _diff_veto_rc=$?`,
    'elif command -v diff-veto >/dev/null 2>&1; then',
    `  diff-veto ${argString} || _diff_veto_rc=$?`,
    'elif [ -f "./bin/cli.js" ] && command -v node >/dev/null 2>&1; then',
    `  node ./bin/cli.js ${argString} || _diff_veto_rc=$?`,
    'else',
    `  echo "diff-veto ${hookName} hook error: diff-veto not found in ./node_modules/.bin or PATH." >&2`,
    '  _diff_veto_rc=1',
    'fi',
    'if [ "$_diff_veto_rc" -ne 0 ]; then',
    '  exit "$_diff_veto_rc"',
    'fi',
    MANAGED_BLOCK_END,
  ].join('\n');
}

function findManagedBlockRanges(lines) {
  const ranges = [];
  let start = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (trimmed === MANAGED_BLOCK_START && start === -1) {
      start = i;
    } else if (trimmed === MANAGED_BLOCK_END && start !== -1) {
      ranges.push({ start, end: i });
      start = -1;
    }
  }

  return ranges;
}

/**
 * Inspect hook file content for a managed diff-veto block and extract configured flags.
 *
 * @param {string | null | undefined} existingContent
 */
export function inspectManagedHookContent(existingContent) {
  if (typeof existingContent !== 'string' || existingContent.length === 0) {
    return {
      installed: false,
      strict: false,
      aiGuard: false,
      contract: null,
      hasCustomLogic: false,
      managedOnly: false,
    };
  }

  const lines = normalizeLineEndings(existingContent).split('\n');
  const ranges = findManagedBlockRanges(lines);
  if (ranges.length === 0) {
    const hasCustom = lines.some((line) => {
      const trimmed = line.trim();
      return trimmed.length > 0 && !trimmed.startsWith('#!');
    });
    return {
      installed: false,
      strict: false,
      aiGuard: false,
      contract: null,
      hasCustomLogic: hasCustom,
      managedOnly: false,
    };
  }

  const blockLines = lines.slice(ranges[0].start, ranges[0].end + 1);
  let strict = false;
  let aiGuard = false;
  let contract = null;

  for (const line of blockLines) {
    if (line.includes(' --strict')) {
      strict = true;
    }
    if (line.includes(' --ai-guard')) {
      aiGuard = true;
    }
    const contractMatch = / --contract ('(?:[^']|'\\'')*'|\S+)/.exec(line);
    if (contractMatch && contract === null) {
      contract = unquotePosixShellArg(contractMatch[1]);
    }
  }

  const outsideLines = [];
  for (let i = 0; i < lines.length; i += 1) {
    const insideManaged = ranges.some((r) => i >= r.start && i <= r.end);
    if (!insideManaged) {
      outsideLines.push(lines[i]);
    }
  }

  const hasCustomLogic = outsideLines.some((line) => {
    const trimmed = line.trim();
    return trimmed.length > 0 && !trimmed.startsWith('#!');
  });

  return {
    installed: true,
    strict,
    aiGuard,
    contract,
    hasCustomLogic,
    managedOnly: !hasCustomLogic,
  };
}

/**
 * Idempotently insert or replace the managed diff-veto block inside hook content,
 * preserving any existing shebang and custom hook logic.
 *
 * @param {string | null | undefined} existingContent
 * @param {string} managedBlock
 */
export function upsertManagedHookContent(existingContent, managedBlock) {
  const normalizedBlock = normalizeLineEndings(managedBlock).trimEnd();
  const blockLines = normalizedBlock.split('\n');

  if (typeof existingContent !== 'string' || existingContent.trim().length === 0) {
    return {
      content: `${DEFAULT_SHEBANG}\n\n${normalizedBlock}\n`,
      action: 'installed',
    };
  }

  const normalizedExisting = normalizeLineEndings(existingContent);
  const lines = normalizedExisting.split('\n');
  const ranges = findManagedBlockRanges(lines);

  if (ranges.length > 0) {
    const first = ranges[0];
    const nextLines = [];

    for (let i = 0; i < lines.length; i += 1) {
      if (i === first.start) {
        nextLines.push(...blockLines);
        i = first.end;
        continue;
      }
      const inDuplicate = ranges.slice(1).some((r) => i >= r.start && i <= r.end);
      if (!inDuplicate) {
        nextLines.push(lines[i]);
      }
    }

    const updated = `${nextLines.join('\n').replace(/\n+$/, '')}\n`;
    return {
      content: updated,
      action: updated === normalizedExisting ? 'unchanged' : 'updated',
    };
  }

  if (lines[0].startsWith('#!')) {
    const shebang = lines[0];
    const rest = lines.slice(1).join('\n').replace(/^\n+/, '').replace(/\n+$/, '');
    const merged =
      rest.length > 0
        ? `${shebang}\n\n${normalizedBlock}\n\n${rest}\n`
        : `${shebang}\n\n${normalizedBlock}\n`;
    return {
      content: merged,
      action: 'installed',
    };
  }

  const body = normalizedExisting.replace(/^\n+/, '').replace(/\n+$/, '');
  return {
    content: `${DEFAULT_SHEBANG}\n\n${normalizedBlock}\n\n${body}\n`,
    action: 'installed',
  };
}

/**
 * Remove the managed diff-veto block from hook content while preserving custom logic.
 * Signals `deleteFile: true` when no custom logic remains.
 *
 * @param {string | null | undefined} existingContent
 */
export function removeManagedHookContent(existingContent) {
  if (typeof existingContent !== 'string' || existingContent.length === 0) {
    return { removed: false, deleteFile: false, content: '' };
  }

  const normalized = normalizeLineEndings(existingContent);
  const lines = normalized.split('\n');
  const ranges = findManagedBlockRanges(lines);

  if (ranges.length === 0) {
    return { removed: false, deleteFile: false, content: normalized };
  }

  const keptLines = [];
  for (let i = 0; i < lines.length; i += 1) {
    const insideManaged = ranges.some((r) => i >= r.start && i <= r.end);
    if (!insideManaged) {
      keptLines.push(lines[i]);
    }
  }

  const hasCustomLogic = keptLines.some((line) => {
    const trimmed = line.trim();
    return trimmed.length > 0 && !trimmed.startsWith('#!');
  });

  if (!hasCustomLogic) {
    return { removed: true, deleteFile: true, content: '' };
  }

  const hasShebang = keptLines.length > 0 && keptLines[0].startsWith('#!');
  let cleaned;
  if (hasShebang) {
    const shebang = keptLines[0];
    const rest = keptLines.slice(1).join('\n').replace(/^\n+/, '').replace(/\n+$/, '');
    cleaned = rest.length > 0 ? `${shebang}\n${rest}\n` : `${shebang}\n`;
  } else {
    cleaned = `${keptLines.join('\n').replace(/^\n+/, '').replace(/\n+$/, '')}\n`;
  }

  return { removed: true, deleteFile: false, content: cleaned };
}

/**
 * Resolve the effective Git hooks directory (supports normal repos, worktrees,
 * submodules, and custom `core.hooksPath`).
 *
 * @param {string} [dir]
 */
export async function resolveHooksDirectory(dir = process.cwd()) {
  const { repoRoot } = await assertGitRepo(dir);
  const hooksPathRes = await execGit(['rev-parse', '--git-path', 'hooks'], {
    cwd: repoRoot,
  });
  const hooksDir = path.resolve(repoRoot, hooksPathRes.stdout.trim());
  return { repoRoot, hooksDir };
}

async function ensureExecutable(filePath) {
  if (process.platform !== 'win32') {
    await chmod(filePath, 0o755);
  }
}

async function readOptionalHookFile(hookPath) {
  try {
    const info = await stat(hookPath);
    if (info.isDirectory()) {
      throw new HookError(`Hook path is a directory, expected a file: ${hookPath}`, {
        code: 'HOOK_IS_DIRECTORY',
      });
    }
    const content = await readFile(hookPath, 'utf8');
    return { exists: true, content, mode: info.mode };
  } catch (err) {
    if (err instanceof HookError) {
      throw err;
    }
    if (err && err.code === 'ENOENT') {
      return { exists: false, content: null, mode: 0 };
    }
    throw new HookError(`Unable to read hook file ${hookPath}: ${err.message}`, {
      cause: err,
      code: 'HOOK_READ_ERROR',
    });
  }
}

/**
 * Idempotently install managed `pre-commit` / `pre-push` Git hooks without
 * overwriting existing custom hook logic.
 *
 * @param {{
 *   dir?: string,
 *   hooks?: string[] | string | null,
 *   strict?: boolean,
 *   aiGuard?: boolean,
 *   contract?: string | null
 * }} [options]
 */
export async function installGitHooks({
  dir = process.cwd(),
  hooks = null,
  strict = false,
  aiGuard = false,
  contract = null,
} = {}) {
  const hookNames = normalizeHookNames(hooks);
  const { repoRoot, hooksDir } = await resolveHooksDirectory(dir);
  await mkdir(hooksDir, { recursive: true });

  const results = [];

  for (const hookName of hookNames) {
    const hookPath = path.join(hooksDir, hookName);
    const existing = await readOptionalHookFile(hookPath);
    const managedBlock = buildManagedHookBlock({
      hookName,
      strict: Boolean(strict),
      aiGuard: Boolean(aiGuard),
      contract: contract ? String(contract).trim() : null,
    });
    const upserted = upsertManagedHookContent(existing.content, managedBlock);

    if (upserted.action !== 'unchanged') {
      await writeFile(hookPath, upserted.content, { encoding: 'utf8', mode: 0o755 });
    }
    await ensureExecutable(hookPath);

    const inspected = inspectManagedHookContent(upserted.content);
    results.push({
      hook: hookName,
      hookPath,
      action: upserted.action,
      installed: true,
      executable: true,
      strict: inspected.strict,
      aiGuard: inspected.aiGuard,
      contract: inspected.contract,
      chainedWithCustom: inspected.hasCustomLogic,
    });
  }

  return {
    action: 'install',
    repoRoot,
    hooksDir,
    hooks: results,
  };
}

/**
 * Uninstall managed diff-veto blocks from `pre-commit` / `pre-push` hooks.
 * Preserves custom hook logic verbatim; deletes solely-managed hook files.
 *
 * @param {{
 *   dir?: string,
 *   hooks?: string[] | string | null
 * }} [options]
 */
export async function uninstallGitHooks({ dir = process.cwd(), hooks = null } = {}) {
  const hookNames = normalizeHookNames(hooks);
  const { repoRoot, hooksDir } = await resolveHooksDirectory(dir);

  const results = [];

  for (const hookName of hookNames) {
    const hookPath = path.join(hooksDir, hookName);
    const existing = await readOptionalHookFile(hookPath);

    if (!existing.exists) {
      results.push({
        hook: hookName,
        hookPath,
        action: 'absent',
        removed: false,
        deletedFile: false,
      });
      continue;
    }

    const removal = removeManagedHookContent(existing.content);
    if (!removal.removed) {
      results.push({
        hook: hookName,
        hookPath,
        action: 'not-managed',
        removed: false,
        deletedFile: false,
      });
      continue;
    }

    if (removal.deleteFile) {
      await rm(hookPath, { force: true });
      results.push({
        hook: hookName,
        hookPath,
        action: 'deleted',
        removed: true,
        deletedFile: true,
      });
    } else {
      await writeFile(hookPath, removal.content, { encoding: 'utf8', mode: 0o755 });
      await ensureExecutable(hookPath);
      results.push({
        hook: hookName,
        hookPath,
        action: 'removed-block',
        removed: true,
        deletedFile: false,
      });
    }
  }

  return {
    action: 'uninstall',
    repoRoot,
    hooksDir,
    hooks: results,
  };
}

/**
 * Report installation status for managed `pre-commit` / `pre-push` Git hooks.
 *
 * @param {{
 *   dir?: string,
 *   hooks?: string[] | string | null
 * }} [options]
 */
export async function getGitHooksStatus({ dir = process.cwd(), hooks = null } = {}) {
  const hookNames = normalizeHookNames(hooks);
  const { repoRoot, hooksDir } = await resolveHooksDirectory(dir);

  const results = [];

  for (const hookName of hookNames) {
    const hookPath = path.join(hooksDir, hookName);
    const existing = await readOptionalHookFile(hookPath);

    if (!existing.exists) {
      results.push({
        hook: hookName,
        hookPath,
        exists: false,
        installed: false,
        executable: false,
        strict: false,
        aiGuard: false,
        contract: null,
        hasCustomLogic: false,
      });
      continue;
    }

    const inspected = inspectManagedHookContent(existing.content);
    const executable =
      process.platform === 'win32' ? true : (existing.mode & 0o111) !== 0;

    results.push({
      hook: hookName,
      hookPath,
      exists: true,
      installed: inspected.installed,
      executable,
      strict: inspected.strict,
      aiGuard: inspected.aiGuard,
      contract: inspected.contract,
      hasCustomLogic: inspected.hasCustomLogic,
    });
  }

  return {
    action: 'status',
    repoRoot,
    hooksDir,
    hooks: results,
  };
}

/**
 * Read complete UTF-8 text from an input stream.
 *
 * @param {AsyncIterable<Buffer | string> | string} [stdin]
 */
export async function readStdinText(stdin = process.stdin) {
  if (typeof stdin === 'string') {
    return stdin;
  }

  const chunks = [];
  for await (const chunk of stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Parse and validate a JSON hook payload string.
 *
 * @param {string} rawInput
 */
export function parseHookPayload(rawInput) {
  if (typeof rawInput !== 'string' || rawInput.trim().length === 0) {
    throw new HookError('Hook payload on stdin is empty; expected a JSON object.', {
      code: 'HOOK_EMPTY_STDIN',
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(rawInput);
  } catch (err) {
    throw new HookError(`Invalid JSON hook payload on stdin: ${err.message}`, {
      cause: err,
      code: 'HOOK_INVALID_JSON',
    });
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new HookError('Hook payload on stdin must be a JSON object.', {
      code: 'HOOK_INVALID_PAYLOAD',
    });
  }

  return parsed;
}

function splitTextLines(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return [];
  }
  const lines = text.split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

function diffTextLines(oldText, newText, baseLine = 1) {
  const oldLines = splitTextLines(oldText);
  const newLines = splitTextLines(newText);

  let prefix = 0;
  while (
    prefix < oldLines.length &&
    prefix < newLines.length &&
    oldLines[prefix] === newLines[prefix]
  ) {
    prefix += 1;
  }

  let oldEnd = oldLines.length;
  let newEnd = newLines.length;
  while (
    oldEnd > prefix &&
    newEnd > prefix &&
    oldLines[oldEnd - 1] === newLines[newEnd - 1]
  ) {
    oldEnd -= 1;
    newEnd -= 1;
  }

  const removed = [];
  for (let i = prefix; i < oldEnd; i += 1) {
    removed.push({ line: baseLine + i, text: oldLines[i] });
  }

  const added = [];
  for (let i = prefix; i < newEnd; i += 1) {
    added.push({ line: baseLine + i, text: newLines[i] });
  }

  return { added, removed };
}

function isPackageJsonPath(posixPath) {
  if (!posixPath) {
    return false;
  }
  const normalized = normalizePath(posixPath);
  return normalized === 'package.json' || normalized.endsWith('/package.json');
}

async function resolveRealWithAncestors(targetPath) {
  const resolved = path.resolve(targetPath);
  const tail = [];
  let current = resolved;

  while (true) {
    try {
      const realCurrent = await realpath(current);
      return tail.length > 0 ? path.join(realCurrent, ...tail.reverse()) : realCurrent;
    } catch {
      const parent = path.dirname(current);
      if (parent === current) {
        return resolved;
      }
      tail.push(path.basename(current));
      current = parent;
    }
  }
}

async function resolveHookFilePath(rawFilePath, repoRoot) {
  if (typeof rawFilePath !== 'string' || rawFilePath.trim().length === 0) {
    return {
      normalizedPath: null,
      absolutePath: null,
      outsideRepo: false,
    };
  }

  const realRepoRoot = await resolveRealWithAncestors(repoRoot);
  const candidateAbs = path.isAbsolute(rawFilePath)
    ? path.resolve(rawFilePath)
    : path.resolve(realRepoRoot, rawFilePath);
  const realTarget = await resolveRealWithAncestors(candidateAbs);
  const rel = path.relative(realRepoRoot, realTarget);

  const isOutside =
    rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel);

  if (isOutside) {
    return {
      normalizedPath: normalizePath(realTarget),
      absolutePath: realTarget,
      outsideRepo: true,
    };
  }

  return {
    normalizedPath: normalizePath(rel),
    absolutePath: realTarget,
    outsideRepo: false,
  };
}

async function tryReadExistingText(absPath) {
  if (!absPath) {
    return null;
  }
  try {
    return await readFile(absPath, 'utf8');
  } catch {
    return null;
  }
}

function findSubstringStartLine(haystack, needle) {
  if (!haystack || !needle) {
    return 1;
  }
  const idx = haystack.indexOf(needle);
  if (idx === -1) {
    return 1;
  }
  let line = 1;
  for (let i = 0; i < idx; i += 1) {
    if (haystack[i] === '\n') {
      line += 1;
    }
  }
  return line;
}

function annotateAddedPackageJsonLines(addedLines, content) {
  if (!content || addedLines.length === 0) {
    return;
  }
  const ranges = findPackageJsonDependencyRanges(content);
  if (ranges.length === 0) {
    return;
  }
  for (const item of addedLines) {
    for (const range of ranges) {
      if (item.line >= range.startLine && item.line <= range.endLine) {
        item.dependencySection = range.section;
        break;
      }
    }
  }
}

function evaluateHookPathRules(normalizedPath, policy) {
  const findings = [];
  if (!normalizedPath) {
    return findings;
  }

  const disabled = new Set(policy.disabledRules || []);

  if (!disabled.has('path.deny')) {
    const allowedMatch = findMatchingPattern(normalizedPath, policy.allow);
    if (allowedMatch === null) {
      const deniedMatch = findMatchingPattern(normalizedPath, policy.deny);
      if (deniedMatch !== null) {
        findings.push({
          ruleId: 'path.deny',
          severity: 'BLOCKED',
          category: 'path',
          file: normalizedPath,
          line: null,
          pattern: deniedMatch,
          message: `File "${normalizedPath}" matches deny pattern "${deniedMatch}"`,
          snippet: '',
        });
        return findings;
      }
    }
  }

  if (!disabled.has('path.require-approval')) {
    const approvalMatch = findMatchingPattern(normalizedPath, policy.requireApproval);
    if (approvalMatch !== null) {
      findings.push({
        ruleId: 'path.require-approval',
        severity: 'HIGH',
        category: 'path',
        file: normalizedPath,
        line: null,
        pattern: approvalMatch,
        message: `File "${normalizedPath}" matches requireApproval pattern "${approvalMatch}"`,
        snippet: '',
      });
    }
  }

  return findings;
}

function sanitizeFinding(finding) {
  return {
    ruleId: finding.ruleId,
    severity: finding.severity,
    category: finding.category || 'diff',
    file: finding.file ?? null,
    line: typeof finding.line === 'number' ? finding.line : null,
    pattern: finding.pattern ?? null,
    message: redactSecrets(finding.message || ''),
    snippet: redactSecrets(finding.snippet || ''),
  };
}

function buildHookReason(decision, findings) {
  if (decision === 'deny') {
    const blocked = findings.filter((f) => f.severity === 'BLOCKED');
    const primary = blocked[0] || findings[0];
    const extra = blocked.length > 1 ? ` (+${blocked.length - 1} more blocked finding(s))` : '';
    return redactSecrets(`Blocked: ${primary.message}${extra}`);
  }

  if (decision === 'ask') {
    const high = findings.filter((f) => f.severity === 'HIGH');
    const primary = high[0] || findings[0];
    const extra = high.length > 1 ? ` (+${high.length - 1} more high-risk finding(s))` : '';
    return redactSecrets(`Requires approval: ${primary.message}${extra}`);
  }

  if (findings.length > 0) {
    const ruleIds = Array.from(new Set(findings.map((f) => f.ruleId))).join(', ');
    return redactSecrets(
      `Allowed with ${findings.length} medium-risk warning(s): ${ruleIds}`,
    );
  }

  return 'No policy violations detected.';
}

/**
 * Evaluate a Claude Code PreToolUse JSON payload against diff-veto policy and diff rules
 * before any disk write or command execution, logging the redacted event to `.diff-veto/audit.jsonl`.
 *
 * @param {Record<string, unknown>} payload
 * @param {{ dir?: string, policyPath?: string | null, cwd?: string }} [options]
 */
export async function evaluateClaudeCodeHook(
  payload,
  { dir = process.cwd(), policyPath = null, cwd = process.cwd() } = {},
) {
  const resolvedDir = path.resolve(cwd, dir);
  const { repoRoot } = await assertGitRepo(resolvedDir);
  const loaded = await loadPolicy({
    repoRoot,
    dir: resolvedDir,
    policyPath,
    cwd,
  });
  const { policy } = loaded;

  const toolName = typeof payload.tool_name === 'string' ? payload.tool_name : '';
  const toolInput =
    typeof payload.tool_input === 'object' &&
    payload.tool_input !== null &&
    !Array.isArray(payload.tool_input)
      ? payload.tool_input
      : {};

  const { normalizedPath, absolutePath } = await resolveHookFilePath(
    toolInput.file_path,
    repoRoot,
  );

  const pathFindings = evaluateHookPathRules(normalizedPath, policy);
  const syntheticDiffs = [];

  if (normalizedPath) {
    const existingText =
      toolName === 'Edit' || toolName === 'MultiEdit' || isPackageJsonPath(normalizedPath)
        ? await tryReadExistingText(absolutePath)
        : null;

    if (typeof toolInput.content === 'string') {
      const added = splitTextLines(toolInput.content).map((text, idx) => ({
        line: idx + 1,
        text,
      }));
      if (isPackageJsonPath(normalizedPath)) {
        annotateAddedPackageJsonLines(added, toolInput.content);
      }
      syntheticDiffs.push({
        file: normalizedPath,
        added,
        removed: [],
      });
    } else if (
      typeof toolInput.new_string === 'string' ||
      typeof toolInput.old_string === 'string'
    ) {
      const oldStr = typeof toolInput.old_string === 'string' ? toolInput.old_string : '';
      const newStr = typeof toolInput.new_string === 'string' ? toolInput.new_string : '';
      const baseLine = findSubstringStartLine(existingText, oldStr);
      const { added, removed } = diffTextLines(oldStr, newStr, baseLine);

      if (isPackageJsonPath(normalizedPath) && existingText && oldStr) {
        const proposedContent = existingText.includes(oldStr)
          ? existingText.replace(oldStr, newStr)
          : existingText;
        annotateAddedPackageJsonLines(added, proposedContent);
      }

      syntheticDiffs.push({
        file: normalizedPath,
        added,
        removed,
      });
    } else if (Array.isArray(toolInput.edits)) {
      const allAdded = [];
      const allRemoved = [];
      let simulatedContent = existingText;

      for (const edit of toolInput.edits) {
        if (typeof edit !== 'object' || edit === null) {
          continue;
        }
        const oldStr = typeof edit.old_string === 'string' ? edit.old_string : '';
        const newStr = typeof edit.new_string === 'string' ? edit.new_string : '';
        const baseLine = findSubstringStartLine(simulatedContent, oldStr);
        const { added, removed } = diffTextLines(oldStr, newStr, baseLine);

        if (isPackageJsonPath(normalizedPath) && simulatedContent && oldStr) {
          if (simulatedContent.includes(oldStr)) {
            simulatedContent = simulatedContent.replace(oldStr, newStr);
          }
          annotateAddedPackageJsonLines(added, simulatedContent);
        }

        allAdded.push(...added);
        allRemoved.push(...removed);
      }

      if (allAdded.length > 0 || allRemoved.length > 0) {
        syntheticDiffs.push({
          file: normalizedPath,
          added: allAdded,
          removed: allRemoved,
        });
      }
    }
  }

  if (typeof toolInput.command === 'string' && toolInput.command.trim().length > 0) {
    const commandLines = splitTextLines(toolInput.command).map((text, idx) => ({
      line: idx + 1,
      text,
    }));
    syntheticDiffs.push({
      file: toolName ? `<${toolName.toLowerCase()}>` : '<bash>',
      added: commandLines,
      removed: [],
    });
  }

  const diffFindings = syntheticDiffs.length > 0 ? scanDiffs(syntheticDiffs, policy) : [];
  const findings = [...pathFindings, ...diffFindings].map(sanitizeFinding);

  const hasBlocked = findings.some((f) => f.severity === 'BLOCKED');
  const hasHigh = findings.some((f) => f.severity === 'HIGH');
  const hasMedium = findings.some((f) => f.severity === 'MEDIUM');

  const tier = hasBlocked ? 'BLOCKED' : hasHigh ? 'HIGH' : hasMedium ? 'MEDIUM' : 'LOW';
  const decision = hasBlocked ? 'deny' : hasHigh ? 'ask' : 'allow';
  const reason = buildHookReason(decision, findings);

  const latestCheckpointId = await getLatestCheckpointId(repoRoot);
  await appendAuditEntry(repoRoot, {
    action: 'hook',
    agent: 'claude-code',
    reason,
    checkpointId: latestCheckpointId,
    tier,
    decision,
    approvalNote: null,
    files: normalizedPath ? [normalizedPath] : [],
    findings,
  });

  return {
    decision,
    reason,
    findings,
  };
}

function formatBackupTimestamp(date = new Date()) {
  const pad = (value, width = 2) => String(value).padStart(width, '0');
  const yyyy = date.getUTCFullYear();
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const min = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  const ms = pad(date.getUTCMilliseconds(), 3);
  return `${yyyy}${mm}${dd}_${hh}${min}${ss}_${ms}`;
}

async function resolveUniqueBackupPath(hooksDir) {
  const baseStamp = formatBackupTimestamp(new Date());
  let candidate = path.join(hooksDir, `pre-commit.bak.${baseStamp}`);
  let suffix = 1;

  while (true) {
    try {
      await stat(candidate);
      candidate = path.join(hooksDir, `pre-commit.bak.${baseStamp}_${suffix}`);
      suffix += 1;
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return candidate;
      }
      throw err;
    }
  }
}

const PRE_COMMIT_SCRIPT = [
  '#!/usr/bin/env sh',
  '# Installed by @sugata100/diff-veto',
  'set -e',
  '',
  'if [ -x "./node_modules/.bin/diff-veto" ] || [ -f "./node_modules/.bin/diff-veto.cmd" ]; then',
  '  exec npx --no-install diff-veto check --non-interactive',
  'elif command -v diff-veto >/dev/null 2>&1; then',
  '  exec diff-veto check --non-interactive',
  'else',
  '  echo "diff-veto pre-commit hook error: diff-veto not found in ./node_modules/.bin or PATH." >&2',
  '  echo "Install it locally (npm i -D @sugata100/diff-veto) or globally (npm i -g @sugata100/diff-veto)." >&2',
  '  exit 1',
  'fi',
  '',
].join('\n');

/**
 * Legacy helper for `diff-veto install-hook` (backs up existing pre-commit file).
 *
 * @param {string} [dir]
 */
export async function installPreCommitHook(dir = process.cwd()) {
  const { repoRoot, hooksDir } = await resolveHooksDirectory(dir);
  await mkdir(hooksDir, { recursive: true });

  const hookPath = path.join(hooksDir, 'pre-commit');
  let backupPath = null;

  try {
    const existingStat = await stat(hookPath);
    if (existingStat.isDirectory()) {
      throw new HookError(`Cannot install pre-commit hook because path is a directory: ${hookPath}`, {
        code: 'HOOK_IS_DIRECTORY',
      });
    }
    backupPath = await resolveUniqueBackupPath(hooksDir);
    await rename(hookPath, backupPath);
  } catch (err) {
    if (err instanceof HookError) {
      throw err;
    }
    if (!err || err.code !== 'ENOENT') {
      throw new HookError(`Unable to back up existing pre-commit hook: ${err.message}`, {
        cause: err,
        code: 'HOOK_BACKUP_ERROR',
      });
    }
  }

  try {
    await writeFile(hookPath, PRE_COMMIT_SCRIPT, { encoding: 'utf8', mode: 0o755 });
    await ensureExecutable(hookPath);
  } catch (err) {
    throw new HookError(`Unable to write pre-commit hook ${hookPath}: ${err.message}`, {
      cause: err,
      code: 'HOOK_WRITE_ERROR',
    });
  }

  return {
    repoRoot,
    hooksDir,
    hookPath,
    backupPath,
  };
}
