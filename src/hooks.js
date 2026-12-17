import { chmod, mkdir, readFile, realpath, rename, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { findPackageJsonDependencyRanges } from './diffParser.js';
import { assertGitRepo, execGit } from './git.js';
import { findMatchingPattern, normalizePath } from './glob.js';
import { loadPolicy } from './policy.js';
import { redactSecrets, scanDiffs } from './riskScanner.js';

export class HookError extends Error {
  constructor(message, { cause, code } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'HookError';
    this.code = code || 'HOOK_ERROR';
  }
}

/**
 * Read complete UTF-8 text from an input stream.
 *
 * @param {AsyncIterable<Buffer | string> | string} [stdin]
 * @returns {Promise<string>}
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
 * @returns {Record<string, unknown>}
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
 * before any disk write or command execution.
 *
 * @param {Record<string, unknown>} payload
 * @param {{ dir?: string, policyPath?: string | null, cwd?: string }} [options]
 * @returns {Promise<{
 *   decision: 'allow' | 'ask' | 'deny',
 *   reason: string,
 *   findings: Array<object>
 * }>}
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

  const decision = hasBlocked ? 'deny' : hasHigh ? 'ask' : 'allow';
  const reason = buildHookReason(decision, findings);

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
 * Install a portable POSIX pre-commit hook into the repository's configured Git hooks directory.
 * Backs up any existing pre-commit file before writing the new hook.
 *
 * @param {string} [dir]
 * @returns {Promise<{ repoRoot: string, hooksDir: string, hookPath: string, backupPath: string | null }>}
 */
export async function installPreCommitHook(dir = process.cwd()) {
  const { repoRoot } = await assertGitRepo(dir);
  const hooksPathRes = await execGit(['rev-parse', '--git-path', 'hooks'], {
    cwd: repoRoot,
  });
  const hooksDir = path.resolve(repoRoot, hooksPathRes.stdout.trim());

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
    await chmod(hookPath, 0o755);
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
