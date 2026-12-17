import { execFile } from 'node:child_process';
import { lstat, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { normalizePath } from './glob.js';

const execFileAsync = promisify(execFile);

const MAX_GIT_BUFFER_BYTES = 50 * 1024 * 1024;
const BINARY_CHECK_BYTES = 8192;
const MAX_UNTRACKED_READ_BYTES = 20 * 1024 * 1024;

/** Well-known SHA-1 of Git's empty tree object for unborn HEAD fallbacks. */
export const EMPTY_TREE_HASH = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';

export class GitError extends Error {
  constructor(message, { cause, code } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'GitError';
    this.code = code || 'GIT_ERROR';
  }
}

/**
 * Safely execute the local `git` CLI using `execFile` (never shell interpolation).
 *
 * @param {string[]} args
 * @param {{ cwd?: string }} [options]
 * @returns {Promise<{ stdout: string, stderr: string }>}
 */
export async function execGit(args, { cwd = process.cwd() } = {}) {
  try {
    const result = await execFileAsync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: MAX_GIT_BUFFER_BYTES,
      windowsHide: true,
    });
    return {
      stdout: result.stdout ?? '',
      stderr: result.stderr ?? '',
    };
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new GitError('Git CLI ("git") was not found in PATH.', {
        cause: err,
        code: 'GIT_NOT_FOUND',
      });
    }

    const detail = (err?.stderr || err?.message || 'Unknown Git error').trim();
    throw new GitError(`Git command failed (git ${args.join(' ')}): ${detail}`, {
      cause: err,
      code: 'GIT_COMMAND_FAILED',
    });
  }
}

/**
 * Verify that `dir` exists and is inside a Git working tree, returning the repository root.
 *
 * @param {string} [dir]
 * @returns {Promise<{ repoRoot: string }>}
 */
export async function assertGitRepo(dir = process.cwd()) {
  const resolvedDir = path.resolve(dir);

  let dirStat;
  try {
    dirStat = await stat(resolvedDir);
  } catch (err) {
    throw new GitError(`Target directory does not exist: ${resolvedDir}`, {
      cause: err,
      code: 'DIR_NOT_FOUND',
    });
  }

  if (!dirStat.isDirectory()) {
    throw new GitError(`Target path is not a directory: ${resolvedDir}`, {
      code: 'NOT_A_DIRECTORY',
    });
  }

  let insideWorkTree;
  try {
    const res = await execGit(['rev-parse', '--is-inside-work-tree'], {
      cwd: resolvedDir,
    });
    insideWorkTree = res.stdout.trim();
  } catch (err) {
    if (err instanceof GitError && err.code === 'GIT_NOT_FOUND') {
      throw err;
    }
    throw new GitError(`Directory is not a Git repository: ${resolvedDir}`, {
      cause: err,
      code: 'NOT_A_GIT_REPO',
    });
  }

  if (insideWorkTree !== 'true') {
    throw new GitError(`Directory is not inside a Git working tree: ${resolvedDir}`, {
      code: 'NOT_A_GIT_REPO',
    });
  }

  const topLevelRes = await execGit(['rev-parse', '--show-toplevel'], {
    cwd: resolvedDir,
  });
  const repoRoot = path.resolve(topLevelRes.stdout.trim());

  return { repoRoot };
}

/**
 * Return `true` if `dir` is inside a Git working tree, `false` otherwise.
 *
 * @param {string} [dir]
 * @returns {Promise<boolean>}
 */
export async function isGitRepo(dir = process.cwd()) {
  try {
    await assertGitRepo(dir);
    return true;
  } catch {
    return false;
  }
}

/**
 * Check whether the repository has at least one commit (`HEAD` resolves).
 *
 * @param {string} repoRoot
 * @returns {Promise<boolean>}
 */
export async function hasHeadCommit(repoRoot) {
  try {
    await execGit(['rev-parse', '--verify', 'HEAD'], { cwd: repoRoot });
    return true;
  } catch {
    return false;
  }
}

/**
 * Parse output from `git status --porcelain=v1 -z`.
 *
 * In `-z` format:
 * - Normal entries: `XY <path>\0`
 * - Rename/Copy entries (X or Y is `R` or `C`): `XY <newPath>\0<origPath>\0`
 *
 * @param {string} output
 * @returns {Array<{
 *   path: string,
 *   origPath: string | null,
 *   indexStatus: string,
 *   worktreeStatus: string,
 *   staged: boolean,
 *   unstaged: boolean,
 *   untracked: boolean
 * }>}
 */
export function parsePorcelainZ(output) {
  if (!output) {
    return [];
  }

  const parts = output.split('\0');
  const entries = [];
  let i = 0;

  while (i < parts.length) {
    const record = parts[i];
    if (!record) {
      i += 1;
      continue;
    }

    if (record.length < 4) {
      i += 1;
      continue;
    }

    const indexStatus = record[0];
    const worktreeStatus = record[1];
    const filePath = normalizePath(record.slice(3));

    const isRenameOrCopy =
      indexStatus === 'R' ||
      indexStatus === 'C' ||
      worktreeStatus === 'R' ||
      worktreeStatus === 'C';

    let origPath = null;
    if (isRenameOrCopy) {
      origPath = parts[i + 1] ? normalizePath(parts[i + 1]) : null;
      i += 2;
    } else {
      i += 1;
    }

    if (!filePath) {
      continue;
    }

    if (indexStatus === '!' && worktreeStatus === '!') {
      continue;
    }

    const untracked = indexStatus === '?' && worktreeStatus === '?';
    const staged = !untracked && indexStatus !== ' ';
    const unstaged = !untracked && worktreeStatus !== ' ';

    entries.push({
      path: filePath,
      origPath,
      indexStatus,
      worktreeStatus,
      staged,
      unstaged,
      untracked,
    });
  }

  return entries;
}

/**
 * Parse output from `git diff --numstat -z` (and `--cached`).
 *
 * In `-z` format:
 * - Normal entries: `<added>\t<deleted>\t<path>\0`
 * - Rename/Copy entries: `<added>\t<deleted>\t\0<origPath>\0<newPath>\0`
 * - Binary entries use `-` for `<added>` and `<deleted>`.
 *
 * @param {string} output
 * @returns {Array<{
 *   path: string,
 *   origPath: string | null,
 *   added: number,
 *   deleted: number,
 *   binary: boolean
 * }>}
 */
export function parseNumstatZ(output) {
  if (!output) {
    return [];
  }

  const parts = output.split('\0');
  const entries = [];
  let i = 0;

  while (i < parts.length) {
    const record = parts[i];
    if (!record) {
      i += 1;
      continue;
    }

    const firstTab = record.indexOf('\t');
    const secondTab = firstTab === -1 ? -1 : record.indexOf('\t', firstTab + 1);
    if (firstTab === -1 || secondTab === -1) {
      i += 1;
      continue;
    }

    const addedRaw = record.slice(0, firstTab);
    const deletedRaw = record.slice(firstTab + 1, secondTab);
    const pathPart = record.slice(secondTab + 1);

    let filePath = '';
    let origPath = null;

    if (pathPart === '') {
      origPath = parts[i + 1] ? normalizePath(parts[i + 1]) : null;
      filePath = parts[i + 2] ? normalizePath(parts[i + 2]) : '';
      i += 3;
    } else {
      filePath = normalizePath(pathPart);
      i += 1;
    }

    if (!filePath) {
      continue;
    }

    const binary = addedRaw === '-' || deletedRaw === '-';
    const added = binary ? 0 : Number.parseInt(addedRaw, 10) || 0;
    const deleted = binary ? 0 : Number.parseInt(deletedRaw, 10) || 0;

    entries.push({
      path: filePath,
      origPath,
      added,
      deleted,
      binary,
    });
  }

  return entries;
}

/**
 * Count text lines in an untracked file on disk (skipping binary/non-regular files).
 *
 * @param {string} repoRoot
 * @param {string} posixRelPath
 * @returns {Promise<{ added: number, binary: boolean }>}
 */
async function countUntrackedFileLines(repoRoot, posixRelPath) {
  const nativeRelPath = posixRelPath.split('/').join(path.sep);
  const absPath = path.join(repoRoot, nativeRelPath);

  let fileStat;
  try {
    fileStat = await lstat(absPath);
  } catch {
    return { added: 0, binary: false };
  }

  if (!fileStat.isFile()) {
    return { added: 0, binary: false };
  }

  if (fileStat.size === 0) {
    return { added: 0, binary: false };
  }

  if (fileStat.size > MAX_UNTRACKED_READ_BYTES) {
    return { added: 0, binary: true };
  }

  const buf = await readFile(absPath);
  const inspectLen = Math.min(buf.length, BINARY_CHECK_BYTES);
  for (let i = 0; i < inspectLen; i += 1) {
    if (buf[i] === 0) {
      return { added: 0, binary: true };
    }
  }

  let newlines = 0;
  for (let i = 0; i < buf.length; i += 1) {
    if (buf[i] === 0x0a) {
      newlines += 1;
    }
  }

  const added = buf[buf.length - 1] === 0x0a ? newlines : newlines + 1;
  return { added, binary: false };
}

async function execStagedNumstat(repoRoot) {
  const baseArgs = ['diff', '--cached', '--numstat', '-z', '--no-ext-diff', '--no-color'];
  try {
    return await execGit(baseArgs, { cwd: repoRoot });
  } catch (err) {
    const headExists = await hasHeadCommit(repoRoot);
    if (!headExists) {
      return execGit(
        ['diff', '--cached', EMPTY_TREE_HASH, '--numstat', '-z', '--no-ext-diff', '--no-color'],
        { cwd: repoRoot },
      );
    }
    throw err;
  }
}

/**
 * Collect all staged, unstaged, and untracked changes plus line counts in a Git repository.
 *
 * @param {string} [dir]
 * @returns {Promise<{
 *   repoRoot: string,
 *   files: Array<{
 *     path: string,
 *     origPath: string | null,
 *     indexStatus: string,
 *     worktreeStatus: string,
 *     staged: boolean,
 *     unstaged: boolean,
 *     untracked: boolean,
 *     added: number,
 *     deleted: number,
 *     binary: boolean
 *   }>,
 *   totals: {
 *     filesChanged: number,
 *     stagedFiles: number,
 *     unstagedFiles: number,
 *     untrackedFiles: number,
 *     linesAdded: number,
 *     linesDeleted: number,
 *     linesChanged: number
 *   }
 * }>}
 */
export async function collectGitChanges(dir = process.cwd()) {
  const { repoRoot } = await assertGitRepo(dir);

  const [statusRes, unstagedDiffRes, stagedDiffRes] = await Promise.all([
    execGit(['status', '--porcelain=v1', '-z', '-uall'], { cwd: repoRoot }),
    execGit(['diff', '--numstat', '-z', '--no-ext-diff', '--no-color'], { cwd: repoRoot }),
    execStagedNumstat(repoRoot),
  ]);

  const statusEntries = parsePorcelainZ(statusRes.stdout);
  const unstagedStats = parseNumstatZ(unstagedDiffRes.stdout);
  const stagedStats = parseNumstatZ(stagedDiffRes.stdout);

  const fileMap = new Map();

  for (const entry of statusEntries) {
    fileMap.set(entry.path, {
      path: entry.path,
      origPath: entry.origPath,
      indexStatus: entry.indexStatus,
      worktreeStatus: entry.worktreeStatus,
      staged: entry.staged,
      unstaged: entry.unstaged,
      untracked: entry.untracked,
      added: 0,
      deleted: 0,
      binary: false,
    });
  }

  const applyNumstats = (stats, isStaged) => {
    for (const statEntry of stats) {
      const existing = fileMap.get(statEntry.path);
      if (existing) {
        existing.added += statEntry.added;
        existing.deleted += statEntry.deleted;
        existing.binary = existing.binary || statEntry.binary;
        if (!existing.origPath && statEntry.origPath) {
          existing.origPath = statEntry.origPath;
        }
      } else {
        fileMap.set(statEntry.path, {
          path: statEntry.path,
          origPath: statEntry.origPath,
          indexStatus: isStaged ? 'M' : ' ',
          worktreeStatus: isStaged ? ' ' : 'M',
          staged: isStaged,
          unstaged: !isStaged,
          untracked: false,
          added: statEntry.added,
          deleted: statEntry.deleted,
          binary: statEntry.binary,
        });
      }
    }
  };

  applyNumstats(stagedStats, true);
  applyNumstats(unstagedStats, false);

  for (const file of fileMap.values()) {
    if (file.untracked) {
      const lineInfo = await countUntrackedFileLines(repoRoot, file.path);
      file.added += lineInfo.added;
      file.binary = file.binary || lineInfo.binary;
    }
  }

  const files = Array.from(fileMap.values()).sort((a, b) =>
    a.path < b.path ? -1 : a.path > b.path ? 1 : 0,
  );

  let stagedFiles = 0;
  let unstagedFiles = 0;
  let untrackedFiles = 0;
  let linesAdded = 0;
  let linesDeleted = 0;

  for (const file of files) {
    if (file.staged) stagedFiles += 1;
    if (file.unstaged) unstagedFiles += 1;
    if (file.untracked) untrackedFiles += 1;
    linesAdded += file.added;
    linesDeleted += file.deleted;
  }

  return {
    repoRoot,
    files,
    totals: {
      filesChanged: files.length,
      stagedFiles,
      unstagedFiles,
      untrackedFiles,
      linesAdded,
      linesDeleted,
      linesChanged: linesAdded + linesDeleted,
    },
  };
}
