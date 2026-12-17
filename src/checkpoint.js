import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  chmod,
  copyFile,
  mkdir,
  readdir,
  realpath,
  rm,
  stat,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { appendAuditEntry } from './audit.js';
import { assertGitRepo, execGit, hasHeadCommit, parsePorcelainZ } from './git.js';
import { normalizePath } from './glob.js';
import { redactSecrets } from './riskScanner.js';

const execFileAsync = promisify(execFile);
const MAX_GIT_BUFFER_BYTES = 50 * 1024 * 1024;
const CHECKPOINT_REF_PREFIX = 'refs/diff-veto/';

export class CheckpointError extends Error {
  constructor(message, { cause, code } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'CheckpointError';
    this.code = code || 'CHECKPOINT_ERROR';
  }
}

function isProtectedPath(posixPath) {
  return (
    posixPath === '.git' ||
    posixPath.startsWith('.git/') ||
    posixPath === '.diff-veto' ||
    posixPath.startsWith('.diff-veto/')
  );
}

export function generateCheckpointId(date = new Date()) {
  const pad = (value, width = 2) => String(value).padStart(width, '0');
  const yyyy = date.getUTCFullYear();
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const min = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  const hex = randomBytes(2).toString('hex');
  return `chk_${yyyy}${mm}${dd}_${hh}${min}${ss}_${hex}`;
}

async function execGitBuffer(args, { cwd }) {
  try {
    const result = await execFileAsync('git', args, {
      cwd,
      encoding: 'buffer',
      maxBuffer: MAX_GIT_BUFFER_BYTES,
      windowsHide: true,
    });
    return result.stdout;
  } catch (err) {
    const detail = err?.stderr ? err.stderr.toString('utf8').trim() : err?.message || 'Git error';
    throw new CheckpointError(`Git command failed (git ${args.join(' ')}): ${detail}`, {
      cause: err,
      code: 'CHECKPOINT_GIT_ERROR',
    });
  }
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

async function resolveRepoRelativeFile(repoRoot, fileArg, cwd = repoRoot) {
  const realRepoRoot = await resolveRealWithAncestors(repoRoot);
  const candidateAbs = path.isAbsolute(fileArg)
    ? path.resolve(fileArg)
    : path.resolve(cwd, fileArg);
  const realTarget = await resolveRealWithAncestors(candidateAbs);
  const rel = path.relative(realRepoRoot, realTarget);

  if (rel === '' || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new CheckpointError(`Target file is outside the Git repository: ${fileArg}`, {
      code: 'ROLLBACK_OUTSIDE_REPO',
    });
  }

  const posixRelPath = normalizePath(rel);
  if (!posixRelPath || isProtectedPath(posixRelPath)) {
    throw new CheckpointError(`Refusing to modify protected path: ${posixRelPath || fileArg}`, {
      code: 'ROLLBACK_PROTECTED_PATH',
    });
  }

  return {
    posixRelPath,
    nativeAbsPath: path.join(realRepoRoot, ...posixRelPath.split('/')),
  };
}

async function assertCheckpointExists(repoRoot, checkpointId) {
  if (
    typeof checkpointId !== 'string' ||
    checkpointId.trim().length === 0 ||
    !/^[A-Za-z0-9._-]+$/.test(checkpointId) ||
    checkpointId.includes('..')
  ) {
    throw new CheckpointError(`Invalid checkpoint ID: "${checkpointId}"`, {
      code: 'CHECKPOINT_INVALID_ID',
    });
  }

  const ref = `${CHECKPOINT_REF_PREFIX}${checkpointId}`;
  try {
    const res = await execGit(['rev-parse', '--verify', `${ref}^{commit}`], { cwd: repoRoot });
    return { ref, commitHash: res.stdout.trim() };
  } catch (err) {
    throw new CheckpointError(`Checkpoint not found: "${checkpointId}"`, {
      cause: err,
      code: 'CHECKPOINT_NOT_FOUND',
    });
  }
}

async function pruneEmptyParentDirs(startDir, stopDir) {
  const resolvedStop = path.resolve(stopDir);
  let current = path.resolve(startDir);

  while (current !== resolvedStop && current.startsWith(`${resolvedStop}${path.sep}`)) {
    const rel = normalizePath(path.relative(resolvedStop, current));
    if (!rel || isProtectedPath(rel)) {
      break;
    }

    let entries;
    try {
      entries = await readdir(current);
    } catch {
      break;
    }

    if (entries.length > 0) {
      break;
    }

    try {
      await rm(current, { recursive: false, force: false });
    } catch {
      break;
    }
    current = path.dirname(current);
  }
}

export async function createCheckpoint(dir = process.cwd(), { reason = null, agent = null } = {}) {
  const { repoRoot } = await assertGitRepo(dir);
  const checkpointId = generateCheckpointId();
  const ref = `${CHECKPOINT_REF_PREFIX}${checkpointId}`;

  const indexPathRes = await execGit(['rev-parse', '--git-path', 'index'], { cwd: repoRoot });
  const realIndexPath = path.resolve(repoRoot, indexPathRes.stdout.trim());

  const tempIndex = path.join(
    os.tmpdir(),
    `diff-veto-index-${process.pid}-${Date.now()}-${randomBytes(4).toString('hex')}`,
  );

  try {
    try {
      const idxStat = await stat(realIndexPath);
      if (idxStat.isFile() && idxStat.size > 0) {
        await copyFile(realIndexPath, tempIndex);
      }
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        throw new CheckpointError(`Unable to copy Git index for checkpoint: ${err.message}`, {
          cause: err,
          code: 'CHECKPOINT_INDEX_ERROR',
        });
      }
    }

    const tempEnv = { ...process.env, GIT_INDEX_FILE: tempIndex };

    const statusRes = await execGit(['status', '--porcelain=v1', '-z', '-uall'], {
      cwd: repoRoot,
    });
    const touchedFiles = parsePorcelainZ(statusRes.stdout)
      .map((entry) => entry.path)
      .filter((p) => !isProtectedPath(p));

    await execGit(['add', '-A', '--', '.', ':!.diff-veto'], {
      cwd: repoRoot,
      env: tempEnv,
    });

    const treeRes = await execGit(['write-tree'], {
      cwd: repoRoot,
      env: tempEnv,
    });
    const treeHash = treeRes.stdout.trim();

    const safeReason =
      typeof reason === 'string' && reason.trim().length > 0
        ? redactSecrets(reason.trim())
        : null;
    const safeAgent =
      typeof agent === 'string' && agent.trim().length > 0 ? redactSecrets(agent.trim()) : null;

    const commitMessage = safeReason || `diff-veto checkpoint ${checkpointId}`;
    const headExists = await hasHeadCommit(repoRoot);
    const commitArgs = ['commit-tree', treeHash];
    if (headExists) {
      commitArgs.push('-p', 'HEAD');
    }
    commitArgs.push('-m', commitMessage);

    const commitRes = await execGit(commitArgs, {
      cwd: repoRoot,
      env: tempEnv,
    });
    const commitHash = commitRes.stdout.trim();

    await execGit(['update-ref', ref, commitHash], { cwd: repoRoot });

    await appendAuditEntry(repoRoot, {
      action: 'checkpoint',
      agent: safeAgent,
      reason: safeReason,
      checkpointId,
      tier: null,
      decision: 'checkpoint',
      approvalNote: null,
      files: touchedFiles,
      findings: [],
    });

    return {
      checkpointId,
      ref,
      treeHash,
      commitHash,
      reason: safeReason,
      agent: safeAgent,
    };
  } finally {
    await rm(tempIndex, { force: true });
    await rm(`${tempIndex}.lock`, { force: true });
  }
}

export async function rollbackCheckpoint(
  checkpointId,
  { dir = process.cwd(), file = null, cwd = null } = {},
) {
  const { repoRoot } = await assertGitRepo(dir);
  const { ref, commitHash } = await assertCheckpointExists(repoRoot, checkpointId);

  if (file) {
    const resolveBase = cwd ? path.resolve(cwd) : repoRoot;
    const { posixRelPath, nativeAbsPath } = await resolveRepoRelativeFile(
      repoRoot,
      file,
      resolveBase,
    );

    const lsTreeRes = await execGit(['ls-tree', '-z', ref, '--', posixRelPath], {
      cwd: repoRoot,
    });
    const lsTreeEntries = lsTreeRes.stdout.split('\u0000').filter((entry) => entry.length > 0);

    let fileAction = 'removed';
    if (lsTreeEntries.length > 0) {
      const record = lsTreeEntries[0];
      const tabIdx = record.indexOf('\t');
      const header = tabIdx === -1 ? record : record.slice(0, tabIdx);
      const [mode, type, objectHash] = header.split(' ');

      if (type !== 'blob' || !objectHash) {
        throw new CheckpointError(
          `Checkpoint entry for "${posixRelPath}" is not a regular file.`,
          { code: 'ROLLBACK_UNSUPPORTED_TYPE' },
        );
      }

      const rawBytes = await execGitBuffer(['cat-file', 'blob', objectHash], {
        cwd: repoRoot,
      });
      await mkdir(path.dirname(nativeAbsPath), { recursive: true });
      await writeFile(nativeAbsPath, rawBytes);
      if (mode === '100755') {
        await chmod(nativeAbsPath, 0o755);
      }
      fileAction = 'restored';
    } else {
      await rm(nativeAbsPath, { force: true });
      await pruneEmptyParentDirs(path.dirname(nativeAbsPath), repoRoot);
      fileAction = 'removed';
    }

    const rollbackReason =
      fileAction === 'restored'
        ? `Restored file "${posixRelPath}" from checkpoint ${checkpointId}`
        : `Removed post-checkpoint file "${posixRelPath}" for checkpoint ${checkpointId}`;

    await appendAuditEntry(repoRoot, {
      action: 'rollback',
      agent: null,
      reason: rollbackReason,
      checkpointId,
      tier: null,
      decision: 'rollback',
      approvalNote: null,
      files: [posixRelPath],
      findings: [],
    });

    return {
      repoRoot,
      checkpointId,
      ref,
      commitHash,
      mode: 'file',
      file: posixRelPath,
      fileAction,
      restoredFiles: fileAction === 'restored' ? [posixRelPath] : [],
      removedFiles: fileAction === 'removed' ? [posixRelPath] : [],
    };
  }

  const [trackedBeforeRes, untrackedBeforeRes, checkpointTreeRes] = await Promise.all([
    execGit(['ls-files', '-z'], { cwd: repoRoot }),
    execGit(['ls-files', '--others', '--exclude-standard', '-z'], { cwd: repoRoot }),
    execGit(['ls-tree', '-r', '--name-only', '-z', ref], { cwd: repoRoot }),
  ]);

  const parseNullList = (raw) =>
    raw
      .split('\u0000')
      .map((entry) => normalizePath(entry))
      .filter((entry) => entry.length > 0 && !isProtectedPath(entry));

  const beforeFiles = new Set([
    ...parseNullList(trackedBeforeRes.stdout),
    ...parseNullList(untrackedBeforeRes.stdout),
  ]);
  const checkpointFiles = parseNullList(checkpointTreeRes.stdout);
  const checkpointFileSet = new Set(checkpointFiles);

  await execGit(['read-tree', ref], { cwd: repoRoot });
  await execGit(['checkout-index', '-a', '-f'], { cwd: repoRoot });

  const removedFiles = [];
  for (const relPath of beforeFiles) {
    if (checkpointFileSet.has(relPath) || isProtectedPath(relPath)) {
      continue;
    }
    const nativeAbsPath = path.join(repoRoot, ...relPath.split('/'));
    await rm(nativeAbsPath, { force: true });
    await pruneEmptyParentDirs(path.dirname(nativeAbsPath), repoRoot);
    removedFiles.push(relPath);
  }

  removedFiles.sort();

  await appendAuditEntry(repoRoot, {
    action: 'rollback',
    agent: null,
    reason: `Rolled back working tree and index to checkpoint ${checkpointId}`,
    checkpointId,
    tier: null,
    decision: 'rollback',
    approvalNote: null,
    files: [...checkpointFiles, ...removedFiles],
    findings: [],
  });

  return {
    repoRoot,
    checkpointId,
    ref,
    commitHash,
    mode: 'full',
    file: null,
    fileAction: null,
    restoredFiles: checkpointFiles,
    removedFiles,
  };
}
