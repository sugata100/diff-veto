import { execFile } from 'node:child_process';
import {
  copyFile,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rm,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { analyzeAiGuardDiff } from './aiGuard.js';
import { findMatchingPattern, normalizePath } from './glob.js';
import { createDefaultPolicy, loadPolicy, validatePolicy } from './policy.js';
import { analyzeReachability, detectReachabilityLanguage } from './reachability.js';
import { redactSecrets, scanDiffs } from './riskScanner.js';

const execFileAsync = promisify(execFile);

const DEFAULT_MAX_FILES = 2000;
const DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES = 50 * 1024 * 1024;
const DEFAULT_CLONE_TIMEOUT_MS = 60_000;
const MAX_GIT_BUFFER_BYTES = 20 * 1024 * 1024;
const BINARY_CHECK_BYTES = 8192;

const SKIP_DIR_NAMES = new Set(['.git', 'node_modules', '.diff-veto', 'coverage']);

const SCP_LIKE_GIT_URL_RE = /^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):[A-Za-z0-9._/+-]+(?:\.git)?$/;
const UNSAFE_CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const PRIVATE_IPV4_RE =
  /^(?:127\.|10\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/;

/**
 * Error thrown when sandbox target validation, isolation, or scanning fails.
 */
export class SandboxError extends Error {
  constructor(message, { cause, code } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'SandboxError';
    this.code = code || 'SANDBOX_ERROR';
  }
}

function isDisallowedHost(hostname) {
  const lower = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!lower) {
    return true;
  }
  if (lower === 'localhost' || lower.endsWith('.localhost') || lower === '::1') {
    return true;
  }
  if (PRIVATE_IPV4_RE.test(lower)) {
    return true;
  }
  if (lower === 'metadata.google.internal' || lower === 'metadata.internal') {
    return true;
  }
  return false;
}

/**
 * Build a minimal sanitized environment for Git clone subprocesses.
 * Strips host credentials/API tokens while preserving cross-platform and Termux runtime paths.
 *
 * @param {NodeJS.ProcessEnv} [baseEnv]
 * @returns {NodeJS.ProcessEnv}
 */
export function buildSanitizedGitEnv(baseEnv = process.env) {
  const env = {};
  const allowKeys = [
    'PATH',
    'Path',
    'HOME',
    'USERPROFILE',
    'TMPDIR',
    'TEMP',
    'TMP',
    'PREFIX',
    'SystemRoot',
    'SYSTEMROOT',
    'ComSpec',
    'COMSPEC',
    'LANG',
    'LC_ALL',
    'SSL_CERT_FILE',
    'SSL_CERT_DIR',
  ];

  for (const key of allowKeys) {
    if (typeof baseEnv[key] === 'string' && baseEnv[key].length > 0) {
      env[key] = baseEnv[key];
    }
  }

  env.GIT_TERMINAL_PROMPT = '0';
  env.GIT_CONFIG_NOSYSTEM = '1';
  env.GIT_CONFIG_GLOBAL = os.devNull;
  env.GIT_LFS_SKIP_SMUDGE = '1';
  env.GIT_ASKPASS = '';
  env.GCM_INTERACTIVE = 'never';
  return env;
}

/**
 * Validate a local path or remote Git URL before creating a sandbox.
 * Rejects malformed flags, control chars, unsafe schemes (`ext::`, `file://`, `http://`),
 * embedded credentials, localhost/private metadata hosts, and escapes outside `allowedBaseDir`.
 *
 * @param {string} rawTarget
 * @param {{ cwd?: string, allowedBaseDir?: string | null }} [options]
 * @returns {{ type: 'remote-url' | 'local-path', target: string }}
 */
export function validateScanTarget(rawTarget, { cwd = process.cwd(), allowedBaseDir = null } = {}) {
  if (typeof rawTarget !== 'string' || rawTarget.trim().length === 0) {
    throw new SandboxError('Scan target must be a non-empty local path or remote Git URL.', {
      code: 'SANDBOX_INVALID_TARGET',
    });
  }

  const trimmed = rawTarget.trim();

  if (UNSAFE_CONTROL_CHAR_RE.test(trimmed)) {
    throw new SandboxError('Scan target contains invalid control characters.', {
      code: 'SANDBOX_INVALID_TARGET',
    });
  }

  if (trimmed.startsWith('-')) {
    throw new SandboxError(`Scan target must not start with "-": "${trimmed}".`, {
      code: 'SANDBOX_INVALID_TARGET',
    });
  }

  const lower = trimmed.toLowerCase();
  if (lower.startsWith('ext::') || lower.includes('::')) {
    throw new SandboxError('Unsafe Git transport scheme rejected.', {
      code: 'SANDBOX_UNSAFE_URL',
    });
  }

  if (lower.startsWith('file://') || lower.startsWith('ftp://') || lower.startsWith('javascript:') || lower.startsWith('data:')) {
    throw new SandboxError('Unsupported or unsafe URL scheme rejected; pass a local directory path or https/ssh Git URL.', {
      code: 'SANDBOX_UNSAFE_URL',
    });
  }

  if (lower.startsWith('http://')) {
    throw new SandboxError('Cleartext http:// Git URLs are rejected; use https:// or ssh://.', {
      code: 'SANDBOX_UNSAFE_URL',
    });
  }

  if (lower.startsWith('https://') || lower.startsWith('ssh://')) {
    const schemeEnd = trimmed.indexOf('://');
    const pathStart = trimmed.indexOf('/', schemeEnd + 3);
    const rawUrlPath = pathStart === -1 ? '' : trimmed.slice(pathStart);
    if (rawUrlPath.split('/').includes('..')) {
      throw new SandboxError('Malformed remote Git repository path.', {
        code: 'SANDBOX_INVALID_URL',
      });
    }

    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch (err) {
      throw new SandboxError(`Malformed remote Git URL: "${redactSecrets(trimmed)}".`, {
        cause: err,
        code: 'SANDBOX_INVALID_URL',
      });
    }

    if (parsed.username || parsed.password) {
      if (!(parsed.protocol === 'ssh:' && parsed.username === 'git' && !parsed.password)) {
        throw new SandboxError('Remote Git URLs must not embed credentials or tokens.', {
          code: 'SANDBOX_UNSAFE_URL',
        });
      }
    }

    if (isDisallowedHost(parsed.hostname)) {
      throw new SandboxError(`Remote host "${parsed.hostname}" is disallowed for sandboxed cloning.`, {
        code: 'SANDBOX_UNSAFE_URL',
      });
    }

    if (!parsed.pathname || parsed.pathname === '/' || parsed.pathname.includes('..')) {
      throw new SandboxError('Malformed remote Git repository path.', {
        code: 'SANDBOX_INVALID_URL',
      });
    }

    return { type: 'remote-url', target: trimmed };
  }

  const scpMatch = SCP_LIKE_GIT_URL_RE.exec(trimmed);
  if (scpMatch) {
    if (isDisallowedHost(scpMatch[1]) || trimmed.includes('..')) {
      throw new SandboxError(`Remote SCP-style Git URL rejected: "${redactSecrets(trimmed)}".`, {
        code: 'SANDBOX_UNSAFE_URL',
      });
    }
    return { type: 'remote-url', target: trimmed };
  }

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    throw new SandboxError('Unsupported remote URL scheme rejected; use https:// or ssh://.', {
      code: 'SANDBOX_UNSAFE_URL',
    });
  }

  const resolvedPath = path.resolve(cwd, trimmed);
  if (allowedBaseDir) {
    const resolvedBase = path.resolve(allowedBaseDir);
    let realBase = resolvedBase;
    let realTarget = resolvedPath;
    try {
      realBase = fs.realpathSync(resolvedBase);
    } catch {
      // Base may not exist yet in unit tests; fall back to lexical resolvedBase
    }
    try {
      realTarget = fs.realpathSync(resolvedPath);
    } catch {
      // Target may not exist yet; fall back to lexical resolvedPath
    }
    const rel = path.relative(realBase, realTarget);
    if (rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
      throw new SandboxError(
        `Local scan path escapes allowed base directory (${realBase}).`,
        { code: 'SANDBOX_PATH_TRAVERSAL' },
      );
    }
  }

  return { type: 'local-path', target: resolvedPath };
}

async function cloneRemoteRepoIntoSandbox({
  url,
  repoDir,
  emptyHooksDir,
  depth = 1,
  timeoutMs = DEFAULT_CLONE_TIMEOUT_MS,
}) {
  const safeDepth = Number.isInteger(depth) && depth >= 1 && depth <= 10 ? depth : 1;
  const env = buildSanitizedGitEnv();

  const args = [
    '-c', `core.hooksPath=${emptyHooksDir}`,
    '-c', 'core.fsmonitor=false',
    '-c', 'core.autocrlf=false',
    '-c', 'core.symlinks=false',
    '-c', 'core.pager=cat',
    '-c', 'protocol.ext.allow=never',
    '-c', 'protocol.file.allow=never',
    '-c', 'protocol.http.allow=never',
    '-c', 'credential.helper=',
    '-c', 'transfer.fsckObjects=true',
    '-c', 'submodule.recurse=false',
    '-c', 'filter.lfs.smudge=',
    '-c', 'filter.lfs.process=',
    '-c', 'diff.external=',
    'clone',
    '--depth', String(safeDepth),
    '--no-tags',
    '--no-recurse-submodules',
    '--single-branch',
    '--',
    url,
    repoDir,
  ];

  try {
    await execFileAsync('git', args, {
      cwd: path.dirname(repoDir),
      env,
      timeout: timeoutMs,
      maxBuffer: MAX_GIT_BUFFER_BYTES,
      encoding: 'utf8',
      windowsHide: true,
    });
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new SandboxError('Git CLI ("git") was not found in PATH.', {
        cause: err,
        code: 'GIT_NOT_FOUND',
      });
    }
    const detail = redactSecrets((err?.stderr || err?.message || 'Clone failed').trim());
    throw new SandboxError(`Sandboxed git clone failed: ${detail}`, {
      cause: err,
      code: 'SANDBOX_CLONE_FAILED',
    });
  }
}

async function copyLocalRepoIntoSandbox({
  sourceDir,
  repoDir,
  maxFiles = DEFAULT_MAX_FILES,
  maxFileBytes = DEFAULT_MAX_FILE_BYTES,
  maxTotalBytes = DEFAULT_MAX_TOTAL_BYTES,
}) {
  let sourceStat;
  try {
    sourceStat = await lstat(sourceDir);
  } catch (err) {
    throw new SandboxError(`Local target directory does not exist: ${sourceDir}`, {
      cause: err,
      code: 'SANDBOX_DIR_NOT_FOUND',
    });
  }

  if (sourceStat.isSymbolicLink() || !sourceStat.isDirectory()) {
    throw new SandboxError(`Local target must be a real directory (not a file or symlink): ${sourceDir}`, {
      code: 'SANDBOX_NOT_A_DIRECTORY',
    });
  }

  const realSource = await realpath(sourceDir);
  await mkdir(repoDir, { recursive: true });

  const stats = {
    copiedFiles: 0,
    totalBytes: 0,
    skippedSymlinks: 0,
    skippedOversized: 0,
  };

  const walkCopy = async (currentSrc, currentDst) => {
    const entries = await readdir(currentSrc, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      if (SKIP_DIR_NAMES.has(entry.name)) {
        continue;
      }

      const srcEntryPath = path.join(currentSrc, entry.name);
      const dstEntryPath = path.join(currentDst, entry.name);
      const entryStat = await lstat(srcEntryPath);

      if (entryStat.isSymbolicLink()) {
        stats.skippedSymlinks += 1;
        continue;
      }

      if (entryStat.isDirectory()) {
        await mkdir(dstEntryPath, { recursive: true });
        await walkCopy(srcEntryPath, dstEntryPath);
        continue;
      }

      if (!entryStat.isFile()) {
        continue;
      }

      if (stats.copiedFiles >= maxFiles) {
        throw new SandboxError(
          `Sandbox file limit exceeded (${maxFiles} files). Narrow the target or raise maxFiles.`,
          { code: 'SANDBOX_LIMIT_EXCEEDED' },
        );
      }

      if (entryStat.size > maxFileBytes || stats.totalBytes + entryStat.size > maxTotalBytes) {
        stats.skippedOversized += 1;
        continue;
      }

      // Ensure resolved path remains inside realSource
      const resolvedEntry = await realpath(srcEntryPath);
      const rel = path.relative(realSource, resolvedEntry);
      if (rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
        stats.skippedSymlinks += 1;
        continue;
      }

      await copyFile(srcEntryPath, dstEntryPath);
      stats.copiedFiles += 1;
      stats.totalBytes += entryStat.size;
    }
  };

  await walkCopy(realSource, repoDir);
  return stats;
}

async function collectSandboxTextFiles({
  repoDir,
  maxFiles = DEFAULT_MAX_FILES,
  maxFileBytes = DEFAULT_MAX_FILE_BYTES,
}) {
  const files = [];
  let skippedSymlinks = 0;
  let skippedBinary = 0;
  let skippedOversized = 0;

  const walk = async (currentDir) => {
    const entries = await readdir(currentDir, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      if (SKIP_DIR_NAMES.has(entry.name)) {
        continue;
      }

      const absPath = path.join(currentDir, entry.name);
      const info = await lstat(absPath);

      if (info.isSymbolicLink()) {
        skippedSymlinks += 1;
        continue;
      }

      if (info.isDirectory()) {
        await walk(absPath);
        continue;
      }

      if (!info.isFile()) {
        continue;
      }

      if (files.length >= maxFiles) {
        break;
      }

      const relPath = normalizePath(path.relative(repoDir, absPath));
      if (info.size > maxFileBytes) {
        skippedOversized += 1;
        files.push({ path: relPath, binary: true, content: null });
        continue;
      }

      const buf = await readFile(absPath);
      let isBinary = false;
      const checkLen = Math.min(buf.length, BINARY_CHECK_BYTES);
      for (let i = 0; i < checkLen; i += 1) {
        if (buf[i] === 0) {
          isBinary = true;
          break;
        }
      }

      if (isBinary) {
        skippedBinary += 1;
        files.push({ path: relPath, binary: true, content: null });
        continue;
      }

      files.push({ path: relPath, binary: false, content: buf.toString('utf8') });
    }
  };

  await walk(repoDir);
  return { files, skippedSymlinks, skippedBinary, skippedOversized };
}

function splitTextLines(content) {
  if (!content) {
    return [];
  }
  const lines = content.split(/\r?\n/);
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

function sanitizeReachabilityPath(entry) {
  const safeEntry = entry && typeof entry === 'object' ? entry : {};
  const trace = Array.isArray(safeEntry.trace) ? safeEntry.trace : [];
  return {
    ...safeEntry,
    message: redactSecrets(safeEntry.message ?? ''),
    source: {
      ...(safeEntry.source ?? {}),
      expression: redactSecrets(safeEntry.source?.expression ?? ''),
    },
    sink: {
      ...(safeEntry.sink ?? {}),
      callee: redactSecrets(safeEntry.sink?.callee ?? ''),
    },
    trace: trace.map((step) => ({
      ...(step ?? {}),
      detail: redactSecrets(step?.detail ?? ''),
    })),
    regressionTestStub: redactSecrets(safeEntry.regressionTestStub ?? ''),
  };
}

/**
 * Shallow-clone a remote Git URL or copy a local directory into an isolated temp sandbox,
 * neutralize hooks/lifecycle execution, run static policy/diff/AI-guard/reachability analysis,
 * and always remove the temp sandbox in `finally` unless `keepSandbox` is `true`.
 *
 * @param {{
 *   target: string,
 *   policyPath?: string | null,
 *   cwd?: string,
 *   allowedBaseDir?: string | null,
 *   strict?: boolean,
 *   aiGuard?: boolean,
 *   keepSandbox?: boolean,
 *   depth?: number,
 *   maxFiles?: number,
 *   maxFileBytes?: number,
 *   maxTotalBytes?: number,
 *   cloneTimeoutMs?: number,
 *   version?: string
 * }} options
 */
export async function runSandboxScan(options) {
  const {
    target,
    policyPath = null,
    cwd = process.cwd(),
    allowedBaseDir = null,
    strict = false,
    aiGuard = false,
    keepSandbox = false,
    depth = 1,
    maxFiles = DEFAULT_MAX_FILES,
    maxFileBytes = DEFAULT_MAX_FILE_BYTES,
    maxTotalBytes = DEFAULT_MAX_TOTAL_BYTES,
    cloneTimeoutMs = DEFAULT_CLONE_TIMEOUT_MS,
    version = '1.3.2',
  } = options || {};

  const validated = validateScanTarget(target, { cwd, allowedBaseDir });

  // Load explicit policy before cloning so invalid policy fails fast
  let preloadedPolicy = null;
  if (policyPath) {
    preloadedPolicy = await loadPolicy({
      repoRoot: cwd,
      dir: cwd,
      policyPath,
      cwd,
    });
  }

  const sandboxRoot = await mkdtemp(path.join(os.tmpdir(), 'diff-veto-sandbox-'));
  const emptyHooksDir = path.join(sandboxRoot, 'empty-hooks');
  const repoDir = path.join(sandboxRoot, 'repo');

  let cleanedUp = false;
  let skippedSymlinks = 0;

  try {
    await mkdir(emptyHooksDir, { recursive: true });

    if (validated.type === 'remote-url') {
      await cloneRemoteRepoIntoSandbox({
        url: validated.target,
        repoDir,
        emptyHooksDir,
        depth,
        timeoutMs: cloneTimeoutMs,
      });
    } else {
      const copyStats = await copyLocalRepoIntoSandbox({
        sourceDir: validated.target,
        repoDir,
        maxFiles,
        maxFileBytes,
        maxTotalBytes,
      });
      skippedSymlinks += copyStats.skippedSymlinks;
    }

    const loadedPolicy = preloadedPolicy
      ? preloadedPolicy
      : await loadPolicy({
          repoRoot: repoDir,
          dir: repoDir,
          policyPath: null,
          cwd,
        });
    const policy = validatePolicy(loadedPolicy.policy || createDefaultPolicy());
    const disabled = new Set(policy.disabledRules || []);

    const collected = await collectSandboxTextFiles({ repoDir, maxFiles, maxFileBytes });
    skippedSymlinks += collected.skippedSymlinks;

    const findings = [];
    const syntheticDiffs = [];
    const reachabilityPaths = [];

    for (const file of collected.files) {
      if (!disabled.has('path.deny')) {
        const allowMatch = findMatchingPattern(file.path, policy.allow);
        if (allowMatch === null) {
          const denyMatch = findMatchingPattern(file.path, policy.deny);
          if (denyMatch !== null) {
            findings.push({
              ruleId: 'path.deny',
              severity: 'BLOCKED',
              category: 'path',
              file: file.path,
              line: null,
              pattern: denyMatch,
              message: `File "${file.path}" matches deny pattern "${denyMatch}"`,
              snippet: '',
            });
          }
        }
      }

      if (file.binary || file.content === null) {
        continue;
      }

      const rawLines = splitTextLines(file.content);
      syntheticDiffs.push({
        file: file.path,
        added: rawLines.map((text, idx) => ({ line: idx + 1, text })),
        removed: [],
      });

      if (detectReachabilityLanguage(file.path)) {
        const reach = await analyzeReachability({
          filePath: file.path,
          content: file.content,
        });
        if (reach.supported && reach.paths.length > 0) {
          for (const reachPath of reach.paths) {
            if (!disabled.has(reachPath.ruleId)) {
              reachabilityPaths.push(sanitizeReachabilityPath(reachPath));
            }
          }
        }
      }
    }

    const lineFindings = scanDiffs(syntheticDiffs, policy);
    findings.push(...lineFindings);

    if (aiGuard) {
      const aiEntries = syntheticDiffs.map((entry) => ({
        filePath: entry.file,
        addedLines: entry.added.map((l) => ({ lineNumber: l.line, content: l.text })),
      }));
      for (const aiFinding of analyzeAiGuardDiff(aiEntries)) {
        if (disabled.has(aiFinding.ruleId)) {
          continue;
        }
        findings.push({
          ruleId: aiFinding.ruleId,
          severity:
            aiFinding.severity === 'high'
              ? 'HIGH'
              : aiFinding.severity === 'medium'
                ? 'MEDIUM'
                : 'LOW',
          aiGuardSeverity: aiFinding.severity,
          category: 'ai-guard',
          file: aiFinding.filePath,
          filePath: aiFinding.filePath,
          line: aiFinding.lineNumber,
          lineNumber: aiFinding.lineNumber,
          pattern: null,
          message: redactSecrets(aiFinding.message),
          snippet: redactSecrets(aiFinding.snippet),
          evidence: redactSecrets(aiFinding.evidence),
        });
      }
    }

    // Surface unsanitized high/medium reachability paths cleanly inside findings summary
    let reachabilityHigh = 0;
    let reachabilityMedium = 0;
    let reachabilitySanitized = 0;
    for (const rPath of reachabilityPaths) {
      if (rPath.sanitizerPresent) {
        reachabilitySanitized += 1;
      }
      if (rPath.confidence === 'high') {
        reachabilityHigh += 1;
      } else if (rPath.confidence === 'medium') {
        reachabilityMedium += 1;
      }
      findings.push({
        ruleId: rPath.ruleId,
        severity:
          rPath.severity === 'high'
            ? 'HIGH'
            : rPath.severity === 'medium'
              ? 'MEDIUM'
              : 'LOW',
        category: 'reachability',
        file: rPath.filePath,
        filePath: rPath.filePath,
        line: rPath.line,
        symbol: rPath.affectedSymbol,
        pattern: null,
        confidence: rPath.confidence,
        impact: rPath.impact,
        sanitizerPresent: rPath.sanitizerPresent,
        message: rPath.message,
        snippet: '',
      });
    }

    let blockedCount = 0;
    let highCount = 0;
    let mediumCount = 0;
    let lowCount = 0;
    for (const finding of findings) {
      if (finding.severity === 'BLOCKED') blockedCount += 1;
      else if (finding.severity === 'HIGH') highCount += 1;
      else if (finding.severity === 'MEDIUM') mediumCount += 1;
      else if (finding.severity === 'LOW') lowCount += 1;
    }

    const risk =
      blockedCount > 0
        ? 'BLOCKED'
        : highCount > 0
          ? 'HIGH'
          : mediumCount > 0
            ? 'MEDIUM'
            : 'LOW';

    const allowed = risk === 'LOW' || (risk === 'MEDIUM' && !strict);
    const exitCode = allowed ? 0 : 1;

    return {
      version,
      target: redactSecrets(validated.target),
      targetType: validated.type,
      policySource: loadedPolicy.source,
      policyPath: loadedPolicy.policyPath,
      strict: Boolean(strict),
      aiGuard: Boolean(aiGuard),
      risk,
      allowed,
      exitCode,
      sandbox: {
        sandboxDir: keepSandbox ? sandboxRoot : null,
        cleanedUp: !keepSandbox,
        hooksNeutralized: true,
        gitMetadataStripped: validated.type === 'local-path',
        lifecycleScriptsExecuted: false,
        filesScanned: collected.files.length,
        skippedSymlinks,
        skippedBinary: collected.skippedBinary,
        skippedOversized: collected.skippedOversized,
      },
      summary: {
        filesScanned: collected.files.length,
        blockedCount,
        highCount,
        mediumCount,
        lowCount,
        totalFindings: findings.length,
        reachabilityCount: reachabilityPaths.length,
        reachabilityHighCount: reachabilityHigh,
        reachabilityMediumCount: reachabilityMedium,
        reachabilitySanitizedCount: reachabilitySanitized,
      },
      findings,
      reachabilityPaths,
    };
  } finally {
    if (!keepSandbox) {
      await rm(sandboxRoot, { recursive: true, force: true }).catch(() => {});
      cleanedUp = true;
    }
    void cleanedUp;
  }
}
