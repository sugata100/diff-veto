import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execGit } from './git.js';
import { validateScanTarget } from './sandboxScanner.js';
import { inspectManifests, scanFileContents, scanWorkflowFile } from './vulnRules.js';

const MAX_FILE_BYTES = 512 * 1024;
const MAX_FILES = 2000;

function isRemoteUrl(target) {
  return /^(?:https?|ssh|git):\/\//i.test(target) || /^git@[^:]+:.+/.test(target);
}

function collectFiles(rootDir, baseDir, out) {
  if (out.length >= MAX_FILES) return;
  for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
    if (out.length >= MAX_FILES) break;
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    if (entry.isSymbolicLink()) continue;

    const fullPath = path.join(baseDir, entry.name);
    try { validateScanTarget(fullPath, { allowedBaseDir: rootDir }); } catch { continue; }
    const real = fs.realpathSync(fullPath);
    if (real !== rootDir && !real.startsWith(rootDir + path.sep)) continue;

    if (entry.isDirectory()) {
      collectFiles(rootDir, fullPath, out);
    } else if (entry.isFile()) {
      const stat = fs.statSync(fullPath);
      if (stat.size <= MAX_FILE_BYTES) {
        out.push(path.relative(rootDir, fullPath));
      }
    }
  }
}

export async function scanRepositoryTarget(target, options = {}) {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'diff-veto-scan-'));
  const cloneDir = path.join(tempRoot, 'repo');
  const findings = [];

  try {
    if (isRemoteUrl(target)) {
      await execGit(
        [
          '-c', 'core.hooksPath=/dev/null',
          '-c', 'core.symlinks=false',
          '-c', 'protocol.file.allow=never',
          'clone', '--depth', '1', '--no-tags', target, cloneDir,
        ],
        { cwd: tempRoot }
      );
    } else {
      const resolved = fs.realpathSync(path.resolve(target));
      fs.cpSync(resolved, cloneDir, {
        recursive: true,
        dereference: false,
        filter: (src) => path.basename(src) !== '.git' && path.basename(src) !== 'node_modules',
      });
    }

    const repoReal = fs.realpathSync(cloneDir);
    findings.push(...inspectManifests(repoReal));

    const files = [];
    collectFiles(repoReal, repoReal, files);

    for (const rel of files) {
      const raw = fs.readFileSync(path.join(repoReal, rel), 'utf8');
      if (raw.includes('\0')) continue;
      findings.push(...scanFileContents(rel, raw), ...scanWorkflowFile(rel, raw));
    }

    return {
      target,
      fileCount: files.length,
      findings,
      clean: findings.length === 0,
    };
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}
