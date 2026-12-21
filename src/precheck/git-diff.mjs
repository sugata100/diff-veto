import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

function unquotePorcelainPath(rawPath) {
  const trimmed = rawPath.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

export function readDiffHunks(dir) {
  const repoDir = resolve(dir || process.cwd());
  let diffText = '';

  for (const args of [
    ['diff', '--cached', '--unified=0', '--no-color'],
    ['diff', '--unified=0', '--no-color'],
  ]) {
    try {
      diffText = execFileSync('git', args, {
        cwd: repoDir,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      if (diffText.trim()) break;
    } catch {
      diffText = '';
    }
  }

  const files = new Map();
  let currentFile = null;
  let newLine = 0;

  for (const line of diffText.split('\n')) {
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim();
      if (!files.has(currentFile)) {
        files.set(currentFile, { file: currentFile, addedLines: [] });
      }
      continue;
    }

    if (line.startsWith('@@ ')) {
      const match = /\+(\d+)(?:,(\d+))?/.exec(line);
      newLine = match ? Number(match[1]) : 1;
      continue;
    }

    if (!currentFile) continue;

    if (line.startsWith('+') && !line.startsWith('+++')) {
      files.get(currentFile).addedLines.push({
        line: newLine,
        text: line.slice(1),
      });
      newLine++;
    } else if (!line.startsWith('-') && !line.startsWith('\\')) {
      newLine++;
    }
  }

  try {
    const status = execFileSync('git', ['status', '--porcelain', '-uall'], {
      cwd: repoDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    for (const raw of status.split('\n')) {
      if (!raw || raw.length < 4) continue;
      const code = raw.slice(0, 2);
      if (code !== '??') continue;
      const relPath = unquotePorcelainPath(raw.slice(3));
      if (!relPath || files.has(relPath)) continue;
      const absPath = resolve(repoDir, relPath);
      if (!existsSync(absPath)) continue;
      const content = readFileSync(absPath, 'utf8');
      files.set(relPath, {
        file: relPath,
        addedLines: content.split('\n').map((text, idx) => ({
          line: idx + 1,
          text,
        })),
      });
    }
  } catch {
    // Outside a git repo or git unavailable
  }

  return [...files.values()];
}
