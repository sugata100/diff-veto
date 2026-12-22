import { lstat, readFile } from 'node:fs/promises';
import path from 'node:path';
import {
  assertGitRepo,
  EMPTY_TREE_HASH,
  execGit,
  hasHeadCommit,
  parsePorcelainZ,
} from './git.js';
import { normalizePath } from './glob.js';

const BINARY_CHECK_BYTES = 8192;
const MAX_UNTRACKED_DIFF_BYTES = 20 * 1024 * 1024;
const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

function isInternalDiffVetoPath(posixPath) {
  return posixPath === '.diff-veto' || posixPath.startsWith('.diff-veto/');
}

function stripTrailingCR(line) {
  return line.endsWith('\r') ? line.slice(0, -1) : line;
}

function unquoteGitPath(raw) {
  if (!raw.startsWith('"') || !raw.endsWith('"')) {
    return raw;
  }

  const inner = raw.slice(1, -1);
  let out = '';
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === '\\' && i + 1 < inner.length) {
      const next = inner[i + 1];
      if (next === 'n') {
        out += '\n';
      } else if (next === 't') {
        out += '\t';
      } else if (next === 'r') {
        out += '\r';
      } else {
        out += next;
      }
      i += 1;
    } else {
      out += ch;
    }
  }
  return out;
}

function parseDiffHeaderPath(rawValue, expectedPrefix) {
  const trimmed = rawValue.endsWith('\t') ? rawValue.slice(0, -1) : rawValue;
  if (trimmed === '/dev/null') {
    return null;
  }

  let unquoted = unquoteGitPath(trimmed);
  if (unquoted.startsWith(expectedPrefix)) {
    unquoted = unquoted.slice(expectedPrefix.length);
  }
  return normalizePath(unquoted);
}

function isPackageJsonPath(posixPath) {
  const normalized = normalizePath(posixPath);
  return normalized === 'package.json' || normalized.endsWith('/package.json');
}

export function findPackageJsonDependencyRanges(content) {
  if (typeof content !== 'string' || content.length === 0) {
    return [];
  }

  const ranges = [];
  let line = 1;
  let depth = 0;
  let inString = false;
  let escaped = false;
  let currentString = '';
  let lastKeyAtDepth1 = null;
  let expectColon = false;
  let pendingSection = null;
  let activeSection = null;

  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i];

    if (ch === '\n') {
      line += 1;
      escaped = false;
      continue;
    }

    if (inString) {
      if (escaped) {
        currentString += ch;
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
        if (depth === 1 && !expectColon && !pendingSection) {
          lastKeyAtDepth1 = currentString;
          expectColon = true;
        } else if (depth === 1 && pendingSection) {
          pendingSection = null;
        }
      } else {
        currentString += ch;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      currentString = '';
    } else if (ch === ':') {
      if (depth === 1 && expectColon) {
        expectColon = false;
        if (lastKeyAtDepth1 === 'dependencies' || lastKeyAtDepth1 === 'devDependencies') {
          pendingSection = lastKeyAtDepth1;
        }
        lastKeyAtDepth1 = null;
      }
    } else if (ch === '{') {
      depth += 1;
      if (depth === 2 && pendingSection) {
        activeSection = {
          section: pendingSection,
          startLine: line,
          endLine: line,
        };
        pendingSection = null;
      }
    } else if (ch === '}') {
      if (activeSection && depth === 2) {
        activeSection.endLine = line;
        ranges.push(activeSection);
        activeSection = null;
      }
      depth = Math.max(0, depth - 1);
      if (depth === 1) {
        expectColon = false;
        lastKeyAtDepth1 = null;
        pendingSection = null;
      }
    } else if (ch === ',') {
      if (depth === 1) {
        expectColon = false;
        lastKeyAtDepth1 = null;
        pendingSection = null;
      }
    } else if (!/\s/.test(ch)) {
      if (depth === 1 && pendingSection) {
        pendingSection = null;
      }
    }
  }

  if (activeSection) {
    activeSection.endLine = line;
    ranges.push(activeSection);
  }

  return ranges;
}

export function parseUnifiedDiff(diffText) {
  if (!diffText) {
    return [];
  }

  const rawLines = diffText.split('\n');
  const results = [];

  let currentOldFile = null;
  let currentNewFile = null;
  let currentEntry = null;
  let currentBinary = false;

  let oldLine = 0;
  let newLine = 0;
  let oldRemaining = 0;
  let newRemaining = 0;

  const ensureEntry = () => {
    if (currentEntry) {
      return currentEntry;
    }
    const targetFile = currentNewFile || currentOldFile;
    if (!targetFile) {
      return null;
    }
    currentEntry = {
      file: targetFile,
      added: [],
      removed: [],
    };
    return currentEntry;
  };

  const flushCurrent = () => {
    if (currentEntry && !currentBinary) {
      if (currentEntry.added.length > 0 || currentEntry.removed.length > 0) {
        results.push(currentEntry);
      }
    }
    currentOldFile = null;
    currentNewFile = null;
    currentEntry = null;
    currentBinary = false;
    oldLine = 0;
    newLine = 0;
    oldRemaining = 0;
    newRemaining = 0;
  };

  for (let i = 0; i < rawLines.length; i += 1) {
    const line = stripTrailingCR(rawLines[i]);

    if (oldRemaining > 0 || newRemaining > 0) {
      if (line.startsWith('\\ ')) {
        continue;
      }
      if (line.startsWith('-') && oldRemaining > 0) {
        if (!currentBinary) {
          const entry = ensureEntry();
          if (entry) {
            entry.removed.push({ line: oldLine, text: line.slice(1) });
          }
        }
        oldLine += 1;
        oldRemaining -= 1;
        continue;
      }
      if (line.startsWith('+') && newRemaining > 0) {
        if (!currentBinary) {
          const entry = ensureEntry();
          if (entry) {
            entry.added.push({ line: newLine, text: line.slice(1) });
          }
        }
        newLine += 1;
        newRemaining -= 1;
        continue;
      }
      if (line.startsWith(' ') && oldRemaining > 0 && newRemaining > 0) {
        oldLine += 1;
        newLine += 1;
        oldRemaining -= 1;
        newRemaining -= 1;
        continue;
      }
      oldRemaining = 0;
      newRemaining = 0;
    }

    if (line.startsWith('diff --git ')) {
      flushCurrent();
      continue;
    }

    if (line.startsWith('Binary files ') || line === 'GIT binary patch') {
      currentBinary = true;
      continue;
    }

    if (line.startsWith('--- ')) {
      currentOldFile = parseDiffHeaderPath(line.slice(4), 'a/');
      continue;
    }

    if (line.startsWith('+++ ')) {
      currentNewFile = parseDiffHeaderPath(line.slice(4), 'b/');
      continue;
    }

    const hunkMatch = HUNK_HEADER_RE.exec(line);
    if (hunkMatch) {
      oldLine = Number.parseInt(hunkMatch[1], 10);
      oldRemaining = hunkMatch[2] === undefined ? 1 : Number.parseInt(hunkMatch[2], 10);
      newLine = Number.parseInt(hunkMatch[3], 10);
      newRemaining = hunkMatch[4] === undefined ? 1 : Number.parseInt(hunkMatch[4], 10);
      if (!currentBinary) {
        ensureEntry();
      }
    }
  }

  flushCurrent();
  return results;
}

async function readUntrackedFileDiff(repoRoot, posixRelPath) {
  const nativeRelPath = posixRelPath.split('/').join(path.sep);
  const absPath = path.join(repoRoot, nativeRelPath);

  let fileStat;
  try {
    fileStat = await lstat(absPath);
  } catch {
    return null;
  }

  if (!fileStat.isFile() || fileStat.size === 0 || fileStat.size > MAX_UNTRACKED_DIFF_BYTES) {
    return null;
  }

  let buf;
  try {
    buf = await readFile(absPath);
  } catch {
    return null;
  }

  const inspectLen = Math.min(buf.length, BINARY_CHECK_BYTES);
  for (let i = 0; i < inspectLen; i += 1) {
    if (buf[i] === 0) {
      return null;
    }
  }

  const text = buf.toString('utf8');
  const rawLines = text.split('\n');
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') {
    rawLines.pop();
  }

  const added = rawLines.map((rawLine, idx) => ({
    line: idx + 1,
    text: stripTrailingCR(rawLine),
  }));

  return {
    file: posixRelPath,
    added,
    removed: [],
    _rawContent: isPackageJsonPath(posixRelPath) ? text : null,
  };
}

function annotatePackageJsonLines(diffEntry, content) {
  if (!content || diffEntry.added.length === 0) {
    return;
  }
  const ranges = findPackageJsonDependencyRanges(content);
  if (ranges.length === 0) {
    return;
  }

  for (const addedLine of diffEntry.added) {
    for (const range of ranges) {
      if (addedLine.line >= range.startLine && addedLine.line <= range.endLine) {
        addedLine.dependencySection = range.section;
        break;
      }
    }
  }
}

async function readWorktreeText(repoRoot, posixRelPath) {
  const absPath = path.join(repoRoot, posixRelPath.split('/').join(path.sep));
  try {
    return await readFile(absPath, 'utf8');
  } catch {
    return null;
  }
}

async function readStagedText(repoRoot, posixRelPath) {
  try {
    const res = await execGit(['show', `:${posixRelPath}`], { cwd: repoRoot });
    return res.stdout;
  } catch {
    return null;
  }
}

async function execStagedUnifiedDiff(repoRoot) {
  const commonArgs = [
    '-c',
    'core.quotepath=false',
    'diff',
    '--cached',
    '-U0',
    '--no-ext-diff',
    '--no-color',
    '--src-prefix=a/',
    '--dst-prefix=b/',
  ];

  try {
    return await execGit(commonArgs, { cwd: repoRoot });
  } catch (err) {
    const headExists = await hasHeadCommit(repoRoot);
    if (!headExists) {
      return execGit(
        [
          '-c',
          'core.quotepath=false',
          'diff',
          '--cached',
          EMPTY_TREE_HASH,
          '-U0',
          '--no-ext-diff',
          '--no-color',
          '--src-prefix=a/',
          '--dst-prefix=b/',
        ],
        { cwd: repoRoot },
      );
    }
    throw err;
  }
}

function mergeFileDiffEntries(lists) {
  const byFile = new Map();

  for (const list of lists) {
    for (const entry of list) {
      if (isInternalDiffVetoPath(entry.file)) {
        continue;
      }
      let target = byFile.get(entry.file);
      if (!target) {
        target = {
          file: entry.file,
          added: [],
          removed: [],
          _addedKeys: new Set(),
          _removedKeys: new Set(),
        };
        byFile.set(entry.file, target);
      }

      for (const item of entry.added) {
        const key = `${item.line}\u0000${item.text}`;
        if (!target._addedKeys.has(key)) {
          target._addedKeys.add(key);
          const copy = { line: item.line, text: item.text };
          if (item.dependencySection) {
            copy.dependencySection = item.dependencySection;
          }
          target.added.push(copy);
        }
      }

      for (const item of entry.removed) {
        const key = `${item.line}\u0000${item.text}`;
        if (!target._removedKeys.has(key)) {
          target._removedKeys.add(key);
          target.removed.push({ line: item.line, text: item.text });
        }
      }
    }
  }

  return Array.from(byFile.values())
    .map((entry) => ({
      file: entry.file,
      added: entry.added.sort((a, b) => a.line - b.line),
      removed: entry.removed.sort((a, b) => a.line - b.line),
    }))
    .sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
}

export async function collectGitDiffs(dir = process.cwd(), { gitChanges = null } = {}) {
  const repoRoot = gitChanges?.repoRoot || (await assertGitRepo(dir)).repoRoot;

  if (gitChanges?.diffSource?.range) {
    const rangeSpec = gitChanges.diffSource.range;
    const baseArgs = [
      '-c',
      'core.quotepath=false',
      'diff',
      '-U0',
      '--no-ext-diff',
      '--no-color',
      '--src-prefix=a/',
      '--dst-prefix=b/',
    ];

    let rangeRes;
    try {
      rangeRes = await execGit([...baseArgs, rangeSpec], { cwd: repoRoot });
    } catch (err) {
      if (gitChanges.diffSource.mode === 'commit' && gitChanges.diffSource.commitSha) {
        rangeRes = await execGit(
          [...baseArgs, EMPTY_TREE_HASH, gitChanges.diffSource.commitSha],
          { cwd: repoRoot },
        );
      } else {
        throw err;
      }
    }

    const parsed = parseUnifiedDiff(rangeRes.stdout);
    const allowedFiles = Array.isArray(gitChanges.files)
      ? new Set(gitChanges.files.map((f) => f.path))
      : null;

    return parsed.filter((entry) => !allowedFiles || allowedFiles.has(entry.file));
  }

  if (gitChanges?.diffSource?.range) {
    const rangeSpec = gitChanges.diffSource.range;
    const baseArgs = [
      '-c',
      'core.quotepath=false',
      'diff',
      '-U0',
      '--no-ext-diff',
      '--no-color',
      '--src-prefix=a/',
      '--dst-prefix=b/',
    ];

    let rangeRes;
    try {
      rangeRes = await execGit([...baseArgs, rangeSpec], { cwd: repoRoot });
    } catch (err) {
      if (gitChanges.diffSource.mode === 'commit' && gitChanges.diffSource.commitSha) {
        rangeRes = await execGit(
          [...baseArgs, EMPTY_TREE_HASH, gitChanges.diffSource.commitSha],
          { cwd: repoRoot },
        );
      } else {
        throw err;
      }
    }

    const parsed = parseUnifiedDiff(rangeRes.stdout);
    const allowedFiles = Array.isArray(gitChanges.files)
      ? new Set(gitChanges.files.map((f) => f.path))
      : null;

    return parsed.filter((entry) => !allowedFiles || allowedFiles.has(entry.file));
  }

  const [unstagedRes, stagedRes, untrackedPaths] = await Promise.all([
    execGit(
      [
        '-c',
        'core.quotepath=false',
        'diff',
        '-U0',
        '--no-ext-diff',
        '--no-color',
        '--src-prefix=a/',
        '--dst-prefix=b/',
      ],
      { cwd: repoRoot },
    ),
    execStagedUnifiedDiff(repoRoot),
    gitChanges
      ? Promise.resolve(
          gitChanges.files
            .filter((f) => f.untracked && !isInternalDiffVetoPath(f.path))
            .map((f) => f.path),
        )
      : execGit(['status', '--porcelain=v1', '-z', '-uall'], { cwd: repoRoot }).then((res) =>
          parsePorcelainZ(res.stdout)
            .filter((entry) => entry.untracked && !isInternalDiffVetoPath(entry.path))
            .map((entry) => entry.path),
        ),
  ]);

  const unstagedDiffs = parseUnifiedDiff(unstagedRes.stdout).filter(
    (entry) => !isInternalDiffVetoPath(entry.file),
  );
  const stagedDiffs = parseUnifiedDiff(stagedRes.stdout).filter(
    (entry) => !isInternalDiffVetoPath(entry.file),
  );

  for (const entry of unstagedDiffs) {
    if (isPackageJsonPath(entry.file) && entry.added.length > 0) {
      const content = await readWorktreeText(repoRoot, entry.file);
      annotatePackageJsonLines(entry, content);
    }
  }

  for (const entry of stagedDiffs) {
    if (isPackageJsonPath(entry.file) && entry.added.length > 0) {
      const content = await readStagedText(repoRoot, entry.file);
      annotatePackageJsonLines(entry, content);
    }
  }

  const untrackedDiffs = [];
  for (const relPath of untrackedPaths) {
    const parsed = await readUntrackedFileDiff(repoRoot, relPath);
    if (parsed) {
      if (isPackageJsonPath(parsed.file) && parsed._rawContent) {
        annotatePackageJsonLines(parsed, parsed._rawContent);
      }
      untrackedDiffs.push({
        file: parsed.file,
        added: parsed.added,
        removed: parsed.removed,
      });
    }
  }

  return mergeFileDiffEntries([stagedDiffs, unstagedDiffs, untrackedDiffs]);
}
