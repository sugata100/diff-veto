/**
 * Normalize a file path or glob pattern to POSIX `/` separators
 * with leading `./` and `/` prefixes removed.
 *
 * @param {string} input
 * @returns {string}
 */
export function normalizePath(input) {
  if (typeof input !== 'string') {
    return '';
  }

  let normalized = input.replaceAll('\\', '/').replace(/\/+/g, '/');
  while (normalized.startsWith('./') || normalized.startsWith('/')) {
    if (normalized.startsWith('./')) {
      normalized = normalized.slice(2);
    } else {
      normalized = normalized.slice(1);
    }
  }

  return normalized;
}

/**
 * Normalize a glob pattern and collapse redundant globstar/globstar segments.
 *
 * @param {string} pattern
 * @returns {string}
 */
function normalizeGlobPattern(pattern) {
  let normalized = normalizePath(pattern);
  while (normalized.includes('**/**')) {
    normalized = normalized.replaceAll('**/**', '**');
  }
  return normalized;
}

/**
 * Compile a glob pattern supporting `*`, `**`, and `?` into a RegExp
 * that matches normalized POSIX paths.
 *
 * @param {string} pattern
 * @returns {RegExp}
 */
export function globToRegExp(pattern) {
  if (typeof pattern !== 'string') {
    throw new TypeError('Glob pattern must be a string.');
  }

  const normalized = normalizeGlobPattern(pattern);
  if (!normalized) {
    return /(?!)/;
  }

  let regex = '^';
  let i = 0;

  while (i < normalized.length) {
    const ch = normalized[i];

    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        let end = i + 2;
        while (normalized[end] === '*') {
          end += 1;
        }

        const prevIsSlashOrStart = i === 0 || normalized[i - 1] === '/';
        const nextIsSlash = normalized[end] === '/';
        const nextIsEnd = end === normalized.length;

        if (prevIsSlashOrStart && nextIsSlash) {
          regex += '(?:.*/)?';
          i = end + 1;
          continue;
        }

        if (prevIsSlashOrStart && nextIsEnd) {
          regex += '.*';
          i = end;
          continue;
        }

        regex += '.*';
        i = end;
        continue;
      }

      regex += '[^/]*';
      i += 1;
      continue;
    }

    if (ch === '?') {
      regex += '[^/]';
      i += 1;
      continue;
    }

    if (/[.+^${}()|[\]\\]/.test(ch)) {
      regex += `\\${ch}`;
    } else {
      regex += ch;
    }

    i += 1;
  }

  regex += '$';
  return new RegExp(regex);
}

/**
 * Test whether a file path matches a glob pattern.
 *
 * @param {string} filePath
 * @param {string} pattern
 * @returns {boolean}
 */
export function matchGlob(filePath, pattern) {
  const normalizedFile = normalizePath(filePath);
  const normalizedPattern = normalizeGlobPattern(pattern);

  if (!normalizedFile || !normalizedPattern) {
    return false;
  }

  return globToRegExp(normalizedPattern).test(normalizedFile);
}

/**
 * Return the first glob pattern matching `filePath`, or `null` if none match.
 *
 * @param {string} filePath
 * @param {string[]} patterns
 * @returns {string | null}
 */
export function findMatchingPattern(filePath, patterns) {
  const normalizedFile = normalizePath(filePath);
  if (!normalizedFile || !Array.isArray(patterns)) {
    return null;
  }

  for (const pattern of patterns) {
    if (typeof pattern === 'string' && matchGlob(normalizedFile, pattern)) {
      return pattern;
    }
  }

  return null;
}

/**
 * Test whether a file path matches any glob pattern in an array.
 *
 * @param {string} filePath
 * @param {string[]} patterns
 * @returns {boolean}
 */
export function matchAnyGlob(filePath, patterns) {
  return findMatchingPattern(filePath, patterns) !== null;
}
