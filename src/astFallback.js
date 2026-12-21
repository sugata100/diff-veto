import { matchAnyGlob, normalizePath } from './glob.js';

const EXTENSION_TO_LANGUAGE = new Map([
  ['.js', 'javascript'],
  ['.mjs', 'javascript'],
  ['.cjs', 'javascript'],
  ['.jsx', 'javascript'],
  ['.ts', 'typescript'],
  ['.mts', 'typescript'],
  ['.cts', 'typescript'],
  ['.tsx', 'tsx'],
]);

const AST_TEST_FILE_GLOBS = Object.freeze([
  '**/*.test.*',
  '**/*.spec.*',
  '**/__tests__/**',
  '**/test/**',
  '**/tests/**',
]);

const SECURITY_KEYWORDS = Object.freeze([
  'auth',
  'admin',
  'role',
  'perm',
  'token',
  'session',
  'verify',
  'valid',
  'sanitize',
  'escape',
  'allow',
  'deny',
  'policy',
  'csrf',
  'signature',
  '401',
  '403',
]);

const STRICT_EXPECT_MATCHERS = new Set([
  'toEqual',
  'toStrictEqual',
  'toBe',
  'toThrow',
  'rejects',
]);

const STRICT_ASSERT_MATCHERS = new Set([
  'strictEqual',
  'deepStrictEqual',
  'rejects',
  'throws',
]);

const LOOSE_EXPECT_MATCHERS = new Set(['toBeTruthy', 'toBeDefined', 'anything']);
const LOOSE_ASSERT_MATCHERS = new Set(['ok']);

const ACTIVE_TEST_CALLEES = new Set(['it', 'test']);
const ACTIVE_SUITE_CALLEES = new Set(['describe']);
const SKIPPED_TEST_CALLEES = new Set(['xit', 'xtest']);
const SKIPPED_SUITE_CALLEES = new Set(['xdescribe']);

const CONTROL_KEYWORDS = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'with',
  'do',
  'return',
  'throw',
  'else',
]);

const CLASS_METHOD_MODIFIERS = new Set([
  'public',
  'private',
  'protected',
  'static',
  'readonly',
  'override',
  'abstract',
  'async',
  'get',
  'set',
  'declare',
]);

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'delete',
  'void',
  'typeof',
  'in',
  'of',
  'instanceof',
  'new',
  'yield',
  'await',
  'else',
  'do',
  'export',
  'default',
]);

const REGEX_PRECEDING_PUNCT = new Set([
  '(',
  '[',
  '{',
  ',',
  ';',
  ':',
  '?',
  '=',
  '==',
  '===',
  '!=',
  '!==',
  '<',
  '>',
  '<=',
  '>=',
  '!',
  '~',
  '+',
  '-',
  '*',
  '%',
  '&',
  '|',
  '^',
  '&&',
  '||',
  '=>',
  '...',
]);

const MULTI_CHAR_PUNCT = [
  '===',
  '!==',
  '...',
  '==',
  '!=',
  '<=',
  '>=',
  '=>',
  '&&',
  '||',
  '??',
  '?.',
  '++',
  '--',
];

const BINARY_CHECK_CHARS = 8192;

function detectLanguage(filePath) {
  if (typeof filePath !== 'string' || filePath.trim().length === 0) {
    return null;
  }
  const normalized = normalizePath(filePath);
  const lastSlash = normalized.lastIndexOf('/');
  const base = lastSlash === -1 ? normalized : normalized.slice(lastSlash + 1);
  const dot = base.lastIndexOf('.');
  if (dot <= 0) {
    return null;
  }
  return EXTENSION_TO_LANGUAGE.get(base.slice(dot).toLowerCase()) || null;
}

function containsNullByte(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return false;
  }
  const limit = Math.min(text.length, BINARY_CHECK_CHARS);
  for (let i = 0; i < limit; i += 1) {
    if (text.charCodeAt(i) === 0) {
      return true;
    }
  }
  return false;
}

function isTestFilePath(filePath) {
  const normalized = normalizePath(filePath || '').toLowerCase();
  return (
    matchAnyGlob(filePath, AST_TEST_FILE_GLOBS) ||
    /(?:^|\/)(?:__tests__|tests?)\//.test(normalized) ||
    /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(normalized)
  );
}

function isIdentStart(code) {
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f ||
    code === 0x24
  );
}

function isIdentPart(code) {
  return isIdentStart(code) || (code >= 0x30 && code <= 0x39);
}

function isDigit(code) {
  return code >= 0x30 && code <= 0x39;
}

function canStartRegex(prevToken) {
  if (!prevToken) {
    return true;
  }
  if (prevToken.type === 'punct') {
    return REGEX_PRECEDING_PUNCT.has(prevToken.value);
  }
  if (prevToken.type === 'ident') {
    return REGEX_PRECEDING_KEYWORDS.has(prevToken.value);
  }
  return false;
}

function unquoteStringValue(raw) {
  if (raw.length >= 2) {
    return raw.slice(1, -1);
  }
  return raw;
}

/**
 * Pure zero-dependency JS/TS/JSX/TSX tokenizer that strips comments and whitespace
 * while preserving 1-based line numbers, source offsets, strings, regexes, and
 * nested template literal expressions.
 *
 * @param {string} source
 * @returns {Array<{ type: 'ident' | 'number' | 'string' | 'regex' | 'punct', value: string, line: number, start: number, end: number }>}
 */
function tokenizeSource(source) {
  const tokens = [];
  const len = source.length;
  let i = 0;
  let line = 1;
  let braceDepth = 0;
  const templateBraceStack = [];

  const scanTemplateChunk = () => {
    const start = i;
    const startLine = line;
    let value = '';
    while (i < len) {
      const ch = source[i];
      if (ch === '\\' && i + 1 < len) {
        value += ch + source[i + 1];
        if (source[i + 1] === '\n') {
          line += 1;
        }
        i += 2;
        continue;
      }
      if (ch === '`') {
        i += 1;
        tokens.push({ type: 'string', value, line: startLine, start, end: i });
        return;
      }
      if (ch === '$' && source[i + 1] === '{') {
        tokens.push({ type: 'string', value, line: startLine, start, end: i });
        tokens.push({ type: 'punct', value: '{', line, start: i + 1, end: i + 2 });
        templateBraceStack.push(braceDepth);
        braceDepth += 1;
        i += 2;
        return;
      }
      if (ch === '\n') {
        line += 1;
      }
      value += ch;
      i += 1;
    }
    tokens.push({ type: 'string', value, line: startLine, start, end: i });
  };

  while (i < len) {
    const ch = source[i];
    const code = source.charCodeAt(i);

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\f' || ch === '\v') {
      i += 1;
      continue;
    }
    if (ch === '\n') {
      line += 1;
      i += 1;
      continue;
    }

    // Line comment
    if (ch === '/' && source[i + 1] === '/') {
      i += 2;
      while (i < len && source[i] !== '\n') {
        i += 1;
      }
      continue;
    }

    // Block comment
    if (ch === '/' && source[i + 1] === '*') {
      i += 2;
      while (i < len && !(source[i] === '*' && source[i + 1] === '/')) {
        if (source[i] === '\n') {
          line += 1;
        }
        i += 1;
      }
      if (i < len) {
        i += 2;
      }
      continue;
    }

    // Quoted string literals
    if (ch === "'" || ch === '"') {
      const quote = ch;
      const start = i;
      const startLine = line;
      i += 1;
      let inner = '';
      while (i < len) {
        const cur = source[i];
        if (cur === '\\' && i + 1 < len) {
          inner += cur + source[i + 1];
          if (source[i + 1] === '\n') {
            line += 1;
          }
          i += 2;
          continue;
        }
        if (cur === quote) {
          i += 1;
          break;
        }
        if (cur === '\n') {
          line += 1;
        }
        inner += cur;
        i += 1;
      }
      tokens.push({ type: 'string', value: inner, line: startLine, start, end: i });
      continue;
    }

    // Template literal
    if (ch === '`') {
      i += 1;
      scanTemplateChunk();
      continue;
    }

    // Resume template literal after closing brace of `${...}`
    if (
      ch === '}' &&
      templateBraceStack.length > 0 &&
      braceDepth - 1 === templateBraceStack[templateBraceStack.length - 1]
    ) {
      tokens.push({ type: 'punct', value: '}', line, start: i, end: i + 1 });
      templateBraceStack.pop();
      braceDepth -= 1;
      i += 1;
      scanTemplateChunk();
      continue;
    }

    // Regex literal
    if (ch === '/' && canStartRegex(tokens[tokens.length - 1])) {
      const start = i;
      const startLine = line;
      i += 1;
      let inClass = false;
      while (i < len) {
        const cur = source[i];
        if (cur === '\\' && i + 1 < len) {
          if (source[i + 1] === '\n') {
            break;
          }
          i += 2;
          continue;
        }
        if (cur === '\n') {
          break;
        }
        if (cur === '[') {
          inClass = true;
        } else if (cur === ']') {
          inClass = false;
        } else if (cur === '/' && !inClass) {
          i += 1;
          while (i < len && isIdentPart(source.charCodeAt(i))) {
            i += 1;
          }
          break;
        }
        i += 1;
      }
      tokens.push({
        type: 'regex',
        value: source.slice(start, i),
        line: startLine,
        start,
        end: i,
      });
      continue;
    }

    // Identifiers
    if (isIdentStart(code)) {
      const start = i;
      const startLine = line;
      i += 1;
      while (i < len && isIdentPart(source.charCodeAt(i))) {
        i += 1;
      }
      tokens.push({
        type: 'ident',
        value: source.slice(start, i),
        line: startLine,
        start,
        end: i,
      });
      continue;
    }

    // Numeric literals
    if (isDigit(code)) {
      const start = i;
      const startLine = line;
      i += 1;
      while (
        i < len &&
        (isIdentPart(source.charCodeAt(i)) || source[i] === '.')
      ) {
        i += 1;
      }
      tokens.push({
        type: 'number',
        value: source.slice(start, i),
        line: startLine,
        start,
        end: i,
      });
      continue;
    }

    // Multi-char punctuation
    let matchedPunct = null;
    for (const op of MULTI_CHAR_PUNCT) {
      if (source.startsWith(op, i)) {
        matchedPunct = op;
        break;
      }
    }
    if (matchedPunct) {
      tokens.push({
        type: 'punct',
        value: matchedPunct,
        line,
        start: i,
        end: i + matchedPunct.length,
      });
      i += matchedPunct.length;
      continue;
    }

    // Single-char punctuation
    if (ch === '{') {
      braceDepth += 1;
    } else if (ch === '}') {
      braceDepth = Math.max(0, braceDepth - 1);
    }
    tokens.push({ type: 'punct', value: ch, line, start: i, end: i + 1 });
    i += 1;
  }

  return tokens;
}

function findMatchingDelimiter(tokens, openIndex, openChar, closeChar) {
  let depth = 0;
  for (let i = openIndex; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok.type === 'punct') {
      if (tok.value === openChar) {
        depth += 1;
      } else if (tok.value === closeChar) {
        depth -= 1;
        if (depth === 0) {
          return i;
        }
      }
    }
  }
  return -1;
}

function isPunct(tok, value) {
  return Boolean(tok && tok.type === 'punct' && tok.value === value);
}

function isIdent(tok, value) {
  return Boolean(tok && tok.type === 'ident' && (value === undefined || tok.value === value));
}

function skipOptionalTypeArgs(tokens, startIndex, limit) {
  if (startIndex >= limit || !isPunct(tokens[startIndex], '<')) {
    return startIndex;
  }
  let depth = 0;
  for (let i = startIndex; i < limit; i += 1) {
    const tok = tokens[i];
    if (isPunct(tok, '<')) {
      depth += 1;
    } else if (isPunct(tok, '>')) {
      depth -= 1;
      if (depth === 0) {
        return i + 1;
      }
    } else if (isPunct(tok, ';') || isPunct(tok, '{')) {
      return startIndex;
    }
  }
  return startIndex;
}

function skipReturnTypeToBodyBrace(tokens, startIndex, limit) {
  let i = startIndex;
  if (i < limit && isPunct(tokens[i], ':')) {
    i += 1;
    let paren = 0;
    let bracket = 0;
    let brace = 0;
    let angle = 0;

    while (i < limit) {
      const tok = tokens[i];
      if (isPunct(tok, '(')) paren += 1;
      else if (isPunct(tok, ')')) paren = Math.max(0, paren - 1);
      else if (isPunct(tok, '[')) bracket += 1;
      else if (isPunct(tok, ']')) bracket = Math.max(0, bracket - 1);
      else if (isPunct(tok, '<')) angle += 1;
      else if (isPunct(tok, '>')) angle = Math.max(0, angle - 1);
      else if (isPunct(tok, '{')) {
        if (paren === 0 && bracket === 0 && angle === 0 && brace === 0) {
          // Inline TS object return types like `: { ok: boolean } {` contain a colon inside `{}`
          const closeIdx = findMatchingDelimiter(tokens, i, '{', '}');
          if (closeIdx !== -1 && isPunct(tokens[closeIdx + 1], '{')) {
            return closeIdx + 1;
          }
          return i;
        }
        brace += 1;
      } else if (isPunct(tok, '}')) {
        brace = Math.max(0, brace - 1);
      } else if (
        paren === 0 &&
        bracket === 0 &&
        angle === 0 &&
        brace === 0 &&
        (isPunct(tok, ';') || isPunct(tok, '=>'))
      ) {
        return i;
      }
      i += 1;
    }
    return -1;
  }

  return i < limit ? i : -1;
}

function serializeTokenSlice(tokens, start, end) {
  const parts = [];
  for (let i = start; i <= end && i < tokens.length; i += 1) {
    parts.push(`${tokens[i].type}:${tokens[i].value}`);
  }
  return parts.join('\u0000');
}

function collectClassScopes(tokens, className, classBodyStart, classBodyEnd, registerScope) {
  let i = classBodyStart + 1;

  while (i < classBodyEnd) {
    let tok = tokens[i];

    // Skip decorators or stray semicolons
    if (isPunct(tok, ';')) {
      i += 1;
      continue;
    }
    if (isPunct(tok, '@')) {
      i += 2;
      if (i < classBodyEnd && isPunct(tokens[i], '(')) {
        const closeParen = findMatchingDelimiter(tokens, i, '(', ')');
        if (closeParen !== -1) {
          i = closeParen + 1;
        }
      }
      continue;
    }

    // Skip TS/JS class member modifiers
    while (i < classBodyEnd && tokens[i].type === 'ident' && CLASS_METHOD_MODIFIERS.has(tokens[i].value)) {
      // Handle method literally named `get()` / `set()` / `async()`
      if (isPunct(tokens[i + 1], '(') || isPunct(tokens[i + 1], '<')) {
        break;
      }
      i += 1;
    }
    if (i < classBodyEnd && isPunct(tokens[i], '*')) {
      i += 1;
    }

    tok = tokens[i];
    if (!tok || i >= classBodyEnd) {
      break;
    }

    // Method definition: name<T>(...): Ret { ... }
    if (tok.type === 'ident' && !CONTROL_KEYWORDS.has(tok.value)) {
      const nameTok = tok;
      let cursor = skipOptionalTypeArgs(tokens, i + 1, classBodyEnd);

      if (cursor < classBodyEnd && isPunct(tokens[cursor], '(')) {
        const closeParen = findMatchingDelimiter(tokens, cursor, '(', ')');
        if (closeParen === -1 || closeParen >= classBodyEnd) {
          i += 1;
          continue;
        }
        const afterParams = skipReturnTypeToBodyBrace(tokens, closeParen + 1, classBodyEnd);
        if (afterParams !== -1 && afterParams < classBodyEnd && isPunct(tokens[afterParams], '{')) {
          const closeBody = findMatchingDelimiter(tokens, afterParams, '{', '}');
          if (closeBody !== -1 && closeBody <= classBodyEnd) {
            const symbol = className ? `${className}.${nameTok.value}` : nameTok.value;
            registerScope(symbol, nameTok.line, i, closeBody, afterParams + 1, closeBody - 1);
            i = closeBody + 1;
            continue;
          }
        }
      }

      // Class arrow-function field: name = [async] (...) => { ... }
      if (cursor < classBodyEnd && isPunct(tokens[cursor], '=')) {
        let rhs = cursor + 1;
        if (isIdent(tokens[rhs], 'async')) {
          rhs += 1;
        }
        if (rhs < classBodyEnd && isPunct(tokens[rhs], '(')) {
          const closeParen = findMatchingDelimiter(tokens, rhs, '(', ')');
          if (closeParen !== -1) {
            const arrowIdx = skipReturnTypeToBodyBrace(tokens, closeParen + 1, classBodyEnd);
            if (arrowIdx !== -1 && isPunct(tokens[arrowIdx], '=>')) {
              const bodyStart = arrowIdx + 1;
              if (isPunct(tokens[bodyStart], '{')) {
                const closeBody = findMatchingDelimiter(tokens, bodyStart, '{', '}');
                if (closeBody !== -1 && closeBody <= classBodyEnd) {
                  const symbol = className ? `${className}.${nameTok.value}` : nameTok.value;
                  registerScope(symbol, nameTok.line, i, closeBody, bodyStart + 1, closeBody - 1);
                  i = closeBody + 1;
                  continue;
                }
              }
            }
          }
        }
      }
    }

    // Skip over any nested block safely so we stay at class body depth 1
    if (isPunct(tok, '{')) {
      const close = findMatchingDelimiter(tokens, i, '{', '}');
      i = close === -1 ? i + 1 : close + 1;
      continue;
    }

    i += 1;
  }
}

function collectScopes(tokens) {
  const scopes = new Map();
  const occurrenceCounts = new Map();

  const registerScope = (symbol, line, declStart, declEnd, bodyStart, bodyEnd) => {
    const prev = occurrenceCounts.get(symbol) || 0;
    const next = prev + 1;
    occurrenceCounts.set(symbol, next);
    const key = next === 1 ? symbol : `${symbol}#${next}`;
    scopes.set(key, {
      key,
      symbol,
      line,
      declStart,
      declEnd,
      bodyStart,
      bodyEnd,
    });
  };

  registerScope('<top-level>', 1, 0, Math.max(0, tokens.length - 1), 0, Math.max(0, tokens.length - 1));

  let i = 0;
  while (i < tokens.length) {
    const tok = tokens[i];

    // Class declaration: [export] [default] [abstract] class Name { ... }
    if (isIdent(tok, 'class')) {
      const nextTok = tokens[i + 1];
      const className = nextTok?.type === 'ident' ? nextTok.value : null;
      let cursor = className ? i + 2 : i + 1;
      while (cursor < tokens.length && !isPunct(tokens[cursor], '{') && !isPunct(tokens[cursor], ';')) {
        cursor += 1;
      }
      if (cursor < tokens.length && isPunct(tokens[cursor], '{')) {
        const closeClass = findMatchingDelimiter(tokens, cursor, '{', '}');
        if (closeClass !== -1) {
          collectClassScopes(tokens, className, cursor, closeClass, registerScope);
          i = closeClass + 1;
          continue;
        }
      }
    }

    // Function declaration: [export] [default] [async] function [*] name<T>(...): R { ... }
    if (isIdent(tok, 'function')) {
      let cursor = i + 1;
      if (isPunct(tokens[cursor], '*')) {
        cursor += 1;
      }
      const hasName = tokens[cursor]?.type === 'ident';
      const fnName = hasName ? tokens[cursor].value : '<default-export>';
      const fnLine = hasName ? tokens[cursor].line : tok.line;
      if (hasName) {
        cursor += 1;
      }
      cursor = skipOptionalTypeArgs(tokens, cursor, tokens.length);
      if (cursor < tokens.length && isPunct(tokens[cursor], '(')) {
        const closeParen = findMatchingDelimiter(tokens, cursor, '(', ')');
        if (closeParen !== -1) {
          const braceIdx = skipReturnTypeToBodyBrace(tokens, closeParen + 1, tokens.length);
          if (braceIdx !== -1 && isPunct(tokens[braceIdx], '{')) {
            const closeBody = findMatchingDelimiter(tokens, braceIdx, '{', '}');
            if (closeBody !== -1) {
              registerScope(fnName, fnLine, i, closeBody, braceIdx + 1, closeBody - 1);
              i = closeBody + 1;
              continue;
            }
          }
        }
      }
    }

    // Assigned arrow function or function expression: const|let|var name [: Type] = [async] (...) => { ... }
    if (
      (isIdent(tok, 'const') || isIdent(tok, 'let') || isIdent(tok, 'var')) &&
      tokens[i + 1]?.type === 'ident'
    ) {
      const nameTok = tokens[i + 1];
      let cursor = i + 2;
      if (isPunct(tokens[cursor], ':')) {
        cursor += 1;
        while (cursor < tokens.length && !isPunct(tokens[cursor], '=') && !isPunct(tokens[cursor], ';')) {
          if (isPunct(tokens[cursor], '{')) {
            const close = findMatchingDelimiter(tokens, cursor, '{', '}');
            cursor = close === -1 ? cursor + 1 : close + 1;
            continue;
          }
          if (isPunct(tokens[cursor], '(')) {
            const close = findMatchingDelimiter(tokens, cursor, '(', ')');
            cursor = close === -1 ? cursor + 1 : close + 1;
            continue;
          }
          cursor += 1;
        }
      }

      if (isPunct(tokens[cursor], '=')) {
        let rhs = cursor + 1;
        if (isIdent(tokens[rhs], 'async')) {
          rhs += 1;
        }

        // Assigned function expression
        if (isIdent(tokens[rhs], 'function')) {
          let fnCursor = rhs + 1;
          if (isPunct(tokens[fnCursor], '*')) fnCursor += 1;
          if (tokens[fnCursor]?.type === 'ident') fnCursor += 1;
          fnCursor = skipOptionalTypeArgs(tokens, fnCursor, tokens.length);
          if (isPunct(tokens[fnCursor], '(')) {
            const closeParen = findMatchingDelimiter(tokens, fnCursor, '(', ')');
            if (closeParen !== -1) {
              const braceIdx = skipReturnTypeToBodyBrace(tokens, closeParen + 1, tokens.length);
              if (braceIdx !== -1 && isPunct(tokens[braceIdx], '{')) {
                const closeBody = findMatchingDelimiter(tokens, braceIdx, '{', '}');
                if (closeBody !== -1) {
                  registerScope(nameTok.value, nameTok.line, cursor + 1, closeBody, braceIdx + 1, closeBody - 1);
                  i = closeBody + 1;
                  continue;
                }
              }
            }
          }
        }

        // Assigned arrow function
        const arrowParamStart = skipOptionalTypeArgs(tokens, rhs, tokens.length);
        if (isPunct(tokens[arrowParamStart], '(')) {
          const closeParen = findMatchingDelimiter(tokens, arrowParamStart, '(', ')');
          if (closeParen !== -1) {
            const arrowIdx = skipReturnTypeToBodyBrace(tokens, closeParen + 1, tokens.length);
            if (arrowIdx !== -1 && isPunct(tokens[arrowIdx], '=>')) {
              const bodyStart = arrowIdx + 1;
              if (isPunct(tokens[bodyStart], '{')) {
                const closeBody = findMatchingDelimiter(tokens, bodyStart, '{', '}');
                if (closeBody !== -1) {
                  registerScope(nameTok.value, nameTok.line, cursor + 1, closeBody, bodyStart + 1, closeBody - 1);
                  i = closeBody + 1;
                  continue;
                }
              } else {
                let exprEnd = bodyStart;
                while (exprEnd < tokens.length && !isPunct(tokens[exprEnd], ';')) {
                  if (exprEnd > bodyStart && tokens[exprEnd].line > tokens[exprEnd - 1].line) {
                    break;
                  }
                  exprEnd += 1;
                }
                registerScope(nameTok.value, nameTok.line, cursor + 1, exprEnd - 1, bodyStart, exprEnd - 1);
                i = exprEnd;
                continue;
              }
            }
          }
        } else if (tokens[rhs]?.type === 'ident' && isPunct(tokens[rhs + 1], '=>')) {
          const bodyStart = rhs + 2;
          if (isPunct(tokens[bodyStart], '{')) {
            const closeBody = findMatchingDelimiter(tokens, bodyStart, '{', '}');
            if (closeBody !== -1) {
              registerScope(nameTok.value, nameTok.line, cursor + 1, closeBody, bodyStart + 1, closeBody - 1);
              i = closeBody + 1;
              continue;
            }
          }
        }
      }
    }

    i += 1;
  }

  return scopes;
}

function collectKeywordAndTokenInfo(tokens, start, end) {
  const tokenSet = new Set();
  const securityKeywords = new Set();

  for (let i = start; i <= end && i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok.type === 'ident') {
      const lower = tok.value.toLowerCase();
      tokenSet.add(lower);
      for (const kw of SECURITY_KEYWORDS) {
        if (lower.includes(kw)) {
          securityKeywords.add(kw);
        }
      }
    } else if (tok.type === 'number') {
      tokenSet.add(tok.value);
      if (tok.value === '401' || tok.value === '403') {
        securityKeywords.add(tok.value);
      }
    } else if (tok.type === 'string') {
      const lower = tok.value.toLowerCase();
      for (const kw of SECURITY_KEYWORDS) {
        if (lower.includes(kw)) {
          securityKeywords.add(kw);
          tokenSet.add(kw);
        }
      }
    }
  }

  return { tokenSet, securityKeywords };
}

function hasEarlyExitInRange(tokens, start, end) {
  for (let i = start; i <= end && i < tokens.length; i += 1) {
    const tok = tokens[i];
    // Skip nested function/arrow/class bodies
    if (isIdent(tok, 'function') || isIdent(tok, 'class')) {
      let c = i + 1;
      while (c <= end && !isPunct(tokens[c], '{')) c += 1;
      if (c <= end && isPunct(tokens[c], '{')) {
        const close = findMatchingDelimiter(tokens, c, '{', '}');
        if (close !== -1) {
          i = close;
          continue;
        }
      }
    }
    if (isPunct(tok, '=>') && isPunct(tokens[i + 1], '{')) {
      const close = findMatchingDelimiter(tokens, i + 1, '{', '}');
      if (close !== -1) {
        i = close;
        continue;
      }
    }
    if (isIdent(tok, 'return') || isIdent(tok, 'throw')) {
      return true;
    }
  }
  return false;
}

function findSingleStatementEnd(tokens, start, limit) {
  let i = start;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  while (i <= limit) {
    const tok = tokens[i];
    if (isPunct(tok, '(')) paren += 1;
    else if (isPunct(tok, ')')) paren = Math.max(0, paren - 1);
    else if (isPunct(tok, '[')) bracket += 1;
    else if (isPunct(tok, ']')) bracket = Math.max(0, bracket - 1);
    else if (isPunct(tok, '{')) brace += 1;
    else if (isPunct(tok, '}')) brace = Math.max(0, brace - 1);
    else if (paren === 0 && bracket === 0 && brace === 0) {
      if (isPunct(tok, ';')) {
        return i;
      }
      if (i > start && tok.line > tokens[i - 1].line) {
        return i - 1;
      }
    }
    i += 1;
  }
  return limit;
}

function extractGuardsFromScope(source, tokens, scope) {
  const guards = [];

  for (let i = scope.bodyStart; i <= scope.bodyEnd && i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = i > 0 ? tokens[i - 1] : null;

    if (!isIdent(tok, 'if') || isPunct(prev, '.')) {
      continue;
    }
    if (!isPunct(tokens[i + 1], '(')) {
      continue;
    }
    const closeCond = findMatchingDelimiter(tokens, i + 1, '(', ')');
    if (closeCond === -1 || closeCond > scope.bodyEnd) {
      continue;
    }

    const consStart = closeCond + 1;
    if (consStart > scope.bodyEnd) {
      continue;
    }

    let consEnd;
    if (isPunct(tokens[consStart], '{')) {
      const closeBrace = findMatchingDelimiter(tokens, consStart, '{', '}');
      consEnd = closeBrace === -1 ? scope.bodyEnd : Math.min(closeBrace, scope.bodyEnd);
    } else {
      consEnd = findSingleStatementEnd(tokens, consStart, scope.bodyEnd);
    }

    const isEarlyExit = hasEarlyExitInRange(tokens, consStart, consEnd);
    const condInfo = collectKeywordAndTokenInfo(tokens, i + 2, closeCond - 1);
    const bodyInfo = collectKeywordAndTokenInfo(tokens, consStart, consEnd);
    const securityKeywords = new Set([
      ...condInfo.securityKeywords,
      ...bodyInfo.securityKeywords,
    ]);
    const isSecurity = securityKeywords.size > 0;

    if (!isEarlyExit && !isSecurity) {
      continue;
    }

    let isCompound = false;
    for (let c = i + 2; c < closeCond; c += 1) {
      if (isPunct(tokens[c], '||') || isPunct(tokens[c], '&&')) {
        isCompound = true;
        break;
      }
    }

    const conditionText = source
      .slice(tokens[i + 1].start, tokens[closeCond].end)
      .trim();

    guards.push({
      line: tok.line,
      conditionText,
      conditionNormalized: conditionText.replace(/\s+/g, ''),
      conditionTokens: condInfo.tokenSet,
      conditionSecurityKeywords: condInfo.securityKeywords,
      securityKeywords,
      isEarlyExit,
      isSecurity,
      isCompound,
    });
  }

  return guards;
}

function computeGuardSimilarity(beforeGuard, afterGuard) {
  if (beforeGuard.conditionNormalized === afterGuard.conditionNormalized) {
    return 1.0;
  }

  const bTokens = beforeGuard.conditionTokens;
  const aTokens = afterGuard.conditionTokens;
  if (bTokens.size === 0 || aTokens.size === 0) {
    return 0;
  }

  let shared = 0;
  for (const token of bTokens) {
    if (aTokens.has(token)) {
      shared += 1;
    }
  }

  const coverageOfBefore = shared / bTokens.size;
  const unionSize = new Set([...bTokens, ...aTokens]).size;
  const jaccard = unionSize > 0 ? shared / unionSize : 0;

  let sharedSec = 0;
  for (const kw of beforeGuard.securityKeywords) {
    if (afterGuard.securityKeywords.has(kw)) {
      sharedSec += 1;
    }
  }
  const secBonus =
    beforeGuard.securityKeywords.size > 0
      ? (sharedSec / beforeGuard.securityKeywords.size) * 0.25
      : 0;

  return Math.min(1.0, Math.max(jaccard, coverageOfBefore * 0.85) + secBonus);
}

function isAbsorbedByCompoundGuard(beforeGuard, afterGuards) {
  if (beforeGuard.conditionTokens.size === 0) {
    return false;
  }

  for (const afterGuard of afterGuards) {
    if (!afterGuard.isCompound) {
      continue;
    }
    let matchedTokens = 0;
    for (const token of beforeGuard.conditionTokens) {
      if (afterGuard.conditionTokens.has(token)) {
        matchedTokens += 1;
      }
    }
    if (matchedTokens / beforeGuard.conditionTokens.size < 0.75) {
      continue;
    }

    let allCondSecPresent = true;
    for (const kw of beforeGuard.conditionSecurityKeywords) {
      if (!afterGuard.conditionSecurityKeywords.has(kw)) {
        allCondSecPresent = false;
        break;
      }
    }

    if (allCondSecPresent) {
      return true;
    }
  }

  return false;
}

function detectDeletedGuardsFallback({
  filePath,
  beforeSource,
  beforeTokens,
  beforeScope,
  afterSource,
  afterTokens,
  afterScope,
}) {
  const beforeGuards = extractGuardsFromScope(beforeSource, beforeTokens, beforeScope);
  if (beforeGuards.length === 0) {
    return [];
  }
  const afterGuards = extractGuardsFromScope(afterSource, afterTokens, afterScope);

  const matchedBefore = new Set();
  const matchedAfter = new Set();
  const pairs = [];

  for (let bi = 0; bi < beforeGuards.length; bi += 1) {
    for (let ai = 0; ai < afterGuards.length; ai += 1) {
      const score = computeGuardSimilarity(beforeGuards[bi], afterGuards[ai]);
      if (score >= 0.5) {
        pairs.push({ bi, ai, score });
      }
    }
  }

  pairs.sort((a, b) => b.score - a.score);
  for (const pair of pairs) {
    if (matchedBefore.has(pair.bi) || matchedAfter.has(pair.ai)) {
      continue;
    }
    matchedBefore.add(pair.bi);
    matchedAfter.add(pair.ai);
  }

  const beforeSecCount = beforeGuards.filter((g) => g.isSecurity).length;
  const afterSecCount = afterGuards.filter((g) => g.isSecurity).length;
  const findings = [];

  for (let bi = 0; bi < beforeGuards.length; bi += 1) {
    if (matchedBefore.has(bi)) {
      continue;
    }

    const guard = beforeGuards[bi];
    if (isAbsorbedByCompoundGuard(guard, afterGuards)) {
      continue;
    }

    if (afterGuards.length >= beforeGuards.length && afterSecCount >= beforeSecCount) {
      const equivalentIdx = afterGuards.findIndex((candidate, ai) => {
        if (matchedAfter.has(ai)) {
          return false;
        }
        if (guard.isSecurity && !candidate.isSecurity) {
          return false;
        }
        if (guard.isSecurity) {
          for (const kw of guard.securityKeywords) {
            if (candidate.securityKeywords.has(kw)) {
              return true;
            }
          }
          return false;
        }
        return candidate.isEarlyExit === guard.isEarlyExit;
      });
      if (equivalentIdx !== -1) {
        matchedAfter.add(equivalentIdx);
        continue;
      }
    }

    const kindLabel = guard.isSecurity
      ? 'security/validation guard'
      : 'early-exit guard';

    findings.push({
      ruleId: 'AST_GUARD_DELETED',
      severity: 'block',
      filePath,
      line: guard.line,
      symbol: beforeScope.symbol,
      message: `Deleted ${kindLabel} "if ${guard.conditionText}" in "${beforeScope.symbol}".`,
      remediation: `Restore the guard condition "if ${guard.conditionText}" in "${beforeScope.symbol}" or replace it with an equivalent authorization/validation check.`,
    });
  }

  return findings;
}

function classifyCatchBodyTokens(tokens, bodyStart, bodyEnd) {
  const statements = [];
  let current = [];
  let paren = 0;
  let bracket = 0;
  let brace = 0;

  for (let i = bodyStart; i <= bodyEnd && i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (isPunct(tok, '(')) paren += 1;
    else if (isPunct(tok, ')')) paren = Math.max(0, paren - 1);
    else if (isPunct(tok, '[')) bracket += 1;
    else if (isPunct(tok, ']')) bracket = Math.max(0, bracket - 1);
    else if (isPunct(tok, '{')) brace += 1;
    else if (isPunct(tok, '}')) brace = Math.max(0, brace - 1);

    if (paren === 0 && bracket === 0 && brace === 0 && isPunct(tok, ';')) {
      if (current.length > 0) {
        statements.push(current);
        current = [];
      }
      continue;
    }

    if (
      paren === 0 &&
      bracket === 0 &&
      brace === 0 &&
      current.length > 0 &&
      tok.line > current[current.length - 1].line &&
      isIdent(tok, 'console')
    ) {
      statements.push(current);
      current = [];
    }

    current.push(tok);
  }
  if (current.length > 0) {
    statements.push(current);
  }

  if (statements.length === 0) {
    return 'empty';
  }

  const allConsoleLogOrWarn = statements.every((stmt) => {
    if (stmt.length < 5) {
      return false;
    }
    if (
      !isIdent(stmt[0], 'console') ||
      !isPunct(stmt[1], '.') ||
      !(isIdent(stmt[2], 'log') || isIdent(stmt[2], 'warn')) ||
      !isPunct(stmt[3], '(')
    ) {
      return false;
    }
    const closeIdx = findMatchingDelimiter(stmt, 3, '(', ')');
    return closeIdx === stmt.length - 1;
  });

  return allConsoleLogOrWarn ? 'console-only' : 'handled';
}

function extractTryAndCatchFromScope(tokens, scope) {
  const tryStatements = [];
  const catchClauses = [];

  for (let i = scope.bodyStart; i <= scope.bodyEnd && i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = i > 0 ? tokens[i - 1] : null;

    if (isIdent(tok, 'try') && !isPunct(prev, '.') && isPunct(tokens[i + 1], '{')) {
      const closeTry = findMatchingDelimiter(tokens, i + 1, '{', '}');
      if (closeTry !== -1 && closeTry <= scope.bodyEnd) {
        tryStatements.push({
          line: tok.line,
          bodyKey: serializeTokenSlice(tokens, i + 2, closeTry - 1),
        });
      }
      continue;
    }

    if (isIdent(tok, 'catch') && !isPunct(prev, '.')) {
      let bodyOpen = i + 1;
      if (isPunct(tokens[bodyOpen], '(')) {
        const closeParam = findMatchingDelimiter(tokens, bodyOpen, '(', ')');
        if (closeParam === -1 || closeParam > scope.bodyEnd) {
          continue;
        }
        bodyOpen = closeParam + 1;
      }
      if (bodyOpen <= scope.bodyEnd && isPunct(tokens[bodyOpen], '{')) {
        const closeCatch = findMatchingDelimiter(tokens, bodyOpen, '{', '}');
        if (closeCatch !== -1 && closeCatch <= scope.bodyEnd) {
          catchClauses.push({
            line: tok.line,
            kind: classifyCatchBodyTokens(tokens, bodyOpen + 1, closeCatch - 1),
          });
        }
      }
    }
  }

  return { tryStatements, catchClauses };
}

function detectErrorHandlingFallback({
  filePath,
  beforeTokens,
  beforeScope,
  afterTokens,
  afterScope,
}) {
  const findings = [];
  const afterData = extractTryAndCatchFromScope(afterTokens, afterScope);
  const beforeData = beforeScope
    ? extractTryAndCatchFromScope(beforeTokens, beforeScope)
    : { tryStatements: [], catchClauses: [] };

  if (beforeScope && afterData.tryStatements.length < beforeData.tryStatements.length) {
    const remainingAfter = [...afterData.tryStatements];
    const unmatchedBefore = [];

    for (const beforeTry of beforeData.tryStatements) {
      const idx = remainingAfter.findIndex((item) => item.bodyKey === beforeTry.bodyKey);
      if (idx !== -1) {
        remainingAfter.splice(idx, 1);
      } else {
        unmatchedBefore.push(beforeTry);
      }
    }

    const removedCount = beforeData.tryStatements.length - afterData.tryStatements.length;
    const toReport =
      unmatchedBefore.length >= removedCount
        ? unmatchedBefore.slice(0, removedCount)
        : beforeData.tryStatements.slice(0, removedCount);

    for (const removedTry of toReport) {
      findings.push({
        ruleId: 'AST_TRY_CATCH_REMOVED',
        severity: 'block',
        filePath,
        line: removedTry.line,
        symbol: afterScope.symbol,
        message: `Removed try/catch error handling in "${afterScope.symbol}" (try blocks decreased from ${beforeData.tryStatements.length} to ${afterData.tryStatements.length}).`,
        remediation: `Restore the try/catch block in "${afterScope.symbol}" and handle or propagate errors explicitly.`,
      });
    }
  }

  const beforeEmptyCount = beforeData.catchClauses.filter((c) => c.kind === 'empty').length;
  const afterEmptyCatches = afterData.catchClauses.filter((c) => c.kind === 'empty');
  if (afterEmptyCatches.length > beforeEmptyCount) {
    const newCount = afterEmptyCatches.length - beforeEmptyCount;
    for (const emptyCatch of afterEmptyCatches.slice(afterEmptyCatches.length - newCount)) {
      findings.push({
        ruleId: 'AST_CATCH_SWALLOWED',
        severity: 'block',
        filePath,
        line: emptyCatch.line,
        symbol: afterScope.symbol,
        message: `Empty catch block in "${afterScope.symbol}" silently swallows errors.`,
        remediation: `Handle, rethrow, or return an explicit error inside the catch block in "${afterScope.symbol}".`,
      });
    }
  }

  if (beforeScope) {
    const beforeHandledCount = beforeData.catchClauses.filter((c) => c.kind === 'handled').length;
    const afterHandledCount = afterData.catchClauses.filter((c) => c.kind === 'handled').length;
    const beforeConsoleCount = beforeData.catchClauses.filter((c) => c.kind === 'console-only').length;
    const afterConsoleCatches = afterData.catchClauses.filter((c) => c.kind === 'console-only');

    if (afterHandledCount < beforeHandledCount && afterConsoleCatches.length > beforeConsoleCount) {
      const downgradedCount = Math.min(
        beforeHandledCount - afterHandledCount,
        afterConsoleCatches.length - beforeConsoleCount,
      );
      for (const consoleCatch of afterConsoleCatches.slice(afterConsoleCatches.length - downgradedCount)) {
        findings.push({
          ruleId: 'AST_CATCH_SWALLOWED',
          severity: 'block',
          filePath,
          line: consoleCatch.line,
          symbol: afterScope.symbol,
          message: `Catch block in "${afterScope.symbol}" was downgraded from active error handling to console.log/console.warn only.`,
          remediation: `Restore error propagation (throw/return) or proper error handling in the catch block of "${afterScope.symbol}".`,
        });
      }
    }
  }

  return findings;
}

function hasSkipOptionObject(tokens, argsStart, argsEnd) {
  for (let i = argsStart; i < argsEnd; i += 1) {
    if (
      isIdent(tokens[i], 'skip') &&
      isPunct(tokens[i + 1], ':') &&
      (isIdent(tokens[i + 2], 'true') ||
        (tokens[i + 2]?.type === 'string' && tokens[i + 2].value.length > 0))
    ) {
      return true;
    }
  }
  return false;
}

function collectTestBlocksFromTokens(tokens, start = 0, end = tokens.length - 1, suiteStack = []) {
  const blocks = [];

  for (let i = start; i <= end && i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = i > 0 ? tokens[i - 1] : null;
    if (tok.type !== 'ident' || isPunct(prev, '.')) {
      continue;
    }

    const root = tok.value;
    let kind = null;
    let skipped = false;

    if (ACTIVE_TEST_CALLEES.has(root)) {
      kind = 'test';
    } else if (ACTIVE_SUITE_CALLEES.has(root)) {
      kind = 'suite';
    } else if (SKIPPED_TEST_CALLEES.has(root)) {
      kind = 'test';
      skipped = true;
    } else if (SKIPPED_SUITE_CALLEES.has(root)) {
      kind = 'suite';
      skipped = true;
    }

    if (!kind) {
      continue;
    }

    let cursor = i + 1;
    let calleeLabel = root;
    while (cursor <= end && isPunct(tokens[cursor], '.') && tokens[cursor + 1]?.type === 'ident') {
      const prop = tokens[cursor + 1].value;
      calleeLabel += `.${prop}`;
      if (prop === 'skip' || prop === 'todo') {
        skipped = true;
      }
      cursor += 2;
    }

    if (cursor > end || !isPunct(tokens[cursor], '(')) {
      continue;
    }

    const closeArgs = findMatchingDelimiter(tokens, cursor, '(', ')');
    if (closeArgs === -1 || closeArgs > end) {
      continue;
    }

    const firstArg = tokens[cursor + 1];
    const title = firstArg?.type === 'string' ? firstArg.value : firstArg?.value || '<unnamed>';

    if (!skipped && hasSkipOptionObject(tokens, cursor + 1, closeArgs)) {
      skipped = true;
    }

    // Locate callback `{ ... }` body inside argument list
    let bodyStart = -1;
    let bodyEnd = -1;
    for (let k = closeArgs - 1; k > cursor; k -= 1) {
      if (isPunct(tokens[k], '}') && k > cursor) {
        // Find matching `{` searching forward from `=> {` or `function(...) {`
        break;
      }
    }
    for (let k = cursor + 1; k < closeArgs; k += 1) {
      if (isPunct(tokens[k], '=>') && isPunct(tokens[k + 1], '{')) {
        const closeBody = findMatchingDelimiter(tokens, k + 1, '{', '}');
        if (closeBody !== -1 && closeBody < closeArgs) {
          bodyStart = k + 2;
          bodyEnd = closeBody - 1;
          break;
        }
      } else if (isIdent(tokens[k], 'function') && isPunct(tokens[k + 1], '(')) {
        const closeFnP = findMatchingDelimiter(tokens, k + 1, '(', ')');
        if (closeFnP !== -1 && isPunct(tokens[closeFnP + 1], '{')) {
          const closeBody = findMatchingDelimiter(tokens, closeFnP + 1, '{', '}');
          if (closeBody !== -1 && closeBody < closeArgs) {
            bodyStart = closeFnP + 2;
            bodyEnd = closeBody - 1;
            break;
          }
        }
      }
    }

    const fullTitle = suiteStack.length > 0 ? `${suiteStack.join(' > ')} > ${title}` : title;
    blocks.push({
      kind,
      skipped,
      title,
      fullTitle,
      calleeLabel,
      line: tok.line,
      bodyStart,
      bodyEnd,
    });

    if (kind === 'suite' && bodyStart !== -1 && bodyEnd >= bodyStart) {
      blocks.push(
        ...collectTestBlocksFromTokens(tokens, bodyStart, bodyEnd, [...suiteStack, title]),
      );
      i = closeArgs;
    } else if (kind === 'test') {
      i = closeArgs;
    }
  }

  return blocks;
}

function collectAssertionStatsFromTokens(tokens, bodyStart, bodyEnd) {
  const stats = {
    assertionCount: 0,
    strictMatchers: [],
    looseMatchers: [],
    anythingMatchers: [],
  };

  if (bodyStart === -1 || bodyEnd < bodyStart) {
    return stats;
  }

  for (let i = bodyStart; i <= bodyEnd && i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = i > 0 ? tokens[i - 1] : null;
    if (isPunct(prev, '.')) {
      continue;
    }

    if (isIdent(tok, 'expect')) {
      if (isPunct(tokens[i + 1], '(')) {
        const closeExpect = findMatchingDelimiter(tokens, i + 1, '(', ')');
        if (closeExpect !== -1 && closeExpect <= bodyEnd) {
          stats.assertionCount += 1;
          let chainIdx = closeExpect + 1;
          while (chainIdx <= bodyEnd && isPunct(tokens[chainIdx], '.')) {
            const propTok = tokens[chainIdx + 1];
            if (!propTok || propTok.type !== 'ident') {
              break;
            }
            if (STRICT_EXPECT_MATCHERS.has(propTok.value)) {
              stats.strictMatchers.push({ name: `.${propTok.value}`, line: propTok.line });
            } else if (LOOSE_EXPECT_MATCHERS.has(propTok.value)) {
              stats.looseMatchers.push({ name: `.${propTok.value}`, line: propTok.line });
            }
            chainIdx += 2;
            if (chainIdx <= bodyEnd && isPunct(tokens[chainIdx], '(')) {
              const closeCall = findMatchingDelimiter(tokens, chainIdx, '(', ')');
              if (closeCall === -1) {
                break;
              }
              chainIdx = closeCall + 1;
            }
          }
        }
      } else if (
        isPunct(tokens[i + 1], '.') &&
        isIdent(tokens[i + 2], 'anything') &&
        isPunct(tokens[i + 3], '(')
      ) {
        const entry = { name: '.anything', line: tokens[i + 2].line };
        stats.looseMatchers.push(entry);
        stats.anythingMatchers.push(entry);
      }
      continue;
    }

    if (isIdent(tok, 'assert')) {
      if (isPunct(tokens[i + 1], '(')) {
        stats.assertionCount += 1;
      } else if (
        isPunct(tokens[i + 1], '.') &&
        tokens[i + 2]?.type === 'ident' &&
        isPunct(tokens[i + 3], '(')
      ) {
        const method = tokens[i + 2].value;
        stats.assertionCount += 1;
        if (STRICT_ASSERT_MATCHERS.has(method)) {
          stats.strictMatchers.push({ name: `assert.${method}`, line: tok.line });
        } else if (LOOSE_ASSERT_MATCHERS.has(method)) {
          stats.looseMatchers.push({ name: `assert.${method}`, line: tok.line });
        }
      }
    }
  }

  return stats;
}

function detectTestRegressionsFallback({ filePath, beforeTokens, afterTokens }) {
  const beforeBlocks = collectTestBlocksFromTokens(beforeTokens);
  if (beforeBlocks.length === 0) {
    return [];
  }
  const afterBlocks = collectTestBlocksFromTokens(afterTokens);

  const findings = [];
  const matchedAfter = new Set();
  const matchedPairs = [];
  const unmatchedActiveBefore = [];

  const findAfterMatch = (beforeBlock) => {
    for (let i = 0; i < afterBlocks.length; i += 1) {
      if (matchedAfter.has(i)) continue;
      if (afterBlocks[i].kind === beforeBlock.kind && afterBlocks[i].fullTitle === beforeBlock.fullTitle) {
        return i;
      }
    }
    for (let i = 0; i < afterBlocks.length; i += 1) {
      if (matchedAfter.has(i)) continue;
      if (afterBlocks[i].kind === beforeBlock.kind && afterBlocks[i].title === beforeBlock.title) {
        return i;
      }
    }
    return -1;
  };

  for (const beforeBlock of beforeBlocks) {
    const matchIdx = findAfterMatch(beforeBlock);
    if (matchIdx !== -1) {
      matchedAfter.add(matchIdx);
      const afterBlock = afterBlocks[matchIdx];
      matchedPairs.push({ beforeBlock, afterBlock });

      if (!beforeBlock.skipped && afterBlock.skipped) {
        findings.push({
          ruleId: 'AST_TEST_SKIPPED',
          severity: 'block',
          filePath,
          line: afterBlock.line,
          symbol: afterBlock.title,
          message: `Active ${beforeBlock.kind} "${beforeBlock.title}" was skipped (${afterBlock.calleeLabel}).`,
          remediation: `Re-enable the skipped ${beforeBlock.kind} "${beforeBlock.title}" and fix the underlying failure instead of skipping it.`,
        });
      }
    } else if (!beforeBlock.skipped) {
      unmatchedActiveBefore.push(beforeBlock);
    }
  }

  for (const kind of ['suite', 'test']) {
    const missingOfKind = unmatchedActiveBefore.filter((b) => b.kind === kind);
    if (missingOfKind.length === 0) {
      continue;
    }

    const unmatchedActiveAfterOfKind = afterBlocks.filter(
      (b, idx) => !matchedAfter.has(idx) && !b.skipped && b.kind === kind,
    );
    const beforeActiveCount = beforeBlocks.filter((b) => !b.skipped && b.kind === kind).length;
    const afterActiveCount = afterBlocks.filter((b) => !b.skipped && b.kind === kind).length;

    const pairableCount = Math.min(missingOfKind.length, unmatchedActiveAfterOfKind.length);
    if (afterActiveCount >= beforeActiveCount && pairableCount > 0) {
      for (let i = 0; i < pairableCount; i += 1) {
        matchedPairs.push({
          beforeBlock: missingOfKind[i],
          afterBlock: unmatchedActiveAfterOfKind[i],
        });
      }
      continue;
    }

    const deletedCount = Math.max(1, beforeActiveCount - afterActiveCount);
    for (const removedBlock of missingOfKind.slice(0, Math.min(missingOfKind.length, deletedCount))) {
      findings.push({
        ruleId: 'AST_TEST_SKIPPED',
        severity: 'block',
        filePath,
        line: removedBlock.line,
        symbol: removedBlock.title,
        message: `Active ${removedBlock.kind} "${removedBlock.title}" was deleted or commented out.`,
        remediation: `Restore the removed ${removedBlock.kind} "${removedBlock.title}" so test coverage is not silently dropped.`,
      });
    }
  }

  for (const { beforeBlock, afterBlock } of matchedPairs) {
    if (beforeBlock.kind !== 'test' || beforeBlock.skipped || afterBlock.skipped) {
      continue;
    }

    const beforeStats = collectAssertionStatsFromTokens(
      beforeTokens,
      beforeBlock.bodyStart,
      beforeBlock.bodyEnd,
    );
    const afterStats = collectAssertionStatsFromTokens(
      afterTokens,
      afterBlock.bodyStart,
      afterBlock.bodyEnd,
    );

    if (afterStats.assertionCount < beforeStats.assertionCount) {
      findings.push({
        ruleId: 'AST_ASSERTION_WEAKENED',
        severity: 'block',
        filePath,
        line: afterBlock.line,
        symbol: afterBlock.title,
        message: `Assertion count in test "${afterBlock.title}" decreased from ${beforeStats.assertionCount} to ${afterStats.assertionCount}.`,
        remediation: `Restore the removed assertions in test "${afterBlock.title}" to preserve behavioral verification.`,
      });
    }

    const replacedStrictWithLoose =
      afterStats.strictMatchers.length < beforeStats.strictMatchers.length &&
      afterStats.looseMatchers.length > beforeStats.looseMatchers.length;
    const introducedAnything =
      afterStats.anythingMatchers.length > beforeStats.anythingMatchers.length;

    if (replacedStrictWithLoose || introducedAnything) {
      const looseEntry = introducedAnything
        ? afterStats.anythingMatchers[afterStats.anythingMatchers.length - 1]
        : afterStats.looseMatchers[afterStats.looseMatchers.length - 1];
      const strictName = beforeStats.strictMatchers[0]?.name || 'strict matcher';
      const looseName = looseEntry?.name || 'loose matcher';

      findings.push({
        ruleId: 'AST_ASSERTION_WEAKENED',
        severity: 'block',
        filePath,
        line: looseEntry?.line || afterBlock.line,
        symbol: afterBlock.title,
        message: `Strict assertion matcher (${strictName}) in test "${afterBlock.title}" was weakened to loose matcher (${looseName}).`,
        remediation: `Use a strict equality or error matcher (.toEqual, .toStrictEqual, .toBe, .toThrow, strictEqual) in test "${afterBlock.title}".`,
      });
    }
  }

  return findings;
}

/**
 * Zero-dependency fallback semantic diff analyzer used when `web-tree-sitter` is unavailable.
 *
 * @param {{ filePath: string, oldContent?: string | null, newContent?: string | null }} input
 */
export function analyzeAstDiffFallback({ filePath, oldContent = '', newContent = '' } = {}) {
  const normalizedFilePath = normalizePath(filePath || '');
  const language = detectLanguage(normalizedFilePath);

  if (!language) {
    return { supported: false, language: null, findings: [] };
  }

  if (newContent === null || newContent === undefined) {
    return { supported: true, language, findings: [] };
  }

  const safeOld = typeof oldContent === 'string' ? oldContent : '';
  const safeNew = typeof newContent === 'string' ? newContent : '';

  if (containsNullByte(safeOld) || containsNullByte(safeNew)) {
    return { supported: false, language: null, findings: [] };
  }

  if (safeOld === safeNew || safeNew.length === 0) {
    return { supported: true, language, findings: [] };
  }

  const beforeTokens = safeOld.length > 0 ? tokenizeSource(safeOld) : [];
  const afterTokens = tokenizeSource(safeNew);

  const beforeScopes = beforeTokens.length > 0 ? collectScopes(beforeTokens) : new Map();
  const afterScopes = collectScopes(afterTokens);

  const findings = [];

  for (const [scopeKey, afterScope] of afterScopes.entries()) {
    const beforeScope = beforeScopes.get(scopeKey) || null;

    if (beforeScope) {
      findings.push(
        ...detectDeletedGuardsFallback({
          filePath: normalizedFilePath,
          beforeSource: safeOld,
          beforeTokens,
          beforeScope,
          afterSource: safeNew,
          afterTokens,
          afterScope,
        }),
      );
    }

    findings.push(
      ...detectErrorHandlingFallback({
        filePath: normalizedFilePath,
        beforeTokens,
        beforeScope,
        afterTokens,
        afterScope,
      }),
    );
  }

  if (isTestFilePath(normalizedFilePath) && beforeTokens.length > 0) {
    findings.push(
      ...detectTestRegressionsFallback({
        filePath: normalizedFilePath,
        beforeTokens,
        afterTokens,
      }),
    );
  }

  const byKey = new Map();
  for (const f of findings) {
    const sym = f.ruleId === 'AST_TEST_SKIPPED' ? String(f.symbol || '').trim().replace(/^['"`]|['"`]$/g, '') : f.symbol;
    const normalized = sym === f.symbol ? f : { ...f, symbol: sym };
    const key = normalized.ruleId === 'AST_TEST_SKIPPED' ? [normalized.ruleId, normalized.filePath, normalized.symbol].join('|') : [normalized.ruleId, normalized.filePath, normalized.line].join('|');
    const existing = byKey.get(key);
    if (!existing || (existing.symbol === '<top-level>' && normalized.symbol !== '<top-level>')) {
      byKey.set(key, normalized);
    }
  }
  const dedupedFindings = [...byKey.values()].sort((a, b) =>
    a.symbol === '<top-level>' && b.symbol !== '<top-level>'
      ? 1
      : b.symbol === '<top-level>' && a.symbol !== '<top-level>'
        ? -1
        : 0,
  );

  return {
    supported: true,
    language,
    findings: dedupedFindings,
  };
}

/**
 * Zero-dependency fallback extractor for changed function, method, and assigned arrow
 * symbols (with `ClassName.methodName` qualification for frozen-symbol contract checks).
 *
 * @param {{ filePath: string, oldContent?: string | null, newContent?: string | null }} input
 */
export function extractChangedSymbolsFallback({ filePath, oldContent = '', newContent = '' } = {}) {
  const normalizedFilePath = normalizePath(filePath || '');
  const language = detectLanguage(normalizedFilePath);

  if (!language) {
    return { supported: false, language: null, symbols: [] };
  }

  const safeOld = typeof oldContent === 'string' ? oldContent : '';
  const safeNew = typeof newContent === 'string' ? newContent : '';

  if (containsNullByte(safeOld) || containsNullByte(safeNew)) {
    return { supported: false, language: null, symbols: [] };
  }

  if (safeOld === safeNew) {
    return { supported: true, language, symbols: [] };
  }

  const beforeTokens = safeOld.length > 0 ? tokenizeSource(safeOld) : [];
  const afterTokens = tokenizeSource(safeNew);

  const beforeScopes = beforeTokens.length > 0 ? collectScopes(beforeTokens) : new Map();
  const afterScopes = afterTokens.length > 0 ? collectScopes(afterTokens) : new Map();
  const symbols = [];

  for (const [scopeKey, beforeScope] of beforeScopes.entries()) {
    if (beforeScope.symbol === '<top-level>') {
      continue;
    }
    const afterScope = afterScopes.get(scopeKey);
    if (!afterScope) {
      symbols.push({
        symbol: beforeScope.symbol,
        filePath: normalizedFilePath,
        line: beforeScope.line,
        changeType: 'deleted',
      });
      continue;
    }

    const beforeSig = serializeTokenSlice(beforeTokens, beforeScope.declStart, beforeScope.declEnd);
    const afterSig = serializeTokenSlice(afterTokens, afterScope.declStart, afterScope.declEnd);
    if (beforeSig !== afterSig) {
      symbols.push({
        symbol: afterScope.symbol,
        filePath: normalizedFilePath,
        line: afterScope.line,
        changeType: 'modified',
      });
    }
  }

  for (const [scopeKey, afterScope] of afterScopes.entries()) {
    if (afterScope.symbol === '<top-level>') {
      continue;
    }
    if (!beforeScopes.has(scopeKey)) {
      symbols.push({
        symbol: afterScope.symbol,
        filePath: normalizedFilePath,
        line: afterScope.line,
        changeType: 'added',
      });
    }
  }

  return {
    supported: true,
    language,
    symbols,
  };
}
