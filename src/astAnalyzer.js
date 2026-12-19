import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
let Language = null;
let Parser = null;
let webTreeSitterUnavailable = false;
import { matchAnyGlob, normalizePath } from './glob.js';

const require = createRequire(import.meta.url);

export const AST_RULES = Object.freeze([
  'AST_GUARD_DELETED',
  'AST_TRY_CATCH_REMOVED',
  'AST_CATCH_SWALLOWED',
  'AST_ASSERTION_WEAKENED',
  'AST_TEST_SKIPPED',
]);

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

const GRAMMAR_CANDIDATES = Object.freeze({
  javascript: Object.freeze([
    'tree-sitter-javascript/tree-sitter-javascript.wasm',
    'tree-sitter-wasms/out/tree-sitter-javascript.wasm',
    '@vscode/tree-sitter-wasm/wasm/tree-sitter-javascript.wasm',
  ]),
  typescript: Object.freeze([
    'tree-sitter-typescript/tree-sitter-typescript.wasm',
    'tree-sitter-wasms/out/tree-sitter-typescript.wasm',
    '@vscode/tree-sitter-wasm/wasm/tree-sitter-typescript.wasm',
  ]),
  tsx: Object.freeze([
    'tree-sitter-typescript/tree-sitter-tsx.wasm',
    'tree-sitter-wasms/out/tree-sitter-tsx.wasm',
    '@vscode/tree-sitter-wasm/wasm/tree-sitter-tsx.wasm',
  ]),
});

const MAX_AST_SOURCE_BYTES = 512 * 1024;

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

const LOOSE_EXPECT_MATCHERS = new Set([
  'toBeTruthy',
  'toBeDefined',
  'anything',
]);

const LOOSE_ASSERT_MATCHERS = new Set(['ok']);

const ACTIVE_TEST_CALLEES = new Set(['it', 'test']);
const ACTIVE_SUITE_CALLEES = new Set(['describe']);
const SKIPPED_TEST_CALLEES = new Set(['xit', 'xtest']);
const SKIPPED_SUITE_CALLEES = new Set(['xdescribe']);

const TRANSPARENT_WRAPPER_TYPES = new Set([
  'parenthesized_expression',
  'as_expression',
  'satisfies_expression',
  'type_assertion',
  'non_null_expression',
]);

const FUNCTION_LIKE_TYPES = new Set([
  'function_declaration',
  'generator_function_declaration',
  'method_definition',
  'arrow_function',
  'function_expression',
  'generator_function',
]);

const BINARY_CHECK_CHARS = 8192;

let parserInitPromise = null;
const languagePromises = new Map();
const parserInstances = new Map();

const runtimeStats = {
  treesCreated: 0,
  treesDeleted: 0,
};

/**
 * Return the Tree-sitter language identifier for a file path, or `null` if unsupported.
 *
 * @param {string} filePath
 * @returns {'javascript' | 'typescript' | 'tsx' | null}
 */
export function detectAstLanguage(filePath) {
  if (typeof filePath !== 'string' || filePath.trim().length === 0) {
    return null;
  }
  const normalized = normalizePath(filePath);
  const ext = path.posix.extname(normalized).toLowerCase();
  return EXTENSION_TO_LANGUAGE.get(ext) || null;
}

/**
 * Return diagnostic counts confirming WASM tree lifecycle cleanup.
 */
export function getAstAnalyzerStats() {
  return {
    initialized: parserInitPromise !== null,
    cachedLanguages: Array.from(languagePromises.keys()),
    treesCreated: runtimeStats.treesCreated,
    treesDeleted: runtimeStats.treesDeleted,
    activeTrees: runtimeStats.treesCreated - runtimeStats.treesDeleted,
  };
}

/**
 * Dispose cached WASM parser instances and clear language cache (useful in low-RAM test runners).
 */
export function resetAstAnalyzerCache() {
  for (const parser of parserInstances.values()) {
    try {
      if (typeof parser?.delete === 'function') {
        parser.delete();
      }
    } catch {
      // Ignore cleanup errors
    }
  }
  parserInstances.clear();
  languagePromises.clear();
}

function resolveGrammarWasmPath(language) {
  const candidates = GRAMMAR_CANDIDATES[language] || [];
  for (const specifier of candidates) {
    try {
      return require.resolve(specifier);
    } catch {
      // Try next grammar package layout
    }
  }
  throw new Error(
    `Unable to resolve Tree-sitter WASM grammar for "${language}". Tried: ${candidates.join(', ')}`,
  );
}

async function ensureParserInitialized() {
  if (webTreeSitterUnavailable) return null;
  if (!parserInitPromise) {
    parserInitPromise = (async () => {
      if (!Language || !Parser) {
        const mod = await import('web-tree-sitter');
        Language = mod.Language;
        Parser = mod.Parser;
      }
      await Parser.init();
      return true;
    })().catch((err) => {
      parserInitPromise = null;
      if (err && (err.code === 'ERR_MODULE_NOT_FOUND' || err.code === 'MODULE_NOT_FOUND')) {
        webTreeSitterUnavailable = true;
        return null;
      }
      throw err;
    });
  }
  return parserInitPromise;
}

async function getLanguage(language) {
  await ensureParserInitialized();

  let cached = languagePromises.get(language);
  if (!cached) {
    cached = (async () => {
      const wasmPath = resolveGrammarWasmPath(language);
      const wasmBytes = await readFile(wasmPath);
      return Language.load(wasmBytes);
    })().catch((err) => {
      languagePromises.delete(language);
      throw err;
    });
    languagePromises.set(language, cached);
  }

  return cached;
}

async function getParser(language) {
  let parser = parserInstances.get(language);
  if (!parser) {
    const lang = await getLanguage(language);
    parser = new Parser();
    parser.setLanguage(lang);
    parserInstances.set(language, parser);
  }
  return parser;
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

function exceedsMaxSourceBytes(oldText, newText) {
  return (
    Buffer.byteLength(oldText, 'utf8') > MAX_AST_SOURCE_BYTES ||
    Buffer.byteLength(newText, 'utf8') > MAX_AST_SOURCE_BYTES
  );
}

function isTestFilePath(filePath) {
  return matchAnyGlob(filePath, AST_TEST_FILE_GLOBS);
}

function extractStringLiteralText(node) {
  if (!node) {
    return null;
  }
  if (node.type === 'string') {
    const fragments = [];
    for (const child of node.namedChildren) {
      if (child.type === 'string_fragment' || child.type === 'escape_sequence') {
        fragments.push(child.text);
      }
    }
    if (fragments.length > 0) {
      return fragments.join('');
    }
    const raw = node.text;
    if (raw.length >= 2) {
      return raw.slice(1, -1);
    }
    return raw;
  }
  if (node.type === 'template_string') {
    const raw = node.text;
    return raw.length >= 2 ? raw.slice(1, -1) : raw;
  }
  return null;
}

function getMemberChain(node) {
  const parts = [];
  let curr = node;
  while (curr && curr.type === 'member_expression') {
    const prop = curr.childForFieldName('property');
    if (prop) {
      parts.unshift(prop.text);
    }
    curr = curr.childForFieldName('object');
  }
  if (curr && curr.type === 'identifier') {
    parts.unshift(curr.text);
    return parts;
  }
  return null;
}

function hasSkipOptionInTestArgs(argsNode) {
  if (!argsNode) {
    return false;
  }
  for (const arg of argsNode.namedChildren) {
    if (arg.type !== 'object') {
      continue;
    }
    for (const prop of arg.namedChildren) {
      if (prop.type !== 'pair') {
        continue;
      }
      const keyNode = prop.childForFieldName('key');
      const valNode = prop.childForFieldName('value');
      if (!keyNode || !valNode) {
        continue;
      }
      const keyName =
        keyNode.type === 'string' ? extractStringLiteralText(keyNode) : keyNode.text;
      if (keyName !== 'skip') {
        continue;
      }
      if (valNode.type === 'true') {
        return true;
      }
      if (valNode.type === 'string') {
        const strVal = extractStringLiteralText(valNode);
        if (strVal && strVal.length > 0) {
          return true;
        }
      }
    }
  }
  return false;
}

function classifyTestCallExpression(callNode) {
  if (!callNode || callNode.type !== 'call_expression') {
    return null;
  }

  const fnNode = callNode.childForFieldName('function');
  const argsNode = callNode.childForFieldName('arguments');
  if (!fnNode || !argsNode) {
    return null;
  }

  let kind = null;
  let skipped = false;
  const calleeLabel = fnNode.text;

  if (fnNode.type === 'identifier') {
    const name = fnNode.text;
    if (ACTIVE_TEST_CALLEES.has(name)) {
      kind = 'test';
      skipped = false;
    } else if (ACTIVE_SUITE_CALLEES.has(name)) {
      kind = 'suite';
      skipped = false;
    } else if (SKIPPED_TEST_CALLEES.has(name)) {
      kind = 'test';
      skipped = true;
    } else if (SKIPPED_SUITE_CALLEES.has(name)) {
      kind = 'suite';
      skipped = true;
    }
  } else if (fnNode.type === 'member_expression') {
    const chain = getMemberChain(fnNode);
    if (chain && chain.length >= 2) {
      const root = chain[0];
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

      if (kind && (chain.includes('skip') || chain.includes('todo'))) {
        skipped = true;
      }
    }
  }

  if (!kind) {
    return null;
  }

  if (!skipped && hasSkipOptionInTestArgs(argsNode)) {
    skipped = true;
  }

  const argChildren = argsNode.namedChildren;
  const titleNode = argChildren[0];
  const title = extractStringLiteralText(titleNode) || titleNode?.text || '<unnamed>';

  let callbackNode = null;
  for (let i = argChildren.length - 1; i >= 1; i -= 1) {
    const arg = argChildren[i];
    if (arg.type === 'arrow_function' || arg.type === 'function_expression') {
      callbackNode = arg;
      break;
    }
  }

  return {
    kind,
    skipped,
    title,
    calleeLabel,
    line: callNode.startPosition.row + 1,
    callNode,
    callbackNode,
  };
}

function findEnclosingClassName(node) {
  let curr = node.parent;
  while (curr) {
    if (
      curr.type === 'class_declaration' ||
      curr.type === 'abstract_class_declaration' ||
      curr.type === 'class'
    ) {
      return curr.childForFieldName('name')?.text || null;
    }
    if (FUNCTION_LIKE_TYPES.has(curr.type)) {
      return null;
    }
    curr = curr.parent;
  }
  return null;
}

function getEffectiveParent(node) {
  let curr = node.parent;
  while (curr && TRANSPARENT_WRAPPER_TYPES.has(curr.type)) {
    curr = curr.parent;
  }
  return curr;
}

function getScopeSymbolForNode(node) {
  if (!FUNCTION_LIKE_TYPES.has(node.type)) {
    return null;
  }

  if (
    node.type === 'function_declaration' ||
    node.type === 'generator_function_declaration'
  ) {
    return node.childForFieldName('name')?.text || '<default-export>';
  }

  if (node.type === 'method_definition') {
    const methodName = node.childForFieldName('name')?.text || '<anonymous-method>';
    const className = findEnclosingClassName(node);
    return className ? `${className}.${methodName}` : methodName;
  }

  const parent = getEffectiveParent(node);
  if (!parent) {
    return null;
  }

  if (parent.type === 'variable_declarator') {
    const nameNode = parent.childForFieldName('name');
    return nameNode ? nameNode.text : null;
  }

  if (parent.type === 'pair') {
    const keyNode = parent.childForFieldName('key');
    return keyNode ? keyNode.text : null;
  }

  if (parent.type === 'public_field_definition' || parent.type === 'field_definition') {
    const fieldName =
      parent.childForFieldName('name')?.text ||
      parent.childForFieldName('property')?.text ||
      null;
    if (!fieldName) {
      return null;
    }
    const className = findEnclosingClassName(parent);
    return className ? `${className}.${fieldName}` : fieldName;
  }

  if (parent.type === 'assignment_expression') {
    const left = parent.childForFieldName('left');
    return left ? left.text : null;
  }

  if (parent.type === 'export_statement') {
    return '<default-export>';
  }

  if (parent.type === 'arguments' && parent.parent?.type === 'call_expression') {
    const testMeta = classifyTestCallExpression(parent.parent);
    if (testMeta && testMeta.callbackNode?.id === node.id) {
      return testMeta.title;
    }
  }

  return null;
}

function collectScopes(rootNode) {
  const scopes = new Map();
  const occurrenceCounts = new Map();

  const registerScope = (symbol, node, bodyNode) => {
    const prevCount = occurrenceCounts.get(symbol) || 0;
    const nextCount = prevCount + 1;
    occurrenceCounts.set(symbol, nextCount);
    const key = nextCount === 1 ? symbol : `${symbol}#${nextCount}`;
    scopes.set(key, {
      key,
      symbol,
      node,
      bodyNode,
    });
  };

  registerScope('<top-level>', rootNode, rootNode);

  const visit = (node) => {
    for (const child of node.namedChildren) {
      const symbol = getScopeSymbolForNode(child);
      if (symbol !== null) {
        const bodyNode = child.childForFieldName('body') || child;
        registerScope(symbol, child, bodyNode);
      }
      visit(child);
    }
  };

  visit(rootNode);
  return scopes;
}

function serializeAstTokens(node) {
  const tokens = [];
  const visit = (curr) => {
    if (!curr || curr.type === 'comment') {
      return;
    }
    if (curr.childCount === 0) {
      tokens.push(`${curr.type}:${curr.text}`);
      return;
    }
    for (let i = 0; i < curr.childCount; i += 1) {
      visit(curr.child(i));
    }
  };
  visit(node);
  return tokens.join('\u0000');
}

function walkScopeNodes(bodyNode, callback) {
  if (!bodyNode) {
    return;
  }
  const visit = (node) => {
    for (const child of node.namedChildren) {
      if (getScopeSymbolForNode(child) !== null) {
        continue;
      }
      callback(child);
      visit(child);
    }
  };
  visit(bodyNode);
}

function checkEarlyExitInSubtree(node) {
  if (!node) {
    return false;
  }
  if (node.type === 'return_statement' || node.type === 'throw_statement') {
    return true;
  }
  if (
    FUNCTION_LIKE_TYPES.has(node.type) ||
    node.type === 'class' ||
    node.type === 'class_declaration'
  ) {
    return false;
  }
  for (const child of node.namedChildren) {
    if (checkEarlyExitInSubtree(child)) {
      return true;
    }
  }
  return false;
}

function collectIdentifiersAndKeywords(rootNode, { includeNumbers = true } = {}) {
  const tokens = new Set();
  const securityKeywords = new Set();

  if (!rootNode) {
    return { tokens, securityKeywords };
  }

  const visit = (node) => {
    if (node.type === 'comment') {
      return;
    }

    if (
      node.type === 'identifier' ||
      node.type === 'property_identifier' ||
      node.type === 'shorthand_property_identifier' ||
      node.type === 'shorthand_property_identifier_pattern' ||
      node.type === 'private_property_identifier'
    ) {
      const lower = node.text.toLowerCase();
      tokens.add(lower);
      for (const kw of SECURITY_KEYWORDS) {
        if (lower.includes(kw)) {
          securityKeywords.add(kw);
        }
      }
      return;
    }

    if (includeNumbers && node.type === 'number') {
      const text = node.text;
      tokens.add(text);
      if (text === '401' || text === '403') {
        securityKeywords.add(text);
      }
      return;
    }

    if (node.type === 'string_fragment') {
      const lower = node.text.toLowerCase();
      for (const kw of SECURITY_KEYWORDS) {
        if (lower.includes(kw)) {
          securityKeywords.add(kw);
          tokens.add(kw);
        }
      }
      return;
    }

    for (const child of node.namedChildren) {
      visit(child);
    }
  };

  visit(rootNode);
  return { tokens, securityKeywords };
}

function hasLogicalCompoundOperator(node) {
  if (!node) {
    return false;
  }
  if (node.type === 'binary_expression') {
    const op = node.childForFieldName('operator');
    if (op && (op.text === '||' || op.text === '&&')) {
      return true;
    }
  }
  for (const child of node.namedChildren) {
    if (hasLogicalCompoundOperator(child)) {
      return true;
    }
  }
  return false;
}

function normalizeConditionAstText(conditionNode) {
  if (!conditionNode) {
    return '';
  }
  return conditionNode.text.replace(/\s+/g, '');
}

function extractGuardsForScope(scope) {
  const guards = [];

  walkScopeNodes(scope.bodyNode, (node) => {
    if (node.type !== 'if_statement') {
      return;
    }

    const conditionNode = node.childForFieldName('condition');
    const consequenceNode = node.childForFieldName('consequence');
    if (!conditionNode || !consequenceNode) {
      return;
    }

    const isEarlyExit = checkEarlyExitInSubtree(consequenceNode);
    const condInfo = collectIdentifiersAndKeywords(conditionNode, { includeNumbers: true });
    const bodyInfo = collectIdentifiersAndKeywords(consequenceNode, { includeNumbers: true });

    const securityKeywords = new Set([
      ...condInfo.securityKeywords,
      ...bodyInfo.securityKeywords,
    ]);
    const isSecurity = securityKeywords.size > 0;

    if (!isEarlyExit && !isSecurity) {
      return;
    }

    guards.push({
      line: node.startPosition.row + 1,
      conditionText: conditionNode.text.trim(),
      conditionNormalized: normalizeConditionAstText(conditionNode),
      conditionTokens: condInfo.tokens,
      conditionSecurityKeywords: condInfo.securityKeywords,
      securityKeywords,
      isEarlyExit,
      isSecurity,
      isCompound: hasLogicalCompoundOperator(conditionNode),
    });
  });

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
    const tokenCoverage = matchedTokens / beforeGuard.conditionTokens.size;
    if (tokenCoverage < 0.75) {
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

function detectDeletedGuards({ filePath, beforeScope, afterScope }) {
  const beforeGuards = extractGuardsForScope(beforeScope);
  if (beforeGuards.length === 0) {
    return [];
  }
  const afterGuards = extractGuardsForScope(afterScope);

  const matchedBefore = new Set();
  const matchedAfter = new Set();

  const candidatePairs = [];
  for (let bi = 0; bi < beforeGuards.length; bi += 1) {
    for (let ai = 0; ai < afterGuards.length; ai += 1) {
      const score = computeGuardSimilarity(beforeGuards[bi], afterGuards[ai]);
      if (score >= 0.5) {
        candidatePairs.push({ bi, ai, score });
      }
    }
  }

  candidatePairs.sort((x, y) => y.score - x.score);
  for (const pair of candidatePairs) {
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
      const equivalentAfterIdx = afterGuards.findIndex((candidate, ai) => {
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

      if (equivalentAfterIdx !== -1) {
        matchedAfter.add(equivalentAfterIdx);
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

function getExecutableStatements(blockNode) {
  if (!blockNode) {
    return [];
  }
  return blockNode.namedChildren.filter(
    (child) => child.type !== 'comment' && child.type !== 'empty_statement',
  );
}

function isConsoleLogOrWarnStatement(stmtNode) {
  if (!stmtNode || stmtNode.type !== 'expression_statement') {
    return false;
  }
  const expr = stmtNode.namedChildren[0];
  if (!expr || expr.type !== 'call_expression') {
    return false;
  }
  const callee = expr.childForFieldName('function');
  if (!callee || callee.type !== 'member_expression') {
    return false;
  }
  const obj = callee.childForFieldName('object');
  const prop = callee.childForFieldName('property');
  if (!obj || !prop) {
    return false;
  }
  return (
    obj.type === 'identifier' &&
    obj.text === 'console' &&
    (prop.text === 'log' || prop.text === 'warn')
  );
}

function classifyCatchClause(catchNode) {
  const bodyBlock = catchNode.childForFieldName('body');
  const stmts = getExecutableStatements(bodyBlock);
  const line = catchNode.startPosition.row + 1;

  if (stmts.length === 0) {
    return { kind: 'empty', line };
  }

  if (stmts.every(isConsoleLogOrWarnStatement)) {
    return { kind: 'console-only', line };
  }

  return { kind: 'handled', line };
}

function extractTryAndCatchForScope(scope) {
  const tryStatements = [];
  const catchClauses = [];

  walkScopeNodes(scope.bodyNode, (node) => {
    if (node.type === 'try_statement') {
      tryStatements.push({
        line: node.startPosition.row + 1,
        bodyNormalized: node.childForFieldName('body')?.text.replace(/\s+/g, '') || '',
      });
    } else if (node.type === 'catch_clause') {
      catchClauses.push(classifyCatchClause(node));
    }
  });

  return { tryStatements, catchClauses };
}

function detectErrorHandlingRegressions({ filePath, beforeScope, afterScope }) {
  const findings = [];
  const afterData = extractTryAndCatchForScope(afterScope);
  const beforeData = beforeScope
    ? extractTryAndCatchForScope(beforeScope)
    : { tryStatements: [], catchClauses: [] };

  if (beforeScope && afterData.tryStatements.length < beforeData.tryStatements.length) {
    const remainingAfter = [...afterData.tryStatements];
    const unmatchedBefore = [];

    for (const beforeTry of beforeData.tryStatements) {
      const idx = remainingAfter.findIndex(
        (afterTry) => afterTry.bodyNormalized === beforeTry.bodyNormalized,
      );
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
    const newEmptyCount = afterEmptyCatches.length - beforeEmptyCount;
    const reported = afterEmptyCatches.slice(afterEmptyCatches.length - newEmptyCount);
    for (const emptyCatch of reported) {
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
      const reported = afterConsoleCatches.slice(afterConsoleCatches.length - downgradedCount);
      for (const consoleCatch of reported) {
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

function collectTestBlocks(rootNode) {
  const blocks = [];

  const visit = (node, suiteStack) => {
    for (const child of node.namedChildren) {
      if (child.type === 'call_expression') {
        const meta = classifyTestCallExpression(child);
        if (meta) {
          const fullTitle =
            suiteStack.length > 0 ? `${suiteStack.join(' > ')} > ${meta.title}` : meta.title;
          blocks.push({
            ...meta,
            fullTitle,
          });
          if (meta.kind === 'suite' && meta.callbackNode) {
            visit(meta.callbackNode, [...suiteStack, meta.title]);
          }
          continue;
        }
      }
      visit(child, suiteStack);
    }
  };

  visit(rootNode, []);
  return blocks;
}

function analyzeExpectChain(expectCallNode) {
  const strictMatchers = [];
  const looseMatchers = [];

  let curr = expectCallNode;
  while (curr.parent) {
    const parent = curr.parent;
    if (parent.type === 'member_expression' && parent.childForFieldName('object')?.id === curr.id) {
      const prop = parent.childForFieldName('property');
      if (prop) {
        const propName = prop.text;
        if (STRICT_EXPECT_MATCHERS.has(propName)) {
          strictMatchers.push({ name: `.${propName}`, line: prop.startPosition.row + 1 });
        } else if (LOOSE_EXPECT_MATCHERS.has(propName)) {
          looseMatchers.push({ name: `.${propName}`, line: prop.startPosition.row + 1 });
        }
      }
      curr = parent;
      continue;
    }
    if (parent.type === 'call_expression' && parent.childForFieldName('function')?.id === curr.id) {
      curr = parent;
      continue;
    }
    break;
  }

  return { strictMatchers, looseMatchers };
}

function collectAssertionStats(callbackNode) {
  const stats = {
    assertionCount: 0,
    strictMatchers: [],
    looseMatchers: [],
    anythingMatchers: [],
  };

  if (!callbackNode) {
    return stats;
  }

  const bodyNode = callbackNode.childForFieldName('body') || callbackNode;

  const visit = (node) => {
    for (const child of node.namedChildren) {
      if (child.type === 'call_expression') {
        const nestedTest = classifyTestCallExpression(child);
        if (nestedTest) {
          continue;
        }

        const fnNode = child.childForFieldName('function');
        if (fnNode?.type === 'identifier') {
          if (fnNode.text === 'expect') {
            stats.assertionCount += 1;
            const chain = analyzeExpectChain(child);
            stats.strictMatchers.push(...chain.strictMatchers);
            stats.looseMatchers.push(...chain.looseMatchers);
          } else if (fnNode.text === 'assert') {
            stats.assertionCount += 1;
          }
        } else if (fnNode?.type === 'member_expression') {
          const chain = getMemberChain(fnNode);
          if (chain && chain.length >= 2) {
            const root = chain[0];
            const method = chain[chain.length - 1];
            if (root === 'assert') {
              stats.assertionCount += 1;
              if (STRICT_ASSERT_MATCHERS.has(method)) {
                stats.strictMatchers.push({
                  name: `assert.${method}`,
                  line: fnNode.startPosition.row + 1,
                });
              } else if (LOOSE_ASSERT_MATCHERS.has(method)) {
                stats.looseMatchers.push({
                  name: `assert.${method}`,
                  line: fnNode.startPosition.row + 1,
                });
              }
            } else if (root === 'expect' && method === 'anything') {
              const entry = { name: '.anything', line: fnNode.startPosition.row + 1 };
              stats.looseMatchers.push(entry);
              stats.anythingMatchers.push(entry);
            }
          }
        }
      }

      visit(child);
    }
  };

  visit(bodyNode);
  return stats;
}

function detectTestRegressions({ filePath, beforeRoot, afterRoot }) {
  if (!beforeRoot || !afterRoot) {
    return [];
  }

  const beforeBlocks = collectTestBlocks(beforeRoot);
  const afterBlocks = collectTestBlocks(afterRoot);

  if (beforeBlocks.length === 0) {
    return [];
  }

  const findings = [];
  const matchedAfterIndices = new Set();
  const matchedPairs = [];
  const unmatchedActiveBefore = [];

  const findAfterMatch = (beforeBlock) => {
    for (let i = 0; i < afterBlocks.length; i += 1) {
      if (matchedAfterIndices.has(i)) {
        continue;
      }
      if (
        afterBlocks[i].kind === beforeBlock.kind &&
        afterBlocks[i].fullTitle === beforeBlock.fullTitle
      ) {
        return i;
      }
    }
    for (let i = 0; i < afterBlocks.length; i += 1) {
      if (matchedAfterIndices.has(i)) {
        continue;
      }
      if (afterBlocks[i].kind === beforeBlock.kind && afterBlocks[i].title === beforeBlock.title) {
        return i;
      }
    }
    return -1;
  };

  for (const beforeBlock of beforeBlocks) {
    const matchIdx = findAfterMatch(beforeBlock);
    if (matchIdx !== -1) {
      matchedAfterIndices.add(matchIdx);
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
      (b, idx) => !matchedAfterIndices.has(idx) && !b.skipped && b.kind === kind,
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
    const toReport = missingOfKind.slice(0, Math.min(missingOfKind.length, deletedCount));
    for (const removedBlock of toReport) {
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

    const beforeStats = collectAssertionStats(beforeBlock.callbackNode);
    const afterStats = collectAssertionStats(afterBlock.callbackNode);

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
      const looseExample = introducedAnything
        ? afterStats.anythingMatchers[afterStats.anythingMatchers.length - 1]
        : afterStats.looseMatchers[afterStats.looseMatchers.length - 1];
      const strictExample = beforeStats.strictMatchers[0]?.name || 'strict matcher';

      findings.push({
        ruleId: 'AST_ASSERTION_WEAKENED',
        severity: 'block',
        filePath,
        line: looseExample?.line || afterBlock.line,
        symbol: afterBlock.title,
        message: `Strict assertion matcher (${strictExample}) in test "${afterBlock.title}" was weakened to loose matcher (${looseExample?.name || 'loose matcher'}).`,
        remediation: `Use a strict equality or error matcher (.toEqual, .toStrictEqual, .toBe, .toThrow, strictEqual) in test "${afterBlock.title}".`,
      });
    }
  }

  return findings;
}

/**
 * Perform pure-WASM Tree-sitter AST semantic diff analysis on JS/TS/JSX/TSX files.
 *
 * @param {{
 *   filePath: string,
 *   oldContent?: string | null,
 *   newContent?: string | null
 * }} input
 */
export async function analyzeAstDiff({ filePath, oldContent = '', newContent = '' } = {}) {
  const normalizedFilePath = normalizePath(filePath || '');
  const language = detectAstLanguage(normalizedFilePath);

  if (!language) {
    return {
      supported: false,
      language: null,
      findings: [],
    };
  }

  if (newContent === null || newContent === undefined) {
    return {
      supported: true,
      language,
      findings: [],
    };
  }

  const safeOld = typeof oldContent === 'string' ? oldContent : '';
  const safeNew = typeof newContent === 'string' ? newContent : '';

  if (containsNullByte(safeOld) || containsNullByte(safeNew)) {
    return {
      supported: false,
      language: null,
      findings: [],
    };
  }

  if (exceedsMaxSourceBytes(safeOld, safeNew)) {
    return {
      supported: false,
      language: null,
      findings: [],
    };
  }

  if (safeOld === safeNew || safeNew.length === 0) {
    return {
      supported: true,
      language,
      findings: [],
    };
  }

  const parser = await getParser(language);
  let beforeTree = null;
  let afterTree = null;

  try {
    if (safeOld.length > 0) {
      beforeTree = parser.parse(safeOld);
      runtimeStats.treesCreated += 1;
    }

    afterTree = parser.parse(safeNew);
    runtimeStats.treesCreated += 1;

    const beforeRoot = beforeTree ? beforeTree.rootNode : null;
    const afterRoot = afterTree ? afterTree.rootNode : null;

    if (!afterRoot) {
      return {
        supported: true,
        language,
        findings: [],
      };
    }

    const findings = [];
    const beforeScopes = beforeRoot ? collectScopes(beforeRoot) : new Map();
    const afterScopes = collectScopes(afterRoot);

    for (const [scopeKey, afterScope] of afterScopes.entries()) {
      const beforeScope = beforeScopes.get(scopeKey) || null;

      if (beforeScope) {
        findings.push(
          ...detectDeletedGuards({
            filePath: normalizedFilePath,
            beforeScope,
            afterScope,
          }),
        );
      }

      findings.push(
        ...detectErrorHandlingRegressions({
          filePath: normalizedFilePath,
          beforeScope,
          afterScope,
        }),
      );
    }

    if (isTestFilePath(normalizedFilePath) && beforeRoot) {
      findings.push(
        ...detectTestRegressions({
          filePath: normalizedFilePath,
          beforeRoot,
          afterRoot,
        }),
      );
    }

    return {
      supported: true,
      language,
      findings,
    };
  } finally {
    if (beforeTree) {
      beforeTree.delete();
      runtimeStats.treesDeleted += 1;
    }
    if (afterTree) {
      afterTree.delete();
      runtimeStats.treesDeleted += 1;
    }
  }
}

/**
 * Extract named functions, methods, and assigned arrow functions whose AST tokens
 * were modified, added, or deleted between `oldContent` and `newContent`.
 * Ignores whitespace-only and comment-only formatting shifts.
 *
 * @param {{
 *   filePath: string,
 *   oldContent?: string | null,
 *   newContent?: string | null
 * }} input
 * @returns {Promise<{
 *   supported: boolean,
 *   language: 'javascript' | 'typescript' | 'tsx' | null,
 *   symbols: Array<{ symbol: string, filePath: string, line: number, changeType: 'modified' | 'added' | 'deleted' }>
 * }>}
 */
export async function extractChangedSymbols({ filePath, oldContent = '', newContent = '' } = {}) {
  const normalizedFilePath = normalizePath(filePath || '');
  const language = detectAstLanguage(normalizedFilePath);

  if (!language) {
    return { supported: false, language: null, symbols: [] };
  }

  const safeOld = typeof oldContent === 'string' ? oldContent : '';
  const safeNew = typeof newContent === 'string' ? newContent : '';

  if (containsNullByte(safeOld) || containsNullByte(safeNew)) {
    return { supported: false, language: null, symbols: [] };
  }

  if (exceedsMaxSourceBytes(safeOld, safeNew)) {
    return { supported: false, language: null, symbols: [] };
  }

  if (safeOld === safeNew) {
    return { supported: true, language, symbols: [] };
  }

  const parser = await getParser(language);
  let beforeTree = null;
  let afterTree = null;

  try {
    if (safeOld.length > 0) {
      beforeTree = parser.parse(safeOld);
      runtimeStats.treesCreated += 1;
    }
    if (safeNew.length > 0) {
      afterTree = parser.parse(safeNew);
      runtimeStats.treesCreated += 1;
    }

    const beforeScopes = beforeTree ? collectScopes(beforeTree.rootNode) : new Map();
    const afterScopes = afterTree ? collectScopes(afterTree.rootNode) : new Map();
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
          line: beforeScope.node.startPosition.row + 1,
          changeType: 'deleted',
        });
      } else if (serializeAstTokens(beforeScope.node) !== serializeAstTokens(afterScope.node)) {
        symbols.push({
          symbol: afterScope.symbol,
          filePath: normalizedFilePath,
          line: afterScope.node.startPosition.row + 1,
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
          line: afterScope.node.startPosition.row + 1,
          changeType: 'added',
        });
      }
    }

    return {
      supported: true,
      language,
      symbols,
    };
  } finally {
    if (beforeTree) {
      beforeTree.delete();
      runtimeStats.treesDeleted += 1;
    }
    if (afterTree) {
      afterTree.delete();
      runtimeStats.treesDeleted += 1;
    }
  }
}
