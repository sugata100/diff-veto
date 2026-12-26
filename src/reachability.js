import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
import { normalizePath } from './glob.js';

const require = createRequire(import.meta.url);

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
    'tree-sitter-wasms/out/tree-sitter-javascript.wasm',
    'tree-sitter-javascript/tree-sitter-javascript.wasm',
    '@vscode/tree-sitter-wasm/wasm/tree-sitter-javascript.wasm',
  ]),
  typescript: Object.freeze([
    'tree-sitter-wasms/out/tree-sitter-typescript.wasm',
    'tree-sitter-typescript/tree-sitter-typescript.wasm',
    '@vscode/tree-sitter-wasm/wasm/tree-sitter-typescript.wasm',
  ]),
  tsx: Object.freeze([
    'tree-sitter-wasms/out/tree-sitter-tsx.wasm',
    'tree-sitter-typescript/tree-sitter-tsx.wasm',
    '@vscode/tree-sitter-wasm/wasm/tree-sitter-tsx.wasm',
  ]),
});

const FUNCTION_LIKE_TYPES = new Set([
  'function_declaration',
  'generator_function_declaration',
  'method_definition',
  'arrow_function',
  'function_expression',
  'generator_function',
]);

const TRANSPARENT_WRAPPER_TYPES = new Set([
  'parenthesized_expression',
  'as_expression',
  'satisfies_expression',
  'type_assertion',
  'non_null_expression',
]);

const HTTP_SOURCE_ROOTS = new Set(['req', 'request', 'event']);
const HTTP_SOURCE_PROPS = new Set([
  'body',
  'query',
  'params',
  'headers',
  'cookies',
  'url',
  'originalUrl',
  'path',
  'rawBody',
  'files',
  'searchParams',
]);
const HTTP_SOURCE_METHODS = new Set(['json', 'text', 'formData']);
const FILE_READ_FUNCS = new Set(['readFile', 'readFileSync', 'createReadStream']);

const SHELL_EXEC_FUNCS = new Set(['exec', 'execSync']);
const SHELL_SPAWN_FUNCS = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync']);
const FS_WRITE_FUNCS = new Set([
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'createWriteStream',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'rename',
  'renameSync',
]);
const SQL_METHODS = new Set(['query', 'execute', 'raw', 'unsafe', '$queryRawUnsafe', '$executeRawUnsafe']);
const SQL_ALWAYS_UNSAFE_METHODS = new Set(['raw', 'unsafe', '$queryRawUnsafe', '$executeRawUnsafe']);
const VM_EXEC_METHODS = new Set(['runInContext', 'runInNewContext', 'runInThisContext']);
const TIMER_FUNCS = new Set(['setTimeout', 'setInterval']);
const HTML_WRITE_PROPS = new Set(['innerHTML', 'outerHTML']);
const HTML_WRITE_METHODS = new Set(['write', 'writeln']);

const SANITIZER_CALLEE_PREFIXES = ['sanitize', 'escape', 'validate', 'verify', 'assertValid'];
const SANITIZER_EXACT_FUNCS = new Set([
  'encodeURIComponent',
  'encodeURI',
  'escapeHtml',
  'escapeShellArg',
  'parseInt',
  'parseFloat',
  'Number',
]);
const SANITIZER_MEMBER_METHODS = new Set([
  'sanitize',
  'escape',
  'basename',
  'isInteger',
  'isArray',
  'safeParse',
  'parse',
  'validate',
  'includes',
  'has',
  'test',
]);
const SCHEMA_OBJECTS = new Set(['z', 'zod', 'schema', 'joi', 'yup', 'validator', 'DOMPurify', 'dompurify']);

const SINK_IMPACT = Object.freeze({
  'command-exec': 'command-execution',
  'dynamic-eval': 'code-execution',
  'sql-query': 'data-integrity',
  'fs-write': 'filesystem-modification',
  'html-render': 'content-injection',
});

const SECRET_REDACTION_RES = Object.freeze([
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bsk_live_[0-9A-Za-z]{16,}\b/g,
  /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g,
  /\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{16,}\b/g,
  /(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  /\bhf_[A-Za-z0-9]{20,}\b/g,
  /\bgsk_[A-Za-z0-9]{20,}\b/g,
]);

const BINARY_CHECK_CHARS = 8192;

let wasmModulePromise = null;
let wasmUnavailable = false;
let parserInitPromise = null;
const languagePromises = new Map();
const parserInstances = new Map();

const runtimeStats = {
  treesCreated: 0,
  treesDeleted: 0,
};

function redactLocalText(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return '';
  }
  let out = text;
  for (const pattern of SECRET_REDACTION_RES) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, '[REDACTED]');
  }
  return out;
}

function truncateText(text, maxLen = 160) {
  const clean = redactLocalText(text).replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) {
    return clean;
  }
  return `${clean.slice(0, maxLen - 3)}...`;
}

function containsNullByte(text) {
  const limit = Math.min(text.length, BINARY_CHECK_CHARS);
  for (let i = 0; i < limit; i += 1) {
    if (text.charCodeAt(i) === 0) {
      return true;
    }
  }
  return false;
}

/**
 * Detect supported Tree-sitter language for reachability analysis.
 *
 * @param {string} filePath
 * @returns {'javascript' | 'typescript' | 'tsx' | null}
 */
export function detectReachabilityLanguage(filePath) {
  if (typeof filePath !== 'string' || filePath.trim().length === 0) {
    return null;
  }
  const normalized = normalizePath(filePath);
  const ext = path.posix.extname(normalized).toLowerCase();
  return EXTENSION_TO_LANGUAGE.get(ext) || null;
}

/**
 * Return WASM Tree-sitter lifecycle stats to confirm zero tree leaks.
 */
export function getReachabilityStats() {
  return {
    initialized: parserInitPromise !== null,
    cachedLanguages: Array.from(languagePromises.keys()),
    treesCreated: runtimeStats.treesCreated,
    treesDeleted: runtimeStats.treesDeleted,
    activeTrees: runtimeStats.treesCreated - runtimeStats.treesDeleted,
  };
}

function logReachabilityDebug(detail) {
  if (process.env.DEBUG_REACHABILITY_HINTS || process.env.CI) {
    console.error('[reachability]', detail);
  }
}

function resolveCoreWasmPath() {
  const directCandidates = [
    'web-tree-sitter/tree-sitter.wasm',
    'web-tree-sitter/web-tree-sitter.wasm',
  ];
  for (const specifier of directCandidates) {
    try {
      return require.resolve(specifier);
    } catch {}
  }
  const dirCandidates = [];
  for (const spec of ['web-tree-sitter', 'web-tree-sitter/package.json']) {
    try { dirCandidates.push(path.dirname(require.resolve(spec))); } catch {}
  }
  for (const baseDir of dirCandidates) {
    for (const fileName of ['tree-sitter.wasm', 'web-tree-sitter.wasm']) {
      try { return require.resolve(path.join(baseDir, fileName)); } catch {}
    }
  }
  return null;
}

const GRAMMAR_RELATIVE_PATHS = Object.freeze({
  javascript: Object.freeze([
    ['tree-sitter-wasms', 'out', 'tree-sitter-javascript.wasm'],
    ['tree-sitter-javascript', 'tree-sitter-javascript.wasm'],
    ['@vscode/tree-sitter-wasm', 'wasm', 'tree-sitter-javascript.wasm'],
  ]),
  typescript: Object.freeze([
    ['tree-sitter-wasms', 'out', 'tree-sitter-typescript.wasm'],
    ['tree-sitter-typescript', 'tree-sitter-typescript.wasm'],
    ['@vscode/tree-sitter-wasm', 'wasm', 'tree-sitter-typescript.wasm'],
  ]),
  tsx: Object.freeze([
    ['tree-sitter-wasms', 'out', 'tree-sitter-tsx.wasm'],
    ['tree-sitter-typescript', 'tree-sitter-tsx.wasm'],
    ['@vscode/tree-sitter-wasm', 'wasm', 'tree-sitter-tsx.wasm'],
  ]),
});

function resolveGrammarWasmPath(language) {
  const candidates = GRAMMAR_CANDIDATES[language] || [];
  const tried = [...candidates];
  for (const specifier of candidates) {
    try {
      const resolved = require.resolve(specifier);
      if (existsSync(resolved)) return resolved;
    } catch {
      // Try next grammar candidate
    }
  }
  const relPaths = GRAMMAR_RELATIVE_PATHS[language] || [];
  for (const [pkgName, ...rest] of relPaths) {
    let pkgDir = null;
    try {
      pkgDir = path.dirname(require.resolve(`${pkgName}/package.json`));
    } catch {
      pkgDir = null;
    }
    const dirs = [
      ...(pkgDir ? [pkgDir] : []),
      path.resolve(MODULE_DIR, '..', 'node_modules', ...pkgName.split('/')),
      path.resolve(process.cwd(), 'node_modules', ...pkgName.split('/')),
    ];
    for (const dir of dirs) {
      const candidate = path.join(dir, ...rest);
      tried.push(candidate);
      if (existsSync(candidate)) return candidate;
    }
  }
  logReachabilityDebug(`grammar WASM not found for "${language}"; tried=${JSON.stringify(tried)}`);
  return null;
}

async function ensureParserInitialized() {
  if (wasmUnavailable) {
    return null;
  }
  if (!wasmModulePromise) {
    wasmModulePromise = import('web-tree-sitter').catch(() => {
      wasmUnavailable = true;
      return null;
    });
  }
  const mod = await wasmModulePromise;
  if (!mod?.Parser || !mod?.Language) {
    wasmUnavailable = true;
    return null;
  }
  if (!parserInitPromise) {
    parserInitPromise = (async () => {
      const coreWasmPath = resolveCoreWasmPath();
      if (coreWasmPath) {
        const coreBytes = Uint8Array.from(await readFile(coreWasmPath));
        await mod.Parser.init({
          wasmBinary: coreBytes,
          locateFile: () => coreWasmPath,
        });
        return true;
      }
      return mod.Parser.init();
    })().catch(() => {
      wasmUnavailable = true;
      return null;
    });
  }
  const initOk = await parserInitPromise;
  return initOk === false ? null : mod;
}

async function getLanguage(language) {
  await ensureParserInitialized();
  let cached = languagePromises.get(language);
  if (!cached) {
    cached = (async () => {
      const wasmPath = resolveGrammarWasmPath(language);
      if (!wasmPath) return null;
      const mod = await ensureParserInitialized();
      if (!mod) return null;
      const wasmBytes = Uint8Array.from(await readFile(wasmPath));
      return mod.Language.load(wasmBytes);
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
  if (!lang) return null;
    const mod = await ensureParserInitialized();
    if (!mod) return null;
    parser = new mod.Parser();
    parser.setLanguage(lang);
    parserInstances.set(language, parser);
  }
  return parser;
}

function getMemberChain(node) {
  const parts = [];
  let curr = node;
  while (curr && (curr.type === 'member_expression' || curr.type === 'subscript_expression')) {
    if (curr.type === 'subscript_expression') {
      const idx = curr.childForFieldName('index');
      parts.unshift(idx ? idx.text : '[]');
      curr = curr.childForFieldName('object');
      continue;
    }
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

function unwrapTransparent(node) {
  let curr = node;
  while (curr && TRANSPARENT_WRAPPER_TYPES.has(curr.type)) {
    curr = curr.namedChildren[0] || null;
  }
  return curr;
}

function getEffectiveParent(node) {
  let curr = node.parent;
  while (curr && TRANSPARENT_WRAPPER_TYPES.has(curr.type)) {
    curr = curr.parent;
  }
  return curr;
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

function getScopeSymbol(node) {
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
    const name = node.childForFieldName('name')?.text || '<anonymous-method>';
    const cls = findEnclosingClassName(node);
    return cls ? `${cls}.${name}` : name;
  }
  const parent = getEffectiveParent(node);
  if (!parent) {
    return null;
  }
  if (parent.type === 'variable_declarator') {
    return parent.childForFieldName('name')?.text || null;
  }
  if (parent.type === 'pair') {
    return parent.childForFieldName('key')?.text || null;
  }
  if (parent.type === 'assignment_expression') {
    return parent.childForFieldName('left')?.text || null;
  }
  if (parent.type === 'export_statement') {
    return '<default-export>';
  }
  return null;
}

function collectScopes(rootNode) {
  const scopes = [{ symbol: '<top-level>', node: rootNode, bodyNode: rootNode }];

  const visit = (node) => {
    for (const child of node.namedChildren) {
      const symbol = getScopeSymbol(child);
      if (symbol !== null) {
        scopes.push({
          symbol,
          node: child,
          bodyNode: child.childForFieldName('body') || child,
        });
      }
      visit(child);
    }
  };
  visit(rootNode);
  return scopes;
}

function collectBoundNames(patternNode) {
  const names = [];
  if (!patternNode) {
    return names;
  }
  if (patternNode.type === 'identifier') {
    names.push(patternNode.text);
    return names;
  }
  if (patternNode.type === 'object_pattern') {
    for (const child of patternNode.namedChildren) {
      if (child.type === 'shorthand_property_identifier_pattern') {
        names.push(child.text);
      } else if (child.type === 'pair_pattern') {
        names.push(...collectBoundNames(child.childForFieldName('value')));
      } else if (child.type === 'assignment_pattern') {
        names.push(...collectBoundNames(child.childForFieldName('left')));
      } else if (child.type === 'rest_pattern') {
        names.push(...collectBoundNames(child.namedChildren[0]));
      }
    }
    return names;
  }
  if (patternNode.type === 'array_pattern') {
    for (const child of patternNode.namedChildren) {
      if (child.type === 'assignment_pattern') {
        names.push(...collectBoundNames(child.childForFieldName('left')));
      } else if (child.type === 'rest_pattern') {
        names.push(...collectBoundNames(child.namedChildren[0]));
      } else {
        names.push(...collectBoundNames(child));
      }
    }
  }
  return names;
}

function collectIdentifiers(node, out = new Set()) {
  if (!node || node.type === 'comment') {
    return out;
  }
  if (node.type === 'identifier') {
    out.add(node.text);
    return out;
  }
  if (FUNCTION_LIKE_TYPES.has(node.type)) {
    return out;
  }
  for (const child of node.namedChildren) {
    collectIdentifiers(child, out);
  }
  return out;
}

function hasStringConcatOrTemplateSub(node) {
  if (!node) {
    return false;
  }
  if (node.type === 'template_string') {
    return node.namedChildren.some((c) => c.type === 'template_substitution');
  }
  if (node.type === 'binary_expression') {
    const op = node.childForFieldName('operator');
    if (op && op.text === '+') {
      return true;
    }
  }
  for (const child of node.namedChildren) {
    if (hasStringConcatOrTemplateSub(child)) {
      return true;
    }
  }
  return false;
}

function hasShellTrueOption(argsNode) {
  if (!argsNode) {
    return false;
  }
  for (const arg of argsNode.namedChildren) {
    const unwrapped = unwrapTransparent(arg);
    if (!unwrapped || unwrapped.type !== 'object') {
      continue;
    }
    for (const prop of unwrapped.namedChildren) {
      if (prop.type !== 'pair') {
        continue;
      }
      const keyNode = prop.childForFieldName('key');
      const valNode = unwrapTransparent(prop.childForFieldName('value'));
      const keyText = keyNode ? keyNode.text.replace(/^['"]|['"]$/g, '') : '';
      if (keyText === 'shell' && valNode && valNode.type === 'true') {
        return true;
      }
    }
  }
  return false;
}

function classifyDirectSource(node) {
  if (!node) {
    return null;
  }

  const visit = (curr) => {
    if (!curr || curr.type === 'comment' || FUNCTION_LIKE_TYPES.has(curr.type)) {
      return null;
    }

    if (curr.type === 'member_expression' || curr.type === 'subscript_expression') {
      const chain = getMemberChain(curr);
      if (chain && chain.length >= 2) {
        const root = chain[0];
        const prop1 = chain[1];
        const prop2 = chain[2] || '';

        if (root === 'process' && prop1 === 'argv') {
          return { kind: 'cli', expression: curr.text, line: curr.startPosition.row + 1 };
        }
        if (root === 'process' && prop1 === 'env') {
          return { kind: 'env', expression: curr.text, line: curr.startPosition.row + 1 };
        }
        if (HTTP_SOURCE_ROOTS.has(root) && HTTP_SOURCE_PROPS.has(prop1)) {
          return { kind: 'http', expression: curr.text, line: curr.startPosition.row + 1 };
        }
        if (root === 'ctx' && prop1 === 'request' && HTTP_SOURCE_PROPS.has(prop2)) {
          return { kind: 'http', expression: curr.text, line: curr.startPosition.row + 1 };
        }
      }
    }

    if (curr.type === 'call_expression') {
      const fn = curr.childForFieldName('function');
      if (fn?.type === 'identifier') {
        if (FILE_READ_FUNCS.has(fn.text)) {
          return { kind: 'file-json', expression: curr.text, line: curr.startPosition.row + 1 };
        }
        if (fn.text === 'JSON') {
          return { kind: 'file-json', expression: curr.text, line: curr.startPosition.row + 1 };
        }
      } else if (fn?.type === 'member_expression') {
        const chain = getMemberChain(fn);
        if (chain && chain.length >= 2) {
          const root = chain[0];
          const method = chain[chain.length - 1];
          if (HTTP_SOURCE_ROOTS.has(root) && HTTP_SOURCE_METHODS.has(method)) {
            return { kind: 'http', expression: curr.text, line: curr.startPosition.row + 1 };
          }
          if (root === 'searchParams' && method === 'get') {
            return { kind: 'http', expression: curr.text, line: curr.startPosition.row + 1 };
          }
          if (
            (root === 'fs' || root === 'fsp' || chain.includes('promises')) &&
            FILE_READ_FUNCS.has(method)
          ) {
            return { kind: 'file-json', expression: curr.text, line: curr.startPosition.row + 1 };
          }
          if (root === 'process' && propIsArgv(chain[1]) && method === 'slice') {
            return { kind: 'cli', expression: curr.text, line: curr.startPosition.row + 1 };
          }
        }
      }
    }

    for (const child of curr.namedChildren) {
      const found = visit(child);
      if (found) {
        return found;
      }
    }
    return null;
  };

  return visit(node);
}

function propIsArgv(name) {
  return name === 'argv';
}

function getSanitizerNameForCall(callNode) {
  if (!callNode || callNode.type !== 'call_expression') {
    return null;
  }
  const fn = callNode.childForFieldName('function');
  if (!fn) {
    return null;
  }
  if (fn.type === 'identifier') {
    if (fn.text === 'JSON') {
      return null;
    }
    if (SANITIZER_EXACT_FUNCS.has(fn.text)) {
      return fn.text;
    }
    const lower = fn.text.toLowerCase();
    if (SANITIZER_CALLEE_PREFIXES.some((prefix) => lower.startsWith(prefix.toLowerCase()))) {
      return fn.text;
    }
    return null;
  }
  if (fn.type === 'member_expression') {
    const chain = getMemberChain(fn);
    if (!chain || chain.length < 2) {
      return null;
    }
    const root = chain[0];
    const method = chain[chain.length - 1];
    if (root === 'JSON' && method === 'parse') {
      return null;
    }
    if (method === 'parse' && !SCHEMA_OBJECTS.has(root) && !root.toLowerCase().includes('schema')) {
      return null;
    }
    if (root === 'path' && method === 'basename') {
      return 'path.basename';
    }
    if (root === 'Number' && method === 'isInteger') {
      return 'Number.isInteger';
    }
    if (root === 'Array' && method === 'isArray') {
      return 'Array.isArray';
    }
    if (
      SANITIZER_MEMBER_METHODS.has(method) ||
      SANITIZER_CALLEE_PREFIXES.some((prefix) =>
        method.toLowerCase().startsWith(prefix.toLowerCase()),
      )
    ) {
      return chain.join('.');
    }
  }
  return null;
}

function findSanitizersInNode(node) {
  const found = [];
  const visit = (curr) => {
    if (!curr || curr.type === 'comment' || FUNCTION_LIKE_TYPES.has(curr.type)) {
      return;
    }
    if (curr.type === 'call_expression') {
      const name = getSanitizerNameForCall(curr);
      if (name && !found.includes(name)) {
        found.push(name);
      }
    }
    for (const child of curr.namedChildren) {
      visit(child);
    }
  };
  visit(node);
  return found;
}

function subtreeHasEarlyExit(node) {
  if (!node) {
    return false;
  }
  if (node.type === 'return_statement' || node.type === 'throw_statement') {
    return true;
  }
  if (FUNCTION_LIKE_TYPES.has(node.type)) {
    return false;
  }
  for (const child of node.namedChildren) {
    if (subtreeHasEarlyExit(child)) {
      return true;
    }
  }
  return false;
}

function detectGuardValidationOnCondition(conditionNode) {
  const sanitizers = findSanitizersInNode(conditionNode);
  let hasTypeofCheck = false;

  const visit = (curr) => {
    if (!curr || curr.type === 'comment') {
      return;
    }
    if (curr.type === 'unary_expression') {
      const op = curr.childForFieldName('operator');
      if (op && op.text === 'typeof') {
        hasTypeofCheck = true;
      }
    }
    for (const child of curr.namedChildren) {
      visit(child);
    }
  };
  visit(conditionNode);

  if (hasTypeofCheck && !sanitizers.includes('typeof')) {
    sanitizers.push('typeof');
  }
  return sanitizers;
}

function classifySinkNode(node) {
  if (!node) {
    return null;
  }

  if (node.type === 'call_expression') {
    const fn = node.childForFieldName('function');
    const argsNode = node.childForFieldName('arguments');
    const argNodes = argsNode ? argsNode.namedChildren : [];

    if (fn?.type === 'identifier') {
      if (SHELL_EXEC_FUNCS.has(fn.text)) {
        return { kind: 'command-exec', callee: fn.text, line: node.startPosition.row + 1, argNodes };
      }
      if (SHELL_SPAWN_FUNCS.has(fn.text) && hasShellTrueOption(argsNode)) {
        return {
          kind: 'command-exec',
          callee: `${fn.text} (shell: true)`,
          line: node.startPosition.row + 1,
          argNodes,
        };
      }
      if (FS_WRITE_FUNCS.has(fn.text)) {
        return { kind: 'fs-write', callee: fn.text, line: node.startPosition.row + 1, argNodes };
      }
      if (fn.text === 'eval') {
        return { kind: 'dynamic-eval', callee: 'eval', line: node.startPosition.row + 1, argNodes };
      }
      if (TIMER_FUNCS.has(fn.text) && argNodes.length > 0) {
        const firstArg = unwrapTransparent(argNodes[0]);
        if (firstArg && !FUNCTION_LIKE_TYPES.has(firstArg.type)) {
          return {
            kind: 'dynamic-eval',
            callee: fn.text,
            line: node.startPosition.row + 1,
            argNodes: [firstArg],
          };
        }
      }
    } else if (fn?.type === 'member_expression') {
      const chain = getMemberChain(fn);
      if (chain && chain.length >= 2) {
        const root = chain[0];
        const method = chain[chain.length - 1];
        const callee = chain.join('.');

        if (SHELL_EXEC_FUNCS.has(method) && (root === 'child_process' || root === 'cp' || root === 'childProcess')) {
          return { kind: 'command-exec', callee, line: node.startPosition.row + 1, argNodes };
        }
        if (SHELL_SPAWN_FUNCS.has(method) && hasShellTrueOption(argsNode)) {
          return {
            kind: 'command-exec',
            callee: `${callee} (shell: true)`,
            line: node.startPosition.row + 1,
            argNodes,
          };
        }
        if (FS_WRITE_FUNCS.has(method) && (root === 'fs' || root === 'fsp' || chain.includes('promises'))) {
          return { kind: 'fs-write', callee, line: node.startPosition.row + 1, argNodes };
        }
        if (root === 'vm' && VM_EXEC_METHODS.has(method)) {
          return { kind: 'dynamic-eval', callee, line: node.startPosition.row + 1, argNodes };
        }
        if (SQL_METHODS.has(method) && argNodes.length > 0) {
          return {
            kind: 'sql-query',
            callee,
            line: node.startPosition.row + 1,
            argNodes: [argNodes[0]],
            sqlUnsafeMethod: SQL_ALWAYS_UNSAFE_METHODS.has(method),
          };
        }
        if (root === 'document' && HTML_WRITE_METHODS.has(method)) {
          return { kind: 'html-render', callee, line: node.startPosition.row + 1, argNodes };
        }
        if ((root === 'res' || root === 'response') && method === 'send' && argNodes.length > 0) {
          if (hasStringConcatOrTemplateSub(argNodes[0])) {
            return {
              kind: 'html-render',
              callee,
              line: node.startPosition.row + 1,
              argNodes: [argNodes[0]],
            };
          }
        }
      }
    }
  }

  if (node.type === 'new_expression') {
    const ctor = node.childForFieldName('constructor');
    const argsNode = node.childForFieldName('arguments');
    const argNodes = argsNode ? argsNode.namedChildren : [];
    if (ctor?.type === 'identifier' && ctor.text === 'Function') {
      return { kind: 'dynamic-eval', callee: 'new Function', line: node.startPosition.row + 1, argNodes };
    }
    if (ctor?.type === 'member_expression') {
      const chain = getMemberChain(ctor);
      if (chain && chain[0] === 'vm' && chain[chain.length - 1] === 'Script') {
        return { kind: 'dynamic-eval', callee: 'new vm.Script', line: node.startPosition.row + 1, argNodes };
      }
    }
  }

  if (node.type === 'assignment_expression') {
    const left = node.childForFieldName('left');
    const right = node.childForFieldName('right');
    if (left?.type === 'member_expression' && right) {
      const prop = left.childForFieldName('property');
      if (prop && HTML_WRITE_PROPS.has(prop.text)) {
        return {
          kind: 'html-render',
          callee: left.text,
          line: node.startPosition.row + 1,
          argNodes: [right],
        };
      }
    }
  }

  if (node.type === 'jsx_attribute') {
    const nameNode = node.namedChildren[0];
    const valueNode = node.namedChildren[1];
    if (nameNode?.text === 'dangerouslySetInnerHTML' && valueNode) {
      return {
        kind: 'html-render',
        callee: 'dangerouslySetInnerHTML',
        line: node.startPosition.row + 1,
        argNodes: [valueNode],
      };
    }
  }

  return null;
}

function resolveExpressionTaint(exprNode, taintMap) {
  const directSource = classifyDirectSource(exprNode);
  const directSanitizers = findSanitizersInNode(exprNode);
  const exprDynamic = hasStringConcatOrTemplateSub(exprNode);

  if (directSource) {
    return {
      source: directSource,
      variable: null,
      hops: 0,
      dynamicQuery: exprDynamic,
      directSanitizers,
      guardSanitizers: [],
      trace: [
        {
          line: directSource.line,
          step: 'source',
          detail: truncateText(`${directSource.kind} input: ${directSource.expression}`),
        },
      ],
    };
  }

  const idents = collectIdentifiers(exprNode);
  for (const ident of idents) {
    const entry = taintMap.get(ident);
    if (!entry) {
      continue;
    }
    return {
      source: entry.source,
      variable: ident,
      hops: entry.hops + 1,
      dynamicQuery: entry.dynamicQuery || exprDynamic,
      directSanitizers: Array.from(new Set([...entry.directSanitizers, ...directSanitizers])),
      guardSanitizers: [...entry.guardSanitizers],
      trace: [...entry.trace],
    };
  }

  return null;
}

function buildRegressionTestStub({ affectedSymbol, filePath, source, sink, sanitizers }) {
  const rawLabel = `${affectedSymbol || 'handler'} rejects untrusted ${source.kind} input before ${sink.kind}`;
  const escapedLabel = rawLabel.replaceAll('\\', '\\\\').replaceAll("'", "\\'");
  const actionHint =
    sanitizers.length > 0
      ? `Ensure guard (${sanitizers.join(', ')}) continues to reject invalid input.`
      : `Add input validation or an allowlist guard before ${sink.callee}.`;

  return [
    "import assert from 'node:assert/strict';",
    "import test from 'node:test';",
    '',
    `test('${escapedLabel}', async () => {`,
    `  // Defensive regression stub for ${filePath} (symbol: ${affectedSymbol})`,
    `  // ${redactLocalText(actionHint)}`,
    "  const unapprovedInput = { value: 'INVALID_UNAPPROVED_INPUT' };",
    '  // Replace targetFn with the real exported handler or validator.',
    "  const targetFn = async () => { throw new TypeError('Validation not yet implemented'); };",
    '  await assert.rejects(() => targetFn(unapprovedInput), /invalid|validation|blocked|denied/i);',
    '});',
  ].join('\n');
}

function analyzeScope(filePath, scope) {
  const taintMap = new Map();
  const paths = [];
  const reportedKeys = new Set();

  const recordFinding = (sink, taintInfo) => {
    // Parameterized SQL queries (plain literal query string, no concat/template/unsafe method)
    if (sink.kind === 'sql-query' && !taintInfo.dynamicQuery && !sink.sqlUnsafeMethod) {
      return;
    }

    const key = `${sink.kind}\u0000${sink.callee}\u0000${sink.line}\u0000${taintInfo.source.kind}`;
    if (reportedKeys.has(key)) {
      return;
    }
    reportedKeys.add(key);

    const allSanitizers = Array.from(
      new Set([...taintInfo.directSanitizers, ...taintInfo.guardSanitizers]),
    );
    const hasDirectSanitizer = taintInfo.directSanitizers.length > 0;
    const hasGuardSanitizer = taintInfo.guardSanitizers.length > 0;
    const sanitizerPresent = hasDirectSanitizer || hasGuardSanitizer;

    let confidence = 'high';
    if (hasDirectSanitizer) {
      confidence = 'low';
    } else if (hasGuardSanitizer || taintInfo.source.kind === 'env' || taintInfo.hops > 2) {
      confidence = 'medium';
    }

    const severity =
      confidence === 'high' ? 'high' : confidence === 'medium' ? 'medium' : 'low';

    const trace = [...taintInfo.trace];
    if (sanitizerPresent) {
      trace.push({
        line: sink.line,
        step: hasDirectSanitizer ? 'sanitizer' : 'guard',
        detail: truncateText(`Detected validation/sanitizer: ${allSanitizers.join(', ')}`),
      });
    }
    trace.push({
      line: sink.line,
      step: 'sink',
      detail: truncateText(`${sink.kind} sink: ${sink.callee}`),
    });

    const impact = SINK_IMPACT[sink.kind] || 'security-impact';
    const message = sanitizerPresent
      ? `${taintInfo.source.kind} input reaches ${sink.kind} sink (${sink.callee}) in "${scope.symbol}" with validation/sanitizer (${allSanitizers.join(', ')}).`
      : `Unsanitized ${taintInfo.source.kind} input reaches ${sink.kind} sink (${sink.callee}) in "${scope.symbol}".`;

    paths.push({
      ruleId: `REACHABILITY_${sink.kind.replaceAll('-', '_').toUpperCase()}`,
      severity,
      confidence,
      impact,
      sanitizerPresent,
      sanitizers: allSanitizers,
      filePath,
      line: sink.line,
      affectedSymbol: scope.symbol,
      source: {
        kind: taintInfo.source.kind,
        expression: truncateText(taintInfo.source.expression, 120),
        line: taintInfo.source.line,
        variable: taintInfo.variable,
      },
      sink: {
        kind: sink.kind,
        callee: truncateText(sink.callee, 120),
        line: sink.line,
      },
      message: redactLocalText(message),
      trace,
      regressionTestStub: buildRegressionTestStub({
        affectedSymbol: scope.symbol,
        filePath,
        source: taintInfo.source,
        sink,
        sanitizers: allSanitizers,
      }),
    });
  };

  const inspectSubtreeForSinks = (node) => {
    if (!node || node.type === 'comment' || FUNCTION_LIKE_TYPES.has(node.type)) {
      return;
    }

    const sink = classifySinkNode(node);
    if (sink) {
      for (const argNode of sink.argNodes) {
        const taintInfo = resolveExpressionTaint(argNode, taintMap);
        if (taintInfo) {
          recordFinding(sink, taintInfo);
          break;
        }
      }
    }

    for (const child of node.namedChildren) {
      inspectSubtreeForSinks(child);
    }
  };

  const walkNodeInOrder = (node) => {
    if (!node || node.type === 'comment') {
      return;
    }

    if (node.type === 'variable_declarator') {
      const nameNode = node.childForFieldName('name');
      const valueNode = node.childForFieldName('value');
      if (valueNode) {
        inspectSubtreeForSinks(valueNode);
        const taintInfo = resolveExpressionTaint(valueNode, taintMap);
        if (taintInfo) {
          for (const boundName of collectBoundNames(nameNode)) {
            taintMap.set(boundName, {
              ...taintInfo,
              variable: boundName,
              trace: [
                ...taintInfo.trace,
                {
                  line: node.startPosition.row + 1,
                  step: 'propagate',
                  detail: truncateText(`Assigned to "${boundName}"`),
                },
              ],
            });
          }
        }
      }
      return;
    }

    if (node.type === 'assignment_expression') {
      const leftNode = node.childForFieldName('left');
      const rightNode = node.childForFieldName('right');
      const directSink = classifySinkNode(node);
      if (directSink && rightNode) {
        const taintInfo = resolveExpressionTaint(rightNode, taintMap);
        if (taintInfo) {
          recordFinding(directSink, taintInfo);
        }
      } else if (rightNode) {
        inspectSubtreeForSinks(rightNode);
        if (leftNode?.type === 'identifier') {
          const taintInfo = resolveExpressionTaint(rightNode, taintMap);
          if (taintInfo) {
            taintMap.set(leftNode.text, {
              ...taintInfo,
              variable: leftNode.text,
              trace: [
                ...taintInfo.trace,
                {
                  line: node.startPosition.row + 1,
                  step: 'propagate',
                  detail: truncateText(`Reassigned to "${leftNode.text}"`),
                },
              ],
            });
          }
        }
      }
      return;
    }

    if (node.type === 'if_statement') {
      const conditionNode = node.childForFieldName('condition');
      const consequenceNode = node.childForFieldName('consequence');
      const altNode = node.childForFieldName('alternative');

      if (conditionNode) {
        inspectSubtreeForSinks(conditionNode);
      }
      if (consequenceNode) {
        walkNodeInOrder(consequenceNode);
      }
      if (altNode) {
        walkNodeInOrder(altNode);
      }

      if (conditionNode && consequenceNode && subtreeHasEarlyExit(consequenceNode)) {
        const guardSanitizers = detectGuardValidationOnCondition(conditionNode);
        if (guardSanitizers.length > 0) {
          const condIdents = collectIdentifiers(conditionNode);
          for (const ident of condIdents) {
            const existing = taintMap.get(ident);
            if (existing) {
              taintMap.set(ident, {
                ...existing,
                guardSanitizers: Array.from(
                  new Set([...existing.guardSanitizers, ...guardSanitizers]),
                ),
              });
            }
          }
        }
      }
      return;
    }

    const sink = classifySinkNode(node);
    if (sink) {
      for (const argNode of sink.argNodes) {
        const taintInfo = resolveExpressionTaint(argNode, taintMap);
        if (taintInfo) {
          recordFinding(sink, taintInfo);
          break;
        }
      }
    }

    for (const child of node.namedChildren) {
      if (getScopeSymbol(child) !== null) {
        continue;
      }
      walkNodeInOrder(child);
    }
  };

  walkNodeInOrder(scope.bodyNode);
  return paths;
}

/**
 * Analyze a single JS/TS/JSX/TSX source file using pure-WASM `web-tree-sitter`
 * to identify source-to-sink reachability paths, sanitizer presence, confidence,
 * affected symbols/lines, and non-weaponized defensive regression test stubs.
 *
 * @param {{ filePath: string, content?: string | null }} input
 */
export function analyzeFallbackReachability(filePath, content, language) {
  const lines = String(content || '').split(/\r?\n/);
  const sourcePattern = /\b((?:req|request|event|ctx\.request)\.(?:query|body|params|headers)|process\.argv|process\.env)\b/;
  const sinkDefs = [
    { ruleId: 'CMD_EXEC', pattern: /\b(exec|execSync|spawn|spawnSync)\s*\(/, sink: 'child_process' },
    { ruleId: 'CODE_EVAL', pattern: /\b(eval|Function)\s*\(/, sink: 'dynamic-code' },
    { ruleId: 'HTML_SINK', pattern: /(dangerouslySetInnerHTML|innerHTML\s*=)/, sink: 'dom-html' },
  ];
  const sanitizerPattern = /\b(Number|parseInt|encodeURIComponent|escapeHtml|sanitize\w*|validate\w*|zod|joi|ajv)\s*\(/;
  const paths = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const windowText = lines.slice(Math.max(0, i - 4), i + 1).join('\n');
    const sourceMatch = windowText.match(sourcePattern);
    if (!sourceMatch) continue;

    for (const def of sinkDefs) {
      if (!def.pattern.test(line)) continue;
      paths.push({
        ruleId: def.ruleId,
        impact: 'high',
        severity: 'HIGH',
        confidence: 'medium',
        source: sourceMatch[1],
        sink: def.sink,
        line: i + 1,
        sanitized: sanitizerPattern.test(windowText),
      });
    }
  }

  return {
    supported: true,
    backend: 'fallback-zero-dep',
    language,
    filePath: normalizePath(filePath),
    paths,
  };
}

export async function analyzeReachability({ filePath, content = '' } = {}) {
  const normalizedFilePath = normalizePath(filePath || '');
  const language = detectReachabilityLanguage(normalizedFilePath);

  if (!language || content === null || content === undefined || typeof content !== 'string') {
    return {
      supported: false,
      language: null,
      paths: [],
      summary: { totalPaths: 0, highConfidence: 0, mediumConfidence: 0, sanitized: 0 },
    };
  }

  if (content.length === 0 || containsNullByte(content)) {
    return {
      supported: content.length === 0,
      language: content.length === 0 ? language : null,
      paths: [],
      summary: { totalPaths: 0, highConfidence: 0, mediumConfidence: 0, sanitized: 0 },
    };
  }

  const parser = await getParser(language);
  if (!parser) {
    const fallback = analyzeFallbackReachability(normalizedFilePath, content, language);
    let highConfidence = 0;
    let mediumConfidence = 0;
    let sanitized = 0;
    for (const item of fallback.paths) {
      if (item.confidence === 'high') highConfidence += 1;
      else if (item.confidence === 'medium') mediumConfidence += 1;
      if (item.sanitized || item.sanitizerPresent) sanitized += 1;
    }
    return {
      ...fallback,
      summary: {
        totalPaths: fallback.paths.length,
        highConfidence,
        mediumConfidence,
        sanitized,
      },
    };
  }
  let tree = null;

  try {
    tree = parser.parse(content);
    runtimeStats.treesCreated += 1;

    if (!tree || !tree.rootNode) {
      return {
        supported: true,
        language,
        paths: [],
        summary: { totalPaths: 0, highConfidence: 0, mediumConfidence: 0, sanitized: 0 },
      };
    }

    const scopes = collectScopes(tree.rootNode);
    const paths = [];
    for (const scope of scopes) {
      paths.push(...analyzeScope(normalizedFilePath, scope));
    }

    let highConfidence = 0;
    let mediumConfidence = 0;
    let sanitized = 0;
    for (const p of paths) {
      if (p.confidence === 'high') highConfidence += 1;
      else if (p.confidence === 'medium') mediumConfidence += 1;
      if (p.sanitizerPresent) sanitized += 1;
    }

    return {
      supported: true,
      language,
      paths,
      summary: {
        totalPaths: paths.length,
        highConfidence,
        mediumConfidence,
        sanitized,
      },
    };
  } finally {
    if (tree) {
      tree.delete();
      runtimeStats.treesDeleted += 1;
    }
  }
}

const EMPTY_REACHABILITY_SUMMARY = Object.freeze({
  totalPaths: 0,
  highConfidence: 0,
  mediumConfidence: 0,
  sanitized: 0,
});

function emptyUnsupportedResult() {
  return {
    supported: false,
    language: null,
    paths: [],
    summary: { ...EMPTY_REACHABILITY_SUMMARY },
  };
}

/**
 * Strip comments while preserving newlines and blanking string/template contents
 * check delimiter balance so broken/truncated syntax-error stubs are skipped safely.
 *
 * @param {string} source
 * @returns {{ balanced: boolean, codeWithoutComments: string }}
 */
function scanBalancedSource(source) {
  const stack = [];
  const matchClose = { ')': '(', '}': '{', ']': '[' };
  const chars = [];
  let inLineComment = false;
  let inBlockComment = false;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let templateExprDepth = [];
  let escaped = false;

  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    const next = source[i + 1];

    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false;
        chars.push('\n');
      } else {
        chars.push(' ');
      }
      continue;
    }

    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        chars.push(' ', ' ');
        i += 1;
      } else {
        chars.push(ch === '\n' ? '\n' : ' ');
      }
      continue;
    }

    if (inSingle) {
      chars.push(ch);
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === "'") {
        inSingle = false;
      } else if (ch === '\n') {
        return { balanced: false, codeWithoutComments: '' };
      }
      continue;
    }

    if (inDouble) {
      chars.push(ch);
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      } else if (ch === '\n') {
        return { balanced: false, codeWithoutComments: '' };
      }
      continue;
    }

    if (inTemplate) {
      chars.push(ch);
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '`') {
        inTemplate = false;
      } else if (ch === '$' && next === '{') {
        templateExprDepth.push(stack.length);
        stack.push('{');
        inTemplate = false;
        chars.push('{');
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '/') {
      inLineComment = true;
      chars.push(' ', ' ');
      i += 1;
      continue;
    }

    if (ch === '/' && next === '*') {
      inBlockComment = true;
      chars.push(' ', ' ');
      i += 1;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      chars.push(ch);
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      chars.push(ch);
      continue;
    }

    if (ch === '`') {
      inTemplate = true;
      chars.push(ch);
      continue;
    }

    if (ch === '(' || ch === '{' || ch === '[') {
      stack.push(ch);
      chars.push(ch);
      continue;
    }

    if (ch === ')' || ch === '}' || ch === ']') {
      if (stack.length === 0 || stack[stack.length - 1] !== matchClose[ch]) {
        return { balanced: false, codeWithoutComments: '' };
      }
      stack.pop();
      chars.push(ch);
      if (
        ch === '}' &&
        templateExprDepth.length > 0 &&
        stack.length === templateExprDepth[templateExprDepth.length - 1]
      ) {
        templateExprDepth.pop();
        inTemplate = true;
      }
      continue;
    }

    chars.push(ch);
  }

  const balanced =
    !inBlockComment &&
    !inSingle &&
    !inDouble &&
    !inTemplate &&
    templateExprDepth.length === 0 &&
    stack.length === 0;

  return {
    balanced,
    codeWithoutComments: balanced ? chars.join('') : '',
  };
}

const FALLBACK_SOURCE_PATTERNS = Object.freeze([
  { kind: 'http', regex: /\b(?:req|request|event)\.(?:body|query|params|headers|cookies|url|rawBody|files)\b/ },
  { kind: 'http', regex: /\bctx\.request\.(?:body|query|params|headers|cookies)\b/ },
  { kind: 'http', regex: /\b(?:req|request)\.(?:json|text|formData)\s*\(|\bsearchParams\.get\s*\(/ },
  { kind: 'cli', regex: /\bprocess\.argv\b/ },
  { kind: 'env', regex: /\bprocess\.env\b/ },
  { kind: 'file-json', regex: /\b(?:fs\.(?:promises\.)?)?readFile(?:Sync)?\s*\(/ },
]);

const FALLBACK_SINK_PATTERNS = Object.freeze([
  {
    kind: 'command-exec',
    regex: /\b(?:child_process\.|cp\.)?(?:exec|execSync)\s*\(([^;]{1,240})\)/g,
    callee: (m) => m[0].slice(0, m[0].indexOf('(')).trim(),
  },
  {
    kind: 'command-exec',
    regex: /\b(?:child_process\.|cp\.)?(?:spawn|spawnSync|execFile|execFileSync)\s*\(([^;]{1,240}\bshell\s*:\s*true[^;]{0,120})\)/g,
    callee: (m) => `${m[0].slice(0, m[0].indexOf('(')).trim()} (shell: true)`,
  },
  {
    kind: 'fs-write',
    regex: /\b(?:fs\.(?:promises\.)?|fsp\.)?(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|unlink|unlinkSync|rm|rmSync|rename|renameSync)\s*\(([^;]{1,240})\)/g,
    callee: (m) => m[0].slice(0, m[0].indexOf('(')).trim(),
  },
  {
    kind: 'dynamic-eval',
    regex: /\b(?:eval|new\s+Function)\s*\(([^;]{1,240})\)/g,
    callee: (m) => m[0].slice(0, m[0].indexOf('(')).trim(),
  },
  {
    kind: 'sql-query',
    regex: /\b[A-Za-z_$][\w$]*\.(query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(([^;]{1,240})\)/g,
    callee: (m) => m[0].slice(0, m[0].indexOf('(')).trim(),
    isSql: true,
  },
  {
    kind: 'html-render',
    regex: /\b[A-Za-z_$][\w$]*\.(?:innerHTML|outerHTML)\s*=\s*([^;\n]{1,240})|\bdocument\.(?:write|writeln)\s*\(([^;]{1,240})\)|\bdangerouslySetInnerHTML\s*=\s*\{([^}]{1,240})\}/g,
    callee: (m) => {
      if (m[0].includes('dangerouslySetInnerHTML')) return 'dangerouslySetInnerHTML';
      const eqIdx = m[0].indexOf('=');
      const parenIdx = m[0].indexOf('(');
      const end = eqIdx !== -1 ? eqIdx : parenIdx;
      return end !== -1 ? m[0].slice(0, end).trim() : m[0].trim();
    },
  },
]);

const FALLBACK_SANITIZER_RE =
  /\b(?:DOMPurify\.sanitize|sanitize[A-Za-z0-9_]*|escape[A-Za-z0-9_]*|path\.basename|encodeURIComponent|encodeURI|Number\.isInteger|parseInt|parseFloat|[A-Za-z_$][\w$]*\.(?:safeParse|includes|has|validate))\s*\(/g;

const FALLBACK_FUNC_DECL_RE =
  /\b(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/;

function findFallbackSource(expr) {
  for (const item of FALLBACK_SOURCE_PATTERNS) {
    const match = item.regex.exec(expr);
    if (match) {
      return { kind: item.kind, expression: match[0] };
    }
  }
  return null;
}

/**
 * Zero-dependency fallback reachability analyzer used ONLY by `collectReachabilityHints()`
 * when `web-tree-sitter` / WASM grammars are unavailable.
 * Never modifies `analyzeReachability()`'s `!parser` contract and safely skips
 * empty, binary, unsupported, and syntactically unbalanced/broken files.
 *
 * @param {{ filePath: string, content?: string | null }} input
 */
