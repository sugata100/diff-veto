import { findPackageJsonDependencyRanges } from './diffParser.js';
import { matchAnyGlob, normalizePath } from './glob.js';

const TEST_FILE_GLOBS = [
  '**/*.test.*',
  '**/*.spec.*',
  '**/test/**',
  '**/__tests__/**',
];

const SECRET_RULES = Object.freeze([
  Object.freeze({
    ruleId: 'secret-aws-key',
    severity: 'BLOCKED',
    pattern: /AKIA[0-9A-Z]{16}/g,
    message: 'Potential AWS Access Key ID added in diff',
  }),
  Object.freeze({
    ruleId: 'secret-stripe-key',
    severity: 'BLOCKED',
    pattern: /sk_live_[0-9a-zA-Z]{16,}/g,
    message: 'Potential Stripe live secret key added in diff',
  }),
  Object.freeze({
    ruleId: 'secret-github-token',
    severity: 'BLOCKED',
    pattern: /gh[pousr]_[A-Za-z0-9_]{20,}/g,
    message: 'Potential GitHub personal/OAuth access token added in diff',
  }),
  Object.freeze({
    ruleId: 'secret-private-key',
    severity: 'BLOCKED',
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
    message: 'Private key header added in diff',
  }),
]);

export const SCANNER_RULES = Object.freeze([
  'secret-aws-key',
  'secret-stripe-key',
  'secret-github-token',
  'secret-private-key',
  'danger-eval',
  'danger-shell-exec',
  'danger-html-sink',
  'danger-tls-bypass',
  'danger-chmod-777',
  'shortcut-deleted-test',
  'shortcut-dependency-change',
  'shortcut-type-suppression',
  'shortcut-empty-catch',
]);

const EVAL_RE = /\beval\s*\(|\bnew\s+Function\s*\(/;
const EXEC_SYNC_RE = /\bexecSync\s*\(/;
const BARE_EXEC_RE = /(?<![.\w$])exec\s*\(/;
const FUNCTION_DECL_EXEC_RE = /\bfunction\s+exec\s*\(/;
const CHILD_PROCESS_MEMBER_EXEC_RE = /\b(?:child_process|childProcess|cp)\s*\.\s*exec(?:Sync)?\s*\(/;
const CHILD_PROCESS_REQUIRE_EXEC_RE =
  /require\s*\(\s*['"](?:node:)?child_process['"]\s*\)\s*\.\s*exec(?:Sync)?\s*\(/;
const CHILD_PROCESS_IMPORT_ALIAS_RE =
  /\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['"](?:node:)?child_process['"]/;
const CHILD_PROCESS_REQUIRE_ALIAS_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"](?:node:)?child_process['"]\s*\)/;

const HTML_SINK_RE = /\bdangerouslySetInnerHTML\b/;
const TLS_BYPASS_RE = /['"]?rejectUnauthorized['"]?\s*:\s*false\b/;
const CHMOD_777_RE = /\bchmod\s+(?:-[A-Za-z]+\s+)*0?777\b/;

const REMOVED_ASSERTION_RE = /\bexpect\s*\(|\bassert\./;
const SKIP_OR_ONLY_RE = /\.(?:skip|only)\s*\(/;

const TYPE_SUPPRESSION_RE = /@ts-ignore\b|@ts-nocheck\b|\beslint-disable(?:-next-line|-line)?\b/;
const SINGLE_LINE_EMPTY_CATCH_RE = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/;
const OPEN_CATCH_EOL_RE = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*$/;
const CLOSE_BRACE_LINE_RE = /^\s*\}/;

const JSON_KV_LINE_RE = /^\s*"([^"]+)"\s*:\s*"([^"]*)"\s*,?\s*$/;
const INLINE_DEP_SECTION_RE = /"(dependencies|devDependencies)"\s*:\s*\{([^}]*)\}/;
const INLINE_KV_RE = /"([^"]+)"\s*:\s*"([^"]*)"/;

/**
 * Replace every matched secret value in `text` with `[REDACTED]`.
 *
 * @param {string} text
 * @returns {string}
 */
export function redactSecrets(text) {
  if (typeof text !== 'string') {
    return '';
  }

  let output = text;
  for (const rule of SECRET_RULES) {
    rule.pattern.lastIndex = 0;
    output = output.replace(rule.pattern, '[REDACTED]');
  }
  return output;
}

function createRedactedSnippet(text, maxLength = 160) {
  const redacted = redactSecrets(text).trim();
  if (redacted.length <= maxLength) {
    return redacted;
  }
  return `${redacted.slice(0, maxLength - 3)}...`;
}

function isTestFile(filePath) {
  return matchAnyGlob(filePath, TEST_FILE_GLOBS);
}

function isPackageJsonFile(filePath) {
  const normalized = normalizePath(filePath);
  return normalized === 'package.json' || normalized.endsWith('/package.json');
}

function extractChildProcessAliases(addedLines) {
  const aliases = new Set();
  for (const entry of addedLines) {
    const importMatch = CHILD_PROCESS_IMPORT_ALIAS_RE.exec(entry.text);
    if (importMatch) {
      aliases.add(importMatch[1]);
    }
    const reqMatch = CHILD_PROCESS_REQUIRE_ALIAS_RE.exec(entry.text);
    if (reqMatch) {
      aliases.add(reqMatch[1]);
    }
  }
  return aliases;
}

function matchesShellExec(text, childProcessAliases) {
  if (EXEC_SYNC_RE.test(text)) {
    return true;
  }
  if (CHILD_PROCESS_MEMBER_EXEC_RE.test(text) || CHILD_PROCESS_REQUIRE_EXEC_RE.test(text)) {
    return true;
  }
  if (BARE_EXEC_RE.test(text) && !FUNCTION_DECL_EXEC_RE.test(text)) {
    return true;
  }
  for (const alias of childProcessAliases) {
    const escapedAlias = alias.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const aliasExecRe = new RegExp(`\\b${escapedAlias}\\s*\\.\\s*exec(?:Sync)?\\s*\\(`);
    if (aliasExecRe.test(text)) {
      return true;
    }
  }
  return false;
}

function isMultilineEmptyCatch(addedLines, startIndex) {
  const current = addedLines[startIndex];
  if (!OPEN_CATCH_EOL_RE.test(current.text)) {
    return false;
  }

  let expectedLine = current.line + 1;
  for (let j = startIndex + 1; j < addedLines.length; j += 1) {
    const next = addedLines[j];
    if (next.line !== expectedLine) {
      return false;
    }
    if (next.text.trim() === '') {
      expectedLine += 1;
      continue;
    }
    return CLOSE_BRACE_LINE_RE.test(next.text);
  }

  return false;
}

function buildFallbackDependencySectionMap(addedLines) {
  const map = new Map();
  if (addedLines.length === 0) {
    return map;
  }

  const syntheticText = addedLines.map((entry) => entry.text).join('\n');
  const wrapped = syntheticText.trimStart().startsWith('{')
    ? syntheticText
    : `{\n${syntheticText}\n}`;
  const lineOffset = syntheticText.trimStart().startsWith('{') ? 0 : 1;

  const ranges = findPackageJsonDependencyRanges(wrapped);
  for (const range of ranges) {
    for (let idx = 0; idx < addedLines.length; idx += 1) {
      const syntheticLine = idx + 1 + lineOffset;
      if (syntheticLine >= range.startLine && syntheticLine <= range.endLine) {
        map.set(addedLines[idx].line, range.section);
      }
    }
  }

  return map;
}

function buildRemovedDependencyEntrySet(removedLines) {
  const set = new Set();
  for (const entry of removedLines) {
    const kv = JSON_KV_LINE_RE.exec(entry.text);
    if (kv) {
      set.add(`${kv[1]}\0${kv[2]}`);
    }
  }
  return set;
}

function makeFinding({ file, line, ruleId, severity, message, text, changeType }) {
  return {
    ruleId,
    severity,
    category: 'diff',
    file,
    line,
    pattern: null,
    message,
    snippet: createRedactedSnippet(text),
    details: {
      changeType,
    },
  };
}

/**
 * Scan parsed diff entries (`{ file, added, removed }`) for security secrets,
 * dangerous APIs, and anti-shortcut patterns. Inspects ONLY added/removed lines.
 *
 * @param {Array<{
 *   file: string,
 *   added: Array<{ line: number, text: string, dependencySection?: string }>,
 *   removed: Array<{ line: number, text: string }>
 * }>} diffs
 * @param {{ disabledRules?: string[] }} [policy]
 * @returns {Array<{
 *   ruleId: string,
 *   severity: 'BLOCKED' | 'HIGH' | 'MEDIUM',
 *   category: 'diff',
 *   file: string,
 *   line: number,
 *   pattern: null,
 *   message: string,
 *   snippet: string,
 *   details: { changeType: 'added' | 'removed' }
 * }>}
 */
export function scanDiffs(diffs, policy = {}) {
  const disabled = new Set(Array.isArray(policy?.disabledRules) ? policy.disabledRules : []);
  const findings = [];

  for (const diff of diffs) {
    const file = normalizePath(diff.file);
    const addedLines = Array.isArray(diff.added) ? diff.added : [];
    const removedLines = Array.isArray(diff.removed) ? diff.removed : [];
    const testFile = isTestFile(file);
    const pkgJsonFile = isPackageJsonFile(file);

    const childProcessAliases = extractChildProcessAliases(addedLines);

    let fallbackDepMap = null;
    let removedDepSet = null;
    if (pkgJsonFile && !disabled.has('shortcut-dependency-change')) {
      const hasPreAnnotated = addedLines.some((item) => Boolean(item.dependencySection));
      if (!hasPreAnnotated) {
        fallbackDepMap = buildFallbackDependencySectionMap(addedLines);
      }
      removedDepSet = buildRemovedDependencyEntrySet(removedLines);
    }

    for (let i = 0; i < addedLines.length; i += 1) {
      const entry = addedLines[i];
      const { line, text } = entry;

      for (const secretRule of SECRET_RULES) {
        if (disabled.has(secretRule.ruleId)) {
          continue;
        }
        secretRule.pattern.lastIndex = 0;
        if (secretRule.pattern.test(text)) {
          findings.push(
            makeFinding({
              file,
              line,
              ruleId: secretRule.ruleId,
              severity: secretRule.severity,
              message: secretRule.message,
              text,
              changeType: 'added',
            }),
          );
        }
      }

      if (!disabled.has('danger-eval') && EVAL_RE.test(text)) {
        findings.push(
          makeFinding({
            file,
            line,
            ruleId: 'danger-eval',
            severity: 'HIGH',
            message: 'Dynamic code execution (eval / new Function) added in diff',
            text,
            changeType: 'added',
          }),
        );
      }

      if (!disabled.has('danger-shell-exec') && matchesShellExec(text, childProcessAliases)) {
        findings.push(
          makeFinding({
            file,
            line,
            ruleId: 'danger-shell-exec',
            severity: 'HIGH',
            message: 'Shell-interpolated child_process exec/execSync call added in diff',
            text,
            changeType: 'added',
          }),
        );
      }

      if (!disabled.has('danger-html-sink') && HTML_SINK_RE.test(text)) {
        findings.push(
          makeFinding({
            file,
            line,
            ruleId: 'danger-html-sink',
            severity: 'HIGH',
            message: 'Unsafe HTML injection sink (dangerouslySetInnerHTML) added in diff',
            text,
            changeType: 'added',
          }),
        );
      }

      if (!disabled.has('danger-tls-bypass') && TLS_BYPASS_RE.test(text)) {
        findings.push(
          makeFinding({
            file,
            line,
            ruleId: 'danger-tls-bypass',
            severity: 'HIGH',
            message: 'TLS certificate verification bypass (rejectUnauthorized: false) added in diff',
            text,
            changeType: 'added',
          }),
        );
      }

      if (!disabled.has('danger-chmod-777') && CHMOD_777_RE.test(text)) {
        findings.push(
          makeFinding({
            file,
            line,
            ruleId: 'danger-chmod-777',
            severity: 'HIGH',
            message: 'World-writable permission command (chmod 777) added in diff',
            text,
            changeType: 'added',
          }),
        );
      }

      if (testFile && !disabled.has('shortcut-deleted-test') && SKIP_OR_ONLY_RE.test(text)) {
        findings.push(
          makeFinding({
            file,
            line,
            ruleId: 'shortcut-deleted-test',
            severity: 'HIGH',
            message: 'Test skipping or filtering (.skip / .only) added in test file',
            text,
            changeType: 'added',
          }),
        );
      }

      if (pkgJsonFile && !disabled.has('shortcut-dependency-change')) {
        const inlineMatch = INLINE_DEP_SECTION_RE.exec(text);
        if (inlineMatch) {
          const section = inlineMatch[1];
          const innerKv = INLINE_KV_RE.exec(inlineMatch[2]);
          if (innerKv) {
            const depKey = innerKv[1];
            const depVal = innerKv[2];
            if (!removedDepSet.has(`${depKey}\0${depVal}`)) {
              findings.push(
                makeFinding({
                  file,
                  line,
                  ruleId: 'shortcut-dependency-change',
                  severity: 'HIGH',
                  message: `Dependency "${depKey}" added or modified in ${section}`,
                  text,
                  changeType: 'added',
                }),
              );
            }
          }
        } else {
          const section =
            entry.dependencySection || (fallbackDepMap ? fallbackDepMap.get(line) : null);
          if (section) {
            const kv = JSON_KV_LINE_RE.exec(text);
            if (kv && kv[1] !== 'dependencies' && kv[1] !== 'devDependencies') {
              const depKey = kv[1];
              const depVal = kv[2];
              if (!removedDepSet.has(`${depKey}\0${depVal}`)) {
                findings.push(
                  makeFinding({
                    file,
                    line,
                    ruleId: 'shortcut-dependency-change',
                    severity: 'HIGH',
                    message: `Dependency "${depKey}" added or modified in ${section}`,
                    text,
                    changeType: 'added',
                  }),
                );
              }
            }
          }
        }
      }

      if (!disabled.has('shortcut-type-suppression') && TYPE_SUPPRESSION_RE.test(text)) {
        findings.push(
          makeFinding({
            file,
            line,
            ruleId: 'shortcut-type-suppression',
            severity: 'MEDIUM',
            message: 'Type-checker or linter suppression directive added in diff',
            text,
            changeType: 'added',
          }),
        );
      }

      if (
        !disabled.has('shortcut-empty-catch') &&
        (SINGLE_LINE_EMPTY_CATCH_RE.test(text) || isMultilineEmptyCatch(addedLines, i))
      ) {
        findings.push(
          makeFinding({
            file,
            line,
            ruleId: 'shortcut-empty-catch',
            severity: 'MEDIUM',
            message: 'Empty catch block added in diff',
            text,
            changeType: 'added',
          }),
        );
      }
    }

    if (testFile && !disabled.has('shortcut-deleted-test')) {
      for (const entry of removedLines) {
        if (REMOVED_ASSERTION_RE.test(entry.text)) {
          findings.push(
            makeFinding({
              file,
              line: entry.line,
              ruleId: 'shortcut-deleted-test',
              severity: 'HIGH',
              message: 'Test assertion (expect / assert) removed in test file',
              text: entry.text,
              changeType: 'removed',
            }),
          );
        }
      }
    }
  }

  return findings;
}
