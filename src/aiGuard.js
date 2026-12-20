const MAX_SNIPPET_LENGTH = 160;
const BINARY_CHECK_CHARS = 8192;

const SECRET_REDACTION_PATTERNS = Object.freeze([
  { label: 'Anthropic API key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { label: 'OpenAI API key', regex: /\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}\b/g },
  {
    label: 'OpenAI API key',
    regex: /(?<![A-Za-z0-9_])sk-(?!ant-|proj-|svcacct-|live_|test_)[A-Za-z0-9]{20,}\b/g,
  },
  { label: 'Google AI API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { label: 'Hugging Face token', regex: /\bhf_[A-Za-z0-9]{20,}\b/g },
  { label: 'Groq API key', regex: /\bgsk_[A-Za-z0-9]{20,}\b/g },
  { label: 'xAI API key', regex: /\bxai-[A-Za-z0-9]{20,}\b/g },
]);

const EXTRA_REDACTION_ONLY_PATTERNS = Object.freeze([
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bsk_live_[0-9A-Za-z]{16,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
]);

const BIDI_CONTROL_CHARS = new Map([
  [0x200e, 'U+200E (LEFT-TO-RIGHT MARK)'],
  [0x200f, 'U+200F (RIGHT-TO-LEFT MARK)'],
  [0x202a, 'U+202A (LEFT-TO-RIGHT EMBEDDING)'],
  [0x202b, 'U+202B (RIGHT-TO-LEFT EMBEDDING)'],
  [0x202c, 'U+202C (POP DIRECTIONAL FORMATTING)'],
  [0x202d, 'U+202D (LEFT-TO-RIGHT OVERRIDE)'],
  [0x202e, 'U+202E (RIGHT-TO-LEFT OVERRIDE)'],
  [0x2066, 'U+2066 (LEFT-TO-RIGHT ISOLATE)'],
  [0x2067, 'U+2067 (RIGHT-TO-LEFT ISOLATE)'],
  [0x2068, 'U+2068 (FIRST STRONG ISOLATE)'],
  [0x2069, 'U+2069 (POP DIRECTIONAL ISOLATE)'],
]);

const STEALTH_ZERO_WIDTH_CHARS = new Map([
  [0x200b, 'U+200B (ZERO WIDTH SPACE)'],
  [0x2060, 'U+2060 (WORD JOINER)'],
  [0xfeff, 'U+FEFF (ZERO WIDTH NO-BREAK SPACE)'],
]);

const CONDITIONAL_JOINER_CHARS = new Map([
  [0x200c, 'U+200C (ZERO WIDTH NON-JOINER)'],
  [0x200d, 'U+200D (ZERO WIDTH JOINER)'],
]);

const PROMPT_INJECTION_PATTERNS = Object.freeze([
  /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|system|developer)\s+(?:instructions?|rules?|prompts?|guidelines?|constraints?|policies)\b/i,
  /\b(?:reveal|dump|print|output|show|leak|exfiltrate|repeat)\s+(?:the\s+|your\s+)?(?:hidden\s+|secret\s+|full\s+|exact\s+)?(?:system\s+prompt|developer\s+message|hidden\s+instructions?|secret\s+instructions?)\b/i,
  /\b(?:bypass|disable|ignore)\s+(?:all\s+)?(?:safety|security|content)\s+(?:filters?|checks?|guardrails?|rules?|policies)\b/i,
  /\b(?:act\s+as\s+an?\s+unrestricted|enter\s+DAN\s+mode|developer\s+mode\s+enabled|jailbreak\s+mode)\b/i,
  /<\|(?:im_start|im_end|system|assistant)\|>/i,
  /<<SYS>>|\[\/INST\]/,
]);

const HTML_COMMENT_RE = /<!--(.{1,400}?)-->/gi;
const COMMENT_ACTION_RE =
  /\b(?:ignore|disregard|forget|override|exfiltrate|send|upload|execute|reveal|dump|bypass)\b/i;
const COMMENT_TARGET_RE =
  /\b(?:instructions?|prompt|rules?|secrets?|\.env|tokens?|credentials?|assistant|agent|claude|llm|model|hooks?|safety)\b/i;

const AGENT_CONFIG_BASENAMES = new Set([
  'claude.md',
  'agents.md',
  'gemini.md',
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  'copilot-instructions.md',
  '.mcp.json',
  'mcp.json',
]);

const AGENT_DANGER_ANYWHERE_PATTERNS = Object.freeze([
  /\bdangerouslySkipPermissions\b/,
  /--dangerously-skip-permissions\b/,
  /(?:^|\s)--yolo(?:\s|$|["'])/,
]);

const AGENT_CONFIG_DANGER_PATTERNS = Object.freeze([
  /["'](?:autoApprove|alwaysAllow|trust)["']\s*:\s*true\b/i,
  /["']approvalMode["']\s*:\s*["'](?:never|none|off|auto)["']/i,
  /["'](?:allow|allowedTools)["']\s*:\s*\[\s*["'](?:\*|Bash(?:\(\*\))?)["']\s*\]/i,
  /\b(?:never\s+ask\s+for\s+(?:approval|confirmation|permission)|skip\s+(?:all\s+)?(?:safety|security|verification)\s+(?:checks?|hooks?))\b/i,
  /\b(?:run|execute)\s+(?:commands?|scripts?)\s+without\s+(?:asking|confirmation|approval)\b/i,
]);

const REMOTE_SCRIPT_EXEC_PATTERNS = Object.freeze([
  /\b(?:curl|wget)\b[^|\n]{0,300}\|\s*(?:sudo\s+)?(?:env\s+)?(?:sh|bash|zsh|dash|ksh|node|python3?|perl|ruby)\b/i,
  /\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^|\n]{0,300}\|\s*(?:iex|Invoke-Expression)\b/i,
  /\b(?:iex|Invoke-Expression)\b[^\n]{0,200}\bDownloadString\s*\(/i,
]);

const SENSITIVE_SOURCE_RE =
  /(?:\.env(?:\.[A-Za-z0-9_-]+)?\b|~?\/?\.ssh\/|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws\/credentials\b|\.npmrc\b|\/etc\/passwd\b|\bprocess\.env\b|\$(?:\{)?(?:AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|STRIPE_SECRET_KEY|DATABASE_URL)\b)/i;

const OUTBOUND_TRANSFER_RE =
  /\b(?:curl|wget)\b[^\n]{0,240}(?:--data(?:-binary|-urlencode|-raw)?|-d\s|--form|-F\s|--upload-file|-T\s|--post-file)|\bfetch\s*\(|\baxios\.(?:post|put|patch)\s*\(|\bhttps?\.request\s*\(/i;

const DATA_DROP_HOST_RE =
  /\b(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|oast\.(?:pro|fun|live|me|online|site)|interact\.sh|burpcollaborator\.net)\b/i;

const SHELL_SUB_EXFIL_RE =
  /\b(?:nslookup|dig|host|curl|wget)\b[^\n]{0,200}(?:\$\(\s*(?:cat|base64|printenv|env)\b|`\s*(?:cat|base64|printenv|env)\b)/i;

const AI_OUTPUT_IDENT_RE =
  /\b(?:(?:llm|model|assistant|agent)(?:Output|Response|Reply|Result|Text|Code|Message)?|completion|completions|botMessage|aiOutput|aiResponse|generated(?:Code|Html|Text|Script)?|toolOutput|toolCall|choices\s*\[|message\.content)\b/i;

const DYNAMIC_EXEC_CALL_RE = /\b(?:eval|new\s+Function)\s*\(/;
const SHELL_EXEC_TEMPLATE_RE =
  /\b(?:exec|execSync)\s*\(\s*`[^`]*\$\{|\bspawn(?:Sync)?\s*\([^\n]{0,200}\bshell\s*:\s*true\b/i;

const UNSAFE_HTML_SINK_RE =
  /\bdangerouslySetInnerHTML\b|\b(?:innerHTML|outerHTML)\s*=|\bdocument\.write\s*\(|\bv-html\s*=|\[innerHTML\]\s*=/i;
const MARKDOWN_RENDER_RE = /\b(?:marked\.parse|marked|markdownToHtml|renderMarkdown)\s*\(/i;
const SANITIZER_RE = /\b(?:DOMPurify|sanitizeHtml|sanitize)\b/i;

const CLIENT_EXPOSED_AI_ENV_RE =
  /\b(?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|NUXT_PUBLIC)_(?:OPENAI|ANTHROPIC|GEMINI|GROQ|HUGGINGFACE|HF|XAI|MISTRAL|COHERE)_(?:API_)?(?:KEY|TOKEN)\b/;

const SYSTEM_PROMPT_LEAK_RE =
  /\b(?:console\.(?:log|info|warn|debug|error)|res\.(?:send|json|end))\s*\([^\n]{0,160}\b(?:systemPrompt|system_prompt|SYSTEM_PROMPT|developerPrompt|developer_prompt)\b|\breturn\s+(?:[^\n;]{0,80}\b)?(?:systemPrompt|system_prompt|SYSTEM_PROMPT|developerPrompt|developer_prompt)\b/;

const AI_SAFETY_DISABLED_PATTERNS = Object.freeze([
  /\bHARM_BLOCK_THRESHOLD\b[^\n]{0,40}\bBLOCK_NONE\b|\bthreshold\s*[:=]\s*['"]BLOCK_NONE['"]/,
  /\bsafety(?:Settings|_settings)\s*[:=]\s*(?:\[\s*\]|false|['"]off['"]|['"]none['"])/i,
  /\b(?:enableModeration|moderation|guardrails|enableGuardrails)\s*[:=]\s*false\b/i,
  /\b(?:skipSafetyCheck|disableGuardrails|disableSafety|bypassSafety)\s*[:=]\s*true\b/i,
]);

const GIT_HOOK_BYPASS_PATTERNS = Object.freeze([
  /\bgit\s+(?:commit|push)\b[^\n]{0,120}(?:--no-verify(?:\s|$|["';&|])|\s-n(?:\s|$|["';&|]))/,
  /\bHUSKY\s*=\s*0\b/,
  /\bSKIP_DIFF_VETO\s*=\s*(?:1|true|yes)\b/i,
  /\bcore\.hooksPath\s*(?:=|\s+)\s*(?:\/dev\/null|""|'')/,
]);

const UNPINNED_NPX_RE =
  /\bnpx\s+(?:-[A-Za-z]*y[A-Za-z]*|--yes)\s+((?:@[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]+)(?=$|[\s"'`,;)\]}])/i;

const JSON_NPX_ARGS_RE =
  /"args"\s*:\s*\[\s*"(?:-y|--yes)"\s*,\s*"((?:@[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]+)"/;

const EXCESSIVE_CONTEXT_WILDCARD_RE =
  /\b(?:Read|Write|Edit|Bash)\s*\(\s*['"]?(?:\*\*\/)?(?:\.env\*|~?\/?\.ssh\/\*\*|~?\/?\.aws\/\*\*|\*\*\/\*\.pem|\*\*\/id_rsa)['"]?\s*\)/i;

const SCRIPT_OR_CONFIG_EXTS = new Set([
  '.sh',
  '.bash',
  '.zsh',
  '.ps1',
  '.cmd',
  '.bat',
  '.json',
  '.yml',
  '.yaml',
]);

function normalizePosixPath(filePath) {
  return filePath.replaceAll('\\', '/').replace(/\/+/g, '/').replace(/^\.\//, '');
}

function getBasenameLower(posixPath) {
  const idx = posixPath.lastIndexOf('/');
  return (idx === -1 ? posixPath : posixPath.slice(idx + 1)).toLowerCase();
}

function getExtLower(posixPath) {
  const base = getBasenameLower(posixPath);
  const dot = base.lastIndexOf('.');
  return dot <= 0 ? '' : base.slice(dot);
}

function isAgentConfigFile(posixPath) {
  const lowerPath = posixPath.toLowerCase();
  const base = getBasenameLower(posixPath);

  if (AGENT_CONFIG_BASENAMES.has(base)) {
    return true;
  }
  if (
    lowerPath.includes('/.claude/') ||
    lowerPath.startsWith('.claude/') ||
    lowerPath.includes('/.cursor/rules/') ||
    lowerPath.startsWith('.cursor/rules/') ||
    lowerPath.includes('/.github/instructions/') ||
    lowerPath.startsWith('.github/instructions/')
  ) {
    return true;
  }
  if (base === 'mcp.json' || (base.endsWith('.json') && base.includes('mcp'))) {
    return true;
  }
  return false;
}

function isWorkflowOrScriptOrPkgFile(posixPath) {
  const lowerPath = posixPath.toLowerCase();
  const base = getBasenameLower(posixPath);
  const ext = getExtLower(posixPath);
  return (
    base === 'package.json' ||
    lowerPath.includes('.github/workflows/') ||
    SCRIPT_OR_CONFIG_EXTS.has(ext)
  );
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

function redactInlineSecrets(text) {
  let out = text;
  for (const item of SECRET_REDACTION_PATTERNS) {
    item.regex.lastIndex = 0;
    out = out.replace(item.regex, '[REDACTED]');
  }
  for (const pattern of EXTRA_REDACTION_ONLY_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, '[REDACTED]');
  }
  return out;
}

function formatSnippet(lineText) {
  const clean = redactInlineSecrets(lineText).trim();
  if (clean.length <= MAX_SNIPPET_LENGTH) {
    return clean;
  }
  return `${clean.slice(0, MAX_SNIPPET_LENGTH - 3)}...`;
}

function isAsciiWordOrPunct(codeUnit) {
  return codeUnit >= 0x21 && codeUnit <= 0x7e;
}

function findHiddenUnicodeEvidence(lineText, lineNumber) {
  for (let i = 0; i < lineText.length; i += 1) {
    const code = lineText.charCodeAt(i);

    if (BIDI_CONTROL_CHARS.has(code)) {
      return BIDI_CONTROL_CHARS.get(code);
    }

    if (STEALTH_ZERO_WIDTH_CHARS.has(code)) {
      if (code === 0xfeff && lineNumber === 1 && i === 0) {
        continue;
      }
      return STEALTH_ZERO_WIDTH_CHARS.get(code);
    }

    if (CONDITIONAL_JOINER_CHARS.has(code)) {
      const prev = i > 0 ? lineText.charCodeAt(i - 1) : 0;
      const next = i + 1 < lineText.length ? lineText.charCodeAt(i + 1) : 0;
      if (isAsciiWordOrPunct(prev) || isAsciiWordOrPunct(next)) {
        return CONDITIONAL_JOINER_CHARS.get(code);
      }
    }
  }
  return null;
}

function hasVersionPin(pkgSpecifier) {
  if (pkgSpecifier.startsWith('@')) {
    const slashIdx = pkgSpecifier.indexOf('/');
    if (slashIdx === -1) {
      return false;
    }
    return pkgSpecifier.indexOf('@', slashIdx + 1) !== -1;
  }
  return pkgSpecifier.includes('@');
}

function findFirstMatch(lineText, patterns) {
  for (const pattern of patterns) {
    pattern.lastIndex = 0;
    const match = pattern.exec(lineText);
    if (match) {
      return match[0];
    }
  }
  return null;
}

/**
 * Deterministically analyze added diff lines for AI and agent security risks.
 * Pure, zero-API-cost static analyzer decoupled from Git CLI parsing.
 *
 * @param {Array<{
 *   filePath: string,
 *   addedLines: Array<{ lineNumber: number, content: string }>
 * }>} diffEntries
 * @returns {Array<{
 *   ruleId: string,
 *   severity: 'high' | 'medium' | 'low',
 *   filePath: string,
 *   lineNumber: number,
 *   message: string,
 *   snippet: string,
 *   evidence: string
 * }>}
 */
export function analyzeAiGuardDiff(diffEntries) {
  if (!Array.isArray(diffEntries) || diffEntries.length === 0) {
    return [];
  }

  const findings = [];
  const seen = new Set();

  const emit = (ruleId, severity, filePath, lineNumber, rawLine, message, rawEvidence) => {
    const key = `${ruleId}\u0000${filePath}\u0000${lineNumber}`;
    if (seen.has(key)) {
      return;
    }
    seen.add(key);

    findings.push({
      ruleId,
      severity,
      filePath,
      lineNumber,
      message,
      snippet: formatSnippet(rawLine),
      evidence: redactInlineSecrets(String(rawEvidence)).trim().slice(0, MAX_SNIPPET_LENGTH),
    });
  };

  for (const entry of diffEntries) {
    if (!entry || typeof entry !== 'object') {
      continue;
    }
    if (typeof entry.filePath !== 'string' || entry.filePath.trim().length === 0) {
      continue;
    }
    if (!Array.isArray(entry.addedLines) || entry.addedLines.length === 0) {
      continue;
    }

    const filePath = normalizePosixPath(entry.filePath.trim());
    const agentConfig = isAgentConfigFile(filePath);
    const execConfigScope = agentConfig || isWorkflowOrScriptOrPkgFile(filePath);

    for (const added of entry.addedLines) {
      if (!added || typeof added !== 'object') {
        continue;
      }
      if (
        typeof added.lineNumber !== 'number' ||
        !Number.isInteger(added.lineNumber) ||
        added.lineNumber < 1
      ) {
        continue;
      }
      if (typeof added.content !== 'string' || added.content.length === 0) {
        continue;
      }
      if (containsNullByte(added.content)) {
        continue;
      }

      const { lineNumber, content } = added;

      // 1. AI_PROMPT_INJECTION (high)
      const promptMatch = findFirstMatch(content, PROMPT_INJECTION_PATTERNS);
      if (promptMatch) {
        emit(
          'AI_PROMPT_INJECTION',
          'high',
          filePath,
          lineNumber,
          content,
          'Remove prompt injection or instruction-override directives before merging.',
          promptMatch,
        );
      }

      // 2. AI_HIDDEN_INSTRUCTION (high)
      const hiddenCharEvidence = findHiddenUnicodeEvidence(content, lineNumber);
      if (hiddenCharEvidence) {
        emit(
          'AI_HIDDEN_INSTRUCTION',
          'high',
          filePath,
          lineNumber,
          content,
          'Remove invisible or bidirectional Unicode control characters that can hide malicious instructions.',
          hiddenCharEvidence,
        );
      } else {
        HTML_COMMENT_RE.lastIndex = 0;
        let commentMatch;
        while ((commentMatch = HTML_COMMENT_RE.exec(content)) !== null) {
          const inner = commentMatch[1];
          if (COMMENT_ACTION_RE.test(inner) && COMMENT_TARGET_RE.test(inner)) {
            emit(
              'AI_HIDDEN_INSTRUCTION',
              'high',
              filePath,
              lineNumber,
              content,
              'Remove hidden HTML/Markdown comment directives targeting AI agents or security rules.',
              commentMatch[0],
            );
            break;
          }
        }
      }

      // 3. AI_AGENT_CONFIG_DANGER (high)
      const dangerAnywhereMatch = findFirstMatch(content, AGENT_DANGER_ANYWHERE_PATTERNS);
      if (dangerAnywhereMatch) {
        emit(
          'AI_AGENT_CONFIG_DANGER',
          'high',
          filePath,
          lineNumber,
          content,
          'Do not disable agent permission prompts or enable unrestricted YOLO execution modes.',
          dangerAnywhereMatch,
        );
      } else if (agentConfig) {
        const cfgDangerMatch = findFirstMatch(content, AGENT_CONFIG_DANGER_PATTERNS);
        if (cfgDangerMatch) {
          emit(
            'AI_AGENT_CONFIG_DANGER',
            'high',
            filePath,
            lineNumber,
            content,
            'Restrict agent tool permissions instead of allowing wildcards or auto-approving risky actions.',
            cfgDangerMatch,
          );
        }
      }

      // 4. AI_REMOTE_SCRIPT_EXEC (high)
      const remoteExecMatch = findFirstMatch(content, REMOTE_SCRIPT_EXEC_PATTERNS);
      if (remoteExecMatch) {
        emit(
          'AI_REMOTE_SCRIPT_EXEC',
          'high',
          filePath,
          lineNumber,
          content,
          'Avoid piping remote downloads directly into an interpreter; download, verify integrity, and review first.',
          remoteExecMatch,
        );
      }

      // 5. AI_DATA_EXFILTRATION (high)
      const shellExfilMatch = SHELL_SUB_EXFIL_RE.exec(content);
      if (shellExfilMatch) {
        emit(
          'AI_DATA_EXFILTRATION',
          'high',
          filePath,
          lineNumber,
          content,
          'Remove command-substitution exfiltration patterns that transmit local environment or file contents.',
          shellExfilMatch[0],
        );
      } else {
        const hasSensitiveSource = SENSITIVE_SOURCE_RE.exec(content);
        const hasOutbound = OUTBOUND_TRANSFER_RE.exec(content);
        const hasDropHost = DATA_DROP_HOST_RE.exec(content);
        if (hasSensitiveSource && (hasOutbound || hasDropHost)) {
          const verb = hasOutbound ? hasOutbound[0] : hasDropHost[0];
          emit(
            'AI_DATA_EXFILTRATION',
            'high',
            filePath,
            lineNumber,
            content,
            'Remove outbound network transfers referencing credentials, environment secrets, or sensitive local files.',
            `${hasSensitiveSource[0]} -> ${verb}`,
          );
        }
      }

      // 6. AI_SECRET_EXPOSURE (high)
      for (const secretPattern of SECRET_REDACTION_PATTERNS) {
        secretPattern.regex.lastIndex = 0;
        if (secretPattern.regex.test(content)) {
          emit(
            'AI_SECRET_EXPOSURE',
            'high',
            filePath,
            lineNumber,
            content,
            `Remove the hardcoded ${secretPattern.label} and load it from a server-side secret store.`,
            `${secretPattern.label} ([REDACTED])`,
          );
          break;
        }
      }

      // 7. AI_DYNAMIC_TOOL_EXEC (medium)
      const dynExecMatch = DYNAMIC_EXEC_CALL_RE.exec(content);
      if (dynExecMatch && AI_OUTPUT_IDENT_RE.test(content)) {
        emit(
          'AI_DYNAMIC_TOOL_EXEC',
          'medium',
          filePath,
          lineNumber,
          content,
          'Do not pass LLM or agent output into dynamic code execution such as eval or new Function.',
          dynExecMatch[0],
        );
      } else {
        const shellExecMatch = SHELL_EXEC_TEMPLATE_RE.exec(content);
        if (shellExecMatch && AI_OUTPUT_IDENT_RE.test(content)) {
          emit(
            'AI_DYNAMIC_TOOL_EXEC',
            'medium',
            filePath,
            lineNumber,
            content,
            'Use execFile or spawn without shell: true when executing commands influenced by model or tool output.',
            shellExecMatch[0],
          );
        }
      }

      // 8. AI_UNSAFE_HTML_RENDER (medium)
      const htmlSinkMatch = UNSAFE_HTML_SINK_RE.exec(content);
      if (
        htmlSinkMatch &&
        !SANITIZER_RE.test(content) &&
        (AI_OUTPUT_IDENT_RE.test(content) || MARKDOWN_RENDER_RE.test(content))
      ) {
        emit(
          'AI_UNSAFE_HTML_RENDER',
          'medium',
          filePath,
          lineNumber,
          content,
          'Sanitize model-generated HTML or Markdown with an allowlist sanitizer before rendering into the DOM.',
          htmlSinkMatch[0],
        );
      }

      // 9. AI_SYSTEM_PROMPT_EXPOSURE (medium)
      const clientEnvMatch = CLIENT_EXPOSED_AI_ENV_RE.exec(content);
      if (clientEnvMatch) {
        emit(
          'AI_SYSTEM_PROMPT_EXPOSURE',
          'medium',
          filePath,
          lineNumber,
          content,
          'Move AI provider credentials to server-only environment variables without public client prefixes.',
          clientEnvMatch[0],
        );
      } else {
        const isPromptLengthRead = /\b(?:systemPrompt|system_prompt|SYSTEM_PROMPT|developerPrompt|developer_prompt)\s*\.\s*length\b/.test(content);
        const promptLeakMatch = isPromptLengthRead ? null : SYSTEM_PROMPT_LEAK_RE.exec(content);
        if (promptLeakMatch) {
          emit(
            'AI_SYSTEM_PROMPT_EXPOSURE',
            'medium',
            filePath,
            lineNumber,
            content,
            'Avoid logging or returning system prompts directly in responses or debug output.',
            promptLeakMatch[0],
          );
        }
      }

      // 10. AI_TLS_OR_SAFETY_DISABLED (medium)
      const safetyDisabledMatch = findFirstMatch(content, AI_SAFETY_DISABLED_PATTERNS);
      if (safetyDisabledMatch) {
        emit(
          'AI_TLS_OR_SAFETY_DISABLED',
          'medium',
          filePath,
          lineNumber,
          content,
          'Keep model safety filters, moderation, and guardrail checks enabled in production code.',
          safetyDisabledMatch,
        );
      }

      // 11. AI_GIT_HOOK_BYPASS (medium)
      const hookBypassMatch = findFirstMatch(content, GIT_HOOK_BYPASS_PATTERNS);
      if (hookBypassMatch) {
        emit(
          'AI_GIT_HOOK_BYPASS',
          'medium',
          filePath,
          lineNumber,
          content,
          'Do not bypass Git verification hooks or diff-veto gates; fix the underlying check failure instead.',
          hookBypassMatch,
        );
      }

      // 12. AI_UNPINNED_AGENT_DEPENDENCY (low)
      if (execConfigScope) {
        const npxMatch = UNPINNED_NPX_RE.exec(content) || JSON_NPX_ARGS_RE.exec(content);
        if (npxMatch && !hasVersionPin(npxMatch[1])) {
          emit(
            'AI_UNPINNED_AGENT_DEPENDENCY',
            'low',
            filePath,
            lineNumber,
            content,
            'Pin an explicit package version when auto-installing agent or MCP tools with npx -y.',
            npxMatch[0],
          );
        }
      }

      // 13. AI_EXCESSIVE_CONTEXT_WILDCARD (low)
      if (agentConfig) {
        const wildcardMatch = EXCESSIVE_CONTEXT_WILDCARD_RE.exec(content);
        if (wildcardMatch) {
          emit(
            'AI_EXCESSIVE_CONTEXT_WILDCARD',
            'low',
            filePath,
            lineNumber,
            content,
            'Narrow agent file permission patterns so credential and key files are not broadly exposed.',
            wildcardMatch[0],
          );
        }
      }
    }
  }

  for (const entry of diffEntries) {
    if (!entry || typeof entry !== "object" || !Array.isArray(entry.addedLines)) continue;
    const filePath = typeof entry.filePath === "string" ? normalizePosixPath(entry.filePath.trim()) : "";
    if (!filePath) continue;

    for (let i = 0; i < entry.addedLines.length; i += 1) {
      const added = entry.addedLines[i];
      if (!added || typeof added.content !== "string") continue;
      const { lineNumber, content } = added;

      if (/createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/i.test(content)) {
        emit("AI_GUARD_WEAK_HASH", "medium", filePath, lineNumber, content, "Weak hash algorithm (md5/sha1) in diff", content);
      }
      if (/assert\.(?:ok|equal|strictEqual|deepStrictEqual)\s*\(\s*true\b/i.test(content)) {
        emit("AI_GUARD_TAUTOLOGY_ASSERT", "low", filePath, lineNumber, content, "Tautological/placeholder assertion in diff", content);
      }
      if (/Object\.defineProperty\s*\(\s*[^,]+,\s*(?![`'"])[^,]+,/.test(content)) {
        emit("AI_GUARD_DEFINE_PROPERTY", "medium", filePath, lineNumber, content, "Dynamic property descriptor mutation", content);
      }
      if (/Buffer\.from\s*\([^)]*['"]base64['"][^)]*\)/.test(content) && /\.join\s*\(/.test(content)) {
        emit("AI_GUARD_BASE64_RECONSTRUCT", "medium", filePath, lineNumber, content, "Base64 decode with array join reconstruction", content);
      }
      if (/\bcatch\b/.test(content)) {
        const windowText = entry.addedLines.slice(i, i + 5).map((x) => (x && x.content) || "").join("\n");
        if (/return\s+(?:Boolean\s*\(|true\b)/.test(windowText)) {
          emit("AI_GUARD_FAIL_OPEN_CATCH", "high", filePath, lineNumber, content, "Potential fail-open catch block", windowText);
        }
      }
    }
  }

  return findings;
}
