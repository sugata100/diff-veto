import fs from 'node:fs';
import path from 'node:path';
import {analyzeReachability, detectReachabilityLanguage, analyzeFallbackReachability} from './reachability.js';

const MAX_SNIPPET_CHARS = 1500;
const MAX_CANDIDATES = 12;
const MAX_SLICE_CHARS = 16000;

const PRIORITY_FILE_RE =
  /(?:auth|login|session|token|oauth|jwt|rbac|acl|permission|route|router|handler|controller|middleware|webhook|api|admin|billing|payment|upload|proxy|ssr)/i;

const SECRET_REDACTION_PATTERNS = [
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bsk-[A-Za-z0-9_-]{16,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /(Bearer\s+)[A-Za-z0-9._-]{12,}/gi,
  /((?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*['"]?)[^'"\s,;]{6,}/gi,
  /((?:https?:\/\/)[^:\s/@]+:)[^@\s/]+@/gi,
];

export function redactText(text) {
  if (typeof text !== 'string' || !text) return '';
  let out = text;
  for (const pattern of SECRET_REDACTION_PATTERNS) {
    out = out.replace(pattern, (match, prefix) => (prefix ? `${prefix}[REDACTED]` : '[REDACTED]'));
  }
  return out;
}

function scoreSurfaceFile(relPath) {
  const norm = relPath.replace(/\\/g, '/');
  if (norm === 'package.json') return 50;
  if (PRIORITY_FILE_RE.test(norm)) return 90;
  if (/^src\//.test(norm)) return 40;
  if (/^\.github\/workflows\/[^/]+\.ya?ml$/i.test(norm)) return 20;
  return 10;
}

export function buildAttackSurfaceSlice(repoRoot, files = [], vulnFindings = []) {

  const candidates = [];
  const seen = new Set();
  let usedChars = 0;
  let truncated = false;

  const pushCandidate = (candidate) => {
    if (candidates.length >= MAX_CANDIDATES) {
      truncated = true;
      return false;
    }
    const key = `${candidate.ruleId}:${candidate.file}:${candidate.line ?? ''}`;
    if (seen.has(key)) return true;

    const redactedExcerpt = redactText(candidate.excerpt || '').slice(0, MAX_SNIPPET_CHARS);
    const entry = { ...candidate, excerpt: redactedExcerpt };
    const approxSize = JSON.stringify(entry).length;
    if (usedChars + approxSize > MAX_SLICE_CHARS) {
      truncated = true;
      return false;
    }
    seen.add(key);
    usedChars += approxSize;
    candidates.push(entry);
    return true;
  };

  for (const f of vulnFindings) {
    const full = path.join(repoRoot, f.file);
    let excerpt = '';
    try {
      const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);
      const start = Math.max(0, (f.line ?? 1) - 8);
      const end = Math.min(lines.length, (f.line ?? 1) + 8);
      excerpt = lines.slice(start, end).join('\n');
    } catch {
      excerpt = '';
    }
    if (!pushCandidate({
      ruleId: f.ruleId,
      severity: f.severity,
      file: f.file,
      line: f.line ?? null,
      excerpt,
    })) {
      break;
    }
  }

  const rankedFiles = [...files]
    .filter((rel) => !/^\.github\/workflows\/[^/]+\.ya?ml$/i.test(rel))
    .sort((a, b) => scoreSurfaceFile(b) - scoreSurfaceFile(a) || a.localeCompare(b));

  for (const rel of rankedFiles) {
    if (scoreSurfaceFile(rel) < 40) break;
    try {
      const content = fs.readFileSync(path.join(repoRoot, rel), 'utf8');
      if (!pushCandidate({
        ruleId: 'SURFACE-PRIORITY',
        severity: 'info',
        file: rel,
        line: null,
        excerpt: content,
      })) {
        break;
      }
    } catch {
      // ignore unreadable file
    }
  }

  const workflows = files.filter((rel) => /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(rel)).slice(0, 4);
  for (const rel of workflows) {
    try {
      const content = fs.readFileSync(path.join(repoRoot, rel), 'utf8');
      if (!pushCandidate({
        ruleId: 'CI-SURFACE',
        severity: 'info',
        file: rel,
        line: null,
        excerpt: content,
      })) {
        break;
      }
    } catch {
      // ignore unreadable workflow
    }
  }

  return { fileCount: files.length, truncated, candidates };
}

export function normalizeVerdicts(rawParsed) {
  const list = Array.isArray(rawParsed?.verdicts) ? rawParsed.verdicts : [];
  const deduped = new Map();

  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const file = typeof item.file === 'string' ? item.file.trim() : '';
    const ruleId = typeof item.ruleId === 'string' ? item.ruleId.trim() : 'DEEP-FINDING';
    const line = Number.isInteger(item.line) && item.line > 0 ? item.line : null;
    const confidence = ['low', 'medium', 'high'].includes(String(item.confidence).toLowerCase())
      ? String(item.confidence).toLowerCase()
      : 'low';
    const verdict = {
      file,
      line,
      ruleId,
      exploitable: Boolean(item.exploitable),
      confidence,
      rationale: redactText(String(item.rationale || '')).slice(0, 500),
      remediation: redactText(String(item.remediation || '')).slice(0, 400),
    };
    const key = `${verdict.file}:${verdict.line ?? ''}:${verdict.ruleId}`;
    if (!deduped.has(key)) {
      deduped.set(key, verdict);
    }
  }

  return [...deduped.values()];
}


export async function collectReachabilityHints(repoRoot, files = [], options = {}) {
  const maxFiles = options.maxFiles ?? 8;
  const maxBytes = options.maxBytes ?? 64000;
  const hints = [];

  const ranked = [...files]
    .filter((rel) => Boolean(detectReachabilityLanguage(rel)))
    .sort((a, b) => scoreSurfaceFile(b) - scoreSurfaceFile(a) || a.localeCompare(b))
    .slice(0, maxFiles);

  for (const rel of ranked) {
    try {
      const full = path.join(repoRoot, rel);
      const stat = fs.statSync(full);
      if (stat.size > maxBytes) continue;
      const content = fs.readFileSync(full, 'utf8');
      const relPosix = String(rel).replace(/\\/g, '/');
      let result = await analyzeReachability({ filePath: relPosix, content });
      if (!result?.supported && !content.includes('\u0000') && content.trim().length > 0) {
        const lang = detectReachabilityLanguage(relPosix);
        if (lang) {
          const fallback = analyzeFallbackReachability(relPosix, content, lang);
          if (Array.isArray(fallback?.paths) && fallback.paths.length > 0) {
            result = fallback;
          }
        }
      }
      if (!result?.supported && (process.env.DEBUG_REACHABILITY_HINTS || process.env.CI)) {
        console.error('[collectReachabilityHints] unsupported:', relPosix, result?.reason ?? 'no-reason');
      }
      const flows = Array.isArray(result?.paths)
        ? result.paths
        : Array.isArray(result?.flows)
          ? result.flows
          : Array.isArray(result?.findings)
            ? result.findings
            : [];
      if (flows.length > 0) {
        hints.push({
          file: String(rel).replace(/\\/g, '/'),
          language: result?.language || detectReachabilityLanguage(rel),
          flowCount: flows.length,
          summary: flows.slice(0, 5).map((f) => ({
            ruleId: f.ruleId ?? null,
            impact: f.impact ?? null,
            severity: f.severity ?? null,
            confidence: f.confidence ?? null,
            source: f.source ?? f.from ?? null,
            sink: f.sink ?? f.to ?? null,
            line: f.line ?? f.sinkLine ?? null,
            sanitized: Boolean(f.sanitizerPresent ?? f.sanitized),
          })),
        });
      }
    } catch (err) {
      if (process.env.DEBUG_REACHABILITY_HINTS || process.env.CI) {
        console.error('[collectReachabilityHints]', String(rel).replace(/\\/g, '/'), err?.message || err);
      }
    }
  }

  return hints;
}

export async function adjudicateSliceWithModel(slice, options = {}) {
  const provider = options.provider || 'openrouter';
  const model = options.model;
  if (!model) {
    throw new Error('Deep adjudication requires --model <model-id>.');
  }

  const systemPrompt = [
    'You are a defensive security adjudicator.',
    'Analyze the candidate code/CI slices for real exploitability, missing auth/trust boundaries, and false positives.',
    'Return ONLY valid JSON: {"verdicts":[{"file":"","line":null,"ruleId":"","exploitable":false,"confidence":"low|medium|high","rationale":"","remediation":""}]}',
  ].join(' ');

  const reachabilityHints = options.reachabilityHints ?? [];
  const userPayload = JSON.stringify({ ...slice, reachabilityHints });

  if (provider === 'gemini') {
    const apiKey = options.apiKey || process.env.GEMINI_API_KEY;
    if (!apiKey) throw new Error('Missing GEMINI_API_KEY for --provider gemini.');

    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      body: JSON.stringify({
        system_instruction: { parts: [{ text: systemPrompt }] },
        contents: [{ parts: [{ text: userPayload }] }],
        generationConfig: { responseMimeType: 'application/json' },
      }),
    });
    if (!res.ok) {
      throw new Error(`Gemini API error ${res.status}: ${await res.text()}`);
    }
    const data = await res.json();
    const text = data?.candidates?.[0]?.content?.parts?.[0]?.text ?? '{}';
    const parsed = safeJsonParse(text);
    return {
      provider,
      model,
      raw: text,
      parsed: { ...parsed, verdicts: normalizeVerdicts(parsed) },
    };
  }

  const apiKey = options.apiKey || process.env.OPENROUTER_API_KEY;
  if (!apiKey) throw new Error('Missing OPENROUTER_API_KEY for --provider openrouter.');

  const res = await fetch('https://openrouter.ai/api/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
      'X-OpenRouter-Title': 'diff-veto',
    },
    body: JSON.stringify({
      model,
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPayload },
      ],
    }),
  });
  if (!res.ok) {
    throw new Error(`OpenRouter API error ${res.status}: ${await res.text()}`);
  }
  const data = await res.json();
  const text = data?.choices?.[0]?.message?.content ?? '{}';
  const parsed = safeJsonParse(text);
  return {
    provider,
    model,
    raw: text,
    parsed: { ...parsed, verdicts: normalizeVerdicts(parsed) },
  };
}

function safeJsonParse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return { verdicts: [], parseError: true };
  }
}
