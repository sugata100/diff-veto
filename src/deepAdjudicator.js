import fs from 'node:fs';
import path from 'node:path';

const MAX_SNIPPET_CHARS = 1500;
const MAX_CANDIDATES = 12;

export function buildAttackSurfaceSlice(repoRoot, files, vulnFindings = []) {
  const candidates = [];

  for (const f of vulnFindings.slice(0, MAX_CANDIDATES)) {
    const full = path.join(repoRoot, f.file);
    let excerpt = '';
    try {
      const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);
      const start = Math.max(0, (f.line ?? 1) - 8);
      const end = Math.min(lines.length, (f.line ?? 1) + 8);
      excerpt = lines.slice(start, end).join('\n').slice(0, MAX_SNIPPET_CHARS);
    } catch {
      excerpt = '';
    }
    candidates.push({
      ruleId: f.ruleId,
      severity: f.severity,
      file: f.file,
      line: f.line ?? null,
      excerpt,
    });
  }

  const workflows = files.filter((rel) => /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(rel)).slice(0, 4);
  for (const rel of workflows) {
    try {
      const content = fs.readFileSync(path.join(repoRoot, rel), 'utf8').slice(0, MAX_SNIPPET_CHARS);
      candidates.push({
        ruleId: 'CI-SURFACE',
        severity: 'info',
        file: rel,
        line: null,
        excerpt: content,
      });
    } catch {
      // ignore unreadable workflow
    }
  }

  return { fileCount: files.length, candidates };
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

  const userPayload = JSON.stringify(slice);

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
    return { provider, model, raw: text, parsed: safeJsonParse(text) };
  }

  const apiKey = options.apiKey || process.env.OPENROUTER_API_KEY;
  if (!apiKey) throw new Error('Missing OPENROUTER_API_KEY for --provider openrouter.');

  const res = await fetch('https://openrouter.ai/api/v1/chat/completions', { //
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`, //
      'X-OpenRouter-Title': 'diff-veto', //
    },
    body: JSON.stringify({
      model,
      response_format: { type: 'json_object' }, //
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
  return { provider, model, raw: text, parsed: safeJsonParse(text) };
}

function safeJsonParse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return { verdicts: [], parseError: true };
  }
}
