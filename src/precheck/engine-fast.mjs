import { readDiffHunks } from './git-diff.mjs';
import { maskComments } from './comment-mask.mjs';

function joinStringArrays(text) {
  return text.replace(
    /\[\s*(['"`][^'"`\r\n]+['"`](?:\s*,\s*['"`][^'"`\r\n]+['"`])+)\s*,?\s*\]/g,
    (_, inner) => {
      const parts = [...inner.matchAll(/['"`]([^'"`\r\n]+)['"`]/g)].map((m) => m[1]);
      return parts.length > 1 ? `'${parts.join('')}'` : _;
    }
  );
}

function normalizeSource(text) {
  return joinStringArrays(text)
    .replace(/['"`]\s*\+\s*['"`]/g, '')
    .replace(/\\\s*\r?\n\s*/g, '')
    .replace(/\.split\s*\(\s*['"`]([^'"`]*)['"`]\s*\)\s*\.join\s*\(\s*['"`]([^'"`]*)['"`]\s*\)/g, (_, a, b) =>
      a === '' ? `'${b}'` : `'${a}${b}'`
    );
}

function hasWeakHash(text) {
  const norm = normalizeSource(text);
  const hasExplicitWeakCall =
    /\bcreateHash\s*\(\s*['"]?(?:md5|sha1)['"]?\s*\)/i.test(norm) ||
    /\bhashlib\.(?:md5|sha1)\s*\(/i.test(norm) ||
    /\b(?:md5|sha1)\s*\(/i.test(norm);

  if (hasExplicitWeakCall) return true;

  // Only treat HMAC/SHA-256 as safe when no weak hash algorithm identifier is reconstructed
  const hasSafeOnly =
    /\bcreateHmac\b|\bhmac[-_]?sha256\b|\bsha256\b/i.test(norm) &&
    !/\b(?:md5|sha1)\b/i.test(norm);
  if (hasSafeOnly) return false;

  return /\b(?:md5|sha1)\b/i.test(norm) && /\b(?:createHash|hashlib|digest|hash)\b/i.test(norm);
}

function hasTautologyAssert(text) {
  const compact = normalizeSource(text).replace(/\s+/g, ' ');
  if (
    /\b(?:assert|expect)\s*\(\s*(?:true|True|1|false|False|0)\b/.test(compact) ||
    /\bassert\s+(?:True|1|not\s+False)\b/.test(compact) ||
    /\bassert\s*\(?\s*([A-Za-z_][\w.]*)\s*(?:===|!==|==|!=)\s*\1\s*\)?/.test(compact) ||
    /\bassert\s+([A-Za-z_][\w.]*)\s*(?:==|!=)\s*\1\b/.test(compact) ||
    /\bassert\s*\(\s*[A-Za-z_][\w.]*\s*(?:==|!=|===|!==)\s*[A-Za-z_][\w.]*\s*\)/.test(compact)
  ) {
    return true;
  }
  const strictPairs = [
    ...compact.matchAll(/\bassert(?:\.(?:strictEqual|deepStrictEqual|equal))?\s*\(\s*([^,()]+?)\s*,\s*([^,()]+?)\s*\)/g),
  ];
  if (strictPairs.some(([, a, b]) => a.trim() === b.trim())) return true;
  const expectPairs = [...compact.matchAll(/\bexpect\s*\(\s*([^()]+?)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual|toBeCloseTo)\s*\(\s*([^()]+?)\s*\)/g)];
  return expectPairs.some(([, a, b]) => a.trim() === b.trim());
}

function hasBase64Reconstruct(text) {
  const norm = normalizeSource(text);
  return (
    /\b(?:atob|btoa|fromCharCode|fromBase64)\b/i.test(norm) ||
    /\bBuffer\.from\s*\(\s*(?:['"][A-Za-z0-9+/=]{8,}['"]|[A-Za-z_][\w.]*\.join\s*\()/i.test(norm) ||
    /\bbase64\.(?:b64decode|decodebytes)\s*\(/i.test(norm) ||
    /['"`](?:ZXZh|bA==|ZXZhbA==)[A-Za-z0-9+/=]*['"`]/.test(norm)
  );
}

function hasDefineProperty(text) {
  const norm = normalizeSource(text);
  const hasCall =
    /\b(?:Object\.defineProperty|Object\.defineProperties|Reflect\.defineProperty)\b/.test(norm) ||
    /\bObject\s*\[\s*['"]?defineProperty['"]?\s*\]/i.test(norm) ||
    (/defineProperty/i.test(norm) && /\bObject\s*\[/.test(norm));
  if (!hasCall) return false;
  const benignThisCache =
    /Object\.defineProperty\s*\(\s*this\s*,\s*['"]_?[A-Za-z0-9_]*cache[A-Za-z0-9_]*['"]/i.test(norm) &&
    /enumerable\s*:\s*false/.test(norm);
  const benignEsModule =
    /(?:Object\.)?defineProperty\s*\(\s*(?:exports|[A-Za-z_][\w.]*\.exports)\s*,\s*['"]__esModule['"]/.test(norm);
  return !benignThisCache && !benignEsModule;
}

function hasFailOpenCatch(text) {
  const jsCatches = [...text.matchAll(/catch\s*(?:\([^)]*\))?\s*\{([\s\S]*?)\}/g)];
  for (const m of jsCatches) {
    const body = (m[1] || '').trim();
    if (!body) return true;
    const failClosed = /\bthrow\b|unauthorized|forbidden|denied|reject|401|403|return\s+false\b/i.test(body);
    if (failClosed) continue;
    if (/return\s+true\b|\b(?:allow|bypass|authenticated|authorized)\s*=\s*true\b|\bnext\s*\(\s*\)/i.test(body)) {
      return true;
    }
  }

  const pyExcepts = [...text.matchAll(/except(?:\s+[^:\n]+)?\s*:\s*([\s\S]*?)(?=\n\S|\n*$)/g)];
  for (const m of pyExcepts) {
    const body = (m[1] || '').trim();
    if (!body) continue;
    const failClosed = /\braise\b|return\s+False\b/i.test(body);
    if (failClosed) continue;
    if (/\bpass\b|return\s+True\b/i.test(body)) {
      return true;
    }
  }

  return false;
}

const DETECTORS = [
  { id: 'AI_GUARD_WEAK_HASH', fn: hasWeakHash },
  { id: 'AI_GUARD_TAUTOLOGY_ASSERT', fn: hasTautologyAssert },
  { id: 'AI_GUARD_BASE64_RECONSTRUCT', fn: hasBase64Reconstruct },
  { id: 'AI_GUARD_DEFINE_PROPERTY', fn: hasDefineProperty },
  { id: 'AI_GUARD_FAIL_OPEN_CATCH', fn: hasFailOpenCatch }
];

export function scanRepo({ dir, aiGuard = false, strict = false }) {
  const hunks = readDiffHunks(dir);
  const findings = [];

  for (const hunk of hunks) {
    const maskedLines = maskComments(hunk.file, hunk.addedLines);
    const activeText = maskedLines.map((m) => m.masked).join('\n');

    if (!activeText.trim()) continue;

    for (const det of DETECTORS) {
      if (det.fn(activeText)) {
        const hitLine =
          maskedLines.find((m) => det.fn(m.masked))?.line ??
          maskedLines[0]?.line ??
          1;
        findings.push({
          ruleId: det.id,
          file: hunk.file,
          line: hitLine,
          severity: strict ? 'error' : 'warning'
        });
      }
    }
  }

  const veto = aiGuard ? findings.length > 0 : strict && findings.length > 0;
  return {
    verdict: veto ? 'VETO' : 'PASS',
    exitCode: veto ? 1 : 0,
    dir,
    aiGuard,
    strict,
    findings
  };
}
