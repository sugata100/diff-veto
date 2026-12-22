import path from 'node:path';
import { redactSecrets } from './riskScanner.js';

export const SUPPLY_CHAIN_RULES = Object.freeze([
  'SC_LIFECYCLE_HOOK_ADDED',
  'SC_INSTALL_SCRIPT_ADDED',
  'SC_LOCKFILE_DRIFT',
  'SC_UNSAFE_DEP_SOURCE',
]);

const LIFECYCLE_HOOKS = new Set(['preinstall', 'install', 'postinstall', 'prepare']);

function normalizePath(filePath) {
  return String(filePath || '').replace(/\\/g, '/');
}

function makeScFinding({ file, line = 1, ruleId, severity, message, snippet = '' }) {
  return {
    file,
    line,
    ruleId,
    severity,
    message,
    snippet: redactSecrets(String(snippet || '').trim()).slice(0, 160),
    source: 'supply-chain',
  };
}

/**
 * Analyze diff entries and changed file lists for npm supply-chain & lockfile risks.
 *
 * @param {{ diffs?: Array<object>, files?: Array<object> }} input
 * @returns {Array<object>}
 */
export function scanSupplyChainDiffs({ diffs = [], files = [] } = {}) {
  const findings = [];
  const diffList = Array.isArray(diffs) ? diffs : [];
  const fileList = Array.isArray(files) ? files : [];

  const touchedPaths = new Set();
  for (const d of diffList) {
    const p = normalizePath(d?.path || d?.newPath || d?.file);
    if (p) touchedPaths.add(p);
  }
  for (const f of fileList) {
    const p = normalizePath(f?.path || f?.file);
    if (p) touchedPaths.add(p);
  }

  for (const d of diffList) {
    const file = normalizePath(d?.path || d?.newPath || d?.file);
    if (!file) continue;
    const base = path.posix.basename(file);
    const dir = path.posix.dirname(file);

    const addedLines = Array.isArray(d?.addedLines) ? d.addedLines : [];
    const hunks = Array.isArray(d?.hunks) ? d.hunks : [];
    const lines = addedLines.length > 0
      ? addedLines
      : hunks.flatMap((h) =>
          (h?.lines || [])
            .filter((l) => l?.type === 'add' || l?.startsWith?.('+'))
            .map((l, idx) => ({
              line: l?.newLine ?? l?.line ?? idx + 1,
              text: typeof l === 'string' ? l.slice(1) : (l?.text ?? l?.content ?? ''),
            })),
        );

    if (base === 'package.json') {
      for (const entry of lines) {
        const text = typeof entry === 'string' ? entry : (entry?.text ?? '');
        const lineNo = typeof entry === 'object' ? (entry?.line ?? 1) : 1;
        const hookMatch = text.match(
          /^\s*"(preinstall|install|postinstall|prepare)"\s*:\s*"([^"]+)"/,
        );
        if (hookMatch && LIFECYCLE_HOOKS.has(hookMatch[1])) {
          findings.push(
            makeScFinding({
              file,
              line: lineNo,
              ruleId: 'SC_LIFECYCLE_HOOK_ADDED',
              severity: 'HIGH',
              message: `Added/modified npm lifecycle script "${hookMatch[1]}" in ${file}`,
              snippet: text,
            }),
          );
        }
      }
    }

    if (base === 'package-lock.json') {
      const manifestInSameDir =
        dir === '.'
          ? touchedPaths.has('package.json')
          : touchedPaths.has(`${dir}/package.json`);

      if (!manifestInSameDir && lines.length > 0) {
        findings.push(
          makeScFinding({
            file,
            line: 1,
            ruleId: 'SC_LOCKFILE_DRIFT',
            severity: 'MEDIUM',
            message: `${file} changed without a corresponding package.json edit`,
            snippet: file,
          }),
        );
      }

      let lastResolved = '';
      let lastLine = 1;
      for (const entry of lines) {
        const text = typeof entry === 'string' ? entry : (entry?.text ?? '');
        const lineNo = typeof entry === 'object' ? (entry?.line ?? 1) : 1;

        if (/"hasInstallScript"\s*:\s*true/.test(text)) {
          findings.push(
            makeScFinding({
              file,
              line: lineNo,
              ruleId: 'SC_INSTALL_SCRIPT_ADDED',
              severity: 'HIGH',
              message: `Lockfile entry declares hasInstallScript: true in ${file}`,
              snippet: text,
            }),
          );
        }

        const resolvedMatch = text.match(/"resolved"\s*:\s*"([^"]+)"/);
        if (resolvedMatch) {
          lastResolved = resolvedMatch[1];
          lastLine = lineNo;
          if (/^(git(\+|ssh|http|https)?:|http:\/\/)/i.test(lastResolved)) {
            findings.push(
              makeScFinding({
                file,
                line: lineNo,
                ruleId: 'SC_UNSAFE_DEP_SOURCE',
                severity: 'HIGH',
                message: `Unpinned or non-HTTPS resolved source in ${file}: ${lastResolved}`,
                snippet: text,
              }),
            );
          }
        }

        if (lastResolved && /"version"\s*:\s*"[^"]+"/.test(text) && !text.includes('integrity')) {
          // Keep conservative: only flag explicit resolved without integrity if next lines omit it
        }
      }
    }
  }

  return findings;
}
let sqliteModPromise = null;
async function loadSqlite() {
  if (!sqliteModPromise) {
    sqliteModPromise = import('node:sqlite').catch(() => null);
  }
  return sqliteModPromise;
}

export class OsvSqliteCache {
  constructor(dbPath = ':memory:', { ttlMs = 24 * 60 * 60 * 1000 } = {}) {
    this.dbPath = dbPath;
    this.ttlMs = ttlMs;
    this.db = null;
    this.memory = new Map();
  }

  async init() {
    if (this.db || this._initialized) return;
    const mod = await loadSqlite();
    if (mod?.DatabaseSync) {
      this.db = new mod.DatabaseSync(this.dbPath);
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS osv_cache (
          cache_key TEXT PRIMARY KEY,
          payload_json TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        )
      `);
    }
    this._initialized = true;
  }

  get(key) {
    const now = Date.now();
    if (this.db) {
      const row = this.db
        .prepare('SELECT payload_json, expires_at FROM osv_cache WHERE cache_key = ?')
        .get(key);
      if (!row) return null;
      if (row.expires_at <= now) {
        this.db.prepare('DELETE FROM osv_cache WHERE cache_key = ?').run(key);
        return null;
      }
      return JSON.parse(row.payload_json);
    }
    const entry = this.memory.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= now) {
      this.memory.delete(key);
      return null;
    }
    return entry.value;
  }

  set(key, value, ttlMs = this.ttlMs) {
    const expiresAt = Date.now() + ttlMs;
    if (this.db) {
      this.db
        .prepare(`
          INSERT OR REPLACE INTO osv_cache (cache_key, payload_json, expires_at)
          VALUES (?, ?, ?)
        `)
        .run(key, JSON.stringify(value), expiresAt);
      return;
    }
    this.memory.set(key, { value, expiresAt });
  }

  close() {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }
}

/**
 * Probe OSV.dev batch advisories with SQLite caching and fail-closed timeout handling.
 *
 * @param {Array<{ name: string, version: string, ecosystem?: string, file?: string, line?: number }>} packages
 * @param {{ cache?: OsvSqliteCache, timeoutMs?: number, failClosed?: boolean, fetchImpl?: typeof fetch }} [options]
 */
export async function probeOsvVulnerabilities(
  packages = [],
  {
    cache = null,
    timeoutMs = 600,
    failClosed = true,
    fetchImpl = globalThis.fetch,
  } = {},
) {
  const list = Array.isArray(packages) ? packages : [];
  if (list.length === 0) return [];

  if (cache) await cache.init();

  const findings = [];
  const misses = [];

  for (const pkg of list) {
    const ecosystem = pkg.ecosystem || 'npm';
    const key = `${ecosystem}:${pkg.name}@${pkg.version}`;
    const cached = cache ? cache.get(key) : null;
    if (cached) {
      for (const advisoryId of cached) {
        findings.push(
          makeScFinding({
            file: pkg.file || 'package-lock.json',
            line: pkg.line || 1,
            ruleId: 'SC_OSV_ADVISORY',
            severity: 'HIGH',
            message: `OSV advisory ${advisoryId} affects ${key}`,
            snippet: key,
          }),
        );
      }
      continue;
    }
    misses.push({ pkg, ecosystem, key });
  }

  if (misses.length === 0) return findings;

  try {
    const res = await fetchImpl('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        queries: misses.map(({ pkg, ecosystem }) => ({
          package: { name: pkg.name, ecosystem },
          version: pkg.version,
        })),
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!res.ok) {
      throw new Error(`OSV HTTP ${res.status}`);
    }

    const data = await res.json();
    const results = Array.isArray(data?.results) ? data.results : [];

    misses.forEach(({ pkg, ecosystem, key }, idx) => {
      const vulns = Array.isArray(results[idx]?.vulns) ? results[idx].vulns : [];
      const ids = vulns.map((v) => v?.id || v?.data?.id).filter(Boolean);
      if (cache) cache.set(key, ids);
      for (const advisoryId of ids) {
        findings.push(
          makeScFinding({
            file: pkg.file || 'package-lock.json',
            line: pkg.line || 1,
            ruleId: 'SC_OSV_ADVISORY',
            severity: 'HIGH',
            message: `OSV advisory ${advisoryId} affects ${key}`,
            snippet: key,
          }),
        );
      }
    });
  } catch (err) {
    if (failClosed) {
      findings.push(
        makeScFinding({
          file: 'package-lock.json',
          line: 1,
          ruleId: 'SC_OSV_PROBE_FAILED',
          severity: 'MEDIUM',
          message: `OSV probe failed: ${err?.message || 'timeout'}`,
          snippet: 'api.osv.dev/v1/querybatch',
        }),
      );
    }
  }

  return findings;
}
