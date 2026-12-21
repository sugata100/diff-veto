import { createHash } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

let sqliteMod = null;
try {
  sqliteMod = await import('node:sqlite');
} catch {
  sqliteMod = null;
}

export function hashScanInput(payload) {
  return createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

export function openScanCache(dbPath) {
  const DbClass = sqliteMod?.Database ?? sqliteMod?.DatabaseSync;
  if (!DbClass || !dbPath) return null;

  try {
    mkdirSync(dirname(dbPath), { recursive: true });
    const db = new DbClass(dbPath, { timeout: 5000 });
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;');
    db.exec(`
      CREATE TABLE IF NOT EXISTS scan_cache (
        cache_key TEXT PRIMARY KEY,
        report_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )
    `);

    return {
      get(key) {
        const row = db.prepare('SELECT report_json FROM scan_cache WHERE cache_key = ?').get(key);
        return row ? JSON.parse(row.report_json) : null;
      },
      set(key, report) {
        db.prepare(
          'INSERT OR REPLACE INTO scan_cache (cache_key, report_json, created_at) VALUES (?, ?, ?)'
        ).run(key, JSON.stringify(report), Date.now());
      },
      close() {
        db.close();
      }
    };
  } catch {
    return null;
  }
}
