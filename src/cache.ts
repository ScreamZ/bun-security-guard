import { Database } from "bun:sqlite";
import { join } from "node:path";

export interface CacheEntry {
  key: string;
  advisories: Bun.Security.Advisory[];
}

const DEFAULT_CACHE_PATH = join(import.meta.dir, "..", "cache.db");
const DEFAULT_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours

function getTtlMs(): number {
  const raw = process.env.BUN_SECURITY_GUARD_CACHE_TTL_SECONDS;
  if (!raw) return DEFAULT_TTL_MS;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed * 1000 : DEFAULT_TTL_MS;
}

export class ScanCache {
  private db: Database;
  private ttlMs: number;
  private selectStmt;
  private upsertStmt;

  constructor(dbPath = process.env.BUN_SECURITY_GUARD_CACHE_DB || DEFAULT_CACHE_PATH) {
    this.ttlMs = getTtlMs();
    this.db = new Database(dbPath, { create: true });
    this.db.run("PRAGMA journal_mode = WAL;");
    this.db.run(`
      CREATE TABLE IF NOT EXISTS package_cache (
        key TEXT PRIMARY KEY,
        advisories TEXT NOT NULL,
        checked_at INTEGER NOT NULL
      )
    `);

    this.selectStmt = this.db.query<{ advisories: string; checked_at: number }, [string]>(
      "SELECT advisories, checked_at FROM package_cache WHERE key = ?",
    );
    this.upsertStmt = this.db.query<unknown, [string, string, number]>(
      `INSERT INTO package_cache (key, advisories, checked_at)
       VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET
         advisories = excluded.advisories,
         checked_at = excluded.checked_at`,
    );
  }

  get(key: string, now = Date.now()): Bun.Security.Advisory[] | null {
    if (this.ttlMs === 0) return null;
    const row = this.selectStmt.get(key);
    if (!row) return null;
    if (now - row.checked_at > this.ttlMs) return null;

    try {
      return JSON.parse(row.advisories) as Bun.Security.Advisory[];
    } catch {
      return null;
    }
  }

  setMany(entries: CacheEntry[], now = Date.now()): void {
    if (this.ttlMs === 0 || entries.length === 0) return;

    const writeBatch = this.db.transaction((items: CacheEntry[]) => {
      for (const item of items) {
        this.upsertStmt.run(item.key, JSON.stringify(item.advisories), now);
      }
    });

    writeBatch(entries);
  }

  close(): void {
    this.db.close();
  }
}
