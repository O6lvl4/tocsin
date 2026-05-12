import Database from "better-sqlite3";
import { dirname } from "node:path";
import { mkdirSync } from "node:fs";
import type {
  RawSignal,
  Verdict,
  DependencyEntry,
  Watermark,
  SourceKind,
} from "../core/types.js";

const MIGRATION_001 = `
CREATE TABLE IF NOT EXISTS signals (
  id TEXT PRIMARY KEY,
  source_kind TEXT NOT NULL,
  source_id TEXT NOT NULL,
  source_url TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  author TEXT,
  created_at TEXT NOT NULL,
  fetched_at TEXT NOT NULL,
  metadata TEXT,
  filter_passed INTEGER,
  UNIQUE(source_kind, source_id)
);
CREATE TABLE IF NOT EXISTS verdicts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  signal_id TEXT NOT NULL REFERENCES signals(id),
  is_security_incident INTEGER NOT NULL,
  incident_type TEXT,
  severity TEXT,
  severity_score INTEGER,
  affected_packages TEXT,
  summary TEXT,
  reasoning TEXT,
  confidence REAL,
  llm_model TEXT,
  prompt_tokens INTEGER,
  completion_tokens INTEGER,
  analyzed_at TEXT NOT NULL,
  UNIQUE(signal_id)
);
CREATE TABLE IF NOT EXISTS inventory (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  is_direct INTEGER NOT NULL,
  lockfile_path TEXT NOT NULL,
  parent_chain TEXT,
  scanned_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  verdict_id INTEGER REFERENCES verdicts(id),
  channel TEXT NOT NULL,
  sent_at TEXT NOT NULL,
  status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS watermarks (
  source_kind TEXT PRIMARY KEY,
  last_poll_at TEXT NOT NULL,
  last_item_at TEXT NOT NULL,
  cursor TEXT
);
CREATE INDEX IF NOT EXISTS idx_signals_source ON signals(source_kind, created_at);
CREATE INDEX IF NOT EXISTS idx_signals_filter ON signals(filter_passed);
CREATE INDEX IF NOT EXISTS idx_verdicts_severity ON verdicts(severity_score DESC);
CREATE INDEX IF NOT EXISTS idx_inventory_name ON inventory(name, ecosystem);
`;

export class SqliteStore {
  private db: Database.Database;

  constructor(dbPath: string) {
    const resolved = dbPath.replace(/^~/, process.env.HOME || "");
    mkdirSync(dirname(resolved), { recursive: true });
    this.db = new Database(resolved);
    this.db.pragma("journal_mode = WAL");
    this.db.pragma("foreign_keys = ON");
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(MIGRATION_001);
  }

  // ── Signals ──────────────────────────────────────────

  upsertSignal(signal: RawSignal): void {
    this.db
      .prepare(
        `INSERT INTO signals (id, source_kind, source_id, source_url, title, body, author, created_at, fetched_at, metadata)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         title = excluded.title,
         body = excluded.body,
         fetched_at = excluded.fetched_at,
         metadata = excluded.metadata`
      )
      .run(
        signal.id,
        signal.sourceKind,
        signal.sourceId,
        signal.sourceUrl,
        signal.title,
        signal.body,
        signal.author,
        signal.createdAt.toISOString(),
        signal.fetchedAt.toISOString(),
        JSON.stringify(signal.metadata)
      );
  }

  markSignalFiltered(id: string, passed: boolean): void {
    this.db
      .prepare("UPDATE signals SET filter_passed = ? WHERE id = ?")
      .run(passed ? 1 : 0, id);
  }

  getUnfilteredSignals(): RawSignal[] {
    const rows = this.db
      .prepare("SELECT * FROM signals WHERE filter_passed IS NULL")
      .all() as SignalRow[];
    return rows.map(rowToSignal);
  }

  getFilteredSignals(): RawSignal[] {
    const rows = this.db
      .prepare("SELECT * FROM signals WHERE filter_passed = 1")
      .all() as SignalRow[];
    return rows.map(rowToSignal);
  }

  hasSignal(id: string): boolean {
    const row = this.db
      .prepare("SELECT 1 FROM signals WHERE id = ?")
      .get(id);
    return row !== undefined;
  }

  // ── Verdicts ─────────────────────────────────────────

  upsertVerdict(verdict: Verdict): void {
    this.db
      .prepare(
        `INSERT INTO verdicts (signal_id, is_security_incident, incident_type, severity, severity_score, affected_packages, summary, reasoning, confidence, llm_model, prompt_tokens, completion_tokens, analyzed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(signal_id) DO UPDATE SET
         is_security_incident = excluded.is_security_incident,
         incident_type = excluded.incident_type,
         severity = excluded.severity,
         severity_score = excluded.severity_score,
         affected_packages = excluded.affected_packages,
         summary = excluded.summary,
         reasoning = excluded.reasoning,
         confidence = excluded.confidence,
         llm_model = excluded.llm_model,
         prompt_tokens = excluded.prompt_tokens,
         completion_tokens = excluded.completion_tokens,
         analyzed_at = excluded.analyzed_at`
      )
      .run(
        verdict.signalId,
        verdict.isSecurityIncident ? 1 : 0,
        verdict.incidentType,
        verdict.severity,
        verdict.severityScore,
        JSON.stringify(verdict.affectedPackages),
        verdict.summary,
        verdict.reasoning,
        verdict.confidence,
        verdict.llmModel,
        verdict.promptTokens,
        verdict.completionTokens,
        verdict.analyzedAt.toISOString()
      );
  }

  getUnnotifiedVerdicts(minScore: number): VerdictRow[] {
    return this.db
      .prepare(
        `SELECT v.*, s.source_url, s.title as signal_title
       FROM verdicts v
       JOIN signals s ON s.id = v.signal_id
       WHERE v.is_security_incident = 1
         AND v.severity_score >= ?
         AND v.signal_id NOT IN (
           SELECT DISTINCT verdict_id FROM notifications WHERE status = 'sent'
         )
       ORDER BY v.severity_score DESC`
      )
      .all(minScore) as VerdictRow[];
  }

  getVerdictBySignalId(signalId: string): VerdictRow | undefined {
    return this.db
      .prepare("SELECT * FROM verdicts WHERE signal_id = ?")
      .get(signalId) as VerdictRow | undefined;
  }

  // ── Inventory ────────────────────────────────────────

  replaceInventory(entries: DependencyEntry[]): void {
    const tx = this.db.transaction(() => {
      this.db.prepare("DELETE FROM inventory").run();
      const insert = this.db.prepare(
        `INSERT INTO inventory (name, version, ecosystem, is_direct, lockfile_path, parent_chain, scanned_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      );
      const now = new Date().toISOString();
      for (const e of entries) {
        insert.run(
          e.name,
          e.version,
          e.ecosystem,
          e.isDirect ? 1 : 0,
          e.lockfilePath,
          e.parentChain ? JSON.stringify(e.parentChain) : null,
          now
        );
      }
    });
    tx();
  }

  findDependency(
    name: string,
    ecosystem: string
  ): DependencyEntry | undefined {
    const row = this.db
      .prepare(
        "SELECT * FROM inventory WHERE name = ? AND ecosystem = ? LIMIT 1"
      )
      .get(name, ecosystem) as InventoryRow | undefined;
    if (!row) return undefined;
    return {
      name: row.name,
      version: row.version,
      ecosystem: row.ecosystem as DependencyEntry["ecosystem"],
      isDirect: row.is_direct === 1,
      lockfilePath: row.lockfile_path,
      parentChain: row.parent_chain
        ? safeJsonParse<string[]>(row.parent_chain, [])
        : undefined,
    };
  }

  getAllDependencies(): DependencyEntry[] {
    const rows = this.db
      .prepare("SELECT * FROM inventory")
      .all() as InventoryRow[];
    return rows.map((row) => ({
      name: row.name,
      version: row.version,
      ecosystem: row.ecosystem as DependencyEntry["ecosystem"],
      isDirect: row.is_direct === 1,
      lockfilePath: row.lockfile_path,
      parentChain: row.parent_chain
        ? safeJsonParse<string[]>(row.parent_chain, [])
        : undefined,
    }));
  }

  // ── Watermarks ───────────────────────────────────────

  getWatermark(sourceKind: SourceKind): Watermark | undefined {
    const row = this.db
      .prepare("SELECT * FROM watermarks WHERE source_kind = ?")
      .get(sourceKind) as WatermarkRow | undefined;
    if (!row) return undefined;
    return {
      sourceKind: row.source_kind as SourceKind,
      lastPollAt: new Date(row.last_poll_at),
      lastItemAt: new Date(row.last_item_at),
      cursor: row.cursor ?? undefined,
    };
  }

  setWatermark(wm: Watermark): void {
    this.db
      .prepare(
        `INSERT INTO watermarks (source_kind, last_poll_at, last_item_at, cursor)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(source_kind) DO UPDATE SET
         last_poll_at = excluded.last_poll_at,
         last_item_at = excluded.last_item_at,
         cursor = excluded.cursor`
      )
      .run(
        wm.sourceKind,
        wm.lastPollAt.toISOString(),
        wm.lastItemAt.toISOString(),
        wm.cursor ?? null
      );
  }

  // ── Notifications ────────────────────────────────────

  recordNotification(
    verdictId: number,
    channel: string,
    status: string
  ): void {
    this.db
      .prepare(
        `INSERT INTO notifications (verdict_id, channel, sent_at, status) VALUES (?, ?, ?, ?)`
      )
      .run(verdictId, channel, new Date().toISOString(), status);
  }

  close(): void {
    this.db.close();
  }
}

// ── Row types ────────────────────────────────────────

interface SignalRow {
  id: string;
  source_kind: string;
  source_id: string;
  source_url: string;
  title: string;
  body: string;
  author: string | null;
  created_at: string;
  fetched_at: string;
  metadata: string | null;
  filter_passed: number | null;
}

interface VerdictRow {
  id: number;
  signal_id: string;
  is_security_incident: number;
  incident_type: string;
  severity: string;
  severity_score: number;
  affected_packages: string;
  summary: string;
  reasoning: string;
  confidence: number;
  llm_model: string;
  prompt_tokens: number;
  completion_tokens: number;
  analyzed_at: string;
  source_url?: string;
  signal_title?: string;
}

interface InventoryRow {
  id: number;
  name: string;
  version: string;
  ecosystem: string;
  is_direct: number;
  lockfile_path: string;
  parent_chain: string | null;
  scanned_at: string;
}

interface WatermarkRow {
  source_kind: string;
  last_poll_at: string;
  last_item_at: string;
  cursor: string | null;
}

function rowToSignal(row: SignalRow): RawSignal {
  return {
    id: row.id,
    sourceKind: row.source_kind as RawSignal["sourceKind"],
    sourceId: row.source_id,
    sourceUrl: row.source_url,
    title: row.title,
    body: row.body,
    author: row.author ?? "",
    createdAt: new Date(row.created_at),
    fetchedAt: new Date(row.fetched_at),
    metadata: safeJsonParse(row.metadata),
  };
}

function safeJsonParse<T = Record<string, unknown>>(str: string | null, fallback?: T): T {
  const def = (fallback ?? {}) as T;
  if (!str) return def;
  try {
    return JSON.parse(str) as T;
  } catch {
    return def;
  }
}

export type { VerdictRow };
