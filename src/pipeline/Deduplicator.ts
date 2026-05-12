import type { RawSignal } from "../core/types.js";

export class Deduplicator {
  private seen = new Set<string>();

  deduplicate(signals: RawSignal[]): RawSignal[] {
    const unique: RawSignal[] = [];

    for (const signal of signals) {
      // Primary dedup: exact ID
      if (this.seen.has(signal.id)) continue;

      // Secondary dedup: cross-source matching
      // Same CVE/GHSA ID mentioned across sources
      const crossKey = extractCrossSourceKey(signal);
      if (crossKey && this.seen.has(crossKey)) continue;

      this.seen.add(signal.id);
      if (crossKey) this.seen.add(crossKey);

      unique.push(signal);
    }

    return unique;
  }

  reset(): void {
    this.seen.clear();
  }
}

function extractCrossSourceKey(signal: RawSignal): string | undefined {
  const text = `${signal.title} ${signal.body}`;

  // Match CVE IDs
  const cveMatch = text.match(/CVE-\d{4}-\d{4,}/i);
  if (cveMatch) return `cve:${cveMatch[0].toUpperCase()}`;

  // Match GHSA IDs
  const ghsaMatch = text.match(/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}/i);
  if (ghsaMatch) return `ghsa:${ghsaMatch[0].toUpperCase()}`;

  return undefined;
}
