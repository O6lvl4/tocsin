import type { RawSignal, Source, Ecosystem, DependencyEntry } from "../core/types.js";
import { SourceError } from "../core/errors.js";

const OSV_API = "https://api.osv.dev/v1";

export class OsvSource implements Source {
  readonly kind = "osv" as const;
  readonly displayName = "OSV.dev";
  readonly defaultPollIntervalMs = 15 * 60_000;

  private dependencies: DependencyEntry[] = [];

  setDependencies(deps: DependencyEntry[]): void {
    this.dependencies = deps;
  }

  async poll(since: Date): Promise<RawSignal[]> {
    if (this.dependencies.length === 0) return [];

    const signals: RawSignal[] = [];
    const now = new Date();

    // Batch query — OSV supports querybatch for multiple packages
    const queries = this.dependencies.map((dep) => ({
      package: {
        name: dep.name,
        ecosystem: toOsvEcosystem(dep.ecosystem),
      },
      version: dep.version,
    }));

    // Process in chunks of 100
    for (let i = 0; i < queries.length; i += 100) {
      const batch = queries.slice(i, i + 100);

      try {
        const resp = await fetch(`${OSV_API}/querybatch`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ queries: batch }),
        });

        if (!resp.ok) {
          throw new SourceError(
            this.kind,
            `OSV querybatch returned ${resp.status}`
          );
        }

        const json = (await resp.json()) as OsvBatchResponse;

        for (let j = 0; j < json.results.length; j++) {
          const result = json.results[j];
          if (!result.vulns || result.vulns.length === 0) continue;

          const dep = this.dependencies[i + j];
          if (!dep) continue;

          for (const vulnRef of result.vulns) {
            // Fetch full vulnerability details
            const vulnResp = await fetch(
              `${OSV_API}/vulns/${vulnRef.id}`
            );
            if (!vulnResp.ok) continue;

            const vuln = (await vulnResp.json()) as OsvVuln;
            const modified = new Date(vuln.modified);
            if (modified < since) continue;

            const signalId = `osv:${vuln.id}`;

            signals.push({
              id: signalId,
              sourceKind: this.kind,
              sourceId: vuln.id,
              sourceUrl: `https://osv.dev/vulnerability/${vuln.id}`,
              title: vuln.summary ?? vuln.id,
              body: vuln.details ?? vuln.summary ?? "",
              author: "",
              createdAt: new Date(vuln.published ?? vuln.modified),
              fetchedAt: now,
              metadata: {
                aliases: vuln.aliases ?? [],
                affectedPackage: dep.name,
                affectedEcosystem: dep.ecosystem,
                affectedVersion: dep.version,
                severity: vuln.severity,
                references: vuln.references?.map((r) => r.url) ?? [],
              },
            });
          }
        }
      } catch (err) {
        if (err instanceof SourceError) throw err;
        throw new SourceError(
          this.kind,
          `Failed to query OSV batch`,
          err
        );
      }
    }

    // Deduplicate by vuln ID
    const seen = new Set<string>();
    return signals.filter((s) => {
      if (seen.has(s.id)) return false;
      seen.add(s.id);
      return true;
    });
  }

  async healthCheck(): Promise<boolean> {
    try {
      const resp = await fetch(`${OSV_API}/vulns/GHSA-jfh8-c2jp-5v3q`);
      return resp.status === 200 || resp.status === 404;
    } catch {
      return false;
    }
  }
}

function toOsvEcosystem(eco: Ecosystem): string {
  const map: Record<Ecosystem, string> = {
    npm: "npm",
    cargo: "crates.io",
    go: "Go",
    pypi: "PyPI",
    rubygems: "RubyGems",
  };
  return map[eco];
}

interface OsvBatchResponse {
  results: Array<{
    vulns?: Array<{ id: string; modified?: string }>;
  }>;
}

interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  modified: string;
  published?: string;
  aliases?: string[];
  severity?: unknown[];
  affected?: Array<{
    package?: { name: string; ecosystem: string };
    ranges?: unknown[];
  }>;
  references?: Array<{ url: string; type?: string }>;
}
