import type { RawSignal, Source } from "../core/types.js";
import { SourceError } from "../core/errors.js";
import { INCIDENT_KEYWORDS, CONTEXT_KEYWORDS } from "../core/constants.js";

const HN_KEYWORDS = [...INCIDENT_KEYWORDS, ...CONTEXT_KEYWORDS];

const HN_API = "https://hacker-news.firebaseio.com/v0";

export class HackerNewsSource implements Source {
  readonly kind = "hackernews" as const;
  readonly displayName = "Hacker News";
  readonly defaultPollIntervalMs = 2 * 60_000;

  async poll(since: Date): Promise<RawSignal[]> {
    const signals: RawSignal[] = [];
    const now = new Date();

    const [newIds, topIds] = await Promise.all([
      fetchJson<number[]>(`${HN_API}/newstories.json`),
      fetchJson<number[]>(`${HN_API}/topstories.json`),
    ]);

    // Deduplicate and take recent items
    const ids = [...new Set([...newIds.slice(0, 100), ...topIds.slice(0, 50)])];

    // Fetch items in parallel (batched to avoid overwhelming)
    const batchSize = 20;
    for (let i = 0; i < ids.length; i += batchSize) {
      const batch = ids.slice(i, i + batchSize);
      const items = await Promise.all(
        batch.map((id) =>
          fetchJson<HnItem>(`${HN_API}/item/${id}.json`).catch(() => null)
        )
      );

      for (const item of items) {
        if (!item || item.type !== "story" || item.dead || item.deleted)
          continue;
        if (typeof item.time !== "number") continue;

        const itemTime = new Date(item.time * 1000);
        if (itemTime < since) continue;

        const text = `${item.title ?? ""} ${item.text ?? ""}`.toLowerCase();
        const hasSecurityKeyword = HN_KEYWORDS.some((kw) =>
          text.includes(kw.toLowerCase())
        );
        if (!hasSecurityKeyword) continue;

        signals.push({
          id: `hn:${item.id}`,
          sourceKind: this.kind,
          sourceId: String(item.id),
          sourceUrl: item.url || `https://news.ycombinator.com/item?id=${item.id}`,
          title: item.title ?? "",
          body: item.text ?? "",
          author: item.by ?? "",
          createdAt: itemTime,
          fetchedAt: now,
          metadata: {
            score: item.score,
            descendants: item.descendants,
            hnUrl: `https://news.ycombinator.com/item?id=${item.id}`,
            externalUrl: item.url,
          },
        });
      }
    }

    return signals;
  }

  async healthCheck(): Promise<boolean> {
    try {
      const resp = await fetch(`${HN_API}/topstories.json`);
      return resp.ok;
    } catch {
      return false;
    }
  }
}

async function fetchJson<T>(url: string): Promise<T> {
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new SourceError("hackernews", `HN API returned ${resp.status}`);
  }
  return resp.json() as Promise<T>;
}

interface HnItem {
  id: number;
  type: string;
  by?: string;
  time: number;
  title?: string;
  text?: string;
  url?: string;
  score?: number;
  descendants?: number;
  dead?: boolean;
  deleted?: boolean;
}
