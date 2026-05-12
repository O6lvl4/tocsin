import type { RawSignal, Source } from "../core/types.js";
import { SourceError, RateLimitError } from "../core/errors.js";
import { INCIDENT_KEYWORDS, CONTEXT_KEYWORDS } from "../core/constants.js";

const ALL_KEYWORDS = [...INCIDENT_KEYWORDS, ...CONTEXT_KEYWORDS];

const GH_API = "https://api.github.com";

// Search queries targeting security-related issues across GitHub
const SEARCH_QUERIES = [
  "supply chain attack",
  "malicious package npm",
  "compromised dependency",
  "backdoor npm package",
  "credential theft npm",
  "postinstall malicious",
  "supply chain compromise",
];

export class GithubIssueSource implements Source {
  readonly kind = "github-issue" as const;
  readonly displayName = "GitHub Issues (Pre-CVE)";
  readonly defaultPollIntervalMs = 5 * 60_000;

  constructor(
    private token?: string,
    private watchedRepos: string[] = []
  ) {}

  async poll(since: Date): Promise<RawSignal[]> {
    const signals: RawSignal[] = [];
    const now = new Date();
    const sinceISO = since.toISOString().split("T")[0]; // YYYY-MM-DD
    const headers = this.getHeaders();

    // Strategy 1: Search API with security keywords
    for (const query of SEARCH_QUERIES) {
      try {
        const searchUrl = new URL(`${GH_API}/search/issues`);
        searchUrl.searchParams.set(
          "q",
          `${query} is:issue created:>=${sinceISO}`
        );
        searchUrl.searchParams.set("sort", "created");
        searchUrl.searchParams.set("order", "desc");
        searchUrl.searchParams.set("per_page", "30");

        const resp = await fetch(searchUrl.toString(), { headers });

        if (resp.status === 403) {
          const retryAfter = resp.headers.get("retry-after");
          throw new RateLimitError(
            this.kind,
            retryAfter ? parseInt(retryAfter) * 1000 : 60_000
          );
        }

        if (!resp.ok) continue;

        const json = (await resp.json()) as GhSearchResponse;

        for (const item of json.items) {
          const createdAt = new Date(item.created_at);
          if (createdAt < since) continue;

          const repoFullName = extractRepoFromUrl(item.repository_url);
          signals.push({
            id: `github-issue:${repoFullName}#${item.number}`,
            sourceKind: this.kind,
            sourceId: `${repoFullName}#${item.number}`,
            sourceUrl: item.html_url,
            title: item.title,
            body: item.body ?? "",
            author: item.user?.login ?? "",
            createdAt,
            fetchedAt: now,
            metadata: {
              repo: repoFullName,
              issueNumber: item.number,
              labels: item.labels.map((l) => l.name),
              reactions: item.reactions?.total_count ?? 0,
              comments: item.comments,
              state: item.state,
              searchQuery: query,
            },
          });
        }

        // Rate limit courtesy: small delay between search queries
        await sleep(1000);
      } catch (err) {
        if (err instanceof RateLimitError) throw err;
        // Log but continue with other queries
      }
    }

    // Strategy 2: Poll watched repos directly
    for (const repo of this.watchedRepos) {
      try {
        const resp = await fetch(
          `${GH_API}/repos/${repo}/issues?since=${since.toISOString()}&state=all&sort=created&direction=desc&per_page=50`,
          { headers }
        );

        if (!resp.ok) continue;

        const issues = (await resp.json()) as GhIssue[];

        for (const issue of issues) {
          if (issue.pull_request) continue; // skip PRs

          const text =
            `${issue.title} ${issue.body ?? ""}`.toLowerCase();
          const hasSecuritySignal = ALL_KEYWORDS.some((kw) =>
            text.includes(kw.toLowerCase())
          );
          if (!hasSecuritySignal) continue;

          signals.push({
            id: `github-issue:${repo}#${issue.number}`,
            sourceKind: this.kind,
            sourceId: `${repo}#${issue.number}`,
            sourceUrl: issue.html_url,
            title: issue.title,
            body: issue.body ?? "",
            author: issue.user?.login ?? "",
            createdAt: new Date(issue.created_at),
            fetchedAt: now,
            metadata: {
              repo,
              issueNumber: issue.number,
              labels: issue.labels.map((l) =>
                typeof l === "string" ? l : l?.name ?? ""
              ).filter(Boolean),
              reactions: issue.reactions?.total_count ?? 0,
              comments: issue.comments,
              state: issue.state,
            },
          });
        }
      } catch {
        // Continue with other repos
      }
    }

    // Deduplicate by id
    const seen = new Set<string>();
    return signals.filter((s) => {
      if (seen.has(s.id)) return false;
      seen.add(s.id);
      return true;
    });
  }

  async healthCheck(): Promise<boolean> {
    try {
      const resp = await fetch(`${GH_API}/rate_limit`, {
        headers: this.getHeaders(),
      });
      return resp.ok;
    } catch {
      return false;
    }
  }

  private getHeaders(): Record<string, string> {
    const token = this.token || process.env.GITHUB_TOKEN;
    const h: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    };
    if (token) h.Authorization = `Bearer ${token}`;
    return h;
  }
}

function extractRepoFromUrl(repoUrl: string): string {
  // https://api.github.com/repos/owner/name -> owner/name
  const match = repoUrl.match(/repos\/(.+)$/);
  return match?.[1] ?? repoUrl;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface GhSearchResponse {
  total_count: number;
  items: GhIssue[];
}

interface GhIssue {
  number: number;
  title: string;
  body: string | null;
  html_url: string;
  repository_url: string;
  state: string;
  created_at: string;
  updated_at: string;
  comments: number;
  user: { login: string } | null;
  labels: Array<{ name: string }>;
  reactions?: { total_count: number };
  pull_request?: unknown;
}
