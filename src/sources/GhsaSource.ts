import type { RawSignal, Source } from "../core/types.js";
import { SourceError } from "../core/errors.js";

const GHSA_GRAPHQL = "https://api.github.com/graphql";

const QUERY = `
query($since: DateTime!, $after: String) {
  securityAdvisories(
    first: 100
    publishedSince: $since
    after: $after
    orderBy: { field: PUBLISHED_AT, direction: DESC }
  ) {
    pageInfo { hasNextPage endCursor }
    nodes {
      ghsaId
      summary
      description
      severity
      publishedAt
      updatedAt
      permalink
      vulnerabilities(first: 20) {
        nodes {
          package { name ecosystem }
          vulnerableVersionRange
          firstPatchedVersion { identifier }
        }
      }
      references { url }
    }
  }
}
`;

export class GhsaSource implements Source {
  readonly kind = "ghsa" as const;
  readonly displayName = "GitHub Advisory Database";
  readonly defaultPollIntervalMs = 15 * 60_000;

  constructor(private token?: string) {}

  async poll(since: Date): Promise<RawSignal[]> {
    const signals: RawSignal[] = [];
    let after: string | undefined;
    const now = new Date();

    // eslint-disable-next-line no-constant-condition
    while (true) {
      const variables: Record<string, unknown> = {
        since: since.toISOString(),
      };
      if (after) variables.after = after;

      const resp = await fetch(GHSA_GRAPHQL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.token || process.env.GITHUB_TOKEN}`,
        },
        body: JSON.stringify({ query: QUERY, variables }),
      });

      if (!resp.ok) {
        throw new SourceError(
          this.kind,
          `GHSA API returned ${resp.status}: ${await resp.text()}`
        );
      }

      const json = (await resp.json()) as GhsaResponse;
      if (json.errors) {
        throw new SourceError(
          this.kind,
          `GraphQL errors: ${JSON.stringify(json.errors)}`
        );
      }

      const advisories = json.data.securityAdvisories;

      for (const node of advisories.nodes) {
        const vulns = node.vulnerabilities.nodes.map((v) => ({
          package: v.package.name,
          ecosystem: v.package.ecosystem,
          range: v.vulnerableVersionRange,
          fixed: v.firstPatchedVersion?.identifier,
        }));

        signals.push({
          id: `ghsa:${node.ghsaId}`,
          sourceKind: this.kind,
          sourceId: node.ghsaId,
          sourceUrl: node.permalink,
          title: node.summary,
          body: node.description,
          author: "",
          createdAt: new Date(node.publishedAt),
          fetchedAt: now,
          metadata: {
            severity: node.severity,
            vulnerabilities: vulns,
            references: node.references.map((r) => r.url),
          },
        });
      }

      if (advisories.pageInfo.hasNextPage) {
        after = advisories.pageInfo.endCursor;
      } else {
        break;
      }
    }

    return signals;
  }

  async healthCheck(): Promise<boolean> {
    try {
      const resp = await fetch(GHSA_GRAPHQL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.token || process.env.GITHUB_TOKEN}`,
        },
        body: JSON.stringify({
          query: "{ viewer { login } }",
        }),
      });
      return resp.ok;
    } catch {
      return false;
    }
  }
}

interface GhsaResponse {
  errors?: Array<{ message: string }>;
  data: {
    securityAdvisories: {
      pageInfo: { hasNextPage: boolean; endCursor: string };
      nodes: Array<{
        ghsaId: string;
        summary: string;
        description: string;
        severity: string;
        publishedAt: string;
        updatedAt: string;
        permalink: string;
        vulnerabilities: {
          nodes: Array<{
            package: { name: string; ecosystem: string };
            vulnerableVersionRange: string;
            firstPatchedVersion: { identifier: string } | null;
          }>;
        };
        references: Array<{ url: string }>;
      }>;
    };
  };
}
