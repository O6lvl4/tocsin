import type { Source, RawSignal, ScoredVerdict, Notifier } from "./core/types.js";
import type { TocsinConfig } from "./core/config.js";
import { SqliteStore } from "./store/SqliteStore.js";
import { PreFilter } from "./pipeline/PreFilter.js";
import { Analyzer } from "./pipeline/Analyzer.js";
import { Scorer } from "./pipeline/Scorer.js";
import { Deduplicator } from "./pipeline/Deduplicator.js";
import { scanInventory } from "./inventory/Inventory.js";
import { GhsaSource } from "./sources/GhsaSource.js";
import { OsvSource } from "./sources/OsvSource.js";
import { HackerNewsSource } from "./sources/HackerNewsSource.js";
import { GithubIssueSource } from "./sources/GithubIssueSource.js";
import { ConsoleNotifier } from "./notify/ConsoleNotifier.js";
import { SlackNotifier } from "./notify/SlackNotifier.js";
import { WebhookNotifier } from "./notify/WebhookNotifier.js";

export interface ScanResult {
  totalSignals: number;
  passedFilter: number;
  analyzed: number;
  verdicts: ScoredVerdict[];
}

export class TocsinEngine {
  private store: SqliteStore;
  private sources: Source[];
  private preFilter: PreFilter;
  private analyzer: Analyzer | null;
  private scorer: Scorer;
  private deduplicator: Deduplicator;
  private notifiers: Notifier[];
  private hasLLM: boolean;

  constructor(private config: TocsinConfig) {
    this.store = new SqliteStore(config.store.path);

    this.sources = buildSources(config);
    this.notifiers = buildNotifiers(config);

    this.preFilter = new PreFilter({
      minKeywordMatches: config.analysis.preFilter.minKeywordMatches,
      customKeywords: config.analysis.preFilter.customKeywords,
      customBlocklist: config.analysis.preFilter.customBlocklist,
    });

    this.hasLLM = config.analysis.provider === "claude-code" || !!config.analysis.apiKey;
    this.analyzer = this.hasLLM
      ? new Analyzer({
          provider: config.analysis.provider === "claude-code" ? "claude-code" : "anthropic",
          apiKey: config.analysis.apiKey || undefined,
          model: config.analysis.model,
          escalationModel: config.analysis.escalationModel,
          maxBodyLength: config.analysis.maxTokensPerSignal,
          claudePath: config.analysis.claudePath,
        })
      : null;

    this.scorer = new Scorer();
    this.deduplicator = new Deduplicator();
  }

  async scan(since: Date): Promise<ScanResult> {
    // 0. Pre-scan inventory for OSV source
    const inventory = scanInventory(
      this.config.inventory.lockfiles,
      this.config.inventory.autoDetect
    );
    this.store.replaceInventory(inventory.entries);

    // Feed dependency list to OSV source
    for (const source of this.sources) {
      if (source.kind === "osv" && "setDependencies" in source) {
        (source as import("./sources/OsvSource.js").OsvSource).setDependencies(
          inventory.entries
        );
      }
    }

    // 1. Collect signals from all sources
    const allSignals: RawSignal[] = [];
    for (const source of this.sources) {
      try {
        const wm = this.store.getWatermark(source.kind);
        const effectiveSince = wm?.lastItemAt ?? since;
        const signals = await source.poll(effectiveSince);
        allSignals.push(...signals);

        // Update watermark
        if (signals.length > 0) {
          const latest = signals.reduce((a, b) =>
            a.createdAt > b.createdAt ? a : b
          );
          this.store.setWatermark({
            sourceKind: source.kind,
            lastPollAt: new Date(),
            lastItemAt: latest.createdAt,
          });
        }
      } catch (err) {
        console.error(
          `Source ${source.displayName} failed: ${err instanceof Error ? err.message : err}`
        );
      }
    }

    // 2. Deduplicate
    const unique = this.deduplicator.deduplicate(allSignals);

    // 3. Store raw signals
    for (const signal of unique) {
      this.store.upsertSignal(signal);
    }

    // 4. Pre-filter
    const filterResults = this.preFilter.filterBatch(unique);
    const passed = filterResults.filter((r) => r.passed);

    for (const r of filterResults) {
      this.store.markSignalFiltered(r.signal.id, r.passed);
    }

    // 5. Skip already-analyzed signals
    const toAnalyze = passed.filter(
      (r) => !this.store.getVerdictBySignalId(r.signal.id)
    );

    // 6. LLM analysis (skip if no API key)
    let verdicts: import("./core/types.js").Verdict[] = [];
    if (this.analyzer && toAnalyze.length > 0) {
      verdicts = await this.analyzer.analyzeBatch(toAnalyze);
      for (const verdict of verdicts) {
        this.store.upsertVerdict(verdict);
      }
    } else if (!this.hasLLM && toAnalyze.length > 0) {
      // No LLM — create synthetic verdicts from pre-filter results
      verdicts = toAnalyze.map((fr) => ({
        signalId: fr.signal.id,
        isSecurityIncident: fr.confidence > 0.3,
        incidentType: guessIncidentType(fr.matchedKeywords) as import("./core/types.js").IncidentType,
        severity: fr.confidence >= 0.6 ? "high" as const : fr.confidence >= 0.3 ? "medium" as const : "low" as const,
        severityScore: Math.round(fr.confidence * 100),
        affectedPackages: [],
        summary: fr.signal.title,
        reasoning: `Pre-filter only (no LLM). Keywords: ${fr.matchedKeywords.join(", ")}. Flags: ${fr.structuralFlags.join(", ")}`,
        confidence: fr.confidence,
        analyzedAt: new Date(),
        llmModel: "pre-filter",
        promptTokens: 0,
        completionTokens: 0,
      }));
    }

    // 7. Score against inventory
    const scored = this.scorer.scoreBatch(verdicts, inventory.entries);

    return {
      totalSignals: allSignals.length,
      passedFilter: passed.length,
      analyzed: verdicts.length,
      verdicts: scored,
    };
  }

  async notify(verdicts: ScoredVerdict[]): Promise<void> {
    for (const notifier of this.notifiers) {
      try {
        await notifier.send(verdicts);
      } catch (err) {
        console.error(
          `Notifier ${notifier.channel} failed: ${err instanceof Error ? err.message : err}`
        );
      }
    }
  }

  close(): void {
    this.store.close();
  }
}

function guessIncidentType(keywords: string[]): string {
  const kw = keywords.join(" ").toLowerCase();
  if (kw.includes("supply chain") || kw.includes("supply-chain")) return "supply-chain-attack";
  if (kw.includes("credential") || kw.includes("aws_secret") || kw.includes("token")) return "credential-theft";
  if (kw.includes("backdoor") || kw.includes("malicious")) return "supply-chain-attack";
  if (kw.includes("typosquat")) return "typosquatting";
  if (kw.includes("dependency confusion")) return "dependency-confusion";
  if (kw.includes("remote code") || kw.includes("arbitrary code")) return "remote-code-execution";
  if (kw.includes("exfiltrat")) return "data-exfiltration";
  return "other";
}

function buildSources(config: TocsinConfig): Source[] {
  const sources: Source[] = [];

  for (const sc of config.sources) {
    if (!sc.enabled) continue;

    switch (sc.kind) {
      case "ghsa":
        sources.push(new GhsaSource(sc.auth?.token));
        break;
      case "osv":
        sources.push(new OsvSource());
        break;
      case "hackernews":
        sources.push(new HackerNewsSource());
        break;
      case "github-issue":
        sources.push(
          new GithubIssueSource(
            sc.auth?.token,
            (sc.options?.watchedRepos as string[]) ?? []
          )
        );
        break;
    }
  }

  return sources;
}

function buildNotifiers(config: TocsinConfig): Notifier[] {
  const notifiers: Notifier[] = [];

  for (const nc of config.notifications) {
    if (!nc.enabled) continue;

    switch (nc.channel) {
      case "console":
        notifiers.push(new ConsoleNotifier());
        break;
      case "slack":
        if (nc.options.webhookUrl) {
          notifiers.push(new SlackNotifier(nc.options.webhookUrl as string));
        }
        break;
      case "webhook":
        if (nc.options.url) {
          notifiers.push(new WebhookNotifier({
            url: nc.options.url as string,
            method: nc.options.method as string | undefined,
            headers: nc.options.headers as Record<string, string> | undefined,
            template: nc.options.template as string | undefined,
            batchTemplate: nc.options.batchTemplate as string | undefined,
          }));
        }
        break;
    }
  }

  if (notifiers.length === 0) {
    notifiers.push(new ConsoleNotifier());
  }

  return notifiers;
}
