import type { Notifier, ScoredVerdict } from "../core/types.js";

export interface WebhookNotifierOptions {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  template?: string;
  batchTemplate?: string;
}

export class WebhookNotifier implements Notifier {
  readonly channel = "webhook";

  constructor(private options: WebhookNotifierOptions) {}

  async send(verdicts: ScoredVerdict[]): Promise<void> {
    if (verdicts.length === 0) return;

    const body = this.options.batchTemplate
      ? renderBatchTemplate(this.options.batchTemplate, verdicts)
      : this.options.template
        ? JSON.stringify(verdicts.map((v) => renderTemplate(this.options.template!, v)))
        : JSON.stringify(formatDefaultPayload(verdicts));

    const resp = await fetch(this.options.url, {
      method: this.options.method ?? "POST",
      headers: {
        "Content-Type": "application/json",
        ...resolveHeaders(this.options.headers),
      },
      body,
    });

    if (!resp.ok) {
      throw new Error(`Webhook ${this.options.url} returned ${resp.status}: ${await resp.text()}`);
    }
  }
}

function renderTemplate(template: string, verdict: ScoredVerdict): string {
  return template
    .replace(/\{\{summary\}\}/g, verdict.summary)
    .replace(/\{\{urgency\}\}/g, verdict.urgency)
    .replace(/\{\{severity\}\}/g, verdict.severity)
    .replace(/\{\{severityScore\}\}/g, String(verdict.severityScore))
    .replace(/\{\{incidentType\}\}/g, verdict.incidentType)
    .replace(/\{\{confidence\}\}/g, String(Math.round(verdict.confidence * 100)))
    .replace(/\{\{signalId\}\}/g, verdict.signalId)
    .replace(/\{\{packages\}\}/g, verdict.affectedPackages.map((p) => p.name).join(", "))
    .replace(/\{\{directDeps\}\}/g, verdict.affectedDirectDeps.join(", "))
    .replace(/\{\{transitiveDeps\}\}/g, verdict.affectedTransitiveDeps.join(", "))
    .replace(/\{\{personalImpact\}\}/g, String(verdict.personalImpactScore));
}

function renderBatchTemplate(template: string, verdicts: ScoredVerdict[]): string {
  const summaries = verdicts
    .map((v) => `[${v.urgency.toUpperCase()}] ${v.summary} (${v.severityScore}/100)`)
    .join("\n");

  const count = verdicts.length;
  const actNow = verdicts.filter((v) => v.urgency === "act-now").length;
  const investigate = verdicts.filter((v) => v.urgency === "investigate").length;

  return template
    .replace(/\{\{count\}\}/g, String(count))
    .replace(/\{\{actNow\}\}/g, String(actNow))
    .replace(/\{\{investigate\}\}/g, String(investigate))
    .replace(/\{\{summaries\}\}/g, summaries)
    .replace(/\{\{verdicts\}\}/g, JSON.stringify(verdicts));
}

function resolveHeaders(headers?: Record<string, string>): Record<string, string> {
  if (!headers) return {};
  const resolved: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    resolved[key] = value.replace(/\{\{(\w+)\}\}/g, (_, name) => process.env[name] ?? "");
  }
  return resolved;
}

function formatDefaultPayload(verdicts: ScoredVerdict[]) {
  return {
    source: "tocsin",
    timestamp: new Date().toISOString(),
    count: verdicts.length,
    alerts: verdicts.map((v) => ({
      urgency: v.urgency,
      summary: v.summary,
      incidentType: v.incidentType,
      severityScore: v.severityScore,
      confidence: v.confidence,
      affectedPackages: v.affectedPackages.map((p) => p.name),
      directDeps: v.affectedDirectDeps,
      signalId: v.signalId,
    })),
  };
}
