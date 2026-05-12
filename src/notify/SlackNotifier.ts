import type { Notifier, ScoredVerdict, Urgency } from "../core/types.js";

const URGENCY_EMOJI: Record<Urgency, string> = {
  "act-now": ":rotating_light:",
  investigate: ":warning:",
  monitor: ":eyes:",
  informational: ":information_source:",
};

export class SlackNotifier implements Notifier {
  readonly channel = "slack";

  constructor(private webhookUrl: string) {}

  async send(verdicts: ScoredVerdict[]): Promise<void> {
    if (verdicts.length === 0) return;

    const blocks = [
      {
        type: "header",
        text: {
          type: "plain_text",
          text: `Tocsin Alert: ${verdicts.length} security signal(s) detected`,
        },
      },
    ];

    for (const v of verdicts) {
      const emoji = URGENCY_EMOJI[v.urgency];
      const depsInfo =
        v.affectedDirectDeps.length > 0
          ? `\n:red_circle: *YOUR DEPS*: ${v.affectedDirectDeps.join(", ")}`
          : "";

      blocks.push({
        type: "section" as const,
        text: {
          type: "mrkdwn",
          text: `${emoji} *[${v.urgency.toUpperCase()}]* ${v.summary}\nType: \`${v.incidentType}\` | Score: ${v.severityScore}/100 | Packages: ${v.affectedPackages.map((p) => `\`${p.name}\``).join(", ")}${depsInfo}`,
        },
      } as typeof blocks[number]);
    }

    const resp = await fetch(this.webhookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ blocks }),
    });

    if (!resp.ok) {
      throw new Error(`Slack webhook failed: ${resp.status}`);
    }
  }
}
