import chalk from "chalk";
import type { Notifier, ScoredVerdict, Urgency } from "../core/types.js";

const URGENCY_COLORS: Record<Urgency, (s: string) => string> = {
  "act-now": chalk.bgRed.white.bold,
  investigate: chalk.red.bold,
  monitor: chalk.yellow,
  informational: chalk.gray,
};

const URGENCY_ICONS: Record<Urgency, string> = {
  "act-now": "!!!",
  investigate: "!! ",
  monitor: "!  ",
  informational: "i  ",
};

export class ConsoleNotifier implements Notifier {
  readonly channel = "console";

  async send(verdicts: ScoredVerdict[]): Promise<void> {
    if (verdicts.length === 0) {
      console.log(chalk.green("\nNo security incidents detected."));
      return;
    }

    console.log(
      chalk.bold(`\n${"=".repeat(60)}\n TOCSIN - Security Alert Report\n${"=".repeat(60)}\n`)
    );

    for (const v of verdicts) {
      const colorize = URGENCY_COLORS[v.urgency];
      const icon = URGENCY_ICONS[v.urgency];

      console.log(colorize(`[${icon}] ${v.urgency.toUpperCase()}`));
      console.log(chalk.bold(`  ${v.summary}`));
      console.log(`  Type: ${v.incidentType} | Score: ${v.severityScore}/100 | Confidence: ${(v.confidence * 100).toFixed(0)}%`);

      if (v.affectedPackages.length > 0) {
        console.log(`  Affected: ${v.affectedPackages.map((p) => `${p.ecosystem}/${p.name}`).join(", ")}`);
      }

      if (v.affectedDirectDeps.length > 0) {
        console.log(
          chalk.red(`  YOUR DIRECT DEPS: ${v.affectedDirectDeps.join(", ")}`)
        );
      }
      if (v.affectedTransitiveDeps.length > 0) {
        console.log(
          chalk.yellow(
            `  Your transitive deps: ${v.affectedTransitiveDeps.join(", ")}`
          )
        );
      }

      console.log(chalk.dim(`  Source: ${v.signalId}`));
      console.log();
    }

    const actNow = verdicts.filter((v) => v.urgency === "act-now").length;
    const investigate = verdicts.filter(
      (v) => v.urgency === "investigate"
    ).length;

    console.log(chalk.dim("-".repeat(60)));
    console.log(
      `Total: ${verdicts.length} alerts | ${chalk.red.bold(`${actNow} ACT NOW`)} | ${chalk.red(`${investigate} investigate`)} | ${verdicts.length - actNow - investigate} other`
    );
    console.log();
  }
}
