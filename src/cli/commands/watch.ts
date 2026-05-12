import type { CommandModule } from "yargs";
import chalk from "chalk";
import { loadConfig } from "../../core/config.js";
import { TocsinEngine } from "../../engine.js";

interface WatchArgs {
  config?: string;
  interval: string;
}

export const watchCommand: CommandModule<object, WatchArgs> = {
  command: "watch",
  describe: "Continuously monitor for security signals",
  builder: {
    config: {
      alias: "c",
      type: "string",
      describe: "Path to config file",
    },
    interval: {
      alias: "i",
      type: "string",
      default: "5m",
      describe: "Poll interval (e.g. 5m, 1h)",
    },
  },
  handler: async (argv) => {
    try {
      const config = loadConfig(argv.config);
      const engine = new TocsinEngine(config);
      const intervalMs = parseInterval(argv.interval);

      console.log(
        chalk.bold("Tocsin") +
          chalk.dim(` watching every ${argv.interval}...`)
      );
      console.log(chalk.dim("Press Ctrl+C to stop.\n"));

      // Initial scan: look back 1 hour
      const initialSince = new Date(Date.now() - 3600_000);

      const tick = async () => {
        const since = new Date(Date.now() - intervalMs * 2);
        try {
          const result = await engine.scan(since);
          const actionable = result.verdicts.filter(
            (v) => v.urgency === "act-now" || v.urgency === "investigate"
          );

          if (actionable.length > 0) {
            await engine.notify(actionable);
          } else {
            const now = new Date().toLocaleTimeString();
            process.stdout.write(
              chalk.dim(`\r[${now}] ${result.totalSignals} signals, no new alerts`)
            );
          }
        } catch (err) {
          console.error(
            chalk.red(
              `\nScan error: ${err instanceof Error ? err.message : err}`
            )
          );
        }
      };

      // First run
      await tick();

      // Schedule recurring
      const timer = setInterval(tick, intervalMs);

      // Graceful shutdown
      const shutdown = () => {
        console.log(chalk.dim("\n\nShutting down..."));
        clearInterval(timer);
        engine.close();
        process.exit(0);
      };

      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);
    } catch (err) {
      console.error(
        chalk.red(
          `Watch failed: ${err instanceof Error ? err.message : err}`
        )
      );
      process.exit(1);
    }
  },
};

function parseInterval(interval: string): number {
  const match = interval.match(/^(\d+)([mhs])$/);
  if (!match) throw new Error(`Invalid interval: ${interval}`);

  const amount = parseInt(match[1]);
  const unit = match[2];

  switch (unit) {
    case "m":
      return amount * 60_000;
    case "h":
      return amount * 3600_000;
    case "s":
      return amount * 1000;
    default:
      throw new Error(`Invalid interval unit: ${unit}`);
  }
}
