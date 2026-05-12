import type { CommandModule } from "yargs";
import ora from "ora";
import chalk from "chalk";
import { loadConfig } from "../../core/config.js";
import { TocsinEngine } from "../../engine.js";

interface ScanArgs {
  config?: string;
  since: string;
  source?: string;
  json: boolean;
}

export const scanCommand: CommandModule<object, ScanArgs> = {
  command: "scan",
  describe: "One-shot scan for security signals",
  builder: {
    config: {
      alias: "c",
      type: "string",
      describe: "Path to config file",
    },
    since: {
      alias: "s",
      type: "string",
      default: "24h",
      describe: "Lookback window (e.g. 24h, 7d, 2025-01-01)",
    },
    source: {
      type: "string",
      describe: "Comma-separated source filter (e.g. ghsa,osv)",
    },
    json: {
      type: "boolean",
      default: false,
      describe: "Output as JSON",
    },
  },
  handler: async (argv) => {
    const spinner = ora("Loading configuration...").start();

    try {
      const config = loadConfig(argv.config);

      // Filter sources if specified
      if (argv.source) {
        const allowed = argv.source.split(",").map((s) => s.trim());
        config.sources = config.sources.filter((s) => allowed.includes(s.kind));
      }

      const engine = new TocsinEngine(config);
      const since = parseSince(argv.since);

      spinner.text = `Scanning for signals since ${since.toISOString()}...`;

      const result = await engine.scan(since);

      spinner.stop();

      if (argv.json) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(
          chalk.dim(
            `Collected ${result.totalSignals} signals | ${result.passedFilter} passed filter | ${result.analyzed} analyzed`
          )
        );
        await engine.notify(result.verdicts);
      }

      engine.close();
    } catch (err) {
      spinner.fail(
        `Scan failed: ${err instanceof Error ? err.message : err}`
      );
      process.exit(1);
    }
  },
};

function parseSince(since: string): Date {
  // Duration format: 24h, 7d, 30m
  const durationMatch = since.match(/^(\d+)([hdm])$/);
  if (durationMatch) {
    const amount = parseInt(durationMatch[1]);
    const unit = durationMatch[2];
    const ms =
      unit === "h"
        ? amount * 3600_000
        : unit === "d"
          ? amount * 86400_000
          : amount * 60_000;
    return new Date(Date.now() - ms);
  }

  // ISO date/datetime
  const date = new Date(since);
  if (isNaN(date.getTime())) {
    throw new Error(`Invalid --since value: ${since}`);
  }
  return date;
}
