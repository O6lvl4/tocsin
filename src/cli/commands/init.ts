import type { CommandModule } from "yargs";
import { writeFileSync, existsSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";
import chalk from "chalk";

const EXAMPLE_CONFIG = `# Tocsin Configuration
# https://github.com/O6lvl4/tocsin

sources:
  - kind: ghsa
    enabled: true
  - kind: osv
    enabled: true
  - kind: github-issue
    enabled: true
    options:
      watchedRepos: []
      # Add repos you depend on, e.g.:
      # - "TanStack/router"
      # - "facebook/react"
  - kind: hackernews
    enabled: true

inventory:
  autoDetect: true
  lockfiles: []
  # Add paths to lockfiles, e.g.:
  # - ./package-lock.json
  # - ./Cargo.lock

analysis:
  # provider: "anthropic" (needs ANTHROPIC_API_KEY) or "claude-code" (uses claude -p, no key needed)
  provider: claude-code
  model: claude-haiku-4-5-20251001
  escalationModel: claude-sonnet-4-6-20250514
  apiKey: "\${ANTHROPIC_API_KEY}"
  claudePath: claude
  maxTokensPerSignal: 4000
  batchSize: 10
  preFilter:
    enabled: true
    minKeywordMatches: 2
    customKeywords: []
    customBlocklist: []

notifications:
  - channel: console
    enabled: true
  # - channel: slack
  #   enabled: true
  #   options:
  #     webhookUrl: https://hooks.slack.com/services/...

store:
  type: sqlite
  path: ~/.tocsin/tocsin.db
`;

export const initCommand: CommandModule = {
  command: "init",
  describe: "Create a default configuration file",
  handler: () => {
    const configPath = resolve("tocsin.config.yaml");

    if (existsSync(configPath)) {
      console.log(chalk.yellow(`Config already exists: ${configPath}`));
      return;
    }

    writeFileSync(configPath, EXAMPLE_CONFIG);
    console.log(chalk.green(`Created ${configPath}`));
    console.log(chalk.dim("\nNext steps:"));
    console.log(chalk.dim("  1. Set ANTHROPIC_API_KEY environment variable"));
    console.log(chalk.dim("  2. Set GITHUB_TOKEN for GitHub sources"));
    console.log(chalk.dim("  3. Run: tocsin scan"));
  },
};
