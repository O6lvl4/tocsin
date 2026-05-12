import { z } from "zod";
import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";
import { homedir } from "node:os";
import { parse as parseYaml } from "yaml";

const SourceConfigSchema = z.object({
  kind: z.enum(["ghsa", "osv", "github-issue", "hackernews", "npm-registry"]),
  enabled: z.boolean().default(true),
  pollIntervalMs: z.number().optional(),
  auth: z.object({ token: z.string() }).optional(),
  options: z.record(z.unknown()).optional(),
});

const PreFilterConfigSchema = z.object({
  enabled: z.boolean().default(true),
  minKeywordMatches: z.number().default(2),
  customKeywords: z.array(z.string()).default([]),
  customBlocklist: z.array(z.string()).default([]),
});

const AnalysisConfigSchema = z.object({
  provider: z.enum(["anthropic", "claude-code"]).default("anthropic"),
  model: z.string().default("claude-haiku-4-5-20251001"),
  escalationModel: z.string().default("claude-sonnet-4-6-20250514"),
  apiKey: z.string().default(""),
  claudePath: z.string().default("claude"),
  maxTokensPerSignal: z.number().default(4000),
  batchSize: z.number().default(10),
  preFilter: PreFilterConfigSchema.default({}),
});

const NotificationConfigSchema = z.object({
  channel: z.enum(["console", "slack", "webhook", "email"]),
  enabled: z.boolean().default(true),
  minSeverityScore: z.number().default(0),
  options: z.record(z.unknown()).default({}),
});

const StoreConfigSchema = z.object({
  type: z.literal("sqlite").default("sqlite"),
  path: z.string().default("~/.tocsin/tocsin.db"),
});

const InventoryConfigSchema = z.object({
  lockfiles: z.array(z.string()).default([]),
  autoDetect: z.boolean().default(true),
});

export const TocsinConfigSchema = z.object({
  sources: z.array(SourceConfigSchema).default([
    { kind: "ghsa", enabled: true },
    { kind: "osv", enabled: true },
    { kind: "github-issue", enabled: true },
    { kind: "hackernews", enabled: true },
  ]),
  inventory: InventoryConfigSchema.default({}),
  analysis: AnalysisConfigSchema,
  notifications: z.array(NotificationConfigSchema).default([
    { channel: "console", enabled: true },
  ]),
  store: StoreConfigSchema.default({}),
});

export type TocsinConfig = z.infer<typeof TocsinConfigSchema>;

const CONFIG_FILENAMES = [
  "tocsin.config.yaml",
  "tocsin.config.yml",
  ".tocsinrc.yaml",
  ".tocsinrc.yml",
];

export function loadConfig(configPath?: string): TocsinConfig {
  if (configPath) {
    const abs = resolve(configPath);
    if (!existsSync(abs)) {
      throw new Error(`Config file not found: ${abs}`);
    }
    return parseConfigFile(abs);
  }

  for (const filename of CONFIG_FILENAMES) {
    const abs = resolve(filename);
    if (existsSync(abs)) {
      return parseConfigFile(abs);
    }
  }

  const homeConfig = resolve(homedir(), ".tocsin", "config.yaml");
  if (existsSync(homeConfig)) {
    return parseConfigFile(homeConfig);
  }

  throw new Error(
    "No config file found. Create tocsin.config.yaml or run `tocsin init`."
  );
}

function parseConfigFile(path: string): TocsinConfig {
  const raw = readFileSync(path, "utf-8");
  // Resolve ${ENV_VAR} references
  const resolved = raw.replace(/\$\{(\w+)\}/g, (_, name) => process.env[name] ?? "");
  const parsed = parseYaml(resolved);
  return TocsinConfigSchema.parse(parsed);
}
