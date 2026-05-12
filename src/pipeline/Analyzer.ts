import Anthropic from "@anthropic-ai/sdk";
import { execFile } from "node:child_process";
import { z } from "zod";
import type { RawSignal, Verdict, FilterResult } from "../core/types.js";
import { AnalysisError } from "../core/errors.js";

const VerdictSchema = z.object({
  isSecurityIncident: z.boolean(),
  incidentType: z.enum([
    "supply-chain-attack",
    "remote-code-execution",
    "credential-theft",
    "data-exfiltration",
    "denial-of-service",
    "xss",
    "prototype-pollution",
    "dependency-confusion",
    "typosquatting",
    "maintainer-compromise",
    "other",
    "not-security",
  ]),
  severity: z.number().min(0).max(100),
  affectedPackages: z.array(
    z.object({
      name: z.string(),
      ecosystem: z.enum(["npm", "cargo", "go", "pypi", "rubygems"]),
      affectedVersions: z.string().nullable().optional(),
      fixedVersion: z.string().nullable().optional(),
    })
  ),
  summary: z.string(),
  reasoning: z.string(),
  confidence: z.number().min(0).max(1),
});

// ── LLM Backend interface ──────────────────────────────

interface LLMResponse {
  text: string;
  model: string;
  promptTokens: number;
  completionTokens: number;
}

interface LLMBackend {
  call(prompt: string, model: string): Promise<LLMResponse>;
}

class AnthropicBackend implements LLMBackend {
  private client: Anthropic;
  constructor(apiKey: string) {
    this.client = new Anthropic({ apiKey });
  }
  async call(prompt: string, model: string): Promise<LLMResponse> {
    const response = await this.client.messages.create({
      model,
      max_tokens: 1024,
      messages: [{ role: "user", content: prompt }],
    });
    return {
      text: response.content[0]?.type === "text" ? response.content[0].text : "",
      model,
      promptTokens: response.usage.input_tokens,
      completionTokens: response.usage.output_tokens,
    };
  }
}

class ClaudeCodeBackend implements LLMBackend {
  constructor(private claudePath: string = "claude") {}

  async call(prompt: string, _model: string): Promise<LLMResponse> {
    const text = await runClaudeCode(this.claudePath, prompt);
    return {
      text,
      model: "claude-code",
      promptTokens: 0,
      completionTokens: 0,
    };
  }
}

function runClaudeCode(cmd: string, prompt: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const proc = execFile(
      cmd,
      ["-p", prompt, "--output-format", "text"],
      { maxBuffer: 1024 * 1024, timeout: 120_000 },
      (err, stdout, stderr) => {
        if (err) {
          reject(new AnalysisError(`claude -p failed: ${err.message}\n${stderr}`, err));
          return;
        }
        resolve(stdout);
      }
    );
  });
}

// ── Analyzer ───────────────────────────────────────────

export type AnalysisProvider = "anthropic" | "claude-code";

export interface AnalyzerOptions {
  provider?: AnalysisProvider;
  apiKey?: string;
  model?: string;
  escalationModel?: string;
  maxBodyLength?: number;
  claudePath?: string;
}

export class Analyzer {
  private backend: LLMBackend;
  private model: string;
  private escalationModel: string;
  private maxBodyLength: number;
  private provider: AnalysisProvider;

  constructor(options: AnalyzerOptions) {
    this.provider = options.provider ?? (options.apiKey ? "anthropic" : "claude-code");
    this.maxBodyLength = options.maxBodyLength ?? 4000;

    if (this.provider === "anthropic") {
      if (!options.apiKey) throw new AnalysisError("apiKey required for anthropic provider");
      this.backend = new AnthropicBackend(options.apiKey);
      this.model = options.model ?? "claude-haiku-4-5-20251001";
      this.escalationModel = options.escalationModel ?? "claude-sonnet-4-6-20250514";
    } else {
      this.backend = new ClaudeCodeBackend(options.claudePath ?? "claude");
      // claude-code uses whatever model the user has configured
      this.model = "claude-code";
      this.escalationModel = "claude-code";
    }
  }

  async analyze(filterResult: FilterResult): Promise<Verdict> {
    const signal = filterResult.signal;

    let result = await this.callLLM(signal, this.model);

    // Only escalate for anthropic provider (claude-code doesn't support model switching)
    if (this.provider === "anthropic") {
      if (result.confidence < 0.7 || result.severityScore >= 60) {
        const escalated = await this.callLLM(signal, this.escalationModel);
        if (escalated.confidence > result.confidence) {
          result = escalated;
        }
      }
    }

    return result;
  }

  async analyzeBatch(filterResults: FilterResult[]): Promise<Verdict[]> {
    const results: Verdict[] = [];
    for (const fr of filterResults) {
      try {
        const verdict = await this.analyze(fr);
        results.push(verdict);
      } catch (err) {
        console.error(
          `Analysis failed for ${fr.signal.id}: ${err instanceof Error ? err.message : err}`
        );
      }
    }
    return results;
  }

  private async callLLM(signal: RawSignal, model: string): Promise<Verdict> {
    const body = signal.body.length > this.maxBodyLength
      ? signal.body.slice(0, this.maxBodyLength) + "\n[...truncated]"
      : signal.body;

    const prompt = buildPrompt(signal, body);

    try {
      const response = await this.backend.call(prompt, model);
      const jsonStr = extractJson(response.text);
      const parsed = VerdictSchema.parse(JSON.parse(jsonStr));

      const severityLabel =
        parsed.severity >= 80 ? "critical"
        : parsed.severity >= 60 ? "high"
        : parsed.severity >= 40 ? "medium"
        : parsed.severity >= 20 ? "low"
        : "info";

      return {
        signalId: signal.id,
        isSecurityIncident: parsed.isSecurityIncident,
        incidentType: parsed.incidentType,
        severity: severityLabel,
        severityScore: parsed.severity,
        affectedPackages: parsed.affectedPackages,
        summary: parsed.summary,
        reasoning: parsed.reasoning,
        confidence: parsed.confidence,
        analyzedAt: new Date(),
        llmModel: response.model,
        promptTokens: response.promptTokens,
        completionTokens: response.completionTokens,
      };
    } catch (err) {
      if (err instanceof z.ZodError) {
        throw new AnalysisError(`LLM response validation failed: ${err.message}`, err);
      }
      if (err instanceof AnalysisError) throw err;
      throw new AnalysisError(
        `LLM call failed: ${err instanceof Error ? err.message : String(err)}`, err
      );
    }
  }
}

function buildPrompt(signal: RawSignal, body: string): string {
  return `You are a security analyst specializing in software supply chain attacks. Analyze the following signal and determine if it represents a genuine security incident.

Signal:
- Source: ${signal.sourceKind} (${signal.sourceUrl})
- Title: ${signal.title}
- Author: ${signal.author}
- Created: ${signal.createdAt.toISOString()}
- Content:
${body}

Analyze and respond with ONLY a JSON object (no markdown, no explanation outside JSON):
{
  "isSecurityIncident": boolean,
  "incidentType": "supply-chain-attack" | "remote-code-execution" | "credential-theft" | "data-exfiltration" | "denial-of-service" | "xss" | "prototype-pollution" | "dependency-confusion" | "typosquatting" | "maintainer-compromise" | "other" | "not-security",
  "severity": number (0-100, where 90-100=supply chain/RCE with active exploit, 70-89=critical vuln, 40-69=moderate, 0-39=low/info),
  "affectedPackages": [{"name": "pkg", "ecosystem": "npm"|"cargo"|"go"|"pypi"|"rubygems", "affectedVersions": "range if known", "fixedVersion": "if known"}],
  "summary": "1-3 sentence summary of the incident",
  "reasoning": "your analysis reasoning",
  "confidence": number (0.0-1.0, your confidence in this assessment)
}

Scoring guidelines:
- Supply chain attack with active exploitation: 90-100
- RCE or credential theft: 75-90
- Kill switch (rm -rf, data destruction): +10
- Active exploit in the wild: +10
- Maintainer account compromise: 85-95
- Dependency confusion: 70-85
- XSS/prototype pollution: 25-60
- Bug report misidentified as security: 0-10`;
}

function extractJson(text: string): string {
  const codeBlock = text.match(/```(?:json)?\s*\n?([\s\S]*?)\n?```/);
  if (codeBlock) return codeBlock[1].trim();

  const jsonMatch = text.match(/\{[\s\S]*\}/);
  if (jsonMatch) return jsonMatch[0];

  return text;
}
