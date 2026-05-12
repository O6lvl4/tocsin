import { describe, it, expect } from "vitest";
import { Scorer } from "../src/pipeline/Scorer.js";
import type { Verdict, DependencyEntry } from "../src/core/types.js";

const scorer = new Scorer();

const baseVerdict: Verdict = {
  signalId: "test:1",
  isSecurityIncident: true,
  incidentType: "supply-chain-attack",
  severity: "critical",
  severityScore: 95,
  affectedPackages: [{ name: "axios", ecosystem: "npm" }],
  summary: "test",
  reasoning: "test",
  confidence: 0.9,
  analyzedAt: new Date(),
  llmModel: "test",
  promptTokens: 0,
  completionTokens: 0,
};

const inventory: DependencyEntry[] = [
  { name: "axios", version: "1.14.1", ecosystem: "npm", isDirect: true, lockfilePath: "package-lock.json" },
  { name: "lodash", version: "4.17.21", ecosystem: "npm", isDirect: false, lockfilePath: "package-lock.json" },
];

describe("Scorer", () => {
  it("should assign max impact when direct dep is affected", () => {
    const scored = scorer.score(baseVerdict, inventory);
    expect(scored.personalImpactScore).toBe(95);
    expect(scored.affectedDirectDeps).toContain("axios");
    expect(scored.urgency).toBe("act-now");
  });

  it("should reduce impact for transitive deps", () => {
    const verdict = {
      ...baseVerdict,
      affectedPackages: [{ name: "lodash", ecosystem: "npm" as const }],
    };
    const scored = scorer.score(verdict, inventory);
    expect(scored.personalImpactScore).toBeLessThan(95);
    expect(scored.affectedTransitiveDeps).toContain("lodash");
  });

  it("should give low impact for unrelated packages", () => {
    const verdict = {
      ...baseVerdict,
      affectedPackages: [{ name: "totally-unrelated", ecosystem: "npm" as const }],
    };
    const scored = scorer.score(verdict, inventory);
    expect(scored.personalImpactScore).toBeLessThan(50);
    expect(scored.urgency).not.toBe("act-now");
  });

  it("should classify non-security as informational", () => {
    const verdict = { ...baseVerdict, isSecurityIncident: false, severityScore: 5 };
    const scored = scorer.score(verdict, inventory);
    expect(scored.urgency).toBe("informational");
  });

  it("should sort batch by personalImpactScore descending", () => {
    const verdicts: Verdict[] = [
      { ...baseVerdict, signalId: "low", severityScore: 20, affectedPackages: [] },
      { ...baseVerdict, signalId: "high", severityScore: 95 },
    ];
    const scored = scorer.scoreBatch(verdicts, inventory);
    expect(scored[0].signalId).toBe("high");
    expect(scored[1].signalId).toBe("low");
  });
});
