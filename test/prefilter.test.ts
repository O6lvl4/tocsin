import { describe, it, expect } from "vitest";
import { PreFilter } from "../src/pipeline/PreFilter.js";
import {
  LABELED_SIGNALS,
  TRUE_POSITIVE_COUNT,
  TRUE_NEGATIVE_COUNT,
} from "./fixtures/labeled-signals.js";

// Fresh filter per test to avoid seenTitles state leaking
function freshFilter() {
  return new PreFilter();
}

describe("PreFilter", () => {
  describe("labeled signal classification", () => {
    for (const { label, signal, expectedPass } of LABELED_SIGNALS) {
      it(`${expectedPass ? "PASS" : "REJECT"}: ${label}`, () => {
        const result = freshFilter().filter(signal);
        expect(result.passed).toBe(expectedPass);
      });
    }
  });

  describe("aggregate accuracy", () => {
    it("should have zero false negatives (never miss a real incident)", () => {
      const results = LABELED_SIGNALS.filter((l) => l.expectedPass).map(
        (l) => ({
          label: l.label,
          result: freshFilter().filter(l.signal),
        })
      );
      const missed = results.filter((r) => !r.result.passed);
      expect(missed.map((m) => m.label)).toEqual([]);
    });

    it("should have zero false positives in labeled set", () => {
      const results = LABELED_SIGNALS.filter((l) => !l.expectedPass).map(
        (l) => ({
          label: l.label,
          result: freshFilter().filter(l.signal),
        })
      );
      const leaked = results.filter((r) => r.result.passed);
      expect(leaked.map((m) => m.label)).toEqual([]);
    });

    it(`should correctly classify all ${TRUE_POSITIVE_COUNT + TRUE_NEGATIVE_COUNT} labeled signals`, () => {
      let correct = 0;
      for (const { signal, expectedPass } of LABELED_SIGNALS) {
        const result = freshFilter().filter(signal);
        if (result.passed === expectedPass) correct++;
      }
      expect(correct).toBe(LABELED_SIGNALS.length);
    });
  });

  describe("confidence scoring", () => {
    it("should assign higher confidence to signals with more incident keywords", () => {
      const tanstack = LABELED_SIGNALS.find(
        (l) => l.label === "TanStack Router npm compromise (original issue)"
      )!;
      const devika = LABELED_SIGNALS.find(
        (l) => l.label === "Devika path traversal RCE"
      )!;

      const tanstackResult = freshFilter().filter(tanstack.signal);
      const devikaResult = freshFilter().filter(devika.signal);

      // TanStack has more incident keywords (compromised, rm -rf, credentials, etc.)
      expect(tanstackResult.confidence).toBeGreaterThan(devikaResult.confidence);
    });

    it("should assign zero confidence to rejected signals", () => {
      for (const { signal, expectedPass } of LABELED_SIGNALS) {
        if (expectedPass) continue;
        const result = freshFilter().filter(signal);
        expect(result.confidence).toBe(0);
      }
    });
  });

  describe("GHSA/OSV bypass", () => {
    it("should always pass GHSA signals regardless of content", () => {
      const result = freshFilter().filter({
        id: "ghsa:GHSA-test-1234-5678",
        sourceKind: "ghsa",
        sourceId: "GHSA-test-1234-5678",
        sourceUrl: "https://github.com/advisories/GHSA-test-1234-5678",
        title: "Some advisory",
        body: "feature request enhancement", // anti-keywords present
        author: "",
        createdAt: new Date(),
        fetchedAt: new Date(),
        metadata: {},
      });
      expect(result.passed).toBe(true);
      expect(result.confidence).toBe(0.9);
    });
  });
});
