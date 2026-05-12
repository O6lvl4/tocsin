import { describe, it, expect } from "vitest";
import { Deduplicator } from "../src/pipeline/Deduplicator.js";
import type { RawSignal } from "../src/core/types.js";

const base: RawSignal = {
  id: "test:1",
  sourceKind: "github-issue",
  sourceId: "1",
  sourceUrl: "https://example.com",
  title: "test",
  body: "",
  author: "",
  createdAt: new Date(),
  fetchedAt: new Date(),
  metadata: {},
};

describe("Deduplicator", () => {
  it("should deduplicate by exact ID", () => {
    const dedup = new Deduplicator();
    const signals = [base, { ...base }]; // same id
    expect(dedup.deduplicate(signals)).toHaveLength(1);
  });

  it("should deduplicate cross-source by CVE ID", () => {
    const dedup = new Deduplicator();
    const signals: RawSignal[] = [
      { ...base, id: "ghsa:1", body: "This relates to CVE-2026-12345" },
      { ...base, id: "hn:2", body: "Discussion about CVE-2026-12345" },
    ];
    expect(dedup.deduplicate(signals)).toHaveLength(1);
  });

  it("should deduplicate cross-source by GHSA ID (case-insensitive)", () => {
    const dedup = new Deduplicator();
    const signals: RawSignal[] = [
      { ...base, id: "osv:1", body: "See GHSA-abcd-efgh-ijkl" },
      { ...base, id: "hn:2", body: "Related to ghsa-abcd-efgh-ijkl" },
    ];
    expect(dedup.deduplicate(signals)).toHaveLength(1);
  });

  it("should not deduplicate unrelated signals", () => {
    const dedup = new Deduplicator();
    const signals: RawSignal[] = [
      { ...base, id: "a:1", body: "axios compromised" },
      { ...base, id: "b:2", body: "lodash prototype pollution" },
    ];
    expect(dedup.deduplicate(signals)).toHaveLength(2);
  });

  it("should reset state between batches", () => {
    const dedup = new Deduplicator();
    expect(dedup.deduplicate([base])).toHaveLength(1);
    dedup.reset();
    expect(dedup.deduplicate([base])).toHaveLength(1);
  });
});
