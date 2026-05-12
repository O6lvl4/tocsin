import type { RawSignal, FilterResult, StructuralFlag } from "../core/types.js";
import {
  INCIDENT_KEYWORDS,
  CONTEXT_KEYWORDS,
  ANTI_KEYWORDS,
  NOISE_TITLE_PATTERNS,
  MIN_KEYWORD_MATCHES,
} from "../core/constants.js";

export interface PreFilterOptions {
  minKeywordMatches?: number;
  customKeywords?: string[];
  customBlocklist?: string[];
}

export class PreFilter {
  private incidentKeywords: string[];
  private contextKeywords: string[];
  private blocklist: string[];
  private minMatches: number;
  private seenTitles = new Map<string, number>();

  constructor(options: PreFilterOptions = {}) {
    this.incidentKeywords = [...INCIDENT_KEYWORDS].map((k) => k.toLowerCase());
    this.contextKeywords = [
      ...CONTEXT_KEYWORDS,
      ...(options.customKeywords ?? []),
    ].map((k) => k.toLowerCase());
    this.blocklist = [
      ...ANTI_KEYWORDS,
      ...(options.customBlocklist ?? []),
    ].map((k) => k.toLowerCase());
    this.minMatches = options.minKeywordMatches ?? MIN_KEYWORD_MATCHES;
  }

  filter(signal: RawSignal): FilterResult {
    // Include repo name in text for matching (catches repos like "pentest-findings")
    const repoName = typeof signal.metadata.repo === "string" ? signal.metadata.repo : "";
    const text = `${signal.title} ${signal.body} ${repoName}`.toLowerCase();

    // GHSA/OSV signals always pass — already curated
    if (signal.sourceKind === "ghsa" || signal.sourceKind === "osv") {
      const matchedKeywords = this.incidentKeywords.filter((kw) => text.includes(kw));
      return {
        signal,
        passed: true,
        matchedKeywords,
        structuralFlags: detectStructuralFlags(signal, text),
        confidence: 0.9,
      };
    }

    // Layer 1: Title noise pattern — fast reject
    if (NOISE_TITLE_PATTERNS.some((rx) => rx.test(signal.title))) {
      return reject(signal);
    }

    // Layer 2: Duplicate title detection (bot-generated identical issues)
    const titleNorm = signal.title.trim().toLowerCase();
    const titleCount = (this.seenTitles.get(titleNorm) ?? 0) + 1;
    this.seenTitles.set(titleNorm, titleCount);
    if (titleCount > 2) {
      // Same title seen 3+ times = bot spam
      return reject(signal);
    }

    // Layer 3: Anti-keyword check
    const matchedAntiKeywords = this.blocklist.filter((kw) => text.includes(kw));
    const matchedIncidentKw = this.incidentKeywords.filter((kw) => text.includes(kw));
    const matchedContextKw = this.contextKeywords.filter((kw) => text.includes(kw));

    // Layer 4: Negation detection — "NOT affected", "not vulnerable", etc.
    if (hasNegation(text, matchedIncidentKw)) {
      // Reduce confidence substantially — the signal is explicitly saying "not impacted"
      return {
        signal,
        passed: false,
        matchedKeywords: matchedIncidentKw,
        structuralFlags: [],
        confidence: 0,
      };
    }

    // Layer 5: Structural signals
    const structuralFlags = detectStructuralFlags(signal, text);

    const hasIncidentKw = matchedIncidentKw.length >= this.minMatches;
    const hasContextOnly = !hasIncidentKw && matchedContextKw.length >= 2;
    const hasAntiKw = matchedAntiKeywords.length > 0;

    // Anti-keywords take priority — pentest reports, CTF challenges, audits etc.
    // contain incident vocabulary but are NOT real incidents
    if (hasAntiKw) {
      return reject(signal);
    }

    // Strong pass: incident keywords present
    if (hasIncidentKw) {
      const confidence = Math.min(1.0,
        matchedIncidentKw.length * 0.25 +
        structuralFlags.length * 0.1 +
        0.1
      );
      return {
        signal,
        passed: true,
        matchedKeywords: [...matchedIncidentKw, ...matchedContextKw],
        structuralFlags,
        confidence,
      };
    }

    // Weak pass: context keywords only — require structural flags to pass
    if (hasContextOnly && structuralFlags.length >= 1) {
      const confidence = Math.min(1.0,
        matchedContextKw.length * 0.1 +
        structuralFlags.length * 0.15
      );
      return {
        signal,
        passed: true,
        matchedKeywords: matchedContextKw,
        structuralFlags,
        confidence: Math.max(0.15, confidence),
      };
    }

    // Default: reject
    return reject(signal);
  }

  filterBatch(signals: RawSignal[]): FilterResult[] {
    this.seenTitles.clear();
    return signals.map((s) => this.filter(s));
  }
}

// Detect negation patterns near incident keywords
// e.g. "NOT affected by TanStack compromise", "not vulnerable to"
const NEGATION_PATTERNS = [
  /not\s+affected/i,
  /not\s+vulnerable/i,
  /not\s+impacted/i,
  /no\s+impact/i,
  /unaffected/i,
  /not\s+at\s+risk/i,
  /safe\s+from/i,
];

function hasNegation(text: string, incidentKeywords: string[]): boolean {
  if (incidentKeywords.length === 0) return false;
  return NEGATION_PATTERNS.some((rx) => rx.test(text));
}

function reject(signal: RawSignal): FilterResult {
  return {
    signal,
    passed: false,
    matchedKeywords: [],
    structuralFlags: [],
    confidence: 0,
  };
}

function detectStructuralFlags(
  signal: RawSignal,
  text: string
): StructuralFlag[] {
  const flags: StructuralFlag[] = [];

  if (text.includes("postinstall") || text.includes("preinstall")) {
    flags.push("mentions-postinstall");
  }
  if (text.includes("optionaldependencies") || text.includes("optional dependencies")) {
    flags.push("mentions-optionaldeps");
  }
  if (text.includes("supply chain attack") || text.includes("supply-chain attack")) {
    flags.push("mentions-supply-chain");
  }
  if (
    text.includes("malicious") ||
    text.includes("malware") ||
    text.includes("backdoor")
  ) {
    flags.push("mentions-malicious");
  }
  if (
    text.includes("credentials stolen") ||
    text.includes("exfiltrat") ||
    text.includes("credential theft")
  ) {
    flags.push("mentions-credentials");
  }

  // Metadata-based flags
  const meta = signal.metadata;

  // High engagement = community alarm
  if (typeof meta.reactions === "number" && meta.reactions > 10) {
    flags.push("issue-has-many-reactions");
  }
  if (typeof meta.comments === "number" && meta.comments > 20) {
    flags.push("rapid-comment-velocity");
  }

  // HN score
  if (typeof meta.score === "number" && meta.score > 100) {
    flags.push("repo-is-popular");
  }

  return flags;
}
