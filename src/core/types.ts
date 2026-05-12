export type Ecosystem = "npm" | "cargo" | "go" | "pypi" | "rubygems";

export type SourceKind =
  | "ghsa"
  | "osv"
  | "github-issue"
  | "hackernews"
  | "npm-registry";

export interface RawSignal {
  id: string;
  sourceKind: SourceKind;
  sourceId: string;
  sourceUrl: string;
  title: string;
  body: string;
  author: string;
  createdAt: Date;
  fetchedAt: Date;
  metadata: Record<string, unknown>;
}

export type StructuralFlag =
  | "mentions-postinstall"
  | "mentions-optionaldeps"
  | "mentions-supply-chain"
  | "mentions-malicious"
  | "mentions-credentials"
  | "repo-is-popular"
  | "issue-has-many-reactions"
  | "rapid-comment-velocity"
  | "author-is-maintainer"
  | "package-name-typosquat";

export interface FilterResult {
  signal: RawSignal;
  passed: boolean;
  matchedKeywords: string[];
  structuralFlags: StructuralFlag[];
  confidence: number;
}

export type IncidentType =
  | "supply-chain-attack"
  | "remote-code-execution"
  | "credential-theft"
  | "data-exfiltration"
  | "denial-of-service"
  | "xss"
  | "prototype-pollution"
  | "dependency-confusion"
  | "typosquatting"
  | "maintainer-compromise"
  | "other"
  | "not-security";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface AffectedPackage {
  name: string;
  ecosystem: Ecosystem;
  affectedVersions?: string | null;
  fixedVersion?: string | null;
}

export interface Verdict {
  signalId: string;
  isSecurityIncident: boolean;
  incidentType: IncidentType;
  severity: Severity;
  severityScore: number;
  affectedPackages: AffectedPackage[];
  summary: string;
  reasoning: string;
  confidence: number;
  analyzedAt: Date;
  llmModel: string;
  promptTokens: number;
  completionTokens: number;
}

export type Urgency = "act-now" | "investigate" | "monitor" | "informational";

export interface ScoredVerdict extends Verdict {
  personalImpactScore: number;
  urgency: Urgency;
  affectedDirectDeps: string[];
  affectedTransitiveDeps: string[];
}

export interface DependencyEntry {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  isDirect: boolean;
  lockfilePath: string;
  parentChain?: string[];
}

export interface Inventory {
  entries: DependencyEntry[];
  ecosystems: Set<Ecosystem>;
  scannedAt: Date;
  lockfiles: string[];
}

export interface Source {
  readonly kind: SourceKind;
  readonly displayName: string;
  readonly defaultPollIntervalMs: number;
  poll(since: Date): Promise<RawSignal[]>;
  healthCheck(): Promise<boolean>;
}

export interface Notifier {
  readonly channel: string;
  send(verdicts: ScoredVerdict[]): Promise<void>;
}

export interface Watermark {
  sourceKind: SourceKind;
  lastPollAt: Date;
  lastItemAt: Date;
  cursor?: string;
}
