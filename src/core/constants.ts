// Keywords that indicate an ACTIVE incident (someone reporting an attack)
export const INCIDENT_KEYWORDS = [
  // Direct incident language
  "is compromised",
  "are compromised",
  "was compromised",
  "been compromised",
  "is malicious",
  "contains malicious",
  "malicious code found",
  "malicious package",
  "backdoor found",
  "backdoor detected",
  "backdoor in",
  "trojan in",
  "account hijacked",
  "account takeover",
  "maintainer account compromised",
  "credential theft",
  "credential steal",
  "credentials stolen",
  "data exfiltration",
  "exfiltrating",
  // Specific attack reports
  "supply chain attack on",
  "compromised version",
  "compromised release",
  "compromised package",
  "malware in",
  "infected with",
  // Active exploitation
  "actively exploited",
  "exploit in the wild",
  "zero-day",
  "0-day",
  "remote code execution",
  "arbitrary code execution",
  // Urgent warnings from maintainers
  "do not install",
  "do not upgrade",
  "do not update",
  "do not use version",
  "please downgrade",
  "unpublished from npm",
  "yanked from",
  // Behavioral evidence
  "rm -rf",
  "reverse shell",
  "crypto miner",
  "cryptominer",
  "sends data to",
  "phones home",
  "exfiltrates",
] as const;

// Keywords that indicate security context but NOT an active incident
// (hardening, audits, defensive measures, discussion)
export const CONTEXT_KEYWORDS = [
  "supply chain",
  "supply-chain",
  "postinstall",
  "preinstall",
  "optionaldependencies",
  "npm token",
  "npmrc",
  "npm publish",
  "credential",
  "aws_secret",
  "aws_access_key",
  "github_token",
  "ssh key",
  "private key",
  "security advisory",
  "security vulnerability",
  "CVE-",
  "GHSA-",
  "dependency confusion",
  "typosquat",
  "eval(",
  "injection",
] as const;

export const ANTI_KEYWORDS = [
  // Feature/chore work
  "feature request",
  "enhancement",
  "documentation update",
  "docs update",
  "help wanted",
  "good first issue",
  "typo in docs",
  "css issue",
  "styling issue",
  "UI improvement",
  "bump version",
  "changelog",
  // Defensive/hardening (not incidents)
  "harden ci",
  "hardening",
  "chore(security)",
  "chore: security",
  "add npmrc",
  "security audit",
  "security review",
  "nightly security review",
  "codebase audit",
  "full codebase security",
  "security scan alert",
  "conformance contract",
  "acceptance harness",
  "adversarial safety",
  "provenance and evidence",
  "telemetry and slo",
  "supply-chain hardening",
  "supply chain hardening",
  "supply chain defense",
  "supply-chain defense",
  // CTF / educational / pentest
  "ctf flag",
  "ctf challenge",
  "capture the flag",
  "pentest finding",
  "pentest report",
  "penetration test",
  "compliance report",
  "compliance-report",
  "iam-audit",
  "iam audit",
  "bug bounty",
  // Automated digests / news aggregation
  "daily digest",
  "weekly digest",
  "daily news",
  "daily tweet",
  "daily post",
  "linkedin post",
  "每日信息流",
  "nightly review",
  "sentinel review",
  "news digest",
  "ki daily",
  "supply chain security report",
  "security-audit",
  "security audit-1",
  // Automated vulnerability scanner output
  "vulnerabilities (highest severity",
  ".tgz:",
  // Pentest repos / findings (repo name patterns)
  "pentest-finding",
  "pentest-report",
  // Spec / design discussions
  "spec's vague",
  "temporal gap between",
  "before using",
  // Dependency management (routine, not incident)
  "resolve dependabot",
  "dependabot alerts",
  "dependency health",
  "review(dependency-health)",
  // Project scaffolding / feature work
  "project scaffolding",
  "implementation plan",
  "comprehensive implementation",
  "session revocation",
  "implement jwt",
  "redesign",
  "security-first installer",
  "pack contract",
] as const;

// Title-only patterns that strongly indicate noise
export const NOISE_TITLE_PATTERNS = [
  // Digest / news / aggregation
  /^\[?每日信息流\]?/,
  /daily\s+(digest|news|tweet|post)/i,
  /weekly\s+digest/i,
  /nightly\s+security\s+review/i,
  /sentinel\s+review/i,
  /linkedin\s+post/i,
  /security\s+audit\s*[—–-]/i,
  /security\s+scan\s+alert$/i,
  /ki\s+daily/i,
  /news\s+aggregat/i,
  /ecosystem\s+digest/i,
  /supply\s+chain\s+security\s+report/i,
  /security[- ]audit[- ]\d/i,
  /scan\s+external\s+repos/i,
  // Automated reports
  /^\[?(review|analysis|static-analysis)\]?\s*[:—–-]/i,
  /^\[?(report|digest)\]?\s*[:—–-]/i,
  /^\[?static-analysis\]\s+report/i,
  // Automated scanner output (e.g. "express-4.19.2.tgz: 9 vulnerabilities")
  /\.tgz:\s+\d+\s+vulnerabilit/i,
  // Feature implementation
  /implement\s+jwt/i,
  /session\s+revocation/i,
  /environment\s+isolation/i,
  /template-configurable/i,
  // Architecture / design / feature (not incidents)
  /conformance\s+contract/i,
  /acceptance\s+harness/i,
  /^\[?security\]?\s+block\s/i,
  /^feat:\s/i,
  /^chore[:(]/i,
  // CTF / educational
  /ctf\s+(flag|challenge)/i,
  // "NOT affected" reports
  /not\s+affected\s+by/i,
  // Pentest / compliance docs
  /pentest\s+finding/i,
  /iam[- ]audit/i,
  /compliance[- ]report/i,
  // Vague non-incident
  /^security\s*[-—–:]\s*(please|fix|issue$)/i,
] as const;

export const DEFAULT_POLL_INTERVALS: Record<string, number> = {
  ghsa: 15 * 60_000,
  osv: 15 * 60_000,
  "github-issue": 5 * 60_000,
  hackernews: 2 * 60_000,
  "npm-registry": 10 * 60_000,
};

export const MIN_KEYWORD_MATCHES = 1;

export const SEVERITY_SCORE_THRESHOLDS = {
  critical: 80,
  high: 60,
  medium: 40,
  low: 20,
} as const;

export const URGENCY_THRESHOLDS = {
  "act-now": 80,
  investigate: 50,
  monitor: 20,
} as const;
