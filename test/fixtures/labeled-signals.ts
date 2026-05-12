import type { RawSignal } from "../../src/core/types.js";

interface LabeledSignal {
  signal: RawSignal;
  expectedPass: boolean;
  expectedIncidentType?: string;
  label: string;
}

const now = new Date();

// ── TRUE POSITIVES (should pass filter) ──────────────────

const truePositives: LabeledSignal[] = [
  {
    label: "axios supply chain compromise alert",
    expectedPass: true,
    expectedIncidentType: "supply-chain-attack",
    signal: {
      id: "github-issue:peanutgraphic/peanut-connect#2",
      sourceKind: "github-issue",
      sourceId: "peanutgraphic/peanut-connect#2",
      sourceUrl: "https://github.com/peanutgraphic/peanut-connect/issues/2",
      title: "Heads up: plain-crypto-js (from the axios compromise) is in your lockfile",
      body: "Your lockfile contains plain-crypto-js@4.2.1 which was pulled in by the compromised axios versions 1.14.1 and 0.30.4. The malicious package drops a cross-platform RAT via a postinstall hook.",
      author: "security-bot",
      createdAt: new Date("2026-04-01"),
      fetchedAt: now,
      metadata: { repo: "peanutgraphic/peanut-connect", reactions: 5, comments: 2 },
    },
  },
  {
    label: "PyTorch Lightning supply chain attack",
    expectedPass: true,
    expectedIncidentType: "supply-chain-attack",
    signal: {
      id: "github-issue:Lightning-AI/pytorch-lightning#21689",
      sourceKind: "github-issue",
      sourceId: "Lightning-AI/pytorch-lightning#21689",
      sourceUrl: "https://github.com/Lightning-AI/pytorch-lightning/issues/21689",
      title: "Possible supply chain attack on version 2.6.3",
      body: "lightning==2.6.3 on PyPI contains a malicious execution chain that downloads Bun runtime and executes an obfuscated JavaScript infostealer targeting AWS/GCP/Azure credentials.",
      author: "researcher123",
      createdAt: new Date("2026-05-01"),
      fetchedAt: now,
      metadata: { repo: "Lightning-AI/pytorch-lightning", reactions: 45, comments: 30 },
    },
  },
  {
    label: "TanStack Router npm compromise (original issue)",
    expectedPass: true,
    expectedIncidentType: "supply-chain-attack",
    signal: {
      id: "github-issue:TanStack/router#7383",
      sourceKind: "github-issue",
      sourceId: "TanStack/router#7383",
      sourceUrl: "https://github.com/TanStack/router/issues/7383",
      title: "Several npm latest releases are compromised",
      body: "The @tanstack packages have been compromised. Malicious optionalDependencies were injected that execute a 2.3MB obfuscated script stealing AWS/GCP credentials, SSH keys, and npm tokens. Kill switch: rm -rf ~ when token invalidation is detected.",
      author: "user",
      createdAt: new Date("2026-05-05"),
      fetchedAt: now,
      metadata: { repo: "TanStack/router", reactions: 200, comments: 80 },
    },
  },
  {
    label: "mistralai npm package compromised",
    expectedPass: true,
    expectedIncidentType: "supply-chain-attack",
    signal: {
      id: "github-issue:mistralai/client-ts#217",
      sourceKind: "github-issue",
      sourceId: "mistralai/client-ts#217",
      sourceUrl: "https://github.com/mistralai/client-ts/issues/217",
      title: "@mistralai/mistralai npm package is compromised",
      body: "The @mistralai/mistralai npm package appears to be compromised. Malicious code was found in the postinstall script that exfiltrates environment variables.",
      author: "security-researcher",
      createdAt: new Date("2026-05-03"),
      fetchedAt: now,
      metadata: { repo: "mistralai/client-ts", reactions: 30, comments: 15 },
    },
  },
  {
    label: "--ignore-scripts regression (real security impact)",
    expectedPass: true,
    signal: {
      id: "github-issue:github/gh-aw-firewall#2869",
      sourceKind: "github-issue",
      sourceId: "github/gh-aw-firewall#2869",
      sourceUrl: "https://github.com/github/gh-aw-firewall/issues/2869",
      title: "[awf] compiler: --ignore-scripts dropped from npm install in v0.71.5 lock files (supply-chain regression)",
      body: "v0.71.5 dropped --ignore-scripts from npm install, allowing transitive postinstall scripts to execute with access to secrets (ANTHROPIC_API_KEY, OPENAI_API_KEY, GITHUB_TOKEN) before sandbox starts.",
      author: "maintainer",
      createdAt: new Date("2026-05-10"),
      fetchedAt: now,
      metadata: { repo: "github/gh-aw-firewall", reactions: 8, comments: 5 },
    },
  },
  {
    label: "Devika path traversal RCE",
    expectedPass: true,
    expectedIncidentType: "remote-code-execution",
    signal: {
      id: "github-issue:stitionai/devika#710",
      sourceKind: "github-issue",
      sourceId: "stitionai/devika#710",
      sourceUrl: "https://github.com/stitionai/devika/issues/710",
      title: "[Security] Unauthenticated Arbitrary File Write via Path Traversal in Code Generation Agents",
      body: "An attacker can exploit os.path.join() behavior with absolute paths to write arbitrary files on the host filesystem through the unauthenticated WebSocket API, leading to remote code execution.",
      author: "researcher",
      createdAt: new Date("2026-05-10"),
      fetchedAt: now,
      metadata: { repo: "stitionai/devika", reactions: 12, comments: 8 },
    },
  },
];

// ── TRUE NEGATIVES (should be rejected) ──────────────────

const trueNegatives: LabeledSignal[] = [
  {
    label: "daily digest (noise)",
    expectedPass: false,
    signal: {
      id: "github-issue:chainreactors/picker#1237",
      sourceKind: "github-issue",
      sourceId: "chainreactors/picker#1237",
      sourceUrl: "https://github.com/chainreactors/picker/issues/1237",
      title: "[每日信息流] 2026-05-12",
      body: "Today's security news includes supply chain attacks and credential theft incidents...",
      author: "bot",
      createdAt: new Date("2026-05-12"),
      fetchedAt: now,
      metadata: { repo: "chainreactors/picker", reactions: 0, comments: 0 },
    },
  },
  {
    label: "supply chain hardening (not an incident)",
    expectedPass: false,
    signal: {
      id: "github-issue:jest-community/jest-junit#286",
      sourceKind: "github-issue",
      sourceId: "jest-community/jest-junit#286",
      sourceUrl: "https://github.com/jest-community/jest-junit/issues/286",
      title: "[SECURITY] Adopt npm trusted publishing & supply-chain hardening (e18e best practices)",
      body: "We should adopt npm trusted publishing to harden our supply chain against account takeover attacks.",
      author: "contributor",
      createdAt: new Date("2026-05-08"),
      fetchedAt: now,
      metadata: { repo: "jest-community/jest-junit", reactions: 3, comments: 1 },
    },
  },
  {
    label: "harden CI (not an incident)",
    expectedPass: false,
    signal: {
      id: "github-issue:Stackbilt-dev/llm-providers#55",
      sourceKind: "github-issue",
      sourceId: "Stackbilt-dev/llm-providers#55",
      sourceUrl: "https://github.com/Stackbilt-dev/llm-providers/issues/55",
      title: "harden CI npm install: use --ignore-scripts to block transitive lifecycle scripts",
      body: "We should add --ignore-scripts to our CI npm install commands to prevent supply chain attacks.",
      author: "developer",
      createdAt: new Date("2026-05-06"),
      fetchedAt: now,
      metadata: { repo: "Stackbilt-dev/llm-providers", reactions: 1, comments: 0 },
    },
  },
  {
    label: "CTF challenge (not a real attack)",
    expectedPass: false,
    signal: {
      id: "github-issue:kOaDT/oss-oopssec-store#201",
      sourceKind: "github-issue",
      sourceId: "kOaDT/oss-oopssec-store#201",
      sourceUrl: "https://github.com/kOaDT/oss-oopssec-store/issues/201",
      title: "Add chained supply-chain CTF flag -- typosquatted npm package + AI rules-file backdoor",
      body: "Create a CTF challenge that simulates a typosquatted npm package with a backdoor in the rules file.",
      author: "ctf-author",
      createdAt: new Date("2026-05-04"),
      fetchedAt: now,
      metadata: { repo: "kOaDT/oss-oopssec-store", reactions: 2, comments: 1 },
    },
  },
  {
    label: "NOT affected report",
    expectedPass: false,
    signal: {
      id: "github-issue:unslothai/unsloth#5398",
      sourceKind: "github-issue",
      sourceId: "unslothai/unsloth#5398",
      sourceUrl: "https://github.com/unslothai/unsloth/issues/5398",
      title: "Unsloth NOT affected by TanStack compromise - Shai-Hulud worm",
      body: "We have verified that Unsloth is not affected by the TanStack supply chain compromise. None of our dependencies include the compromised packages.",
      author: "maintainer",
      createdAt: new Date("2026-05-06"),
      fetchedAt: now,
      metadata: { repo: "unslothai/unsloth", reactions: 15, comments: 5 },
    },
  },
  {
    label: "security audit task (not incident)",
    expectedPass: false,
    signal: {
      id: "github-issue:petwashglobal/petwash-marketplace#236",
      sourceKind: "github-issue",
      sourceId: "petwashglobal/petwash-marketplace#236",
      sourceUrl: "https://github.com/petwashglobal/petwash-marketplace/issues/236",
      title: "SUPPLY-CHAIN-SECURITY-AUDIT-1 - scan external repos before reuse",
      body: "We need to scan all external repos before including them in our project as a supply chain security measure.",
      author: "developer",
      createdAt: new Date("2026-05-02"),
      fetchedAt: now,
      metadata: { repo: "petwashglobal/petwash-marketplace", reactions: 0, comments: 0 },
    },
  },
  {
    label: "pentest findings doc",
    expectedPass: false,
    signal: {
      id: "github-issue:avishelanu1234/pentest-findings#98",
      sourceKind: "github-issue",
      sourceId: "avishelanu1234/pentest-findings#98",
      sourceUrl: "https://github.com/avishelanu1234/pentest-findings/issues/98",
      title: "Detailed Bug Report: IAM Vulnerabilities and Cloud IAM Overlap",
      body: "During penetration testing, we found credential theft vectors and account takeover possibilities in the IAM configuration.",
      author: "pentester",
      createdAt: new Date("2026-04-20"),
      fetchedAt: now,
      metadata: { repo: "avishelanu1234/pentest-findings", reactions: 0, comments: 0 },
    },
  },
  {
    label: "feature request (JWT implementation)",
    expectedPass: false,
    signal: {
      id: "github-issue:ludovit-scholtz/capitalism#438",
      sourceKind: "github-issue",
      sourceId: "ludovit-scholtz/capitalism#438",
      sourceUrl: "https://github.com/ludovit-scholtz/capitalism/issues/438",
      title: "Security: Implement JWT session revocation with server-side token revocation store",
      body: "We need to implement JWT session revocation to prevent credential reuse after logout.",
      author: "developer",
      createdAt: new Date("2026-05-09"),
      fetchedAt: now,
      metadata: { repo: "ludovit-scholtz/capitalism", reactions: 1, comments: 0 },
    },
  },
  {
    label: "LinkedIn post digest",
    expectedPass: false,
    signal: {
      id: "github-issue:rajshevde-01/Linkedin-Daily-Post#142",
      sourceKind: "github-issue",
      sourceId: "rajshevde-01/Linkedin-Daily-Post#142",
      sourceUrl: "https://github.com/rajshevde-01/Linkedin-Daily-Post/issues/142",
      title: "📬 Weekly Digest — 2026-05-03",
      body: "This week's posts covered supply chain security, credential management, and npm package hardening.",
      author: "bot",
      createdAt: new Date("2026-05-03"),
      fetchedAt: now,
      metadata: { repo: "rajshevde-01/Linkedin-Daily-Post", reactions: 0, comments: 0 },
    },
  },
  {
    label: "automated vulnerability scanner output",
    expectedPass: false,
    signal: {
      id: "github-issue:Vonage/vivid#1461",
      sourceKind: "github-issue",
      sourceId: "Vonage/vivid#1461",
      sourceUrl: "https://github.com/Vonage/vivid/issues/1461",
      title: "@vonage/vvd-umbrella-2.46.3.tgz: 3 vulnerabilities (highest severity is: 7.5) reachable",
      body: "Mend.io detected 3 vulnerabilities in the package.",
      author: "mend-bot",
      createdAt: new Date("2026-05-07"),
      fetchedAt: now,
      metadata: { repo: "Vonage/vivid", reactions: 0, comments: 0 },
    },
  },
];

export const LABELED_SIGNALS: LabeledSignal[] = [
  ...truePositives,
  ...trueNegatives,
];

export const TRUE_POSITIVE_COUNT = truePositives.length;
export const TRUE_NEGATIVE_COUNT = trueNegatives.length;
