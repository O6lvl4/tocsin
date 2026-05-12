# Tocsin

Early warning system for software supply chain attacks.

Tocsin detects security incidents from social signals **before CVEs are assigned**. Like a seismograph for software, it picks up the early tremors — GitHub Issues, HN posts, maintainer warnings — that precede formal advisories.

Traditional tools (Dependabot, npm audit, Snyk) only fire after a CVE is published. Tocsin catches the **foreshock**: the GitHub Issues, HN posts, and maintainer warnings that appear hours to days earlier.

## How it works

```
GitHub Issues ──┐
HackerNews ─────┤                  ┌──────────┐    ┌──────────┐    ┌────────┐
GHSA ───────────┼─→ Pre-filter ──→ │ LLM      │──→ │ Scorer   │──→ │ Notify │
OSV.dev ────────┘   (96% reject)   │ Analysis │    │ (vs deps)│    │        │
                                   └──────────┘    └──────────┘    └────────┘
```

1. **Ingest** — Polls multiple sources on configurable intervals
2. **Pre-filter** — Keyword + structural heuristics reject 96% of noise without any LLM call
3. **Analyze** — Claude classifies surviving signals: real incident vs. discussion/hardening/noise
4. **Score** — Cross-references against your dependency tree for personalized impact
5. **Notify** — Console, Slack, or email alerts ranked by urgency

## Quick start

```bash
# Install
git clone https://github.com/O6lvl4/tocsin.git
cd tocsin
npm install
npm run build

# Generate config
node bin/tocsin.js init

# Scan (uses claude -p by default, no API key needed)
node bin/tocsin.js scan --since 7d
```

### With Anthropic API (faster, supports model escalation)

```yaml
# tocsin.config.yaml
analysis:
  provider: anthropic
  apiKey: "${ANTHROPIC_API_KEY}"
```

```bash
export ANTHROPIC_API_KEY="sk-ant-..."
export GITHUB_TOKEN="ghp_..."   # recommended for higher rate limits
node bin/tocsin.js scan
```

## CLI

```
tocsin scan [options]     One-shot scan for security signals
tocsin watch [options]    Continuous monitoring daemon
tocsin init               Generate default config file
```

### `tocsin scan`

```
--config, -c    Path to config file
--since, -s     Lookback window (default: "24h", e.g. "7d", "2025-01-01")
--source        Comma-separated source filter (e.g. "ghsa,github-issue")
--json          Machine-readable JSON output
```

### `tocsin watch`

```
--config, -c    Path to config file
--interval, -i  Poll interval (default: "5m", e.g. "1h")
```

## Configuration

`tocsin.config.yaml` (or `~/.tocsin/config.yaml`):

```yaml
sources:
  - kind: ghsa
    enabled: true
  - kind: osv
    enabled: true
  - kind: github-issue
    enabled: true
    options:
      watchedRepos:
        - "TanStack/router"
        - "facebook/react"
  - kind: hackernews
    enabled: true

inventory:
  autoDetect: true   # auto-find lockfiles in cwd
  lockfiles: []      # or specify: ["./package-lock.json", "./Cargo.lock"]

analysis:
  # "claude-code" (uses claude -p, no key) or "anthropic" (direct API)
  provider: claude-code
  model: claude-haiku-4-5-20251001
  escalationModel: claude-sonnet-4-6-20250514
  apiKey: "${ANTHROPIC_API_KEY}"
  preFilter:
    enabled: true
    minKeywordMatches: 1
    customKeywords: []
    customBlocklist: []

notifications:
  - channel: console
    enabled: true
  - channel: slack
    enabled: true
    options:
      webhookUrl: "https://hooks.slack.com/services/..."
  - channel: webhook
    enabled: true
    options:
      url: "https://your-endpoint.example.com/tocsin"
      method: POST
      headers:
        Authorization: "Bearer {{MY_TOKEN}}"
      # Per-alert template (sent as JSON array):
      template: '{"text": "[{{urgency}}] {{summary}}"}'
      # Or batch template (sent once for all alerts):
      # batchTemplate: '{"content": "Tocsin: {{count}} alerts\n{{summaries}}"}'

store:
  type: sqlite
  path: ~/.tocsin/tocsin.db
```

## LLM backends

| Backend | Config | Needs API key | Model escalation | Cost |
|---------|--------|---------------|-----------------|------|
| `claude-code` | `provider: claude-code` | No (uses your Claude Code auth) | No (uses configured model) | Included in Claude Code plan |
| `anthropic` | `provider: anthropic` | Yes (`ANTHROPIC_API_KEY`) | Yes (Haiku → Sonnet) | ~$0.50-2.00/day |

The `anthropic` backend uses a cost optimization strategy: Haiku handles initial classification, escalating to Sonnet only for ambiguous or high-severity signals (~5x cost reduction).

## Notifications

Tocsin supports `console`, `slack`, and generic `webhook` channels.

The `webhook` channel works with any HTTP endpoint. Use it for Discord, LINE Notify, Teams, PagerDuty, or your own backend:

```yaml
# Discord
- channel: webhook
  options:
    url: "https://discord.com/api/webhooks/ID/TOKEN"
    batchTemplate: '{"content": "🚨 Tocsin: {{count}} alerts\n{{summaries}}"}'

# LINE Notify
- channel: webhook
  options:
    url: "https://notify-api.line.me/api/notify"
    headers:
      Authorization: "Bearer {{LINE_NOTIFY_TOKEN}}"
    batchTemplate: '{"message": "Tocsin: {{count}} alerts\n{{summaries}}"}'
```

### Template variables

**Per-alert** (`template`): `{{summary}}`, `{{urgency}}`, `{{severity}}`, `{{severityScore}}`, `{{incidentType}}`, `{{confidence}}`, `{{signalId}}`, `{{packages}}`, `{{directDeps}}`, `{{transitiveDeps}}`, `{{personalImpact}}`

**Batch** (`batchTemplate`): `{{count}}`, `{{actNow}}`, `{{investigate}}`, `{{summaries}}`, `{{verdicts}}` (raw JSON)

Header values support `{{ENV_VAR}}` for secrets.

## Data sources

| Source | What it catches | Auth | Poll interval |
|--------|----------------|------|---------------|
| **GitHub Issues** | Pre-CVE incident reports, maintainer warnings | `GITHUB_TOKEN` (optional) | 5 min |
| **GHSA** | Published GitHub Security Advisories | `GITHUB_TOKEN` | 15 min |
| **OSV.dev** | Cross-ecosystem vulnerability database | None | 15 min |
| **HackerNews** | Breaking security news | None | 2 min |

GitHub Issues is the key differentiator — it's where incidents like the [TanStack Router supply chain attack](https://github.com/TanStack/router/issues/7383) are first reported, hours before any CVE.

## Pre-filter design

The pre-filter is critical for cost control. Without it, LLM analysis on raw GitHub Issue volume would cost $15-30/day. The filter uses three layers:

1. **Incident vs. context keywords** — Distinguishes "this package is compromised" (incident) from "let's harden our supply chain" (defensive work)
2. **Noise title patterns** — Regex-based rejection of digests, automated reports, CTF challenges, pentest docs
3. **Structural signals** — Engagement metrics (reactions, comment velocity), duplicate detection, negation patterns ("NOT affected by")

Result: 173 raw signals → 7 passed → all 7 correctly classified by LLM.

## Scoring model

Each verdict gets two scores:

- **Severity score** (0-100, from LLM): Based on attack type, active exploitation, kill switches, etc.
- **Personal impact score** (0-100, computed locally): Severity × dependency proximity
  - Direct dependency: 100%
  - Transitive dependency: 70%
  - Not in your deps: 30%

Urgency levels: `act-now` (≥80), `investigate` (≥50), `monitor` (≥20), `informational`

## Example output

```
============================================================
 TOCSIN - Security Alert Report
============================================================

[!!! ] ACT NOW
  PyPI package lightning==2.6.3 contains a malicious execution chain:
  downloads Bun runtime and executes 11.4MB obfuscated JS infostealer
  targeting AWS/GCP/Azure credentials, browser stored credentials,
  .env files, and GitHub tokens.
  Type: supply-chain-attack | Score: 95/100 | Confidence: 82%
  YOUR DIRECT DEPS: lightning
  Source: github-issue:Lightning-AI/pytorch-lightning#21689

[i  ] INFORMATIONAL
  Feature request to add dependency cooldown to Symfony AssetMapper.
  Not a security incident.
  Type: not-security | Score: 5/100 | Confidence: 95%
```

## Roadmap

- [ ] npm registry change detection (postinstall script mutations)
- [ ] X/Twitter source for infosec community signals
- [ ] Web dashboard (SaaS)
- [ ] Multi-tenant API
- [ ] Webhook receiver (push-based GitHub events)
- [ ] yarn.lock / pnpm-lock.yaml / go.sum parsers
- [ ] SBOM (CycloneDX/SPDX) import

## License

MIT
