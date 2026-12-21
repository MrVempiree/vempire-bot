# Vempire Bot 🛡️

[![CI](https://github.com/MrVempiree/vempire-bot/actions/workflows/ci.yml/badge.svg)](https://github.com/MrVempiree/vempire-bot/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/MrVempiree/vempire-bot)](https://github.com/MrVempiree/vempire-bot/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Node.js 20+](https://img.shields.io/badge/Node.js-20%2B-green.svg)](https://nodejs.org/)

A security-first GitHub community helper by **Lavish Gangwar** ([@MrVempiree](https://github.com/MrVempiree)) — Cybersecurity Researcher.

Vempire Bot welcomes contributors, triages issues, and — its main differentiator — gives every pull request a **deterministic security risk score with reasons**, without needing any AI service. It is assistive only: it comments and labels, and never approves, merges, closes, assigns, or edits code.

> **Validation status (honest):** covered by an automated test suite with a mocked GitHub API, a local dry-run simulation, and green CI on Node 20, 22 and 24. It is installed on its own repository. Treat the first live run on a new repository as a trial: start with `dryRun: true`.

**Current version: v0.7.0** (252 tests passing; see
[Tests](#tests) and the
[v0.7.0 release](https://github.com/MrVempiree/vempire-bot/releases/tag/v0.7.0)).

## Problem

Small open-source repositories get the same maintainer load on repeat:
welcoming first-time contributors, triaging issues, labelling PRs by
size, and — the part that actually matters — noticing when a pull
request touches auth, CI workflows or secret-shaped strings. Vempire
Bot automates the repetitive parts inside GitHub Actions and gives
every PR a deterministic security risk score with reasons, while
staying assistive only: it comments and labels, and never approves,
merges, closes, assigns, or edits code.

## Live proof

- **CI green:** the badge above links to the live workflow runs on this repository (Node 20, 22 and 24).
- **Dogfooded:** Vempire Bot is installed on [its own repository](https://github.com/MrVempiree/vempire-bot) with the 30-minute sweep and safe fork-PR support enabled — see [`.github/workflows/vempire-bot.yml`](.github/workflows/vempire-bot.yml) and the [Actions tab](https://github.com/MrVempiree/vempire-bot/actions).
- **Releases:** [v0.1.0](https://github.com/MrVempiree/vempire-bot/releases/tag/v0.1.0) · [v0.2.0](https://github.com/MrVempiree/vempire-bot/releases/tag/v0.2.0) · [v0.3.0](https://github.com/MrVempiree/vempire-bot/releases/tag/v0.3.0) · [v0.4.0](https://github.com/MrVempiree/vempire-bot/releases/tag/v0.4.0) · [v0.5.0](https://github.com/MrVempiree/vempire-bot/releases/tag/v0.5.0) · [v0.6.0](https://github.com/MrVempiree/vempire-bot/releases/tag/v0.6.0) · [v0.7.0](https://github.com/MrVempiree/vempire-bot/releases/tag/v0.7.0)
- **AI preset:** recommended setup is NVIDIA NIM + **Qwen4 35B** (`qwen/qwen4-35b-a3b`, verifier reuses Qwen4) via the `VEMPIRE_AI_API_KEY` GitHub secret. AI toggles and the Qwen4 preset are on by default; AI runs only when that secret exists. No key is stored in this repository.

## Adopters

No external adopters are listed yet — this section will only ever name repositories that actually run Vempire Bot. Using it on your repository? Open a pull request adding your repo link here, or an issue saying how it went.

## Roadmap

Honest next steps are tracked in [ROADMAP.md](ROADMAP.md).

## Features

**Community**
- First-time contributor welcome on issues and PRs, with a first-time checklist
- Discussion welcome on new GitHub Discussions
- Dependabot/Renovate PR summary + `dependencies` label (existing labels only)
- Merge-conflict / needs-rebase notice on conflicted PRs (event + sweep, once per head SHA)
- Merge thank-you comment
- 30-minute sweep that backfills anything an event missed: welcomes and triage labels on recent open issues, welcomes and size labels on recent open PRs, merge thanks on recently merged PRs, plus stale reminders (never auto-closes, reminds only once)
- PR size labels (`size/XS` … `size/XXL`) — applied only if the label already exists in your repo
- Related-issue hints by keyword overlap

**Security-first PR analysis (deterministic, no AI needed)**
- Risk score 0–100 with a per-reason breakdown and a reviewer checklist
- Secret-like patterns in added lines (values are **never** echoed — category only, always redacted)
- Dangerous code patterns: `eval`/`Function`, shell injection, SQL string building, `innerHTML`/XSS sinks, SSRF-prone fetches of user input, disabled TLS verification, weak crypto, insecure randomness for tokens, wildcard CORS
- Sensitive-path signals: auth, payments, migrations, CI workflows, dependencies, Dockerfiles, secret-bearing files, binary files, very large changes
- Code changed without tests, and removed tests, are called out
- One summary comment per head SHA, plus inline findings only on lines that actually exist in the diff

**Issue triage**
- Classifies security / bug / docs / question / enhancement
- Suggests labels **only from labels that already exist** in the repo
- Asks for missing reproduction details on thin bug/security reports
- Duplicate hint by title similarity

**CI failure diagnosis**
- Reads job/step metadata (never pretends to read logs) and posts labelled hypotheses with next checks

**Maintainer commands**
- Comment one fixed command on an issue or PR: `/vempire help`, `/vempire scan`, `/vempire sweep`, `/vempire summary`, `/vempire stale`, `/vempire config`, `/vempire release` (draft release notes from recently merged PRs), `/vempire quality` (repository health audit: README/LICENSE/SECURITY/CONTRIBUTING/CI/tests/.gitignore, recent CI status, stale backlog — score /100, grade, fix checklist), or `/vempire contribute` (genuine open-source contribution opportunities via the GitHub Search API: unassigned `good first issue` / `help wanted`, recently updated, archived and your own repos excluded, capped at 10 — suggestions only, a human/agent opens the PR)
- Or describe custom work: `/vempire do <work in plain English/Hinglish>` as a comment, or open a task issue whose body contains that line. Supported work (scan/summary/stale/sweep/config/help/release/contribute/quality) runs immediately; anything else gets an understood-task checklist plan — never a fake completion
- `scan` re-runs the deterministic security summary on the PR where it is commented; `sweep` and `stale` run the bounded checks immediately; `summary` reports recent repository activity; `config` shows effective non-secret settings
- Only `OWNER`, `MEMBER`, and `COLLABORATOR` commenters can run commands. Other users receive a polite refusal, bot comments are ignored, and each command comment is duplicate-protected by its comment ID
- Fixed-command arguments are never interpreted; `/vempire do` text is keyword-matched against a hard-coded intent table only and is never executed as shell or code

**AI — Qwen4 preset (off until secret + toggles set)**
- Recommended preset (tuned for best results): NVIDIA NIM `https://integrate.api.nvidia.com/v1` with `qwen/qwen4-35b-a3b` as both model and verifier, two-pass verification always on, temperature 0, balanced confidence threshold `0.75`, 30s timeout. The example config ships with `aiReview`/`aiIssue` enabled. Any OpenAI-compatible HTTPS endpoint also works; requires base URL **and** model **and** API key, otherwise AI is silently off
- Issue summaries and PR review with a **second verification pass** — optionally on a separate verifier model (`ai-verifier-model`), so a different model challenges the first pass; empty reuses the primary model
- Strict validation: response shape, confidence threshold, findings must point at real changed lines
- Secret files are excluded and secret values redacted before anything is sent; diff size is bounded
- At most one retry on 429/5xx/timeout; any failure falls back to the deterministic behaviour
- The API key is never logged or commented

## Safety model

- **Never checks out or executes contributor PR code.** Diffs are read through the GitHub API only. The caller workflow uses `pull_request_target` so fork PRs can be commented on, but checks out only the base/default branch (sparse, config file only, `persist-credentials: false`) — never the contributor's head code.
- **Assistive only:** no approve / request-changes / merge / close / assign / source edits.
- **Fixed maintainer commands only:** `/vempire` commands require owner/member/collaborator association, use a hard-coded command list, and never pass comment text to a shell or code runner.
- **Least privilege:** `contents: read`, `issues: write`, `pull-requests: write`, `actions: read`, `discussions: write`.
- **Duplicate protection:** every comment carries a hidden marker; re-runs and new pushes (same SHA) do not re-post.
- **Rate limits:** per-run comment cap, inline-finding cap, and sweep cap, all configurable. PR files, comments, and labels are read with Link-header pagination up to a 300-item hard cap, so large PRs are not truncated at the first 100.
- **Dry-run mode:** logs every intended comment/label without posting.
- **Resilient API client:** retries transient 429/5xx failures with backoff (honouring `Retry-After`, capped); writes retry only on 429 so a comment can never double-post.
- **Run summary:** every run writes a structured summary (actions taken / skipped / errors) to the Actions job summary page. It never contains secrets.

## Install

Vempire Bot runs as a GitHub Actions caller workflow in your
repository — there is no server to host and no app to install. Pin
the current release in the caller workflow:

```yaml
uses: MrVempiree/vempire-bot@v0.7.0
```

## Quick start

1. Copy [`examples/caller-workflow.yml`](examples/caller-workflow.yml) to `.github/workflows/vempire-bot.yml` in your repository.
2. Optionally copy [`examples/vempire.config.example.json`](examples/vempire.config.example.json) to `.vempire.json` in your repository root and edit it.
3. Create the labels you want the bot to use (for example `size/XS` … `size/XXL`, `stale`, `security`, `bug`). The bot never creates labels.
4. First run: set `"dryRun": true` in `.vempire.json`, open a test issue/PR, and read the workflow log. Then set it back to `false`.

Full steps: [INSTALL.md](INSTALL.md). Design notes: [ARCHITECTURE.md](ARCHITECTURE.md).

## Example

With the bot installed, a maintainer can comment on any issue or PR:

```text
/vempire scan
```

and the bot re-runs its deterministic security summary on that PR —
risk score, per-reason breakdown and reviewer checklist — as a single
comment. `/vempire help` lists every command. For a local, offline
look at the same scanner, run it against files on disk (see
[Developer CLI](#developer-cli-local-read-only)):

```bash
node src/cli.js scan <path>
```

Start any new repository with `"dryRun": true` so the first runs log
every intended comment/label without posting.

## Configuration (`.vempire.json`)

Unknown keys are ignored, invalid values fall back to safe defaults with a warning in the log, and numbers are clamped to sane ranges. An editor schema is available at [`schema/vempire.schema.json`](schema/vempire.schema.json) — add `"$schema": "https://raw.githubusercontent.com/MrVempiree/vempire-bot/main/schema/vempire.schema.json"` to your `.vempire.json` for autocomplete and validation. Every feature can be toggled:

```json
{
  "enabled": true,
  "dryRun": false,
  "features": {
    "welcome": true, "mergeThanks": true, "stale": true,
    "sizeLabels": true, "relatedIssues": true, "securityScan": true,
    "issueTriage": true, "ciDiagnosis": true, "commands": true,
    "discussionWelcome": true, "dependencyPrs": true, "conflictNotice": true,
    "contribute": true, "quality": true, "aiIssue": true, "aiReview": true
  },
  "thresholds": {
    "staleDays": 30, "maxCommentsPerRun": 10, "maxInlineFindings": 10,
    "maxSweepItems": 50, "aiConfidence": 0.75, "maxDiffChars": 60000
  },
  "labels": {
    "sizePrefix": "size/", "stale": "stale", "security": "security",
    "bug": "bug", "docs": "documentation", "question": "question",
    "enhancement": "enhancement", "dependencies": "dependencies",
    "needsRebase": "needs-rebase"
  },
  "ai": { "baseUrl": "https://integrate.api.nvidia.com/v1", "model": "qwen/qwen4-35b-a3b", "verifierModel": "qwen/qwen4-35b-a3b", "apiKeyEnv": "VEMPIRE_AI_API_KEY", "timeoutMs": 30000 }
}
```

### Enabling AI

Set `features.aiReview` / `features.aiIssue` to `true` **and** provide all three of: `ai-base-url`, `ai-model`, and `ai-api-key` (from secrets) in the caller workflow. If any one is missing, AI stays off and the deterministic features keep working. Only HTTPS endpoints are accepted. Optionally set `ai-verifier-model` to a second model for the verification pass (empty = reuse `ai-model`).

The caller workflow ships with the recommended NVIDIA NIM + Qwen4 preset:

```yaml
ai-base-url: https://integrate.api.nvidia.com/v1
ai-model: qwen/qwen4-35b-a3b
ai-verifier-model: qwen/qwen4-35b-a3b
ai-api-key: ${{ secrets.VEMPIRE_AI_API_KEY }}
```

Store the key only as a GitHub secret: repository **Settings → Secrets and variables → Actions → New repository secret**, name `VEMPIRE_AI_API_KEY`, value = your provider key. **Never commit an API key to code or config, and never share it in chat, issues, or comments** — if a key is ever exposed, revoke/rotate it with the provider immediately. Any OpenAI-compatible HTTPS provider you configure works the same way — only the base URL and model names change.

## Permissions

| Permission | Why |
|---|---|
| `contents: read` | Read `.vempire.json` via sparse checkout |
| `issues: write` | Issue/PR comments and labels |
| `pull-requests: write` | Inline review comments on changed lines |
| `actions: read` | Job/step metadata for CI diagnosis |
| `discussions: write` | Discussion welcome comments (GraphQL) |

`/vempire contribute` uses the read-only GitHub Search API with the same token; no extra permission is needed.

No `contents: write` is needed or requested.

## Local development

Requires Node.js 20+. Zero runtime dependencies.

```bash
npm test            # full test suite (mocked GitHub API)
npm run check       # syntax check for every source file
npm run simulate    # dry-run fixture simulation, prints would-be comments
npm run coverage    # tests under Node's built-in coverage reporter
npm run coverage:check  # same, plus a hard gate (lines 85% / branches 65% / functions 65%)
```

### Developer CLI (local, read-only)

The same deterministic scanner that reviews PR diffs can run on files on
disk. It never executes or modifies the code it scans, follows no
symlinks, and skips `node_modules`/`.git`/binary/oversized files.

```bash
node src/cli.js scan <path>                 # text report
node src/cli.js scan <path> --json          # machine-readable findings
node src/cli.js scan <path> --sarif         # SARIF 2.1.0 for code-scanning upload
node src/cli.js scan <path> --fail-on critical
node src/cli.js index <path>                # symbols, imports, blast radius
node src/cli.js plan <path>                 # prioritised, chunked review plan
```

Exit codes: `0` = no finding at/above `--fail-on` (default `high`),
`1` = findings at/above it, `2` = usage or I/O error. Supporting modules:
`src/repo-index.js` (symbols/imports/call-graph-lite/blast radius —
regex-based navigation aid, not a compiler), `src/sarif.js`,
`src/owners.js` (CODEOWNERS parsing, last-match-wins, path labels),
`src/review-plan.js` (file prioritisation, chunking, coverage-of-change
reporting) and `src/coverage-report.js` (Node coverage parsing + gate).
Seeded fuzz/property tests for these live in `tests/fuzz.test.js`.

## Troubleshooting

- **No size label appeared:** create the `size/*` labels in your repo first; the bot only applies existing labels.
- **No comment on a PR from a fork:** the example caller workflow uses `pull_request_target` (base-branch checkout only, never PR head code), so fork PRs are supported. If you switched the trigger back to `pull_request`, fork tokens are read-only and comments will not post — that is a GitHub safety rule. Never check out or run PR head code under `pull_request_target`.
- **AI did nothing:** check all three of base URL (HTTPS), model, and key are set, and the feature toggle is on. Failures fall back silently by design; the workflow log shows an `ai-fallback` action.
- **Too many comments:** lower `thresholds.maxCommentsPerRun`, or disable features you do not want.
- **Disable completely:** set `"enabled": false` in `.vempire.json`, or delete/disable the caller workflow.

## Tests

```bash
npm test            # full test suite (mocked GitHub API)
npm run check       # syntax check for every source file
npm run simulate    # dry-run fixture simulation
```

**252 tests passing** at v0.7.0 (`npm test`, mocked GitHub API), with
green CI on Node 20, 22 and 24. Seeded fuzz/property tests for the
scanner/CLI modules live in `tests/fuzz.test.js`.

## Limitations

- Assistive only by design: it never approves, merges, closes,
  assigns or edits code, and it only applies labels that already
  exist in your repository — create the labels first.
- The PR risk score is deterministic pattern matching over the diff,
  not a full security audit: it can miss context-dependent flaws and
  flag safe code. A human still reviews.
- AI features are off until you provide a provider secret and enable
  the toggles; without them only the deterministic features run.
- CI failure diagnosis reads job/step metadata only — it does not
  read workflow logs, and its output is labelled hypotheses, not a
  proven root cause.

## Responsible use

Install Vempire Bot only on repositories you maintain. It never
checks out or executes contributor PR code, maintainer commands are
restricted to owner/member/collaborator commenters, and API keys
belong only in GitHub secrets — never in code, config, chat, issues
or comments. If a key is ever exposed, revoke/rotate it with the
provider immediately.

## v0.7.0 safety notes

Provider URLs are SSRF-guarded (private/metadata/localhost blocked), issue/PR text is wrapped as untrusted data with prompt-injection detection, secret redaction covers JWT/cloud/npm/payment/basic-auth keys, review profiles `fast|balanced|deep|security` via `ai.profile`, and run summaries include token/cost accounting.

## License

MIT © Lavish Gangwar. See [LICENSE](LICENSE).


