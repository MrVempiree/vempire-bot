# Changelog

All notable changes to Vempire Bot are documented here.

## [0.9.0] - 2026-12-26

- Duties-lane planner (`dutiesLanePlan`): one 6-hour supervisor plan from live state — stale/CI-red/genuine-review/contribution ceilings remaining, fork-cleanup candidates (merged upstream PR only, no open PR, listing only), contributor code never executed.
- Precision gates: `smartReviewDue` (30-minute smart review skips bot/draft/docs-only/tiny/already-reviewed-SHA PRs), `genuineReviewDue` (requested only, not own/bot/draft, cap 2/day), `ciRedIssueDue` (cap 1/day, same workflow+SHA dedupe). 263 tests.

## [0.8.0] - 2026-12-24

- Daily duties lane (`src/duties.js`): duty ceilings in config (stale nudges 2/day with 30-day per-item cooldown, CI-red issues 1/day, genuine reviews 2/day, external contribution PRs 12/day ceiling — never quotas), merge credit with next-issue suggestion, and a self-fix PR lane for the bot's own repository (tests-green plan only, duplicate-guarded by branch, never automerge). 258 tests.

## [0.7.0] - 2026-12-21

Developer tooling release (local/CI only; bot behaviour unchanged).

- Local developer CLI (`src/cli.js`, `bin: vempire-bot`): `scan <path>`
  runs the deterministic PR scanner on files on disk (read-only, no
  symlink following, dependency/binary/oversized files skipped) with
  text, `--json` and `--sarif` output, `--fail-on
  low|medium|high|critical|none`, and exit codes 0/1/2; `index <path>`
  summarises symbols/imports/blast radius; `plan <path>` prints a
  prioritised, chunked review plan with CODEOWNERS reviewers and labels.
- `src/repo-index.js`: regex-based symbol/import extraction, reverse
  import edges, name-based call-graph-lite and transitive blast radius.
  Navigation aid only — dynamic requires and metaprogramming can be missed.
- `src/sarif.js`: SARIF 2.1.0 export (rules, levels, fingerprints) with
  secret redaction before anything is written.
- `src/owners.js`: CODEOWNERS parser (GitHub last-match-wins semantics),
  reviewer suggestion and deterministic path labels.
- `src/review-plan.js`: explainable file prioritisation, greedy chunking
  and coverage-of-change reporting.
- `src/coverage-report.js` + `scripts/coverage-gate.js`:
  `npm run coverage` / `npm run coverage:check` using Node's built-in
  `--experimental-test-coverage`, gated at lines 85% / branches 65% /
  functions 65% (raise via `VEMPIRE_COVERAGE_*` env vars).
- CI: Node 20/22/24 matrix, per-ref concurrency (main never cancelled),
  10-minute job timeouts, CLI smoke steps and a dedicated coverage job.
- Tests: 15 new developer-tool and seeded fuzz/property tests
  (`tests/devtools.test.js`, `tests/fuzz.test.js`).

## [0.6.0] - 2026-12-19

- `/vempire quality` (owner/member/collaborator only): repository health audit via GitHub API — README/LICENSE/SECURITY/CONTRIBUTING/CI workflow/tests/.gitignore presence, recent CI status, stale backlog — score /100 with grade and actionable fix checklist. Toggle `features.quality`, duplicate-marker protected. Also via `/vempire do code quality check karo`.
- Qwen4 AI review preset is now the default: NVIDIA NIM + `qwen/qwen4-35b-a3b` primary and verifier, `aiReview`/`aiIssue` on by default, two-pass verification with inline findings on changed lines. AI still runs only when the `VEMPIRE_AI_API_KEY` secret exists; no key in the repository.
- Test suite: 195 automated tests.

- Removed the web dashboard (`docs/` GitHub Pages site) entirely — Vempire Bot is a GitHub Actions bot only. Commands are run as issue/PR comments (`/vempire …`).
- `/vempire contribute` (owner/member/collaborator only): lists genuine open-source contribution opportunities via the GitHub Search API — unassigned `good first issue` / `help wanted`, recently updated, archived and own repositories excluded, capped at 10, duplicate-marker protected. Suggestions only; a human/agent opens the PR.
- Qwen4 preset tuned for best results: NVIDIA NIM + `qwen/qwen4-35b-a3b` primary and verifier, two-pass verification always on, balanced confidence threshold `0.75`, 30s timeout, example config ships AI toggles enabled. Key only via the `VEMPIRE_AI_API_KEY` secret; no key value in the repository.

## [0.4.0] - 2026-12-19

- `/vempire do <custom work>` handler for issue comments and task issues (owner/member/collaborator only, duplicate markers): supported intents execute immediately, unsupported work gets an honest checklist plan, never fake completion or shell/code execution.
- Maintainer command interface via `issue_comment`: `/vempire help`, `scan`, `sweep`, `summary`, `stale`, and `config`. Fixed command list only; owner/member/collaborator authorization, polite refusal for others, bot-comment ignore, per-comment duplicate markers, and existing caps/dry-run respected. Command text is never executed as shell or code.
- Parity-plus features: discussion welcome (GraphQL, duplicate-marker guarded), Dependabot/Renovate PR summary + `dependencies` label, merge-conflict/needs-rebase notice (event + sweep, once per head SHA), `/vempire release` release-notes draft from recently merged PRs, and a first-time contributor checklist in welcome comments.
- Recommended AI preset restored: NVIDIA NIM (`https://integrate.api.nvidia.com/v1`) + Qwen4 35B (`qwen/qwen4-35b-a3b`) as model and verifier in the caller workflow example. Key only via the `VEMPIRE_AI_API_KEY` secret reference; AI stays off until the secret exists and AI toggles are enabled.
- Test suite grown to 170 automated tests.

## [0.3.0] - 2026-12-19

- Safe fork PR support: caller workflow uses `pull_request_target` with base/default-branch sparse checkout only (`persist-credentials: false`); contributor head code is never checked out or executed, diffs are API-only. Plain `pull_request` remains a documented alternative.
- 30-minute scheduled sweep (was weekly stale-only): backfills welcomes and triage labels on recent open issues, welcomes and size labels on recent open PRs, and merge thanks on recently merged PRs, plus stale reminders. Marker-guarded duplicates, `maxSweepItems` bound, most-recently-updated first, per-run comment cap and dry-run respected, bot-authored items skipped.
- GitHub API retry with backoff on transient 429/5xx (max 2 retries, `Retry-After` honoured up to a 30s cap); writes retry only on 429 so comments cannot double-post.
- Structured run summary (actions taken / skipped / errors) written to `GITHUB_STEP_SUMMARY`; never contains secrets.
- Config JSON schema at `schema/vempire.schema.json`, referenced from the example config and docs.

## [0.2.0] - 2026-12-19

- Optional separate verifier model for the AI review verification pass (`ai-verifier-model` action input / `VEMPIRE_AI_VERIFIER_MODEL` env / `ai.verifierModel` config); falls back to the primary model when unset or invalid.
- Optional AI setup documented with GitHub Secrets steps; generic OpenAI-compatible provider support, no bundled model or provider preset. Keys are only ever read from secrets/env, never committed.
- Link-header pagination for PR files, issue/PR comments, labels, and open issues, with a 300-item hard cap (previously truncated at the first 100). Cross-origin next links are never followed.

## [0.1.0] - 2026-12-19

Initial release, built from scratch by Lavish Gangwar.

- Community: first-time contributor welcomes, merge thanks, stale reminders, PR size labels, related-issue hints.
- Deterministic security-first PR analysis: risk score with reasons, secret-pattern detection with redaction, dangerous-code patterns, sensitive-path signals, missing/removed-test signals, inline findings on changed lines only.
- Issue triage: classification, existing-labels-only suggestions, missing-reproduction prompts, duplicate hints.
- CI failure diagnosis from job/step metadata with labelled hypotheses.
- Optional AI (any OpenAI-compatible HTTPS endpoint): issue summaries and two-pass verified PR review with strict response validation and deterministic fallback.
- Safety: API-only diff reads, never executes contributor code, assistive only, duplicate markers, per-run rate limits, dry-run mode.
- `.vempire.json` configuration with validation, clamping, and per-feature toggles.
- Zero runtime dependencies; Node.js 20+.
