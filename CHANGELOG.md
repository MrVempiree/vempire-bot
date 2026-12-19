# Changelog

All notable changes to Vempire Bot are documented here.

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
