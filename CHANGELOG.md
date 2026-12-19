# Changelog

All notable changes to Vempire Bot are documented here.

## [Unreleased]

- Optional separate verifier model for the AI review verification pass (`ai-verifier-model` action input / `VEMPIRE_AI_VERIFIER_MODEL` env / `ai.verifierModel` config); falls back to the primary model when unset or invalid.
- NVIDIA NIM preset documented (Qwen coder model) with GitHub Secrets setup steps; generic OpenAI-compatible provider support unchanged. Keys are only ever read from secrets/env, never committed.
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
