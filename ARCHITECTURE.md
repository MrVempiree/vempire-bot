# Architecture

Vempire Bot is a composite GitHub Action running plain Node.js 20+ with zero runtime dependencies. All logic is original code written for this project.

## Flow

```
GitHub event
  -> src/index.js      load .vempire.json, build clients, dispatch
  -> src/bot.js        event handlers, rate limiting, duplicate checks
       -> src/security-scan.js   deterministic PR risk analysis
       -> src/triage.js          classification, labels, stale, duplicates
       -> src/ci-diagnosis.js    job/step metadata hypotheses
       -> src/ai.js              optional verified AI (off by default)
       -> src/comments.js        comment templates + hidden markers
       -> src/github.js          minimal REST client (dry-run aware, retry/backoff)
       -> src/summary.js         structured GITHUB_STEP_SUMMARY run summary
  -> src/config.js     validation, clamping, feature toggles
  -> src/redact.js     secret detection/redaction (categories only)
  -> src/diff.js       unified-diff added-line parsing
  -> src/similarity.js keyword overlap / title similarity
```

## Key decisions

- **API-only diffs.** The bot reads PR files through the REST API and never checks out or executes contributor code, so a malicious PR cannot run code in the bot's context. `pull_request_target` is handled identically to `pull_request`; the caller workflow checks out only the base/default branch (sparse, config only) so fork PRs can be commented on safely.
- **Sweep backfill.** A 30-minute scheduled sweep re-checks recent open issues/PRs and recently merged PRs for anything an event missed. Markers make event + sweep safe to run together.
- **Deterministic first.** The security summary works with no AI configured. AI is an optional extra layer whose output must survive shape validation, a confidence threshold, changed-line verification, and a second verification pass — otherwise it is dropped and deterministic behaviour stands.
- **Markers, not state.** Duplicate prevention uses hidden HTML-comment markers in the bot's own comments, so no database or external state is needed.
- **Existing labels only.** The bot never creates labels; maintainers control their label set.
- **Bounded everything.** Comment caps, inline caps, sweep caps, diff-size bound for AI, one AI retry maximum, GitHub API retry with backoff (writes only on 429). List reads (PR files, comments, labels, open issues, recent PRs) follow Link-header pagination up to a 300-item hard cap and never follow a next link to another origin.
- **Fail soft.** A failed label/comment lookup degrades to "skip that part" instead of crashing the whole run; config problems fall back to safe defaults with warnings.

## Testing

`tests/` uses the built-in `node:test` runner with a mocked GitHub client and mocked AI fetch. Coverage areas: config validation/clamping, redaction and secret detection without value leakage, risk scoring, pattern true/false positives, changed-line validation, size/triage/stale logic, duplicate markers, AI validation/fallback/retry, CI diagnosis, dry-run (no writes), rate limits, sweep backfill/duplicates/caps, API retry/backoff, run summary, config schema, and fork-workflow safety (no head checkout). `examples/simulate.js` runs fixture events end-to-end in dry-run mode.
