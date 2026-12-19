# Contributing to Vempire Bot

Thanks for helping make Vempire Bot better.

## Ground rules

- **Original code only.** Do not copy code, comments, or documentation from other bots or projects. Implement ideas in your own way.
- **Zero runtime dependencies.** Node.js 20+ standard library only.
- **Assistive only.** Features must never approve, merge, close, assign, or edit source files, and must never execute contributor code.
- **Secrets stay secret.** Findings report categories, never values. Add a redaction test for any new secret pattern.

## Development

```bash
npm test          # run the full suite
npm run check     # syntax-check all source files
npm run simulate  # dry-run fixture simulation
```

Every behaviour change needs a test. Pattern-detection changes need both a true-positive and a false-positive (safe code) test.

## Pull requests

Keep PRs focused, explain the why, and make sure `npm test` passes. Vempire Bot itself will comment a security summary on your PR — that is expected.
