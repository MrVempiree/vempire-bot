## What this changes

<!-- One or two sentences. Link the issue if there is one. -->

## Why

<!-- The maintainer problem this solves. -->

## Safety

- [ ] No contributor code is checked out or executed by the bot workflow.
- [ ] No new permissions beyond `contents: read`, `issues: write`, `pull-requests: write`, `actions: read`.
- [ ] No secrets, tokens, or API keys in code, tests, docs, or fixtures (fake fixtures clearly marked).
- [ ] Bot stays assistive only: no approve / merge / close / assign / source edits.

## Tests

- [ ] `npm test` passes (state the count):
- [ ] `npm run check` passes.
- [ ] `npm run simulate` output checked if behaviour changed.
- [ ] New behaviour has a test, including a false-positive or duplicate-prevention case where relevant.

## Docs

- [ ] README / INSTALL / CHANGELOG updated if user-facing behaviour changed.
