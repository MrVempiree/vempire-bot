# Vempire Bot Roadmap

Honest next steps, in rough priority order. Nothing here is promised on a date; items move when they are actually done and verified.

## Now

- [ ] Live fork-PR proof: a real pull request from a fork on this repository, showing the welcome + security summary comment posted safely (base checkout only).
- [ ] First external adopter: one repository outside the maintainer's account running the bot, listed in the README Adopters section with permission.
- [ ] Live AI run proof: a workflow run on this repository with optional AI enabled through GitHub Secrets using the maintainer's own provider configuration, linked from the README.

## Next

- [ ] More adopters and feedback loop: collect false-positive reports on the security patterns and tune them with tests.
- [ ] Metrics that stay honest: optional run-summary counts already exist; explore aggregating them without collecting any user data or phoning home.
- [ ] Example gallery: screenshots/transcripts of real bot comments (welcome, risk summary, CI diagnosis) from live runs.

## Later / exploring

- [ ] GitHub App exploration: a custom bot avatar/identity would need a separately hosted GitHub App instead of the Actions bot identity. Explore cost, hosting, and permission model before committing.
- [ ] Additional deterministic checks: dependency licence signals, workflow permission linting, and lockfile-change summaries.
- [ ] Localisation of bot comments (starting with Hindi/Hinglish option) if adopters ask for it.

## Not planned

- Auto-merge, auto-approve, or any write access to source code. Vempire Bot stays assistive only.
- Executing contributor code in the bot workflow. Ever.
