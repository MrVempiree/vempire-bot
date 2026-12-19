# Installing Vempire Bot

## 1. Add the caller workflow

Copy `examples/caller-workflow.yml` from this repository to `.github/workflows/vempire-bot.yml` in **your** repository. It subscribes to issue, pull-request, workflow-run, and a 30-minute schedule sweep (backfills missed welcomes/labels/merge thanks, plus stale reminders) with least-privilege permissions:

```yaml
permissions:
  contents: read
  issues: write
  pull-requests: write
  actions: read
```

If your CI workflow is not named `CI`, update the `workflow_run.workflows` list to match, or remove that trigger if you do not want CI diagnosis.

## 2. (Optional) Add configuration

Copy `examples/vempire.config.example.json` to `.vempire.json` in your repository root. Without it, safe defaults are used (all deterministic features on, AI off). The example includes a `$schema` reference to `schema/vempire.schema.json` for editor autocomplete/validation.

Recommended first step: set `"dryRun": true`, open a test issue and PR, read the workflow log to see exactly what would be posted, then set it back to `false`.

## 3. Create labels (optional but recommended)

The bot only applies labels that already exist. Create the ones you want:

- `size/XS`, `size/S`, `size/M`, `size/L`, `size/XL`, `size/XXL`
- `stale`, `security`, `bug`, `documentation`, `question`, `enhancement`

Label names are configurable in `.vempire.json`.

## 4. (Optional) Enable AI

1. Store your provider key as a GitHub secret — never in code, config, or chat: repository **Settings → Secrets and variables → Actions → New repository secret**, name `VEMPIRE_AI_API_KEY`, value = your provider key. If a key is ever exposed anywhere, revoke/rotate it with the provider immediately.
2. In the caller workflow, uncomment and set `ai-base-url` (HTTPS, OpenAI-compatible), `ai-model`, and `ai-api-key: ${{ secrets.VEMPIRE_AI_API_KEY }}`. Optionally set `ai-verifier-model` to a second model for the review verification pass (empty reuses `ai-model`).
3. In `.vempire.json`, set `features.aiReview` and/or `features.aiIssue` to `true`.

All three values plus the toggle are required; otherwise AI stays off.

Vempire Bot has no bundled model or provider preset. Use your own provider values (placeholders shown):

```yaml
ai-base-url: https://your-provider.example/v1
ai-model: your-model-name
ai-verifier-model: your-verifier-model-name
ai-api-key: ${{ secrets.VEMPIRE_AI_API_KEY }}
```

Any OpenAI-compatible HTTPS provider works the same way — only the base URL and model names change.

## Fork pull requests

Fork PRs are supported safely. The caller workflow uses `pull_request_target`, which runs in the base repository context so comments and labels can post on fork PRs. This is safe only under these rules, which the example workflow follows — do not weaken them:

- Checkout is the **base/default branch only**, sparse (`.vempire.json` only), with `persist-credentials: false`.
- Contributor head code is **never** checked out, installed, or executed; the bot reads the diff through the GitHub API only.
- Never add a checkout of the PR head ref/SHA, and never run build/test scripts from the contributor's branch in this workflow.

If you do not need fork PR comments, you may switch the trigger to plain `pull_request`; fork tokens there are read-only, so comments/labels will not post on fork PRs (a GitHub safety property).

## Disabling

Set `"enabled": false` in `.vempire.json` for a soft off, or disable/delete the caller workflow for a hard off. Individual features can be toggled in the `features` object.
