# Installing Vempire Bot

## 1. Add the caller workflow

Copy `examples/caller-workflow.yml` from this repository to `.github/workflows/vempire-bot.yml` in **your** repository. It subscribes to issue, pull-request, workflow-run, and weekly schedule events with least-privilege permissions:

```yaml
permissions:
  contents: read
  issues: write
  pull-requests: write
  actions: read
```

If your CI workflow is not named `CI`, update the `workflow_run.workflows` list to match, or remove that trigger if you do not want CI diagnosis.

## 2. (Optional) Add configuration

Copy `examples/vempire.config.example.json` to `.vempire.json` in your repository root. Without it, safe defaults are used (all deterministic features on, AI off).

Recommended first step: set `"dryRun": true`, open a test issue and PR, read the workflow log to see exactly what would be posted, then set it back to `false`.

## 3. Create labels (optional but recommended)

The bot only applies labels that already exist. Create the ones you want:

- `size/XS`, `size/S`, `size/M`, `size/L`, `size/XL`, `size/XXL`
- `stale`, `security`, `bug`, `documentation`, `question`, `enhancement`

Label names are configurable in `.vempire.json`.

## 4. (Optional) Enable AI

1. Add your provider key as a repository secret, for example `VEMPIRE_AI_API_KEY`.
2. In the caller workflow, uncomment and set `ai-base-url` (HTTPS, OpenAI-compatible), `ai-model`, and `ai-api-key`.
3. In `.vempire.json`, set `features.aiReview` and/or `features.aiIssue` to `true`.

All three values plus the toggle are required; otherwise AI stays off.

## Fork pull requests

Workflows triggered by `pull_request` from forks receive a read-only token, so comments/labels will not post there. This is a GitHub safety property. Do not work around it by checking out PR code under `pull_request_target`.

## Disabling

Set `"enabled": false` in `.vempire.json` for a soft off, or disable/delete the caller workflow for a hard off. Individual features can be toggled in the `features` object.
