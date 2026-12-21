# Installing Vempire Bot

## 1. Add the caller workflow

Copy `examples/caller-workflow.yml` from this repository to `.github/workflows/vempire-bot.yml` in **your** repository. It pins `MrVempiree/vempire-bot@v0.7.0`; that tag is pending release, so until it is published pin the previous released tag instead (the workflow will fail to resolve an unpublished tag). It subscribes to issue, issue-comment, pull-request, workflow-run, and a 30-minute schedule sweep (backfills missed welcomes/labels/merge thanks, plus stale reminders) with least-privilege permissions:

```yaml
permissions:
  contents: read
  issues: write
  pull-requests: write
  actions: read
  discussions: write
```

If your CI workflow is not named `CI`, update the `workflow_run.workflows` list to match, or remove that trigger if you do not want CI diagnosis.

## 2. (Optional) Add configuration

Copy `examples/vempire.config.example.json` to `.vempire.json` in your repository root. Without it, safe defaults are used (all deterministic features on, AI off). The example includes a `$schema` reference to `schema/vempire.schema.json` for editor autocomplete/validation.

Recommended first step: set `"dryRun": true`, open a test issue and PR, read the workflow log to see exactly what would be posted, then set it back to `false`.

## 3. Create labels (optional but recommended)

The bot only applies labels that already exist. Create the ones you want:

- `size/XS`, `size/S`, `size/M`, `size/L`, `size/XL`, `size/XXL`
- `stale`, `security`, `bug`, `documentation`, `question`, `enhancement`, `dependencies`, `needs-rebase`

Label names are configurable in `.vempire.json`.

## 4. Enable AI (Qwen4 preset)

1. Store your provider key as a GitHub secret — never in code, config, or chat: repository **Settings → Secrets and variables → Actions → New repository secret**, name `VEMPIRE_AI_API_KEY`, value = your provider key. If a key is ever exposed anywhere, revoke/rotate it with the provider immediately.
2. The caller workflow already carries the recommended NVIDIA NIM + Qwen4 preset (`ai-base-url`, `ai-model`, `ai-verifier-model`, `ai-api-key: ${{ secrets.VEMPIRE_AI_API_KEY }}`). Change the values if you use another OpenAI-compatible HTTPS provider, or delete the four `ai-*` lines to keep AI fully off.
3. In `.vempire.json`, set `features.aiReview` and/or `features.aiIssue` to `true` (the example config already ships the Qwen4 preset with both enabled, confidence `0.75`, two-pass verification always on).

All three values plus the toggle are required; otherwise AI stays off.

Recommended preset (already in the caller workflow):

```yaml
ai-base-url: https://integrate.api.nvidia.com/v1
ai-model: qwen/qwen4-35b-a3b
ai-verifier-model: qwen/qwen4-35b-a3b
ai-api-key: ${{ secrets.VEMPIRE_AI_API_KEY }}
```

Any OpenAI-compatible HTTPS provider works the same way — only the base URL and model names change.

## Maintainer commands

After installing the caller workflow, a repository owner, member, or collaborator can comment one fixed command on an issue or pull request:

- `/vempire help` — list commands
- `/vempire scan` — re-run the deterministic security scan on that pull request
- `/vempire sweep` — run the bounded backfill/stale sweep now
- `/vempire summary` — show open issue/PR counts and recent activity
- `/vempire stale` — run only the stale-item check now
- `/vempire config` — show effective non-secret configuration
- `/vempire release` — draft release notes from recently merged PRs
- `/vempire contribute` — genuine open-source contribution opportunities (unassigned good-first-issue / help-wanted, recently updated, own/archived repos excluded; suggestions only)
- `/vempire do <custom work>` — plain English/Hinglish work description

The command must be the first non-empty line of the comment. Arguments are ignored. Comments from other associations receive a polite refusal and do not execute; bot comments and edited comments are ignored. Each command comment ID is marker-protected against duplicate execution, and the configured comment cap, sweep cap, feature toggles, and dry-run mode still apply. Command text is never passed to a shell or code runner. Disable commands with `"features": { "commands": false }` in `.vempire.json`.

## Fork pull requests

Fork PRs are supported safely. The caller workflow uses `pull_request_target`, which runs in the base repository context so comments and labels can post on fork PRs. This is safe only under these rules, which the example workflow follows — do not weaken them:

- Checkout is the **base/default branch only**, sparse (`.vempire.json` only), with `persist-credentials: false`.
- Contributor head code is **never** checked out, installed, or executed; the bot reads the diff through the GitHub API only.
- Never add a checkout of the PR head ref/SHA, and never run build/test scripts from the contributor's branch in this workflow.

If you do not need fork PR comments, you may switch the trigger to plain `pull_request`; fork tokens there are read-only, so comments/labels will not post on fork PRs (a GitHub safety property).

## Local scan before you install (optional)

With Node.js 20+ and a clone of this repository you can run the same
deterministic scanner locally, read-only, against any directory:

```bash
node src/cli.js scan /path/to/your/repo            # exit 1 if high+ findings
node src/cli.js scan /path/to/your/repo --sarif > results.sarif
node src/cli.js index /path/to/your/repo           # symbols/imports/blast radius
node src/cli.js plan /path/to/your/repo            # prioritised review chunks
```

No token or network access is needed, and scanned code is never executed.

## Disabling

Set `"enabled": false` in `.vempire.json` for a soft off, or disable/delete the caller workflow for a hard off. Individual features can be toggled in the `features` object.
