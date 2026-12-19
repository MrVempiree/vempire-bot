# Security Policy

Vempire Bot is a security tool, so its own security matters.

## Design guarantees

- The bot never checks out or executes contributor pull-request code. It reads diffs through the GitHub API only. Under `pull_request_target` the caller workflow checks out only the base/default branch (sparse, config file only, `persist-credentials: false`) — never the contributor's head ref/SHA, and never runs contributor build/test scripts.
- It is assistive only: comments and labels. It never approves, requests changes, merges, closes, assigns, or edits source files.
- Secret values detected in a diff are never printed, logged, or commented — only the category (for example "GitHub token") is reported, always redacted.
- Optional AI features exclude secret-bearing files and redact secret values before sending anything, accept HTTPS endpoints only, and never log the API key.
- Requested permissions are least-privilege: `contents: read`, `issues: write`, `pull-requests: write`, `actions: read`.

## Reporting a vulnerability

If you find a security issue in Vempire Bot itself, please report it privately to the maintainer (Lavish Gangwar, [@MrVempiree](https://github.com/MrVempiree)) instead of opening a public issue with exploit details. Include reproduction steps and impact. You will get an acknowledgement, and credit in the changelog if you want it.

## Supported versions

Only the latest release is supported with security fixes.
