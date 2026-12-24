'use strict';

const { redactSecrets } = require('./redact');

// Original comment templates. Every bot comment carries a hidden marker so
// re-runs can detect duplicates before posting again.

function marker(type, key) {
  const safeKey = String(key ?? '').replace(/[^A-Za-z0-9._-]/g, '-');
  return `<!-- vempire-bot:${type}:${safeKey} -->`;
}

function hasMarker(comments, type, key) {
  const needle = marker(type, key);
  return (comments || []).some((c) => typeof c.body === 'string' && c.body.includes(needle));
}

function hasAnyMarker(comments, type) {
  const prefix = `<!-- vempire-bot:${type}:`;
  return (comments || []).some((c) => typeof c.body === 'string' && c.body.includes(prefix));
}

function welcomeIssueComment({ author, firstTime }) {
  const lines = [
    marker('welcome', 'issue'),
    `👋 Thanks for opening this issue, @${author}!`,
    '',
  ];
  if (firstTime) {
    lines.push(
      'Looks like this is your first contribution here — welcome aboard. 🎉',
      '',
      'First-time checklist:',
      '- [ ] Search existing issues to avoid duplicates',
      '- [ ] Add reproduction steps and environment details',
      '- [ ] Keep the discussion in this thread so maintainers can follow it',
      '',
    );
  }
  lines.push(
    'A maintainer will take a look soon. Adding clear reproduction steps and your environment details helps it get resolved faster.',
    '',
    '<sub>Posted by Vempire Bot — an assistive helper. It never closes, merges, or assigns anything.</sub>',
  );
  return lines.join('\n');
}

function welcomePrComment({ author, firstTime }) {
  const lines = [
    marker('welcome', 'pr'),
    `🛡️ Thanks for the pull request, @${author}!`,
    '',
  ];
  if (firstTime) {
    lines.push(
      'First contribution here — welcome! 🎉',
      '',
      'First-time contributor checklist:',
      '- [ ] Tests added or updated for the change',
      '- [ ] CI is green (or failures explained)',
      '- [ ] No secrets, tokens, or credentials in the diff',
      '- [ ] PR description explains what changed and why',
      '',
    );
  }
  lines.push(
    'Vempire Bot will add a size label and a security-focused summary below. A human reviewer makes every merge decision.',
    '',
    '<sub>Posted by Vempire Bot — assistive only, never approves or merges.</sub>',
  );
  return lines.join('\n');
}

function mergeThanksComment({ author, nextIssue }) {
  const lines = [
    marker('merge-thanks', 'pr'),
    `🎉 Merged — thank you, @${author}! Your contribution is now part of the project and credited in the history.`,
    '',
  ];
  if (nextIssue && nextIssue.number) {
    const title = String(nextIssue.title || '').replace(/@/g, '@\u200b').slice(0, 120);
    lines.push(`Looking for a next one? #${nextIssue.number}${title ? ` — ${title}` : ''} is open and unassigned.`, '');
  }
  lines.push('<sub>Posted by Vempire Bot.</sub>');
  return lines.join('\n');
}

function staleComment({ days, kind, date }) {
  return [
    marker('stale', date || kind),
    `⏳ Friendly nudge: this ${kind} has had no activity for about ${days} days.`,
    '',
    'Is it still relevant? A short update, a rebase, or closing it if it is no longer needed all help keep the tracker healthy. Nothing will be closed automatically by this bot.',
    '',
    '<sub>Posted by Vempire Bot.</sub>',
  ].join('\n');
}

const LEVEL_EMOJI = { low: '🟢', medium: '🟡', high: '🟠', critical: '🔴' };

function securitySummaryComment({ analysis, headSha, markerKey }) {
  const lines = [
    marker('security-scan', markerKey || headSha || 'pr'),
    `## ${LEVEL_EMOJI[analysis.level] || '🟢'} Vempire Bot security summary`,
    '',
    `**Risk score:** ${analysis.score}/100 (**${analysis.level}**) — deterministic checks on the diff only; no contributor code was executed.`,
    '',
  ];
  if (analysis.reasons.length > 0) {
    lines.push('### Why this score', '');
    for (const reason of analysis.reasons.slice(0, 20)) lines.push(`- ${reason}`);
    lines.push('');
  } else {
    lines.push('No risky patterns, sensitive paths, or missing-test signals were detected in this diff.', '');
  }
  const inline = analysis.findings.filter((f) => f.line !== null);
  if (inline.length > 0) {
    lines.push(`### Findings (${inline.length})`, '');
    for (const finding of inline.slice(0, 20)) {
      lines.push(`- **${finding.severity}** \`${finding.path}:${finding.line}\` — ${finding.message}`);
    }
    lines.push('');
  }
  lines.push('### Reviewer checklist', '');
  for (const item of analysis.checklist) lines.push(`- [ ] ${item}`);
  lines.push('', '<sub>Assistive signal only — not an approval or a block. Secret values are never shown.</sub>');
  return lines.join('\n');
}

function triageComment({ category, missing, duplicate, related }) {
  const lines = [marker('triage', 'issue'), '### 🧭 Vempire Bot triage', ''];
  lines.push(`This looks like a **${category}** report.`);
  if (missing && missing.length > 0) {
    lines.push('', 'To help maintainers reproduce it, could you add:', '');
    for (const item of missing) lines.push(`- ${item}`);
  }
  if (duplicate) {
    lines.push('', `This may duplicate #${duplicate.issue.number} (“${duplicate.issue.title}”). Please check before continuing — a maintainer will confirm.`);
  }
  if (related && related.length > 0) {
    lines.push('', 'Possibly related:', '');
    for (const entry of related) lines.push(`- #${entry.issue.number} — ${entry.issue.title}`);
  }
  lines.push('', '<sub>Posted by Vempire Bot — suggestions only; nothing was closed or assigned.</sub>');
  return lines.join('\n');
}

function ciDiagnosisComment({ diagnoses, runUrl }) {
  const lines = [
    marker('ci-diagnosis', runUrl || 'run'),
    '### 🩺 Vempire Bot CI diagnosis',
    '',
    'Based on job/step metadata only (logs were not read), so treat these as hypotheses:',
    '',
  ];
  for (const d of diagnoses) {
    lines.push(`- **${d.job}**${d.step ? ` → step “${d.step}”` : ''}: ${d.hypothesis}`);
    for (const check of d.checks) lines.push(`  - Next check: ${check}`);
  }
  if (runUrl) lines.push('', `Run: ${runUrl}`);
  lines.push('', '<sub>Posted by Vempire Bot.</sub>');
  return lines.join('\n');
}

function aiReviewComment({ review, headSha }) {
  const lines = [
    marker('ai-review', headSha || 'pr'),
    '### 🤖 Vempire Bot AI review (verified second pass)',
    '',
    review.summary,
    '',
  ];
  if (review.findings.length > 0) {
    for (const finding of review.findings) {
      lines.push(`- **${finding.severity}** \`${finding.path}:${finding.line}\` — ${finding.message}`);
    }
    lines.push('');
  }
  lines.push('<sub>AI-generated and machine-validated against the diff; a human reviewer decides.</sub>');
  return lines.join('\n');
}

function aiIssueComment({ summary, category }) {
  return [
    marker('ai-issue', 'issue'),
    '### 🤖 Vempire Bot AI summary',
    '',
    summary,
    '',
    category ? `Suggested category: **${category}**` : '',
    '<sub>AI-generated summary; a maintainer will confirm.</sub>',
  ].filter(Boolean).join('\n');
}

function commandMarker(commentId) {
  return marker('command', commentId || 'unknown');
}

function commandHelpComment({ commentId }) {
  return [
    commandMarker(commentId),
    '### 🛡️ Vempire Bot commands',
    '',
    'Maintainers can comment one fixed command:',
    '',
    '- `/vempire help` — show this help',
    '- `/vempire scan` — re-run the security scan on this pull request',
    '- `/vempire sweep` — run the bounded backfill and stale sweep now',
    '- `/vempire summary` — show open issue/PR counts and recent activity',
    '- `/vempire stale` — run only the stale-item check now',
    '- `/vempire config` — show the effective non-secret configuration',
    '- `/vempire release` — draft release notes from recently merged PRs',
    '- `/vempire quality` — audit repository health (README/LICENSE/SECURITY/CI/tests) with score and fix checklist',
    '- `/vempire contribute` — list genuine open-source contribution opportunities (good-first-issue / help-wanted, recently updated, not your own repos)',
    '- `/vempire do <custom work>` — describe work in plain words (English or Hinglish); supported work runs immediately, anything else gets an honest checklist plan',
    '',
    'Only repository owners, members, and collaborators can run commands. Command text is never executed as shell or code.',
    '',
    '<sub>Posted by Vempire Bot.</sub>',
  ].join('\n');
}

function commandRefusalComment({ commentId }) {
  return [
    commandMarker(commentId),
    '🛡️ Sorry — Vempire Bot commands can only be run by a repository owner, member, or collaborator.',
    '',
    '<sub>Posted by Vempire Bot.</sub>',
  ].join('\n');
}

function commandUnknownComment({ commentId, command }) {
  const safeCommand = String(command || '').replace(/[^A-Za-z0-9-]/g, '').slice(0, 40) || 'unknown';
  return [
    commandMarker(commentId),
    `🛡️ Unknown Vempire Bot command: \`/vempire ${safeCommand}\`.`,
    '',
    'Run `/vempire help` to see the fixed command list.',
    '',
    '<sub>Posted by Vempire Bot.</sub>',
  ].join('\n');
}

function commandNoticeComment({ commentId, title, lines }) {
  return [
    commandMarker(commentId),
    `### 🛡️ ${title}`,
    '',
    ...(lines || []),
    '',
    '<sub>Posted by Vempire Bot.</sub>',
  ].join('\n');
}

function safeTitle(value) {
  return String(value || '(untitled)')
    .replace(/[\r\n]+/g, ' ')
    .replace(/@/g, '@\u200b')
    .replace(/([\\`*_{}[\]()#+\-.!|<>])/g, '\\$1')
    .slice(0, 140);
}

function commandSummaryComment({ commentId, summary }) {
  const lines = [
    commandMarker(commentId),
    '### 🛡️ Vempire Bot repository summary',
    '',
    `- Open issues: **${summary.openIssues}**`,
    `- Open pull requests: **${summary.openPullRequests}**`,
    `- Recently merged pull requests in the checked window: **${summary.recentlyMerged}**`,
    `- Stale open items in the checked window: **${summary.staleItems}**`,
    `- Checked up to **${summary.checkedLimit}** recent items per list`,
  ];
  if (summary.recent.length > 0) {
    lines.push('', '#### Recent activity', '');
    for (const item of summary.recent) {
      lines.push(`- #${item.number} ${item.kind}: ${safeTitle(item.title)}`);
    }
  }
  lines.push('', '<sub>Posted by Vempire Bot. Counts are bounded by the configured sweep limit.</sub>');
  return lines.join('\n');
}

function commandConfigComment({ commentId, config }) {
  const enabledFeatures = Object.entries(config.features)
    .filter(([, enabled]) => enabled)
    .map(([name]) => name);
  const disabledFeatures = Object.entries(config.features)
    .filter(([, enabled]) => !enabled)
    .map(([name]) => name);
  return [
    commandMarker(commentId),
    '### 🛡️ Vempire Bot effective configuration',
    '',
    `- Enabled: **${config.enabled ? 'yes' : 'no'}**`,
    `- Dry run: **${config.dryRun ? 'yes' : 'no'}**`,
    `- Enabled features: ${enabledFeatures.length ? enabledFeatures.map((name) => `\`${name}\``).join(', ') : 'none'}`,
    `- Disabled features: ${disabledFeatures.length ? disabledFeatures.map((name) => `\`${name}\``).join(', ') : 'none'}`,
    `- Stale threshold: **${config.thresholds.staleDays} days**`,
    `- Comment cap per run: **${config.thresholds.maxCommentsPerRun}**`,
    `- Inline finding cap: **${config.thresholds.maxInlineFindings}**`,
    `- Sweep item cap: **${config.thresholds.maxSweepItems}**`,
    '',
    'Secrets, tokens, endpoints, and provider settings are intentionally not shown.',
    '',
    '<sub>Posted by Vempire Bot.</sub>',
  ].join('\n');
}

function safeTaskText(value) {
  return redactSecrets(String(value || ''))
    .replace(/@/g, '@\u200b')
    .replace(/</g, '&lt;')
    .slice(0, 500)
    .trim();
}

// Unsupported custom work: understood task + checklist plan. Never claims
// the work is done — a maintainer/agent still has to do it.
function customTaskPlanComment({ commentId, task, plan }) {
  const lines = [
    commandMarker(commentId),
    '### 🛡️ Vempire Bot — task understood',
    '',
    `> ${safeTaskText(task) || '(empty task)'}`,
    '',
    'This needs a human/agent — Vempire Bot cannot execute custom code or shell work, so nothing has been changed yet. Here is the plan:',
    '',
  ];
  for (const step of plan || []) lines.push(`- [ ] ${step}`);
  lines.push(
    '',
    'Supported work runs instantly instead: try `/vempire do scan my PR`, `/vempire do repo summary`, `/vempire do stale check`, `/vempire do sweep`, or `/vempire do config dikhao`.',
    '',
    '<sub>Posted by Vempire Bot. Task text is keyword-matched only, never executed.</sub>',
  );
  return lines.join('\n');
}

// `/vempire contribute` result. Suggestions only: the bot never opens a
// PR or claims an issue — a human/agent reviews and contributes.
function contributeComment({ commentId, opportunities, checked }) {
  const lines = [
    commandMarker(commentId),
    '### 🌱 Vempire Bot — open-source contribution opportunities',
    '',
  ];
  if (!opportunities || opportunities.length === 0) {
    lines.push(
      `Checked **${checked || 0}** search result(s); no genuine unassigned good-first-issue / help-wanted opportunity outside your own repositories right now. Try again later.`,
    );
  } else {
    lines.push(
      'Unassigned, recently updated issues labelled `good first issue` / `help wanted` in other people\'s repositories:',
      '',
    );
    for (const item of opportunities) {
      const title = safeTitle(item.title);
      const link = item.url ? `[${title}](${item.url})` : title;
      const repo = item.repo ? ` — \`${item.repo.replace(/`/g, '')}\`` : '';
      const labels = item.labels && item.labels.length ? ` (${item.labels.join(', ')})` : '';
      lines.push(`- ${link}${repo}${labels}`);
    }
    lines.push(
      '',
      'Next step: pick one, read the repo\'s CONTRIBUTING guide, check nobody is already working on it, then open a genuine PR. Vempire Bot only suggests — it never opens PRs or claims issues itself.',
    );
  }
  lines.push('', '<sub>Posted by Vempire Bot. Suggestions only; a human/agent opens the pull request.</sub>');
  return lines.join('\n');
}

function qualityComment({ commentId, audit }) {
  const lines=[commandMarker(commentId),'### 📊 Vempire Bot — repository quality audit','',
    `**Score: ${audit.score}/100 (grade ${audit.grade})** · recent CI: ${audit.ciStatus} · stale open items: ${audit.staleCount}`,''];
  for(const c of audit.checks) lines.push(`- ${c.ok?'✅':'❌'} ${c.label}`);
  if(audit.missing.length){lines.push('','**Fix checklist:**','');for(const c of audit.missing)lines.push(`- [ ] ${c.fix}`);}
  else lines.push('','Everything checked is in place. Keep tests and CI green.');
  lines.push('','<sub>Posted by Vempire Bot. Read-only audit; a human/agent applies the fixes.</sub>');
  return lines.join('\n');
}
function welcomeDiscussionComment({ author, firstTime }) {
  const lines = [
    marker('welcome', 'discussion'),
    `👋 Thanks for starting this discussion, @${author}!`,
    '',
  ];
  if (firstTime) lines.push('First time here — welcome aboard. 🎉', '');
  lines.push(
    'A maintainer will take a look soon. Adding context, what you tried, and links to related issues/PRs helps everyone reply faster.',
    '',
    '<sub>Posted by Vempire Bot — an assistive helper. It never closes or locks discussions.</sub>',
  );
  return lines.join('\n');
}

function dependencyPrComment({ author, files, headSha }) {
  const lines = [
    marker('dependency-pr', headSha || 'pr'),
    '### 📦 Vempire Bot dependency update summary',
    '',
    `This looks like an automated dependency update${author ? ` from @${author}` : ''}. Dependency files changed:`,
    '',
  ];
  const list = (files || []).slice(0, 20);
  if (list.length > 0) {
    for (const name of list) lines.push(`- \`${String(name).replace(/`/g, '')}\``);
  } else {
    lines.push('- (no manifest/lockfile change detected in the diff)');
  }
  lines.push(
    '',
    'Reviewer checklist:',
    '- [ ] Changelog/release notes of the updated package checked',
    '- [ ] CI green, including tests that exercise this dependency',
    '- [ ] No unexpected major-version jump',
    '',
    '<sub>Posted by Vempire Bot — summary only; a human decides whether to merge.</sub>',
  );
  return lines.join('\n');
}

function conflictComment({ headSha }) {
  return [
    marker('conflict', headSha || 'pr'),
    '### ⚠️ Vempire Bot — merge conflict detected',
    '',
    'This pull request currently conflicts with the base branch, so it cannot be merged as-is.',
    '',
    'Please rebase (or merge the base branch in), resolve the conflicts, and push again — CI and the security scan will re-run automatically. Nothing was changed by this bot.',
    '',
    '<sub>Posted by Vempire Bot.</sub>',
  ].join('\n');
}

function releaseNotesComment({ commentId, groups }) {
  const sections = [
    ['features', '✨ Features'],
    ['fixes', '🐛 Fixes'],
    ['security', '🛡️ Security'],
    ['docs', '📚 Documentation'],
    ['other', '🔧 Other changes'],
  ];
  const lines = [
    commandMarker(commentId),
    '### 🛡️ Vempire Bot release notes draft',
    '',
    'Draft from recently merged pull requests — edit before publishing. Vempire Bot never creates a release itself.',
    '',
  ];
  let total = 0;
  for (const [key, title] of sections) {
    const prs = (groups && groups[key]) || [];
    if (prs.length === 0) continue;
    total += prs.length;
    lines.push(`#### ${title}`, '');
    for (const pr of prs.slice(0, 30)) {
      const author = pr.user && pr.user.login ? ` by @${pr.user.login}` : '';
      lines.push(`- ${safeTitle(pr.title)} (#${pr.number}${author})`);
    }
    lines.push('');
  }
  if (total === 0) lines.push('No recently merged pull requests found in the checked window.', '');
  lines.push('<sub>Posted by Vempire Bot.</sub>');
  return lines.join('\n');
}


module.exports = {
  marker,
  hasMarker,
  hasAnyMarker,
  welcomeIssueComment,
  welcomePrComment,
  mergeThanksComment,
  staleComment,
  securitySummaryComment,
  triageComment,
  ciDiagnosisComment,
  aiReviewComment,
  aiIssueComment,
  commandMarker,
  commandHelpComment,
  commandRefusalComment,
  commandUnknownComment,
  commandNoticeComment,
  commandSummaryComment,
  commandConfigComment,
  customTaskPlanComment,
  welcomeDiscussionComment,
  dependencyPrComment,
  conflictComment,
  releaseNotesComment,
  contributeComment,
  qualityComment,
  safeTaskText,
};
