'use strict';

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
  if (firstTime) lines.push('Looks like this is your first contribution here — welcome aboard. 🎉', '');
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
  if (firstTime) lines.push('First contribution here — welcome! 🎉', '');
  lines.push(
    'Vempire Bot will add a size label and a security-focused summary below. A human reviewer makes every merge decision.',
    '',
    '<sub>Posted by Vempire Bot — assistive only, never approves or merges.</sub>',
  );
  return lines.join('\n');
}

function mergeThanksComment({ author }) {
  return [
    marker('merge-thanks', 'pr'),
    `🎉 Merged — thank you, @${author}! Your contribution is now part of the project.`,
    '',
    '<sub>Posted by Vempire Bot.</sub>',
  ].join('\n');
}

function staleComment({ days, kind }) {
  return [
    marker('stale', kind),
    `⏳ Friendly nudge: this ${kind} has had no activity for about ${days} days.`,
    '',
    'Is it still relevant? A short update, a rebase, or closing it if it is no longer needed all help keep the tracker healthy. Nothing will be closed automatically by this bot.',
    '',
    '<sub>Posted by Vempire Bot.</sub>',
  ].join('\n');
}

const LEVEL_EMOJI = { low: '🟢', medium: '🟡', high: '🟠', critical: '🔴' };

function securitySummaryComment({ analysis, headSha }) {
  const lines = [
    marker('security-scan', headSha || 'pr'),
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
};
