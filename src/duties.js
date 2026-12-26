'use strict';

// Original daily-duties policy for Vempire Bot. Pure functions only:
// caps are ceilings, never quotas, and nothing here executes code.

const DAY_MS = 86400000;

function dateKey(date) {
  const d = date instanceof Date ? date : new Date(date);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString().slice(0, 10);
}

// True when today's count is still below the ceiling.
function dailyCapAllows(countToday, cap) {
  const used = Number.isFinite(countToday) ? Math.max(0, Math.floor(countToday)) : 0;
  const limit = Number.isFinite(cap) ? Math.max(0, Math.floor(cap)) : 0;
  return used < limit;
}

// Stale nudge: at most once per cooldown window per item. A legacy
// marker without a date counts as already nudged (unknown date, stay quiet).
function staleNudgeDue(comments, now, cooldownDays) {
  const bodies = (comments || []).map((c) => String((c && c.body) || ''));
  const dated = [];
  for (const body of bodies) {
    const matches = body.match(/vempire-bot:stale:(\d{4}-\d{2}-\d{2})/g) || [];
    for (const m of matches) dated.push(m.slice('vempire-bot:stale:'.length));
    if (body.includes('vempire-bot:stale:') && matches.length === 0) return false;
  }
  if (dated.length === 0) return true;
  const last = Math.max(...dated.map((d) => Date.parse(d)));
  const cooldown = Math.max(1, Math.floor(cooldownDays) || 30) * DAY_MS;
  return now.getTime() - last >= cooldown;
}

// Pick a next issue to suggest after a merge: open, unassigned,
// good-first/help-wanted labelled, not a PR, newest first.
function pickNextIssue(items) {
  const wanted = ['good first issue', 'help wanted'];
  const candidates = (items || []).filter((i) => i && !i.pull_request && !i.assignee
    && (i.labels || []).some((l) => wanted.includes(String(l.name || l).toLowerCase())));
  candidates.sort((a, b) => (Date.parse(b.updated_at || 0) || 0) - (Date.parse(a.updated_at || 0) || 0));
  const top = candidates[0];
  return top ? { number: top.number, title: String(top.title || '').slice(0, 120), url: top.html_url || '' } : null;
}

// Validate a self-opened fix PR plan for the bot's own repository.
// Never automerge, never a fork head, tests must already be green.
function validateSelfFixPlan(plan) {
  const errors = [];
  const p = plan && typeof plan === 'object' ? plan : {};
  if (p.testsPassed !== true) errors.push('tests must pass before opening a self-fix PR');
  if (p.automerge) errors.push('automerge is never allowed');
  if (!/^vempire-fix\/[A-Za-z0-9._-]+$/.test(String(p.head || ''))) errors.push('head branch must match vempire-fix/<name>');
  if (!['main', 'master'].includes(String(p.base || ''))) errors.push('base must be main or master');
  if (!String(p.title || '').trim()) errors.push('title is required');
  if (String(p.title || '').length > 120) errors.push('title too long');
  return { ok: errors.length === 0, errors };
}

// Fork-cleanup candidates: only forks whose upstream PR is merged and
// which have no other open PR. Listing only — deletion stays a human /
// supervisor action, never automatic here.
function forkCleanupCandidates(forks) {
  return (forks || []).filter((f) => f && f.mergedPr === true && !(f.openPrs > 0))
    .map((f) => ({ repo: String(f.repo || ''), reason: 'upstream PR merged, no open PR' }))
    .filter((f) => f.repo);
}

// CI-red issue gate: at most cap issues/day, never a second issue for
// the same failing workflow+sha already reported today.
function ciRedIssueDue({ countToday, cap, reportedKeys, key }) {
  if (!dailyCapAllows(countToday, cap)) return false;
  if (key && (reportedKeys || []).includes(key)) return false;
  return true;
}

// Genuine review gate: only when review was requested, not own/bot/
// draft PRs, and under the daily ceiling.
function genuineReviewDue({ countToday, cap, pr }) {
  if (!dailyCapAllows(countToday, cap)) return false;
  if (!pr || pr.draft || pr.requested !== true) return false;
  const author = String((pr.author && pr.author.login) || pr.author || '');
  if (!author || /\[bot\]$/.test(author) || author === pr.owner) return false;
  return true;
}

// 30-minute smart-review gate (precision first): review only PRs with
// real code change or risk signal; skip bot, draft, docs-only, tiny
// changes, and heads already reviewed at this SHA.
function smartReviewDue({ pr, files, riskScore, reviewedShas }) {
  if (!pr || pr.draft) return false;
  const author = String((pr.author && pr.author.login) || pr.author || '');
  if (!author || /\[bot\]$/.test(author)) return false;
  if (pr.headSha && (reviewedShas || []).includes(pr.headSha)) return false;
  const list = files || [];
  if (list.length === 0) return false;
  const docsOnly = list.every((f) => /\.(md|txt|rst)$/i.test(String(f.filename || f)));
  if (docsOnly && !(riskScore > 0)) return false;
  const changed = list.reduce((n, f) => n + (Number(f.changes) || 0), 0);
  if (changed > 0 && changed < 5 && !(riskScore >= 20)) return false;
  return true;
}

// One 6-hour duties-lane plan from live state + today's counts.
// Caps are ceilings, never quotas.
function dutiesLanePlan(state, config) {
  const t = (config && config.thresholds) || {};
  const s = state || {};
  return {
    staleNudgesAllowed: Math.max(0, (t.maxStaleNudgesPerDay ?? 2) - (s.staleNudgesToday || 0)),
    ciIssuesAllowed: Math.max(0, (t.maxCiIssuesPerDay ?? 1) - (s.ciIssuesToday || 0)),
    genuineReviewsAllowed: Math.max(0, (t.maxGenuineReviewsPerDay ?? 2) - (s.genuineReviewsToday || 0)),
    contributionPrsAllowed: Math.max(0, (t.maxContributionPrsPerDay ?? 12) - (s.contributionPrsToday || 0)),
    forkCleanup: forkCleanupCandidates(s.forks),
    executeContributorCode: false,
  };
}

module.exports = { dateKey, dailyCapAllows, staleNudgeDue, pickNextIssue, validateSelfFixPlan, forkCleanupCandidates, ciRedIssueDue, genuineReviewDue, smartReviewDue, dutiesLanePlan };
