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

module.exports = { dateKey, dailyCapAllows, staleNudgeDue, pickNextIssue, validateSelfFixPlan };
