'use strict';

// Open-source contribution helper for `/vempire contribute`.
//
// The bot only *suggests* genuine contribution opportunities found via
// the GitHub Search API. It never opens pull requests, comments on other
// repositories, or claims an issue — a human (or the maintainer's agent)
// reviews each suggestion and opens the PR. This keeps contributions
// genuine: no spam, no junk PRs, no claimed-issue grabbing.

const MAX_OPPORTUNITIES = 10;
const RECENT_DAYS = 90;
const WANTED_LABELS = ['good first issue', 'help wanted'];

// GitHub logins: alphanumeric + single hyphens, max 39 chars.
function isValidLogin(value) {
  return typeof value === 'string'
    && /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/.test(value);
}

// Search query: open, unassigned issues labelled for newcomers, recently
// updated, never in archived repos, and never in the maintainer's own
// repositories (contributing to yourself is not open-source contribution).
function buildContributionQuery(owner) {
  const parts = [
    'is:issue',
    'is:open',
    'archived:false',
    'no:assignee',
    `label:"${WANTED_LABELS[0]}","${WANTED_LABELS[1]}"`,
  ];
  if (isValidLogin(owner)) parts.push(`-user:${owner}`);
  return parts.join(' ');
}

function labelNames(item) {
  return (Array.isArray(item.labels) ? item.labels : [])
    .map((label) => String((label && label.name) || label || '').toLowerCase())
    .filter(Boolean);
}

// Owner login from a search result: repository_url ends /repos/{owner}/{repo}.
function resultOwner(item) {
  const url = String(item.repository_url || '');
  const match = url.match(/\/repos\/([^/]+)\/([^/]+)$/);
  return match ? match[1] : '';
}

function resultRepo(item) {
  const url = String(item.repository_url || '');
  const match = url.match(/\/repos\/([^/]+)\/([^/]+)$/);
  return match ? `${match[1]}/${match[2]}` : '';
}

// Filter raw Search API items down to genuine opportunities:
// not a PR, open, unassigned, wanted label present, updated recently,
// not the maintainer's own repo, not archived (when the flag is present),
// de-duplicated, newest first, capped.
function filterOpportunities(items, { owner = '', cap = MAX_OPPORTUNITIES, now = new Date() } = {}) {
  const limit = Math.max(1, Math.min(MAX_OPPORTUNITIES, Math.floor(cap) || MAX_OPPORTUNITIES));
  const cutoff = now.getTime() - RECENT_DAYS * 86400000;
  const seen = new Set();
  const kept = [];
  for (const item of Array.isArray(items) ? items : []) {
    if (!item || item.pull_request) continue;
    if (item.state && item.state !== 'open') continue;
    if (Array.isArray(item.assignees) && item.assignees.length > 0) continue;
    if (item.assignee) continue;
    const labels = labelNames(item);
    if (!WANTED_LABELS.some((wanted) => labels.includes(wanted))) continue;
    const updated = Date.parse(item.updated_at || '');
    if (!Number.isFinite(updated) || updated < cutoff) continue;
    const repoOwner = resultOwner(item);
    if (owner && repoOwner.toLowerCase() === String(owner).toLowerCase()) continue;
    if (item.repository && item.repository.archived) continue;
    const key = String(item.html_url || item.id || '');
    if (!key || seen.has(key)) continue;
    seen.add(key);
    kept.push({
      title: String(item.title || '(untitled)').slice(0, 200),
      url: typeof item.html_url === 'string' && /^https:\/\/github\.com\//.test(item.html_url)
        ? item.html_url
        : '',
      repo: resultRepo(item),
      labels: labels.filter((label) => WANTED_LABELS.includes(label)),
      updatedAt: item.updated_at,
      comments: Number.isInteger(item.comments) ? item.comments : 0,
    });
  }
  kept.sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
  return kept.slice(0, limit);
}

module.exports = {
  MAX_OPPORTUNITIES,
  RECENT_DAYS,
  WANTED_LABELS,
  isValidLogin,
  buildContributionQuery,
  filterOpportunities,
};
