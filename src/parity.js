'use strict';

// Parity-plus helpers: dependency-bot PRs, merge conflicts, and release
// notes drafting. Pure functions over API metadata — no contributor code
// is ever read from disk or executed.

const DEPENDENCY_AUTHORS = new Set(['dependabot[bot]', 'dependabot', 'renovate[bot]', 'renovate']);
const DEPENDENCY_BRANCH = /^(dependabot|renovate)\//i;
const DEPENDENCY_FILES = /(^|\/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|Pipfile(\.lock)?|pyproject\.toml|poetry\.lock|Gemfile(\.lock)?|go\.(mod|sum)|Cargo\.(toml|lock)|composer\.(json|lock)|pom\.xml|build\.gradle(\.kts)?|\.github\/dependabot\.ya?ml|renovate\.json5?)$/i;

function isDependencyPr(pr) {
  if (!pr) return false;
  const login = pr.user && typeof pr.user.login === 'string' ? pr.user.login.toLowerCase() : '';
  if (DEPENDENCY_AUTHORS.has(login)) return true;
  const ref = pr.head && typeof pr.head.ref === 'string' ? pr.head.ref : '';
  return DEPENDENCY_BRANCH.test(ref);
}

function dependencyFiles(files) {
  return (files || [])
    .map((f) => (f && typeof f.filename === 'string' ? f.filename : ''))
    .filter((name) => DEPENDENCY_FILES.test(name));
}

// GitHub reports mergeable=null while it computes, false when the PR has
// conflicts; mergeable_state 'dirty' is the same signal. Only an explicit
// conflict signal counts — never guess from a pending/null value.
function isConflicted(pr) {
  if (!pr) return false;
  return pr.mergeable === false || pr.mergeable_state === 'dirty';
}

const RELEASE_GROUPS = [
  ['features', '✨ Features', /\b(feat|feature|add|new|implement|support)\b/i, ['enhancement', 'feature']],
  ['fixes', '🐛 Fixes', /\b(fix|bug|patch|hotfix|regression|crash)\b/i, ['bug', 'fix']],
  ['security', '🛡️ Security', /\b(security|vulnerab|cve|xss|sqli|ssrf|auth)\b/i, ['security']],
  ['docs', '📚 Documentation', /\b(docs?|readme|documentation|typo)\b/i, ['documentation', 'docs']],
];

function classifyReleasePr(pr) {
  const labels = (pr.labels || []).map((l) => String(l.name || l).toLowerCase());
  for (const [key, , , labelNames] of RELEASE_GROUPS) {
    if (labels.some((l) => labelNames.includes(l))) return key;
  }
  const title = String(pr.title || '');
  for (const [key, , pattern] of RELEASE_GROUPS) {
    if (pattern.test(title)) return key;
  }
  return 'other';
}

// Group recently merged PRs into a release-notes draft. Draft only — the
// maintainer edits and publishes; the bot never creates a release.
function groupReleaseNotes(mergedPrs) {
  const groups = { features: [], fixes: [], security: [], docs: [], other: [] };
  for (const pr of mergedPrs || []) {
    if (!pr || !pr.merged_at) continue;
    groups[classifyReleasePr(pr)].push(pr);
  }
  return groups;
}

module.exports = {
  isDependencyPr,
  dependencyFiles,
  isConflicted,
  classifyReleasePr,
  groupReleaseNotes,
  RELEASE_GROUPS,
};
