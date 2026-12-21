'use strict';

// CODEOWNERS parsing + path labelling for review routing. Follows GitHub
// semantics where they matter: the LAST matching pattern wins, a pattern
// without a slash matches at any depth, a trailing slash matches a
// directory subtree, and `*` does not cross `/` while `**` does.

const OWNER_RE = /^(@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\/[A-Za-z0-9._-]+)?|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})$/;

/** Parse CODEOWNERS text into {rules:[{pattern,owners,line}], invalid:[...]}. */
function parseCodeowners(text) {
  const rules = [];
  const invalid = [];
  String(text || '').split('\n').forEach((raw, i) => {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) return;
    const parts = line.split(/\s+/);
    const [pattern, ...owners] = parts;
    const validOwners = owners.filter((o) => OWNER_RE.test(o));
    if (!pattern || validOwners.length === 0) {
      invalid.push({ line: i + 1, text: raw.trim().slice(0, 200) });
      return;
    }
    rules.push({ pattern, owners: validOwners, line: i + 1 });
  });
  return { rules, invalid };
}

function patternToRegExp(pattern) {
  let p = String(pattern || '');
  const dirOnly = p.endsWith('/');
  if (dirOnly) p = p.slice(0, -1);
  const anchored = p.startsWith('/') || p.slice(0, -1).includes('/');
  p = p.replace(/^\//, '');
  let re = '';
  for (let i = 0; i < p.length; i += 1) {
    const ch = p[i];
    if (ch === '*') {
      if (p[i + 1] === '*') { re += '.*'; i += 1; if (p[i + 1] === '/') i += 1; }
      else re += '[^/]*';
    } else if (ch === '?') re += '[^/]';
    else re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  const prefix = anchored ? '^' : '(^|.*/)';
  // A pattern naming a directory also owns everything under it.
  return new RegExp(`${prefix}${re}(/.*)?$`);
}

function matchPattern(pattern, path) {
  if (typeof pattern !== 'string' || typeof path !== 'string' || !path) return false;
  try {
    return patternToRegExp(pattern).test(path.replace(/\\/g, '/').replace(/^\.\//, ''));
  } catch {
    return false;
  }
}

/** Owners for one path (last matching rule wins, as on GitHub). */
function ownersForPath(rules, path) {
  let owners = [];
  for (const rule of (Array.isArray(rules) ? rules : [])) {
    if (rule && matchPattern(rule.pattern, path)) owners = rule.owners || [];
  }
  return [...owners];
}

/** Rank suggested reviewers across changed paths by files owned. */
function suggestReviewers(rules, paths) {
  const counts = new Map();
  const unowned = [];
  for (const path of (Array.isArray(paths) ? paths : [])) {
    const owners = ownersForPath(rules, path);
    if (owners.length === 0) { unowned.push(path); continue; }
    for (const owner of owners) counts.set(owner, (counts.get(owner) || 0) + 1);
  }
  return {
    reviewers: [...counts.entries()]
      .map(([owner, files]) => ({ owner, files }))
      .sort((a, b) => b.files - a.files || a.owner.localeCompare(b.owner)),
    unowned,
  };
}

const LABEL_RULES = [
  ['ci', /^\.github\/workflows\//],
  ['dependencies', /(^|\/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|go\.(mod|sum)|Cargo\.(toml|lock)|Gemfile(\.lock)?|composer\.(json|lock))$/],
  ['security', /(^|\/)(auth|login|session|oauth|jwt|password|permission|rbac|acl|security|crypto)(\/|\.|-|_)/i],
  ['payments', /(^|\/)(payment|billing|checkout|invoice|stripe|paypal|wallet)(\/|\.|-|_)/i],
  ['database', /(^|\/)(migrations?|schema|models?)(\/|\.)/i],
  ['tests', /(^|\/)(tests?|__tests__|spec|fixtures?)(\/|$)|(\.|_|-)(test|spec)\.[a-z0-9]+$/i],
  ['documentation', /\.(md|mdx|rst|txt|adoc)$/i],
  ['frontend', /\.(tsx|jsx|vue|svelte|css|scss|html)$/i],
  ['infrastructure', /(^|\/)(Dockerfile|docker-compose[^/]*\.ya?ml|terraform|\.github)(\/|$)/],
];

/** Deterministic area labels for a path (suggestions only). */
function labelsForPath(path) {
  if (typeof path !== 'string' || !path) return [];
  const p = path.replace(/\\/g, '/');
  return LABEL_RULES.filter(([, re]) => re.test(p)).map(([label]) => label);
}

function labelsForPaths(paths) {
  const counts = new Map();
  for (const path of (Array.isArray(paths) ? paths : [])) {
    for (const label of labelsForPath(path)) counts.set(label, (counts.get(label) || 0) + 1);
  }
  return [...counts.entries()].map(([label, files]) => ({ label, files }))
    .sort((a, b) => b.files - a.files || a.label.localeCompare(b.label));
}

module.exports = {
  parseCodeowners, matchPattern, ownersForPath, suggestReviewers, labelsForPath, labelsForPaths,
};
