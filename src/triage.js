'use strict';

const { titleSimilarity, relatedByKeywords } = require('./similarity');

function sizeLabel(totalLines, prefix = 'size/') {
  const n = Math.max(0, Number(totalLines) || 0);
  let size = 'XXL';
  if (n <= 10) size = 'XS';
  else if (n <= 50) size = 'S';
  else if (n <= 200) size = 'M';
  else if (n <= 500) size = 'L';
  else if (n <= 1000) size = 'XL';
  return `${prefix}${size}`;
}

const CATEGORY_RULES = [
  {
    category: 'security',
    regex: /\b(vulnerab\w*|xss|sql\s*injection|sqli|ssrf|csrf|rce|remote code|auth(?:entication)? bypass|privilege escalation|cve-\d|exploit|security|injection|idor|path traversal|secret leak|credential leak)\b/i,
  },
  {
    category: 'bug',
    regex: /\b(bug|crash\w*|error|exception|fails?|failing|broken|regression|not working|stack ?trace|undefined is not|cannot read|throws?)\b/i,
  },
  {
    category: 'docs',
    regex: /\b(documentation|docs?|readme|typo|spelling|example code|tutorial|guide)\b/i,
  },
  {
    category: 'enhancement',
    regex: /\b(feature request|enhancement|would be nice|please add|support for|proposal)\b/i,
  },
  {
    category: 'question',
    regex: /(\?\s*$|\bhow (?:do|can|to)\b|\bwhy\b|\bwhat is\b|\bquestion\b)/im,
  },
];

function classifyIssue(title, body) {
  const text = `${title || ''}\n${body || ''}`;
  for (const rule of CATEGORY_RULES) {
    if (rule.regex.test(text)) return rule.category;
  }
  return 'other';
}

// Only suggest labels that already exist in the repository.
function suggestLabels(category, config, existingLabels) {
  const wanted = [];
  if (category === 'security') wanted.push(config.labels.security);
  else if (category === 'bug') wanted.push(config.labels.bug);
  else if (category === 'docs') wanted.push(config.labels.docs);
  else if (category === 'question') wanted.push(config.labels.question);
  else if (category === 'enhancement') wanted.push(config.labels.enhancement);
  const existing = new Map((existingLabels || []).map((l) => [String(l.name || l).toLowerCase(), String(l.name || l)]));
  return wanted.filter((name) => existing.has(name.toLowerCase())).map((name) => existing.get(name.toLowerCase()));
}

const REPRO_CHECKS = [
  { id: 'steps', label: 'steps to reproduce', regex: /\b(steps? to reproduce|reproduc\w*|when i|after i|1\.\s)/i },
  { id: 'expected', label: 'expected behaviour', regex: /\b(expected|should have|supposed to)\b/i },
  { id: 'actual', label: 'actual behaviour / error output', regex: /\b(actual|instead|error|exception|stack ?trace|got this)\b/i },
  { id: 'version', label: 'version', regex: /\b(version|v?\d+\.\d+\.\d+)\b/i },
  { id: 'environment', label: 'environment (OS / runtime)', regex: /\b(windows|macos|linux|ubuntu|android|ios|node|python|browser|chrome|firefox)\b/i },
];

function missingReproDetails(category, body) {
  if (category !== 'bug' && category !== 'security') return [];
  const text = body || '';
  // A long, detailed body is assumed to contain the details even if the
  // exact keywords are missing.
  if (text.length >= 800) return [];
  return REPRO_CHECKS.filter((check) => !check.regex.test(text)).map((check) => check.label);
}

function findDuplicateHint(title, issues, excludeNumber) {
  let best = null;
  for (const issue of issues || []) {
    if (!issue || issue.number === excludeNumber) continue;
    const score = titleSimilarity(title, issue.title || '');
    if (score >= 0.5 && (!best || score > best.score)) best = { issue, score };
  }
  return best;
}

function relatedIssues(title, body, issues, excludeNumber) {
  return relatedByKeywords(`${title || ''} ${body || ''}`, issues, { excludeNumber, limit: 3, minShared: 2 });
}

function isStale(updatedAt, now, staleDays) {
  const updated = Date.parse(updatedAt);
  if (!Number.isFinite(updated)) return false;
  const ageMs = now.getTime() - updated;
  return ageMs >= staleDays * 24 * 60 * 60 * 1000;
}

module.exports = {
  sizeLabel,
  classifyIssue,
  suggestLabels,
  missingReproDetails,
  findDuplicateHint,
  relatedIssues,
  isStale,
};
