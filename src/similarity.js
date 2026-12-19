'use strict';

const STOPWORDS = new Set([
  'the', 'a', 'an', 'and', 'or', 'to', 'of', 'in', 'on', 'for', 'with', 'is',
  'are', 'was', 'were', 'be', 'been', 'it', 'this', 'that', 'when', 'after',
  'before', 'not', 'no', 'yes', 'please', 'help', 'issue', 'bug', 'error',
  'problem', 'feature', 'request', 'add', 'fix', 'update', 'change',
]);

function tokenize(text) {
  if (typeof text !== 'string') return [];
  return text
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, ' ')
    .split(/[\s-]+/)
    .filter((word) => word.length >= 3 && !STOPWORDS.has(word));
}

function keywordSet(text) {
  return new Set(tokenize(text));
}

// Jaccard similarity of keyword sets, 0..1.
function titleSimilarity(a, b) {
  const setA = keywordSet(a);
  const setB = keywordSet(b);
  if (setA.size === 0 || setB.size === 0) return 0;
  let shared = 0;
  for (const word of setA) if (setB.has(word)) shared += 1;
  return shared / (setA.size + setB.size - shared);
}

// Rank other issues by keyword overlap with the given text.
function relatedByKeywords(text, issues, options = {}) {
  const limit = options.limit ?? 3;
  const minShared = options.minShared ?? 2;
  const excludeNumber = options.excludeNumber;
  const words = keywordSet(text);
  if (words.size === 0 || !Array.isArray(issues)) return [];
  const scored = [];
  for (const issue of issues) {
    if (!issue || issue.number === excludeNumber) continue;
    const otherWords = keywordSet(`${issue.title || ''} ${issue.body || ''}`);
    let shared = 0;
    for (const word of words) if (otherWords.has(word)) shared += 1;
    if (shared >= minShared) scored.push({ issue, shared });
  }
  scored.sort((a, b) => b.shared - a.shared);
  return scored.slice(0, limit);
}

module.exports = { tokenize, keywordSet, titleSimilarity, relatedByKeywords };
