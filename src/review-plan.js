'use strict';

// Review planning for large PRs: prioritise files, split them into
// reviewable chunks, and report how much of the change a plan covers.
// Deterministic and explainable — every file carries its score reasons.

const { isTestPath, isCodePath, isDocsPath, isBinaryPath } = require('./diff');
const { labelsForPath, ownersForPath } = require('./owners');

function filePath(file) {
  return String((file && (file.filename || file.path)) || '');
}
function changedLines(file) {
  const explicit = Number(file && (file.additions != null || file.deletions != null
    ? (Number(file.additions) || 0) + (Number(file.deletions) || 0)
    : file.changedLines));
  return Number.isFinite(explicit) && explicit > 0 ? explicit : 0;
}

const SENSITIVE = [
  [30, 'auth/security path', /(^|\/)(auth|login|session|oauth|jwt|password|permission|rbac|acl|security|crypto)(\/|\.|-|_)/i],
  [30, 'payment path', /(^|\/)(payment|billing|checkout|invoice|stripe|paypal|wallet)(\/|\.|-|_)/i],
  [25, 'CI workflow', /^\.github\/workflows\//],
  [20, 'secret-bearing file', /(^|\/)(\.env(\..*)?|.*\.(pem|key|p12))$/i],
  [15, 'database migration/schema', /(^|\/)(migrations?|schema)(\/|\.)/i],
  [12, 'dependency manifest/lockfile', /(^|\/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|go\.(mod|sum)|Cargo\.(toml|lock))$/],
];

/**
 * Score + sort changed files for review. Options:
 *   ownersRules: parsed CODEOWNERS rules (owners attached per file)
 *   dependents:  Map/object path -> number of files importing it
 *                (from repo-index blastRadius/importedBy)
 */
function prioritizeFiles(files, options = {}) {
  const list = (Array.isArray(files) ? files : []).filter((f) => filePath(f));
  const dependents = options.dependents || {};
  const dependentCount = (path) => {
    const v = dependents instanceof Map ? dependents.get(path) : dependents[path];
    return Array.isArray(v) ? v.length : (Number(v) || 0);
  };
  return list.map((file) => {
    const path = filePath(file);
    const lines = changedLines(file);
    const reasons = [];
    let score = 0;
    for (const [points, label, re] of SENSITIVE) {
      if (re.test(path)) { score += points; reasons.push(label); }
    }
    if (isCodePath(path) && !isTestPath(path)) { score += 10; reasons.push('source code'); }
    if (isTestPath(path)) { score += 2; reasons.push('tests'); }
    if (isDocsPath(path)) { score -= 5; reasons.push('documentation'); }
    if (isBinaryPath(path)) { score += 8; reasons.push('binary (cannot diff)'); }
    if (file.status === 'removed') { score += 4; reasons.push('file removed'); }
    if (lines >= 500) { score += 10; reasons.push(`large change (${lines} lines)`); }
    else if (lines >= 100) { score += 5; reasons.push(`medium change (${lines} lines)`); }
    const deps = dependentCount(path);
    if (deps > 0) {
      const points = Math.min(20, deps * 2);
      score += points;
      reasons.push(`${deps} file(s) import it (blast radius)`);
    }
    return {
      path,
      status: file.status || 'modified',
      changedLines: lines,
      score,
      priority: score >= 40 ? 'critical' : score >= 25 ? 'high' : score >= 10 ? 'medium' : 'low',
      reasons,
      labels: labelsForPath(path),
      owners: options.ownersRules ? ownersForPath(options.ownersRules, path) : [],
    };
  }).sort((a, b) => b.score - a.score || b.changedLines - a.changedLines
    || a.path.localeCompare(b.path));
}

/** Greedy chunks in priority order; one oversized file gets its own chunk. */
function chunkFiles(prioritized, options = {}) {
  const maxFiles = Math.max(1, Number(options.maxFiles) || 10);
  const maxLines = Math.max(1, Number(options.maxLines) || 800);
  const chunks = [];
  let current = null;
  for (const file of (Array.isArray(prioritized) ? prioritized : [])) {
    const lines = Number(file.changedLines) || 0;
    if (!current || current.files.length >= maxFiles
      || (current.changedLines + lines > maxLines && current.files.length > 0)) {
      current = { index: chunks.length + 1, files: [], changedLines: 0, oversized: false };
      chunks.push(current);
    }
    current.files.push(file);
    current.changedLines += lines;
    if (lines > maxLines) current.oversized = true;
  }
  return chunks.map((chunk) => ({
    ...chunk,
    paths: chunk.files.map((f) => f.path),
    topPriority: chunk.files.length ? chunk.files[0].priority : 'low',
  }));
}

/** How much of the change a set of reviewed paths covers. */
function coverageReport(files, reviewedPaths) {
  const list = (Array.isArray(files) ? files : []).filter((f) => filePath(f));
  const reviewed = new Set((Array.isArray(reviewedPaths) ? reviewedPaths : []).map(String));
  const byCategory = {};
  let totalLines = 0;
  let reviewedLines = 0;
  const uncovered = [];
  for (const file of list) {
    const path = filePath(file);
    const lines = changedLines(file);
    const category = isTestPath(path) ? 'tests'
      : isDocsPath(path) ? 'docs' : isCodePath(path) ? 'code' : 'other';
    byCategory[category] = byCategory[category] || { files: 0, reviewedFiles: 0, lines: 0, reviewedLines: 0 };
    byCategory[category].files += 1;
    byCategory[category].lines += lines;
    totalLines += lines;
    if (reviewed.has(path)) {
      byCategory[category].reviewedFiles += 1;
      byCategory[category].reviewedLines += lines;
      reviewedLines += lines;
    } else {
      uncovered.push(path);
    }
  }
  const pct = (done, total) => (total === 0 ? 100 : Math.round((done / total) * 1000) / 10);
  return {
    totalFiles: list.length,
    reviewedFiles: list.length - uncovered.length,
    fileCoveragePct: pct(list.length - uncovered.length, list.length),
    totalLines,
    reviewedLines,
    lineCoveragePct: pct(reviewedLines, totalLines),
    byCategory,
    uncovered,
  };
}

/** Full plan: prioritised files + chunks + coverage of the first N chunks. */
function buildReviewPlan(files, options = {}) {
  const prioritized = prioritizeFiles(files, options);
  const chunks = chunkFiles(prioritized, options);
  const firstChunks = Math.max(0, Number(options.coverageChunks) || chunks.length);
  const coveredPaths = chunks.slice(0, firstChunks).flatMap((c) => c.paths);
  return {
    files: prioritized,
    chunks,
    coverage: coverageReport(files, coveredPaths),
    summary: {
      totalFiles: prioritized.length,
      totalLines: prioritized.reduce((s, f) => s + f.changedLines, 0),
      chunkCount: chunks.length,
      byPriority: prioritized.reduce((acc, f) => {
        acc[f.priority] = (acc[f.priority] || 0) + 1;
        return acc;
      }, {}),
    },
  };
}

module.exports = { prioritizeFiles, chunkFiles, coverageReport, buildReviewPlan };
