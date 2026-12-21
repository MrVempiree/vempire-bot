'use strict';

// Parse + gate Node's built-in test coverage output
// (`node --experimental-test-coverage --test`). Zero dependencies; the
// table format is the one Node 20/22/24 print:
//
//   ℹ file       | line % | branch % | funcs % | uncovered lines
//   ℹ  bot.js    |  92.66 |    75.19 |   57.14 | 136-142
//   ℹ all files  |  94.93 |    78.27 |   79.92 |

const ROW_RE = /^\W{0,3}\s*(.+?)\s*\|\s*([\d.]+)?\s*\|\s*([\d.]+)?\s*\|\s*([\d.]+)?\s*\|?\s*(.*?)\s*$/;

function parseNodeCoverage(text) {
  const files = [];
  let totals = null;
  let inReport = false;
  for (const rawLine of String(text || '').split('\n')) {
    const line = rawLine.replace(/^ℹ\s?/, '');
    if (/start of coverage report/.test(line)) { inReport = true; continue; }
    if (/end of coverage report/.test(line)) break;
    if (!inReport && !line.includes('|')) continue;
    if (/^-+$/.test(line.trim()) || /file\s*\|\s*line %/.test(line)) continue;
    const m = line.match(ROW_RE);
    if (!m) continue;
    const [, name, linePct, branchPct, funcsPct, uncovered] = m;
    const row = {
      file: name.trim(),
      linePct: linePct === undefined ? null : Number(linePct),
      branchPct: branchPct === undefined ? null : Number(branchPct),
      funcsPct: funcsPct === undefined ? null : Number(funcsPct),
      uncoveredLines: (uncovered || '').trim(),
    };
    if (row.file === 'all files') totals = row;
    else if (row.linePct !== null && /\.[a-z]+$/i.test(row.file)) files.push(row);
  }
  return { files, totals };
}

const DEFAULT_THRESHOLDS = { lines: 85, branches: 65, functions: 65 };

/** Compare parsed totals against thresholds. Missing data fails closed. */
function evaluateCoverage(report, thresholds = {}) {
  const limits = { ...DEFAULT_THRESHOLDS };
  for (const key of Object.keys(limits)) {
    const v = Number(thresholds[key]);
    if (Number.isFinite(v) && v >= 0 && v <= 100) limits[key] = v;
  }
  const totals = report && report.totals;
  if (!totals) {
    return { pass: false, thresholds: limits, failures: ['no coverage totals found in output'], totals: null };
  }
  const actual = { lines: totals.linePct, branches: totals.branchPct, functions: totals.funcsPct };
  const failures = [];
  for (const key of Object.keys(limits)) {
    if (actual[key] === null || actual[key] === undefined || Number.isNaN(actual[key])) {
      failures.push(`${key} coverage missing`);
    } else if (actual[key] < limits[key]) {
      failures.push(`${key} coverage ${actual[key].toFixed(2)}% is below the ${limits[key]}% gate`);
    }
  }
  return { pass: failures.length === 0, thresholds: limits, actual, failures, totals };
}

function formatCoverageSummary(evaluation) {
  if (!evaluation || !evaluation.totals) return 'Coverage: no totals found (gate FAILED).';
  const { actual, thresholds, pass, failures } = evaluation;
  const lines = [
    `Coverage: lines ${actual.lines.toFixed(2)}% (gate ${thresholds.lines}%), `
    + `branches ${actual.branches.toFixed(2)}% (gate ${thresholds.branches}%), `
    + `functions ${actual.functions.toFixed(2)}% (gate ${thresholds.functions}%) — ${pass ? 'PASS' : 'FAIL'}`,
  ];
  for (const failure of failures) lines.push(`  - ${failure}`);
  return lines.join('\n');
}

module.exports = { parseNodeCoverage, evaluateCoverage, formatCoverageSummary, DEFAULT_THRESHOLDS };
