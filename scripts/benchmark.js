'use strict';

// Scanner benchmark: runs analyzePullRequest over the labelled corpus in
// benchmark/corpus.json and reports precision / recall / F1 overall and
// per rule. Each case is a snippet whose expected line-finding ids are
// known; a dummy test file is added so the no-tests meta-finding does not
// pollute the measurement.
//
//   node scripts/benchmark.js           human-readable report
//   node scripts/benchmark.js --json    machine-readable report
//
// Exit code is 1 when precision or recall drops below the thresholds
// (default 0.90 each; override with --min-precision / --min-recall).

const fs = require('node:fs');
const path = require('node:path');
const { analyzePullRequest } = require('../src/security-scan');

function fileFromLines(filename, lines) {
  const patch = [`@@ -1,1 +1,${lines.length} @@`, ...lines.map((l) => `+${l}`)].join('\n');
  return { filename, patch, additions: lines.length, deletions: 0, status: 'modified' };
}

function runCase(testCase) {
  const codeLines = String(testCase.code || '').split('\n');
  const files = [fileFromLines(testCase.path || 'src/case.js', codeLines)];
  if (!testCase.noTestFile) {
    files.push(fileFromLines('tests/case.test.js', ['test("case", () => {});']));
  }
  const result = analyzePullRequest(files, testCase.options);
  return result.findings.filter((f) => f.line !== null).map((f) => f.id);
}

// Multiset diff: returns { tp, fp: [...ids], fn: [...ids] }.
function diffIds(expected, actual) {
  const remaining = [...actual];
  const fn = [];
  let tp = 0;
  for (const id of expected) {
    const idx = remaining.indexOf(id);
    if (idx === -1) fn.push(id);
    else { remaining.splice(idx, 1); tp += 1; }
  }
  return { tp, fp: remaining, fn };
}

function metrics(tp, fp, fn) {
  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  return { tp, fp, fn, precision, recall, f1 };
}

function runBenchmark(corpus) {
  const cases = Array.isArray(corpus.cases) ? corpus.cases : [];
  const perRule = new Map();
  const bump = (id, key) => {
    if (!perRule.has(id)) perRule.set(id, { tp: 0, fp: 0, fn: 0 });
    perRule.get(id)[key] += 1;
  };
  let tp = 0; let fp = 0; let fn = 0; let exact = 0;
  let positives = 0; let negatives = 0;
  const mismatches = [];

  for (const testCase of cases) {
    const expected = Array.isArray(testCase.expect) ? testCase.expect : [];
    if (expected.length > 0) positives += 1; else negatives += 1;
    const actual = runCase(testCase);
    const diff = diffIds(expected, actual);
    tp += diff.tp; fp += diff.fp.length; fn += diff.fn.length;
    for (let i = 0; i < diff.tp; i += 1) { /* counted below per id */ }
    const matched = [...expected];
    for (const id of diff.fn) matched.splice(matched.indexOf(id), 1);
    for (const id of matched) bump(id, 'tp');
    for (const id of diff.fp) bump(id, 'fp');
    for (const id of diff.fn) bump(id, 'fn');
    if (diff.fp.length === 0 && diff.fn.length === 0) exact += 1;
    else mismatches.push({ id: testCase.id, expected, actual, fp: diff.fp, fn: diff.fn });
  }

  const perRuleMetrics = {};
  for (const [id, counts] of [...perRule.entries()].sort()) {
    perRuleMetrics[id] = metrics(counts.tp, counts.fp, counts.fn);
  }
  return {
    cases: cases.length,
    positives,
    negatives,
    exactCases: exact,
    overall: metrics(tp, fp, fn),
    perRule: perRuleMetrics,
    mismatches,
  };
}

function fmt(n) { return n.toFixed(4); }

function main(argv) {
  const corpusPath = path.join(__dirname, '..', 'benchmark', 'corpus.json');
  const corpus = JSON.parse(fs.readFileSync(corpusPath, 'utf8'));
  const report = runBenchmark(corpus);

  const argValue = (name, fallback) => {
    const hit = argv.find((a) => a.startsWith(`${name}=`));
    return hit ? Number(hit.split('=')[1]) : fallback;
  };
  const minPrecision = argValue('--min-precision', 0.9);
  const minRecall = argValue('--min-recall', 0.9);

  if (argv.includes('--json')) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`Scanner benchmark — ${report.cases} cases (${report.positives} positive, ${report.negatives} negative), ${report.exactCases} exact`);
    console.log(`Overall: TP=${report.overall.tp} FP=${report.overall.fp} FN=${report.overall.fn} `
      + `precision=${fmt(report.overall.precision)} recall=${fmt(report.overall.recall)} F1=${fmt(report.overall.f1)}`);
    console.log('');
    console.log('Per rule (tp/fp/fn, precision, recall):');
    for (const [id, m] of Object.entries(report.perRule)) {
      console.log(`  ${id.padEnd(36)} ${m.tp}/${m.fp}/${m.fn}  P=${fmt(m.precision)} R=${fmt(m.recall)}`);
    }
    if (report.mismatches.length > 0) {
      console.log('');
      console.log('Mismatches:');
      for (const m of report.mismatches) {
        console.log(`  ${m.id}: expected [${m.expected.join(', ')}] got [${m.actual.join(', ')}]`);
      }
    }
  }

  if (report.overall.precision < minPrecision || report.overall.recall < minRecall) {
    console.error(`FAIL: precision/recall below threshold (${minPrecision}/${minRecall})`);
    process.exitCode = 1;
  }
}

if (require.main === module) main(process.argv.slice(2));

module.exports = { runBenchmark, runCase, diffIds, metrics };
