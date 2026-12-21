'use strict';
// Deterministic fuzz / property tests for the developer-tool modules.
// A seeded PRNG (mulberry32) keeps every run reproducible: a failure here
// replays identically locally and in CI. Properties asserted are the ones
// callers rely on: never throw on hostile input, output stays
// JSON-serialisable, and structural invariants hold.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { extractSymbols, extractImports, buildIndex, searchSymbols, blastRadius } = require('../src/repo-index');
const { toSarif, validateSarifShape } = require('../src/sarif');
const { parseCodeowners, matchPattern, ownersForPath, labelsForPath } = require('../src/owners');
const { prioritizeFiles, chunkFiles, coverageReport, buildReviewPlan } = require('../src/review-plan');
const { parseNodeCoverage, evaluateCoverage } = require('../src/coverage-report');
const { parseArgs, exitCodeFor } = require('../src/cli');
const { analyzePullRequest } = require('../src/security-scan');

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ALPHABET = 'abcXYZ_$012 \n\t(){}[]<>=!&|+-*/\'"`.,:;@#\\~^%functionclassconstrequireimportmodule.exportsdef';
function randomText(rand, maxLen = 400) {
  const len = Math.floor(rand() * maxLen);
  let out = '';
  for (let i = 0; i < len; i += 1) out += ALPHABET[Math.floor(rand() * ALPHABET.length)];
  return out;
}
function randomPath(rand) {
  const parts = ['src', 'auth', 'tests', '.github', 'workflows', 'docs', '..', '.', 'a b', ''];
  const file = ['x.js', 'login.ts', 'README.md', 'ci.yml', 'a.test.js', '.env', ''][Math.floor(rand() * 7)];
  return [...Array.from({ length: Math.floor(rand() * 3) }, () => parts[Math.floor(rand() * parts.length)]), file].join('/');
}
const JUNK = [null, undefined, 0, NaN, Infinity, '', {}, [], [null], { path: 1 }, 'x'.repeat(5000)];

test('fuzz: repo-index never throws and stays serialisable', () => {
  const rand = mulberry32(0xC0FFEE);
  for (let i = 0; i < 300; i += 1) {
    const files = Array.from({ length: Math.floor(rand() * 6) }, () => ({
      path: randomPath(rand) || 'x.js',
      content: randomText(rand),
    }));
    const index = buildIndex(files);
    assert.doesNotThrow(() => JSON.stringify(index));
    for (const sym of index.symbols) {
      assert.ok(sym.line >= 1 && typeof sym.name === 'string' && sym.name.length > 0);
    }
    const blast = blastRadius(index, files.map((f) => f.path), { maxDepth: rand() * 30 - 5 });
    assert.equal(blast.totalAffected, blast.affected.length);
    assert.ok(blast.affected.every((a) => a.depth >= 1));
    assert.ok(Array.isArray(searchSymbols(index, randomText(rand, 10))));
    assert.ok(Array.isArray(extractSymbols(randomText(rand))));
    assert.ok(Array.isArray(extractImports(randomText(rand))));
  }
  for (const junk of JUNK) {
    assert.doesNotThrow(() => buildIndex(junk));
    assert.doesNotThrow(() => blastRadius(junk, junk));
    assert.doesNotThrow(() => searchSymbols(junk, junk));
  }
});

test('fuzz: sarif output is always valid-shaped', () => {
  const rand = mulberry32(42);
  const severities = ['low', 'medium', 'high', 'critical', 'bogus', null, 7];
  for (let i = 0; i < 200; i += 1) {
    const findings = Array.from({ length: Math.floor(rand() * 8) }, () => ({
      path: rand() < 0.2 ? null : randomPath(rand),
      line: [null, 0, -3, 1.5, Math.floor(rand() * 1000)][Math.floor(rand() * 5)],
      id: randomText(rand, 20),
      severity: severities[Math.floor(rand() * severities.length)],
      message: randomText(rand, 120),
    }));
    const sarif = toSarif(findings);
    assert.deepEqual(validateSarifShape(sarif), []);
    assert.doesNotThrow(() => JSON.stringify(sarif));
  }
  for (const junk of JUNK) assert.deepEqual(validateSarifShape(toSarif(junk)), []);
});

test('fuzz: CODEOWNERS parsing and matching never throw', () => {
  const rand = mulberry32(7);
  for (let i = 0; i < 300; i += 1) {
    const { rules, invalid } = parseCodeowners(randomText(rand));
    assert.ok(Array.isArray(rules) && Array.isArray(invalid));
    for (const rule of rules) assert.ok(rule.owners.length >= 1);
    assert.ok(Array.isArray(ownersForPath(rules, randomPath(rand))));
    assert.equal(typeof matchPattern(randomText(rand, 30), randomPath(rand)), 'boolean');
    assert.ok(Array.isArray(labelsForPath(randomPath(rand))));
  }
  for (const junk of JUNK) {
    assert.doesNotThrow(() => parseCodeowners(junk));
    assert.doesNotThrow(() => ownersForPath(junk, junk));
  }
});

test('fuzz: review plan invariants hold (sorted, chunks cover all, coverage sane)', () => {
  const rand = mulberry32(1234);
  for (let i = 0; i < 200; i += 1) {
    const files = Array.from({ length: Math.floor(rand() * 15) }, (_, n) => ({
      filename: `${randomPath(rand) || 'x'}-${n}.js`,
      additions: Math.floor(rand() * 2000) - 100,
      deletions: Math.floor(rand() * 500),
      status: ['modified', 'added', 'removed', null][Math.floor(rand() * 4)],
    }));
    const prioritized = prioritizeFiles(files);
    for (let j = 1; j < prioritized.length; j += 1) {
      assert.ok(prioritized[j - 1].score >= prioritized[j].score, 'sorted by score desc');
    }
    const chunks = chunkFiles(prioritized, { maxFiles: 1 + Math.floor(rand() * 5), maxLines: 1 + Math.floor(rand() * 1000) });
    assert.equal(chunks.flatMap((c) => c.paths).length, prioritized.length, 'every file in exactly one chunk');
    const reviewed = prioritized.filter(() => rand() < 0.5).map((f) => f.path);
    const coverage = coverageReport(files, reviewed);
    assert.ok(coverage.fileCoveragePct >= 0 && coverage.fileCoveragePct <= 100);
    assert.equal(coverage.reviewedFiles + coverage.uncovered.length, coverage.totalFiles);
    assert.doesNotThrow(() => JSON.stringify(buildReviewPlan(files)));
  }
  for (const junk of JUNK) {
    assert.doesNotThrow(() => prioritizeFiles(junk));
    assert.doesNotThrow(() => coverageReport(junk, junk));
  }
});

test('fuzz: coverage parser + gate fail closed on garbage', () => {
  const rand = mulberry32(99);
  for (let i = 0; i < 200; i += 1) {
    const report = parseNodeCoverage(randomText(rand, 600));
    const evaluation = evaluateCoverage(report, { lines: rand() * 200 - 50 });
    assert.equal(typeof evaluation.pass, 'boolean');
    if (!report.totals) assert.equal(evaluation.pass, false);
  }
});

test('fuzz: cli arg parsing and scanner tolerate hostile input', () => {
  const rand = mulberry32(2026);
  for (let i = 0; i < 300; i += 1) {
    const argv = Array.from({ length: Math.floor(rand() * 6) }, () => randomText(rand, 15).trim());
    const parsed = parseArgs(argv);
    assert.ok(parsed.error || parsed.command === null || typeof parsed.command === 'string');
    assert.ok([0, 1].includes(exitCodeFor([{ severity: randomText(rand, 8) }], 'high')));
    const result = analyzePullRequest([{
      filename: randomPath(rand),
      patch: randomText(rand, 600),
      additions: Math.floor(rand() * 100),
      deletions: 0,
      status: 'modified',
    }]);
    assert.ok(result.score >= 0 && result.score <= 100);
    assert.ok(Array.isArray(result.findings));
  }
});
