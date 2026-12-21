'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { extractSymbols, extractImports, buildIndex, searchSymbols, blastRadius } = require('../src/repo-index');
const { toSarif, validateSarifShape, levelFor } = require('../src/sarif');
const { parseCodeowners, matchPattern, ownersForPath, suggestReviewers, labelsForPath } = require('../src/owners');
const { prioritizeFiles, chunkFiles, coverageReport, buildReviewPlan } = require('../src/review-plan');
const { parseNodeCoverage, evaluateCoverage, formatCoverageSummary } = require('../src/coverage-report');
const cli = require('../src/cli');

const SAMPLE = [
  { path: 'src/util.js', content: 'function helper() { return 1; }\nmodule.exports = { helper };\n' },
  { path: 'src/auth/login.js', content: "const { helper } = require('../util');\nasync function login() { return helper(); }\nmodule.exports = { login };\n" },
  { path: 'src/app.js', content: "import { login } from './auth/login.js';\nconst start = () => login();\n" },
  { path: 'README.md', content: '# hi\n' },
];

test('repo-index extracts symbols, exports and imports', () => {
  const symbols = extractSymbols(SAMPLE[1].content, 'src/auth/login.js');
  assert.deepEqual(symbols.map((s) => [s.name, s.kind, s.exported]), [['login', 'function', true]]);
  assert.deepEqual(extractImports(SAMPLE[2].content), [{ specifier: './auth/login.js', kind: 'import' }]);
  assert.deepEqual(extractSymbols('class Foo {}\nconst bar = async (x) => x;\n', 'a.js').map((s) => s.name), ['Foo', 'bar']);
  assert.deepEqual(extractSymbols(null), []);
  assert.deepEqual(extractImports(undefined), []);
});

test('repo-index resolves imports, reverse edges, calls and blast radius', () => {
  const index = buildIndex(SAMPLE);
  assert.deepEqual(index.imports['src/auth/login.js'], ['src/util.js']);
  assert.deepEqual(index.importedBy['src/util.js'], ['src/auth/login.js']);
  assert.ok(index.callEdges.some((e) => e.fromSymbol === 'login' && e.toSymbol === 'helper'));
  const blast = blastRadius(index, ['src/util.js']);
  assert.deepEqual(blast.directDependents, ['src/auth/login.js']);
  assert.equal(blast.totalAffected, 2); // login.js + app.js transitively
  assert.equal(blastRadius(index, ['src/util.js'], { maxDepth: 1 }).totalAffected, 1);
  assert.deepEqual(searchSymbols(index, 'log').map((s) => s.name), ['login']);
  assert.deepEqual(buildIndex(null).files, []);
});

test('sarif export is valid-shaped, levelled and redacted', () => {
  const sarif = toSarif([
    { path: 'src/a.js', line: 3, id: 'dynamic-eval', severity: 'high', message: 'eval used' },
    { path: null, line: null, id: 'no-tests', severity: 'medium', message: 'no tests' },
    { path: '/abs/../src/b.js', line: 1, id: 'secret-x', severity: 'critical', message: 'key ghp_1234567890abcdefghijklmnopqrstuv leaked' },
  ], { version: '0.7.0' });
  assert.deepEqual(validateSarifShape(sarif), []);
  const [first, second, third] = sarif.runs[0].results;
  assert.equal(first.level, 'error');
  assert.equal(first.locations[0].physicalLocation.region.startLine, 3);
  assert.equal(second.locations, undefined);
  assert.equal(third.locations[0].physicalLocation.artifactLocation.uri, 'abs/src/b.js');
  assert.ok(!JSON.stringify(sarif).includes('ghp_1234567890'));
  assert.equal(sarif.runs[0].tool.driver.rules.length, 3);
  assert.equal(levelFor('low'), 'note');
  assert.equal(levelFor('bogus'), 'warning');
  assert.deepEqual(validateSarifShape(null), ['not an object']);
  assert.ok(validateSarifShape({ version: '1', runs: [] }).length >= 2);
});

test('CODEOWNERS parse: last match wins, invalid lines collected', () => {
  const { rules, invalid } = parseCodeowners([
    '# comment', '* @org/all', 'src/auth/ @alice @org/security',
    '*.md @docs-team', 'broken-line-without-owner', 'src/** @bob # trailing',
  ].join('\n'));
  assert.equal(invalid.length, 1);
  assert.deepEqual(ownersForPath(rules, 'src/auth/login.js'), ['@bob']); // later src/** wins
  assert.deepEqual(ownersForPath(rules, 'README.md'), ['@docs-team']);
  assert.deepEqual(ownersForPath(rules, 'other/x.js'), ['@org/all']);
  assert.equal(matchPattern('*.js', 'a/b/c.js'), true);
  assert.equal(matchPattern('/src/*.js', 'src/a/b.js'), false);
  assert.equal(matchPattern('docs/', 'docs/guide.md'), true);
  const { reviewers, unowned } = suggestReviewers(rules, ['README.md', 'src/a.js']);
  assert.equal(reviewers[0].files, 1);
  assert.deepEqual(unowned, []);
  assert.deepEqual(parseCodeowners(null), { rules: [], invalid: [] });
});

test('path labels are deterministic', () => {
  assert.ok(labelsForPath('.github/workflows/ci.yml').includes('ci'));
  assert.ok(labelsForPath('src/auth/login.js').includes('security'));
  assert.ok(labelsForPath('tests/a.test.js').includes('tests'));
  assert.deepEqual(labelsForPath(''), []);
  assert.deepEqual(labelsForPath(null), []);
});

test('review plan prioritises sensitive code, chunks and reports coverage', () => {
  const files = [
    { filename: 'README.md', additions: 5, deletions: 0 },
    { filename: 'src/auth/login.js', additions: 50, deletions: 10 },
    { filename: 'src/util.js', additions: 900, deletions: 0 },
    { filename: 'tests/util.test.js', additions: 20, deletions: 0 },
  ];
  const prioritized = prioritizeFiles(files, { dependents: { 'src/util.js': ['a', 'b', 'c'] } });
  assert.equal(prioritized[0].path, 'src/auth/login.js');
  assert.ok(prioritized[0].reasons.includes('auth/security path'));
  assert.equal(prioritized[prioritized.length - 1].path, 'README.md');
  const chunks = chunkFiles(prioritized, { maxFiles: 2, maxLines: 100 });
  assert.ok(chunks.length >= 3);
  assert.ok(chunks.some((c) => c.oversized)); // 900-line util.js
  const coverage = coverageReport(files, ['src/auth/login.js', 'README.md']);
  assert.equal(coverage.fileCoveragePct, 50);
  assert.deepEqual(coverage.uncovered.sort(), ['src/util.js', 'tests/util.test.js']);
  assert.equal(coverage.byCategory.code.files, 2);
  const plan = buildReviewPlan(files, { maxFiles: 2, maxLines: 100, coverageChunks: 1 });
  assert.equal(plan.summary.totalFiles, 4);
  assert.ok(plan.coverage.reviewedFiles >= 1);
  assert.deepEqual(prioritizeFiles(null), []);
  assert.deepEqual(chunkFiles(null), []);
});

test('coverage report parses Node table and gates honestly', () => {
  const text = [
    'ℹ start of coverage report',
    'ℹ file | line % | branch % | funcs % | uncovered lines',
    'ℹ  bot.js | 92.66 | 75.19 | 57.14 | 136-142',
    'ℹ all files | 94.93 | 78.27 | 79.92 | ',
    'ℹ end of coverage report',
  ].join('\n');
  const report = parseNodeCoverage(text);
  assert.equal(report.files.length, 1);
  assert.equal(report.totals.linePct, 94.93);
  assert.equal(evaluateCoverage(report).pass, true);
  const strict = evaluateCoverage(report, { lines: 99 });
  assert.equal(strict.pass, false);
  assert.match(strict.failures[0], /below the 99% gate/);
  assert.equal(evaluateCoverage(parseNodeCoverage('nothing')).pass, false); // fail closed
  assert.match(formatCoverageSummary(evaluateCoverage(report)), /PASS/);
});

test('cli parseArgs validates commands and flags', () => {
  assert.equal(cli.parseArgs(['scan', 'src', '--json']).format, 'json');
  assert.equal(cli.parseArgs(['scan', 'src', '--fail-on=critical']).failOn, 'critical');
  assert.match(cli.parseArgs(['bogus', 'src']).error, /unknown command/);
  assert.match(cli.parseArgs(['scan', 'src', '--nope']).error, /unknown option/);
  assert.match(cli.parseArgs(['index', 'src', '--sarif']).error, /only supported for scan/);
  assert.equal(cli.exitCodeFor([{ severity: 'medium' }], 'high'), 0);
  assert.equal(cli.exitCodeFor([{ severity: 'critical' }], 'high'), 1);
  assert.equal(cli.exitCodeFor([{ severity: 'critical' }], 'none'), 0);
});

test('cli scan/index/plan on a temp tree with exit codes', () => {
  // Temp tree OUTSIDE tests/: a *.test.js fixture under tests/ can be
  // discovered by node --test mid-run on fast CI runners, then deleted
  // in finally before the runner spawns it (CI failure, local pass).
  const dir = fs.mkdtempSync(path.join(__dirname, '..', '.tmp-vempire-cli-'));
  try {
    fs.mkdirSync(path.join(dir, 'src'));
    fs.mkdirSync(path.join(dir, 'tests'));
    fs.writeFileSync(path.join(dir, 'src', 'bad.js'), 'function run(x) { return eval(x); }\nmodule.exports = { run };\n');
    fs.writeFileSync(path.join(dir, 'tests', 'placeholder.txt'), '// placeholder\n');
    fs.writeFileSync(path.join(dir, 'CODEOWNERS'), 'src/ @alice\n');
    const run = (argv) => {
      const lines = [];
      const code = cli.main(argv, { stdout: (s) => lines.push(s), stderr: (s) => lines.push(s) });
      return { code, text: lines.join('\n') };
    };
    const scan = run(['scan', dir]);
    assert.equal(scan.code, 1); // high finding, default --fail-on high
    assert.match(scan.text, /dynamic-eval/);
    assert.equal(run(['scan', dir, '--fail-on', 'none']).code, 0);
    const json = JSON.parse(run(['scan', dir, '--json']).text);
    assert.ok(json.findings.some((f) => f.id === 'dynamic-eval'));
    const sarif = JSON.parse(run(['scan', dir, '--sarif']).text);
    assert.deepEqual(validateSarifShape(sarif), []);
    assert.match(run(['index', dir]).text, /symbol/);
    assert.match(run(['plan', dir]).text, /@alice/);
    assert.equal(run(['scan', path.join(dir, 'missing')]).code, 2);
    assert.equal(run([]).code, 2);
    assert.equal(run(['--help']).code, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
