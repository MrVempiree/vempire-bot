'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { analyzePullRequest, riskLevel } = require('../src/security-scan');
const { parseAddedLines, isChangedLine, totalChangedLines } = require('../src/diff');

function file(filename, addedLines, extra = {}) {
  const patch = [`@@ -1,1 +1,${addedLines.length} @@`, ...addedLines.map((l) => `+${l}`)].join('\n');
  return { filename, patch, additions: addedLines.length, deletions: 0, status: 'modified', ...extra };
}

test('parseAddedLines tracks new-file line numbers across hunks', () => {
  const patch = ['@@ -1,2 +1,3 @@', ' ctx', '+added one', ' ctx2', '@@ -10,1 +11,2 @@', ' ctx', '+added two'].join('\n');
  const added = parseAddedLines(patch);
  assert.equal(added.get(2), 'added one');
  assert.equal(added.get(12), 'added two');
  assert.equal(added.size, 2);
});

test('removed lines do not count as changed lines', () => {
  const f = { filename: 'a.js', patch: '@@ -1,2 +1,1 @@\n-gone\n ctx' };
  assert.equal(isChangedLine(f, 1), false);
});

test('isChangedLine rejects invalid input', () => {
  assert.equal(isChangedLine(null, 1), false);
  assert.equal(isChangedLine({ patch: '' }, 0), false);
  assert.equal(isChangedLine({ patch: '' }, 1.5), false);
});

test('totalChangedLines sums additions and deletions', () => {
  assert.equal(totalChangedLines([{ additions: 3, deletions: 2 }, { additions: 1, deletions: 0 }]), 6);
  assert.equal(totalChangedLines(null), 0);
});

test('clean docs-only PR scores low', () => {
  const result = analyzePullRequest([file('README.md', ['# Hello', 'Some docs'])]);
  assert.equal(result.level, 'low');
  assert.equal(result.score, 0);
});

test('eval is flagged on its changed line', () => {
  const result = analyzePullRequest([
    file('src/run.js', ['const x = 1;', 'eval(userInput);']),
    file('tests/run.test.js', ['test("x", () => {});']),
  ]);
  const finding = result.findings.find((f) => f.id === 'dynamic-eval');
  assert.ok(finding);
  assert.equal(finding.line, 2);
  assert.equal(finding.path, 'src/run.js');
});

test('safe code is not flagged (false-positive guard)', () => {
  const result = analyzePullRequest([
    file('src/safe.js', [
      'const el = document.createElement("div");',
      'el.textContent = userInput;',
      'const rows = db.query("SELECT * FROM t WHERE id = ?", [id]);',
      'fetch("https://api.example.com/data");',
    ]),
    file('tests/safe.test.js', ['test("safe", () => {});']),
  ]);
  assert.equal(result.findings.filter((f) => f.line !== null).length, 0);
});

test('SQL string interpolation is flagged', () => {
  const result = analyzePullRequest([
    file('src/db.js', ['db.query(`SELECT * FROM users WHERE id = ${id}`);']),
    file('tests/db.test.js', ['test("db", () => {});']),
  ]);
  assert.ok(result.findings.some((f) => f.id === 'sql-concat'));
});

test('innerHTML assignment is flagged', () => {
  const result = analyzePullRequest([
    file('src/view.js', ['el.innerHTML = comment;']),
    file('tests/view.test.js', ['test("v", () => {});']),
  ]);
  assert.ok(result.findings.some((f) => f.id === 'xss-sink'));
});

test('SSRF-prone fetch of request input is flagged', () => {
  const result = analyzePullRequest([
    file('src/proxy.js', ['const res = await fetch(req.query.url);']),
    file('tests/proxy.test.js', ['test("p", () => {});']),
  ]);
  assert.ok(result.findings.some((f) => f.id === 'ssrf-fetch'));
});

test('disabled TLS verification is flagged', () => {
  const result = analyzePullRequest([
    file('src/http.js', ['const agent = new https.Agent({ rejectUnauthorized: false });']),
    file('tests/http.test.js', ['test("h", () => {});']),
  ]);
  assert.ok(result.findings.some((f) => f.id === 'tls-verify-off'));
});

test('weak crypto is flagged', () => {
  const result = analyzePullRequest([
    file('src/hash.js', ["crypto.createHash('md5').update(pw);"]),
    file('tests/hash.test.js', ['test("h", () => {});']),
  ]);
  assert.ok(result.findings.some((f) => f.id === 'weak-crypto'));
});

test('committed secret is critical and value never leaks', () => {
  const secret = 'ghp_1234567890abcdefghij1234567890';
  const result = analyzePullRequest([file('src/config.js', [`const t = "${secret}";`])]);
  const finding = result.findings.find((f) => f.id.startsWith('secret-'));
  assert.ok(finding);
  assert.equal(finding.severity, 'critical');
  assert.ok(!JSON.stringify(result).includes(secret));
  assert.ok(result.checklist.some((c) => c.includes('Rotate')));
});

test('auth path change raises score with reason', () => {
  const result = analyzePullRequest([
    file('src/auth/login.js', ['export function login() {}']),
    file('tests/login.test.js', ['test("login", () => {});']),
  ]);
  assert.ok(result.findings.some((f) => f.id === 'auth-path'));
  assert.ok(result.score >= 14);
});

test('workflow change is flagged', () => {
  const result = analyzePullRequest([file('.github/workflows/ci.yml', ['name: CI'])]);
  assert.ok(result.findings.some((f) => f.id === 'workflow-path'));
  assert.ok(result.checklist.some((c) => c.includes('workflow')));
});

test('dependency change is flagged', () => {
  const result = analyzePullRequest([file('package.json', ['"left-pad": "1.0.0"'])]);
  assert.ok(result.findings.some((f) => f.id === 'dependency-path'));
});

test('code without tests is flagged; with tests is not', () => {
  const without = analyzePullRequest([file('src/a.js', ['export const a = 1;'])]);
  assert.ok(without.findings.some((f) => f.id === 'no-tests'));
  const withTests = analyzePullRequest([
    file('src/a.js', ['export const a = 1;']),
    file('tests/a.test.js', ['test("a", () => {});']),
  ]);
  assert.ok(!withTests.findings.some((f) => f.id === 'no-tests'));
});

test('removed tests are flagged', () => {
  const result = analyzePullRequest([
    file('src/a.js', ['export const a = 1;']),
    { filename: 'tests/a.test.js', patch: '', additions: 0, deletions: 40, status: 'removed' },
  ]);
  assert.ok(result.findings.some((f) => f.id === 'tests-removed'));
});

test('secret file addition is critical', () => {
  const result = analyzePullRequest([
    { filename: '.env', patch: '@@ -0,0 +1,1 @@\n+KEY=value', additions: 1, deletions: 0, status: 'added' },
  ]);
  assert.ok(result.findings.some((f) => f.id === 'secret-file' && f.severity === 'critical'));
});

test('binary file change is noted', () => {
  const result = analyzePullRequest([
    { filename: 'assets/logo.png', patch: undefined, additions: 0, deletions: 0, status: 'added' },
  ]);
  assert.ok(result.findings.some((f) => f.id === 'binary-file'));
});

test('score is capped at 100 and levels map correctly', () => {
  const many = Array.from({ length: 10 }, (_, i) => file(`src/auth/f${i}.js`, ['eval(x);', 'el.innerHTML = y;']));
  const result = analyzePullRequest(many);
  assert.equal(result.score, 100);
  assert.equal(result.level, 'critical');
  assert.equal(riskLevel(0), 'low');
  assert.equal(riskLevel(20), 'medium');
  assert.equal(riskLevel(45), 'high');
  assert.equal(riskLevel(70), 'critical');
});

test('empty file list is low risk with standard checklist', () => {
  const result = analyzePullRequest([]);
  assert.equal(result.score, 0);
  assert.ok(result.checklist.length >= 1);
});
