'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  sizeLabel, classifyIssue, suggestLabels, missingReproDetails,
  findDuplicateHint, relatedIssues, isStale,
} = require('../src/triage');
const { normalizeConfig } = require('../src/config');
const { diagnoseCiFailure } = require('../src/ci-diagnosis');
const { titleSimilarity } = require('../src/similarity');

const { config } = normalizeConfig(undefined);

test('size labels follow XS..XXL thresholds', () => {
  assert.equal(sizeLabel(0), 'size/XS');
  assert.equal(sizeLabel(10), 'size/XS');
  assert.equal(sizeLabel(11), 'size/S');
  assert.equal(sizeLabel(50), 'size/S');
  assert.equal(sizeLabel(51), 'size/M');
  assert.equal(sizeLabel(200), 'size/M');
  assert.equal(sizeLabel(201), 'size/L');
  assert.equal(sizeLabel(500), 'size/L');
  assert.equal(sizeLabel(501), 'size/XL');
  assert.equal(sizeLabel(1000), 'size/XL');
  assert.equal(sizeLabel(1001), 'size/XXL');
});

test('size label prefix is configurable', () => {
  assert.equal(sizeLabel(5, 'pr-size-'), 'pr-size-XS');
});

test('classifies security reports first', () => {
  assert.equal(classifyIssue('XSS vulnerability in comment field', 'script injection'), 'security');
  assert.equal(classifyIssue('SQL injection in login', ''), 'security');
});

test('classifies bugs, docs, questions, enhancements', () => {
  assert.equal(classifyIssue('App crashes on startup', 'exception thrown'), 'bug');
  assert.equal(classifyIssue('Typo in README', 'documentation fix'), 'docs');
  assert.equal(classifyIssue('How do I configure this?', ''), 'question');
  assert.equal(classifyIssue('Feature request: dark mode', 'please add'), 'enhancement');
  assert.equal(classifyIssue('Hello', 'just saying hi'), 'other');
});

test('label suggestions only use existing repo labels', () => {
  const existing = [{ name: 'bug' }, { name: 'documentation' }];
  assert.deepEqual(suggestLabels('bug', config, existing), ['bug']);
  assert.deepEqual(suggestLabels('security', config, existing), []);
  assert.deepEqual(suggestLabels('other', config, existing), []);
});

test('label suggestion is case-insensitive but keeps repo casing', () => {
  assert.deepEqual(suggestLabels('bug', config, [{ name: 'Bug' }]), ['Bug']);
});

test('missing repro details are listed for thin bug reports', () => {
  const missing = missingReproDetails('bug', 'it broke');
  assert.ok(missing.includes('steps to reproduce'));
  assert.ok(missing.length >= 3);
});

test('detailed bug report asks for nothing', () => {
  const body = [
    'Steps to reproduce: 1. open app 2. click save.',
    'Expected: file saves. Actual: error dialog appears.',
    'Version 1.2.3 on Windows with Node 20.',
  ].join('\n');
  assert.deepEqual(missingReproDetails('bug', body), []);
});

test('questions and docs never get repro prompts', () => {
  assert.deepEqual(missingReproDetails('question', 'how?'), []);
  assert.deepEqual(missingReproDetails('docs', 'typo'), []);
});

test('title similarity is high for near-duplicates, low otherwise', () => {
  assert.ok(titleSimilarity('Login page crashes on submit', 'Login page crash on submit button') > 0.4);
  assert.ok(titleSimilarity('Login crashes', 'Add dark mode theme') < 0.2);
  assert.equal(titleSimilarity('', 'anything'), 0);
});

test('duplicate hint finds the closest title', () => {
  const issues = [
    { number: 1, title: 'Export to CSV produces empty file' },
    { number: 2, title: 'Dark mode request' },
  ];
  const hint = findDuplicateHint('CSV export produces empty file', issues, 99);
  assert.ok(hint);
  assert.equal(hint.issue.number, 1);
});

test('duplicate hint ignores the issue itself and weak matches', () => {
  const issues = [{ number: 5, title: 'Export to CSV produces empty file' }];
  assert.equal(findDuplicateHint('Export to CSV produces empty file', issues, 5), null);
  assert.equal(findDuplicateHint('Completely different topic here', issues, 99), null);
});

test('related issues rank by keyword overlap', () => {
  const issues = [
    { number: 1, title: 'CSV export empty', body: 'export download csv blank' },
    { number: 2, title: 'Theme colours', body: 'dark mode palette' },
  ];
  const related = relatedIssues('CSV export broken', 'csv download is empty', issues, 99);
  assert.equal(related.length, 1);
  assert.equal(related[0].issue.number, 1);
});

test('stale detection respects the day threshold', () => {
  const now = new Date('2026-12-19T00:00:00Z');
  assert.equal(isStale('2026-11-01T00:00:00Z', now, 30), true);
  assert.equal(isStale('2026-12-10T00:00:00Z', now, 30), false);
  assert.equal(isStale('not-a-date', now, 30), false);
});

test('CI diagnosis classifies failed test step as hypothesis', () => {
  const [d] = diagnoseCiFailure([
    { name: 'CI', conclusion: 'failure', steps: [{ name: 'Run tests', conclusion: 'failure' }] },
  ]);
  assert.equal(d.kind, 'tests');
  assert.ok(d.hypothesis.length > 0);
  assert.ok(d.checks.length > 0);
});

test('CI diagnosis covers lint, build, install, timeout, deploy', () => {
  const jobs = [{
    name: 'CI', conclusion: 'failure',
    steps: [
      { name: 'Lint', conclusion: 'failure' },
      { name: 'Build', conclusion: 'failure' },
      { name: 'Install dependencies', conclusion: 'failure' },
      { name: 'Deploy', conclusion: 'failure' },
    ],
  }];
  const kinds = diagnoseCiFailure(jobs).map((d) => d.kind);
  assert.deepEqual(kinds, ['lint', 'build', 'dependencies', 'permissions']);
});

test('CI diagnosis ignores passing jobs and handles missing steps', () => {
  assert.deepEqual(diagnoseCiFailure([{ name: 'CI', conclusion: 'success', steps: [] }]), []);
  const [d] = diagnoseCiFailure([{ name: 'CI', conclusion: 'failure', steps: [] }]);
  assert.equal(d.kind, 'unknown');
  assert.deepEqual(diagnoseCiFailure(null), []);
});
