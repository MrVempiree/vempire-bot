'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { dailyCapAllows, staleNudgeDue, pickNextIssue, validateSelfFixPlan, forkCleanupCandidates, ciRedIssueDue, genuineReviewDue, smartReviewDue, dutiesLanePlan } = require('../src/duties');
const { normalizeConfig } = require('../src/config');
const comments = require('../src/comments');
const { VempireBot } = require('../src/bot');

test('daily caps are ceilings', () => {
  assert.equal(dailyCapAllows(1, 2), true);
  assert.equal(dailyCapAllows(2, 2), false);
  assert.equal(dailyCapAllows(0, 0), false);
});

test('config duty caps default and clamp', () => {
  const { config } = normalizeConfig({ thresholds: { maxContributionPrsPerDay: 99 } });
  assert.equal(config.thresholds.maxStaleNudgesPerDay, 2);
  assert.equal(config.thresholds.maxCiIssuesPerDay, 1);
  assert.equal(config.thresholds.maxGenuineReviewsPerDay, 2);
  assert.equal(config.thresholds.maxContributionPrsPerDay, 12);
});

test('stale nudge cooldown monthly, legacy marker stays quiet', () => {
  const now = new Date('2026-12-24T00:00:00Z');
  assert.equal(staleNudgeDue([], now, 30), true);
  assert.equal(staleNudgeDue([{ body: '<!-- vempire-bot:stale:2026-12-01 -->' }], now, 30), false);
  assert.equal(staleNudgeDue([{ body: '<!-- vempire-bot:stale:2026-11-01 -->' }], now, 30), true);
  assert.equal(staleNudgeDue([{ body: '<!-- vempire-bot:stale:issue -->' }], now, 30), false);
});

test('merge thanks credits and suggests next issue', () => {
  const body = comments.mergeThanksComment({ author: 'dev', nextIssue: { number: 7, title: 'Fix docs' } });
  assert.match(body, /credited/);
  assert.match(body, /#7/);
});

test('pickNextIssue skips PRs and assigned', () => {
  const pick = pickNextIssue([
    { number: 1, pull_request: {}, labels: [{ name: 'help wanted' }] },
    { number: 2, assignee: { login: 'x' }, labels: [{ name: 'help wanted' }] },
    { number: 3, title: 'Docs', labels: [{ name: 'good first issue' }], updated_at: '2026-12-24' },
  ]);
  assert.equal(pick.number, 3);
});

test('self-fix plan validation and duplicate guard', async () => {
  assert.equal(validateSelfFixPlan({ testsPassed: false, head: 'vempire-fix/a', base: 'main', title: 'fix' }).ok, false);
  assert.equal(validateSelfFixPlan({ testsPassed: true, automerge: true, head: 'vempire-fix/a', base: 'main', title: 'fix' }).ok, false);
  const { config } = normalizeConfig({});
  let created = 0;
  const github = {
    dryRun: false,
    listRecentPullRequests: async () => [{ head: { ref: 'vempire-fix/a' } }],
    createPullRequest: async () => { created += 1; return { number: 9 }; },
  };
  const bot = new VempireBot({ config, github });
  const dup = await bot.openSelfFixPr({ testsPassed: true, head: 'vempire-fix/a', base: 'main', title: 'fix' });
  assert.equal(dup.ok, false);
  assert.equal(created, 0);
  github.listRecentPullRequests = async () => [];
  const ok = await bot.openSelfFixPr({ testsPassed: true, head: 'vempire-fix/b', base: 'main', title: 'fix' });
  assert.equal(ok.ok, true);
  assert.equal(created, 1);
});

test('fork cleanup only merged PR forks without open PRs', () => {
  const out = forkCleanupCandidates([
    { repo: 'a', mergedPr: true, openPrs: 0 },
    { repo: 'b', mergedPr: true, openPrs: 1 },
    { repo: 'c', mergedPr: false, openPrs: 0 },
  ]);
  assert.deepEqual(out.map((x) => x.repo), ['a']);
});

test('ci-red issue cap and same sha dedupe', () => {
  assert.equal(ciRedIssueDue({ countToday: 0, cap: 1, reportedKeys: [], key: 'CI@abc' }), true);
  assert.equal(ciRedIssueDue({ countToday: 1, cap: 1, reportedKeys: [], key: 'CI@def' }), false);
  assert.equal(ciRedIssueDue({ countToday: 0, cap: 1, reportedKeys: ['CI@abc'], key: 'CI@abc' }), false);
});

test('genuine review only requested, not own bot draft, under cap', () => {
  const pr = { requested: true, author: 'dev', owner: 'MrVempiree' };
  assert.equal(genuineReviewDue({ countToday: 0, cap: 2, pr }), true);
  assert.equal(genuineReviewDue({ countToday: 2, cap: 2, pr }), false);
  assert.equal(genuineReviewDue({ countToday: 0, cap: 2, pr: { ...pr, requested: false } }), false);
  assert.equal(genuineReviewDue({ countToday: 0, cap: 2, pr: { ...pr, author: 'dependabot[bot]' } }), false);
  assert.equal(genuineReviewDue({ countToday: 0, cap: 2, pr: { ...pr, author: 'MrVempiree' } }), false);
  assert.equal(genuineReviewDue({ countToday: 0, cap: 2, pr: { ...pr, draft: true } }), false);
});

test('smart review precision gate skips docs tiny bot draft reviewed sha', () => {
  const pr = { author: 'dev', headSha: 'abc' };
  assert.equal(smartReviewDue({ pr, files: [{ filename: 'src/a.js', changes: 40 }], riskScore: 0 }), true);
  assert.equal(smartReviewDue({ pr, files: [{ filename: 'README.md', changes: 40 }], riskScore: 0 }), false);
  assert.equal(smartReviewDue({ pr, files: [{ filename: 'README.md', changes: 40 }], riskScore: 30 }), true);
  assert.equal(smartReviewDue({ pr, files: [{ filename: 'src/a.js', changes: 2 }], riskScore: 0 }), false);
  assert.equal(smartReviewDue({ pr, files: [{ filename: 'src/a.js', changes: 2 }], riskScore: 25 }), true);
  assert.equal(smartReviewDue({ pr: { ...pr, author: 'x[bot]' }, files: [{ filename: 'src/a.js', changes: 40 }] }), false);
  assert.equal(smartReviewDue({ pr, files: [{ filename: 'src/a.js', changes: 40 }], reviewedShas: ['abc'] }), false);
  assert.equal(smartReviewDue({ pr: { ...pr, draft: true }, files: [{ filename: 'src/a.js', changes: 40 }] }), false);
});

test('duties lane plan respects caps and never executes contributor code', () => {
  const { config } = normalizeConfig({});
  const plan = dutiesLanePlan({ staleNudgesToday: 2, ciIssuesToday: 0, genuineReviewsToday: 1, contributionPrsToday: 3, forks: [{ repo: 'x', mergedPr: true }] }, config);
  assert.equal(plan.staleNudgesAllowed, 0);
  assert.equal(plan.ciIssuesAllowed, 1);
  assert.equal(plan.genuineReviewsAllowed, 1);
  assert.equal(plan.contributionPrsAllowed, 9);
  assert.equal(plan.forkCleanup.length, 1);
  assert.equal(plan.executeContributorCode, false);
});
