'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { VempireBot } = require('../src/bot');
const { normalizeConfig, DEFAULT_CONFIG } = require('../src/config');
const { GitHubClient, retryDelayMs, MAX_RETRY_AFTER_MS } = require('../src/github');
const { buildRunSummary, writeRunSummary } = require('../src/summary');
const { marker } = require('../src/comments');

const ROOT = path.join(__dirname, '..');

class SweepGitHub {
  constructor({
    labels = [], commentsByNumber = {}, files = [], issues = [],
    openPrs = [], closedPrs = [], dryRun = false,
  } = {}) {
    this.dryRun = dryRun;
    this._labels = labels;
    this._commentsByNumber = commentsByNumber;
    this._files = files;
    this._issues = issues;
    this._openPrs = openPrs;
    this._closedPrs = closedPrs;
    this.createdComments = [];
    this.addedLabels = [];
    this.reviewComments = [];
    this.listCalls = [];
  }

  async listLabels() { return this._labels; }
  async listComments(number) { return this._commentsByNumber[number] || []; }
  async listOpenIssues(limit) { this.listCalls.push(['issues', limit]); return this._issues; }
  async listRecentPullRequests(state, limit) {
    this.listCalls.push([`prs:${state}`, limit]);
    return state === 'closed' ? this._closedPrs : this._openPrs;
  }

  async listPullFiles() { return this._files; }
  async listWorkflowJobs() { return { jobs: [] }; }
  async createComment(number, body) { this.createdComments.push({ number, body }); return {}; }
  async addLabels(number, labels) { this.addedLabels.push({ number, labels }); return {}; }
  async createReviewComment(number, opts) { this.reviewComments.push({ number, ...opts }); return {}; }
}

function makeBot(github, configInput, extra = {}) {
  const { config } = normalizeConfig(configInput);
  return new VempireBot({ config, github, now: () => new Date('2026-12-19T00:00:00Z'), ...extra });
}

const recent = '2026-12-18T00:00:00Z';

// --- Fork PR support -------------------------------------------------------

test('pull_request_target from a fork is handled like pull_request', async () => {
  const github = new SweepGitHub({
    labels: [{ name: 'size/XS' }],
    files: [{ filename: 'src/a.js', patch: '@@ -1,1 +1,2 @@\n const a = 1;\n+const b = 2;', additions: 1, deletions: 0, status: 'modified' }],
  });
  const bot = makeBot(github);
  await bot.handleEvent('pull_request_target', {
    action: 'opened',
    pull_request: {
      number: 9, title: 'Fork change', user: { login: 'forker' },
      author_association: 'FIRST_TIME_CONTRIBUTOR',
      head: { sha: 'forksha', ref: 'evil-branch', repo: { full_name: 'forker/repo', fork: true } },
      base: { ref: 'main', repo: { full_name: 'owner/repo' } },
      merged: false,
    },
  });
  assert.ok(github.createdComments.some((c) => c.body.includes('Thanks for the pull request')));
  assert.ok(github.createdComments.some((c) => c.body.includes('security summary')));
  assert.deepEqual(github.addedLabels, [{ number: 9, labels: ['size/XS'] }]);
});

test('caller workflow never checks out contributor head code', () => {
  const workflow = fs.readFileSync(path.join(ROOT, 'examples/caller-workflow.yml'), 'utf8');
  assert.ok(workflow.includes('pull_request_target:'));
  assert.ok(workflow.includes('persist-credentials: false'));
  assert.ok(workflow.includes('github.event.pull_request.base.ref'));
  assert.ok(!workflow.includes('pull_request.head'), 'must not reference PR head');
  assert.ok(!/head\.(sha|ref)/.test(workflow), 'must not checkout head sha/ref');
  assert.ok(workflow.includes('"*/30 * * * *"'), '30-minute sweep cron');
});

test('bot source contains no checkout/exec of contributor code', () => {
  for (const file of fs.readdirSync(path.join(ROOT, 'src'))) {
    const source = fs.readFileSync(path.join(ROOT, 'src', file), 'utf8');
    assert.ok(!source.includes('child_process'), `${file} must not spawn processes`);
    assert.ok(!/head\.(sha|ref)[^\n]*checkout/i.test(source), `${file} must not checkout head`);
  }
});

// --- 30-minute sweep --------------------------------------------------------

test('sweep backfills issue welcome and triage labels', async () => {
  const github = new SweepGitHub({
    labels: [{ name: 'bug' }],
    issues: [{ number: 5, title: 'App crashes on save', body: 'broke', updated_at: recent, user: { login: 'newdev' }, labels: [] }],
  });
  const bot = makeBot(github, { features: { stale: false } });
  await bot.handleEvent('schedule', {});
  assert.equal(github.createdComments.length, 1);
  assert.ok(github.createdComments[0].body.includes('Thanks for opening this issue'));
  assert.deepEqual(github.addedLabels, [{ number: 5, labels: ['bug'] }]);
});

test('sweep does not repeat welcome or labels already present', async () => {
  const github = new SweepGitHub({
    labels: [{ name: 'bug' }],
    commentsByNumber: { 5: [{ body: marker('welcome', 'issue') }] },
    issues: [{
      number: 5, title: 'App crashes', body: 'broke', updated_at: recent,
      user: { login: 'newdev' }, labels: [{ name: 'bug' }],
    }],
  });
  const bot = makeBot(github, { features: { stale: false } });
  await bot.handleEvent('schedule', {});
  assert.equal(github.createdComments.length, 0);
  assert.equal(github.addedLabels.length, 0);
});

test('sweep backfills PR welcome and size label, skips existing size', async () => {
  const files = [{ filename: 'a.js', additions: 3, deletions: 0, status: 'modified', patch: '' }];
  const github = new SweepGitHub({
    labels: [{ name: 'size/XS' }],
    files,
    openPrs: [
      { number: 10, title: 'New', updated_at: recent, user: { login: 'dev' }, labels: [] },
      { number: 11, title: 'Sized', updated_at: recent, user: { login: 'dev' }, labels: [{ name: 'size/S' }] },
    ],
  });
  const bot = makeBot(github, { features: { stale: false } });
  await bot.handleEvent('schedule', {});
  assert.deepEqual(github.addedLabels, [{ number: 10, labels: ['size/XS'] }]);
  assert.equal(github.createdComments.filter((c) => c.body.includes('Thanks for the pull request')).length, 2);
});

test('sweep thanks recently merged PRs once, ignores unmerged closed', async () => {
  const github = new SweepGitHub({
    closedPrs: [
      { number: 20, title: 'Merged one', updated_at: recent, merged_at: recent, user: { login: 'helper' }, labels: [] },
      { number: 21, title: 'Closed unmerged', updated_at: recent, merged_at: null, user: { login: 'helper' }, labels: [] },
      { number: 22, title: 'Already thanked', updated_at: recent, merged_at: recent, user: { login: 'helper' }, labels: [] },
    ],
    commentsByNumber: { 22: [{ body: marker('merge-thanks', 'pr') }] },
  });
  const bot = makeBot(github, { features: { stale: false } });
  await bot.handleEvent('schedule', {});
  assert.equal(github.createdComments.length, 1);
  assert.equal(github.createdComments[0].number, 20);
  assert.ok(github.createdComments[0].body.includes('Merged'));
});

test('sweep respects maxSweepItems and most-recent-first order', async () => {
  const issues = [1, 2, 3, 4].map((n) => ({
    number: n, title: `Issue ${n}`, body: 'x',
    updated_at: `2026-12-${10 + n}T00:00:00Z`, user: { login: 'dev' }, labels: [],
  }));
  const github = new SweepGitHub({ issues });
  const bot = makeBot(github, {
    features: { stale: false, issueTriage: false },
    thresholds: { maxSweepItems: 2, maxCommentsPerRun: 10 },
  });
  const actions = await bot.handleEvent('schedule', {});
  // Newest two issues (4 then 3) get welcomes; older ones are not checked.
  assert.deepEqual(github.createdComments.map((c) => c.number), [4, 3]);
  assert.ok(github.listCalls.every(([, limit]) => limit === 2));
  assert.ok(actions.some((a) => a.type === 'sweep'));
});

test('sweep respects per-run comment cap', async () => {
  const issues = [1, 2, 3].map((n) => ({
    number: n, title: `Issue ${n}`, body: 'x', updated_at: recent,
    user: { login: 'dev' }, labels: [],
  }));
  const github = new SweepGitHub({ issues });
  const bot = makeBot(github, {
    features: { stale: false, issueTriage: false },
    thresholds: { maxCommentsPerRun: 1 },
  });
  const actions = await bot.handleEvent('schedule', {});
  assert.equal(github.createdComments.length, 1);
  assert.ok(actions.filter((a) => a.type === 'skipped-rate-limit').length >= 2);
});

test('sweep dry-run records intended actions without real writes', async () => {
  // Real client in dry-run mode: writes are recorded, fetch never called.
  let fetchCalls = 0;
  const client = new GitHubClient({
    token: 't', owner: 'o', repo: 'r', dryRun: true,
    fetchImpl: async (url) => {
      fetchCalls += 1;
      const payload = url.includes('/labels') ? [{ name: 'bug' }]
        : url.includes('/pulls?state=open') ? []
          : url.includes('/pulls?state=closed') ? []
            : url.includes('/comments') ? []
              : [{ number: 5, title: 'App crashes', body: 'x', updated_at: recent, user: { login: 'dev' }, labels: [] }];
      return {
        ok: true, status: 200, headers: {},
        text: async () => JSON.stringify(payload),
      };
    },
  });
  const bot = makeBot(client, { features: { stale: false } });
  const actions = await bot.handleEvent('schedule', {});
  assert.ok(client.writes.length >= 2); // welcome comment + bug label recorded
  assert.ok(actions.some((a) => a.type === 'comment' && a.dryRun === true));
  assert.ok(fetchCalls > 0); // reads still happen; only writes are skipped
});

test('sweep skips bot-authored items', async () => {
  const github = new SweepGitHub({
    issues: [{ number: 5, title: 'Bot issue', body: 'x', updated_at: recent, user: { login: 'dependabot[bot]', type: 'Bot' }, labels: [] }],
    openPrs: [{ number: 6, title: 'Bot PR', updated_at: recent, user: { login: 'dependabot[bot]', type: 'Bot' }, labels: [] }],
  });
  const bot = makeBot(github, { features: { stale: false } });
  await bot.handleEvent('schedule', {});
  assert.equal(github.createdComments.length, 0);
  assert.equal(github.addedLabels.length, 0);
});

test('sweep feature toggles disable each backfill', async () => {
  const github = new SweepGitHub({
    labels: [{ name: 'bug' }, { name: 'size/XS' }],
    issues: [{ number: 5, title: 'App crashes', body: 'x', updated_at: recent, user: { login: 'dev' }, labels: [] }],
    openPrs: [{ number: 6, title: 'PR', updated_at: recent, user: { login: 'dev' }, labels: [] }],
    closedPrs: [{ number: 7, title: 'Merged', updated_at: recent, merged_at: recent, user: { login: 'dev' }, labels: [] }],
    files: [{ filename: 'a.js', additions: 1, deletions: 0 }],
  });
  const bot = makeBot(github, {
    features: {
      welcome: false, issueTriage: false, sizeLabels: false, mergeThanks: false, stale: false,
    },
  });
  await bot.handleEvent('schedule', {});
  assert.equal(github.createdComments.length, 0);
  assert.equal(github.addedLabels.length, 0);
});

// --- GitHub API retry --------------------------------------------------------

function fakeResponse(status, body = '[]', headers = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers,
    text: async () => body,
  };
}

test('retryDelayMs honours Retry-After seconds, dates, cap and backoff', () => {
  assert.equal(retryDelayMs({ 'retry-after': '2' }, 0, 500), 2000);
  assert.equal(retryDelayMs({ 'retry-after': '9999' }, 0, 500), MAX_RETRY_AFTER_MS);
  const now = Date.parse('2026-12-19T00:00:00Z');
  assert.equal(
    retryDelayMs({ 'retry-after': 'Sat, 19 Dec 2026 00:00:05 GMT' }, 0, 500, now),
    5000,
  );
  assert.equal(retryDelayMs({}, 0, 500), 500);
  assert.equal(retryDelayMs({}, 1, 500), 1000);
  assert.equal(retryDelayMs(null, 2, 500), 2000);
});

test('GET retries on 429 and 5xx then succeeds', async () => {
  const statuses = [429, 503, 200];
  const sleeps = [];
  const client = new GitHubClient({
    token: 't', owner: 'o', repo: 'r',
    sleepImpl: async (ms) => { sleeps.push(ms); },
    fetchImpl: async () => fakeResponse(statuses.shift(), '[{"name":"bug"}]', { 'retry-after': '1' }),
  });
  const labels = await client.listLabels();
  assert.deepEqual(labels, [{ name: 'bug' }]);
  assert.equal(client.retries.length, 2);
  assert.deepEqual(sleeps, [1000, 1000]);
});

test('GET gives up after maxRetries and throws with status', async () => {
  let calls = 0;
  const client = new GitHubClient({
    token: 'secret-token', owner: 'o', repo: 'r', maxRetries: 2,
    sleepImpl: async () => {},
    fetchImpl: async () => { calls += 1; return fakeResponse(500, '{}'); },
  });
  await assert.rejects(() => client.listLabels(), (error) => {
    assert.equal(error.status, 500);
    assert.ok(!error.message.includes('secret-token'));
    return true;
  });
  assert.equal(calls, 3); // initial + 2 retries
});

test('non-retryable 4xx is not retried', async () => {
  let calls = 0;
  const client = new GitHubClient({
    token: 't', owner: 'o', repo: 'r',
    sleepImpl: async () => {},
    fetchImpl: async () => { calls += 1; return fakeResponse(404, '{}'); },
  });
  await assert.rejects(() => client.listLabels(), /404/);
  assert.equal(calls, 1);
  assert.equal(client.retries.length, 0);
});

test('writes retry on 429 but never on 5xx (no double-post risk)', async () => {
  const statuses = [429, 201];
  const client = new GitHubClient({
    token: 't', owner: 'o', repo: 'r',
    sleepImpl: async () => {},
    fetchImpl: async () => fakeResponse(statuses.shift(), '{}'),
  });
  await client.createComment(1, 'hi');
  assert.equal(client.retries.length, 1);
  assert.equal(client.writes.length, 1); // recorded once, not per attempt

  let calls = 0;
  const client2 = new GitHubClient({
    token: 't', owner: 'o', repo: 'r',
    sleepImpl: async () => {},
    fetchImpl: async () => { calls += 1; return fakeResponse(502, '{}'); },
  });
  await assert.rejects(() => client2.createComment(1, 'hi'), /502/);
  assert.equal(calls, 1);
});

test('listRecentPullRequests builds sorted bounded query', async () => {
  const urls = [];
  const client = new GitHubClient({
    token: 't', owner: 'o', repo: 'r',
    fetchImpl: async (url) => { urls.push(url); return fakeResponse(200, '[]'); },
  });
  await client.listRecentPullRequests('closed', 25);
  await client.listRecentPullRequests('bogus', 25);
  assert.ok(urls[0].includes('/pulls?state=closed&sort=updated&direction=desc'));
  assert.ok(urls[1].includes('/pulls?state=open&sort=updated&direction=desc'));
});

// --- Run summary -------------------------------------------------------------

test('run summary counts taken/skipped/errors and sanitises values', () => {
  const summary = buildRunSummary({
    eventName: 'schedule',
    dryRun: true,
    aiEnabled: false,
    actions: [
      { type: 'comment', kind: 'welcome-issue', issue: 5 },
      { type: 'labels', issue: 5, labels: ['bug'] },
      { type: 'skipped-rate-limit', kind: 'stale', issue: 6 },
      { type: 'duplicate-skipped', kind: 'security-scan', issue: 7 },
      { type: 'inline-comment-failed', issue: 7, path: 'a|b.js' },
      { type: 'sweep', checked: 12 },
    ],
  });
  assert.ok(summary.includes('Actions taken: 3 · Skipped: 2 · Errors: 1'));
  assert.ok(summary.includes('Dry run: yes'));
  assert.ok(summary.includes('#5'));
  assert.ok(!summary.includes('a|b.js')); // pipe escaped/sanitised
});

test('run summary handles empty actions and caps rows', () => {
  assert.ok(buildRunSummary({ actions: [] }).includes('No actions'));
  const many = Array.from({ length: 60 }, (_, i) => ({ type: 'comment', issue: i }));
  const summary = buildRunSummary({ actions: many });
  assert.ok(summary.includes('and 10 more'));
});

test('writeRunSummary appends when path set, no-ops otherwise, never throws', () => {
  const writes = [];
  assert.equal(writeRunSummary('/tmp/summary.md', 'hello', (p, c) => writes.push([p, c])), true);
  assert.deepEqual(writes, [['/tmp/summary.md', 'hello\n']]);
  assert.equal(writeRunSummary('', 'hello', () => { throw new Error('no'); }), false);
  assert.equal(writeRunSummary('/tmp/x', 'hello', () => { throw new Error('disk'); }), false);
});

// --- Config schema -----------------------------------------------------------

test('config schema mirrors runtime defaults and ranges', () => {
  const schema = JSON.parse(fs.readFileSync(path.join(ROOT, 'schema/vempire.schema.json'), 'utf8'));
  assert.equal(schema.type, 'object');
  for (const key of Object.keys(DEFAULT_CONFIG.features)) {
    assert.equal(schema.properties.features.properties[key].default, DEFAULT_CONFIG.features[key], key);
  }
  for (const key of Object.keys(DEFAULT_CONFIG.thresholds)) {
    assert.equal(schema.properties.thresholds.properties[key].default, DEFAULT_CONFIG.thresholds[key], key);
  }
  for (const key of Object.keys(DEFAULT_CONFIG.labels)) {
    assert.equal(schema.properties.labels.properties[key].default, DEFAULT_CONFIG.labels[key], key);
  }
  assert.equal(schema.properties.ai.properties.apiKeyEnv.default, DEFAULT_CONFIG.ai.apiKeyEnv);
  const example = JSON.parse(fs.readFileSync(path.join(ROOT, 'examples/vempire.config.example.json'), 'utf8'));
  assert.ok(example.$schema.endsWith('schema/vempire.schema.json'));
  // Example config (with $schema key) still normalises cleanly.
  const { warnings } = normalizeConfig(example);
  assert.deepEqual(warnings, []);
});
