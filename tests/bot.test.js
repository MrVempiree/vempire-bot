'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { VempireBot, RateLimiter, isFirstTime } = require('../src/bot');
const { normalizeConfig } = require('../src/config');
const { GitHubClient } = require('../src/github');
const { marker, hasMarker } = require('../src/comments');

class MockGitHub {
  constructor({ labels = [], comments = [], files = [], issues = [], jobs = [] } = {}) {
    this.dryRun = false;
    this._labels = labels;
    this._comments = comments;
    this._files = files;
    this._issues = issues;
    this._jobs = jobs;
    this.createdComments = [];
    this.addedLabels = [];
    this.reviewComments = [];
  }

  async listLabels() { return this._labels; }
  async listComments() { return this._comments; }
  async listOpenIssues() { return this._issues; }
  async listPullFiles() { return this._files; }
  async listWorkflowJobs() { return { jobs: this._jobs }; }
  async createComment(number, body) { this.createdComments.push({ number, body }); return {}; }
  async addLabels(number, labels) { this.addedLabels.push({ number, labels }); return {}; }
  async createReviewComment(number, opts) { this.reviewComments.push({ number, ...opts }); return {}; }
}

function makeBot(github, configInput, extra = {}) {
  const { config } = normalizeConfig(configInput);
  return new VempireBot({ config, github, ...extra });
}

const prFiles = [
  { filename: 'src/run.js', patch: '@@ -1,1 +1,2 @@\n const a = 1;\n+eval(x);', additions: 1, deletions: 0, status: 'modified' },
  { filename: 'tests/run.test.js', patch: '@@ -1,1 +1,1 @@\n+test("r", () => {});', additions: 1, deletions: 0, status: 'added' },
];

function prPayload(action = 'opened', extra = {}) {
  return {
    action,
    pull_request: {
      number: 7,
      title: 'Add runner',
      user: { login: 'contributor1' },
      author_association: 'FIRST_TIME_CONTRIBUTOR',
      head: { sha: 'abc123' },
      merged: false,
      ...extra,
    },
  };
}

test('rate limiter allows exactly the configured comments', () => {
  const limiter = new RateLimiter(2);
  assert.equal(limiter.take(), true);
  assert.equal(limiter.take(), true);
  assert.equal(limiter.take(), false);
  assert.equal(new RateLimiter(0).take(), false);
});

test('first-time detection', () => {
  assert.equal(isFirstTime('FIRST_TIME_CONTRIBUTOR'), true);
  assert.equal(isFirstTime('FIRST_TIMER'), true);
  assert.equal(isFirstTime('MEMBER'), false);
  assert.equal(isFirstTime(undefined), false);
});

test('markers are detectable and sanitised', () => {
  const comments = [{ body: `hi ${marker('welcome', 'pr')}` }];
  assert.equal(hasMarker(comments, 'welcome', 'pr'), true);
  assert.equal(hasMarker(comments, 'welcome', 'issue'), false);
  assert.equal(marker('x', 'a b --> evil'), '<!-- vempire-bot:x:a-b-----evil -->');
});

test('new issue gets welcome + triage + existing label only', async () => {
  const github = new MockGitHub({ labels: [{ name: 'bug' }] });
  const bot = makeBot(github);
  await bot.handleEvent('issues', {
    action: 'opened',
    issue: { number: 3, title: 'App crashes', body: 'it broke', user: { login: 'newdev' }, author_association: 'FIRST_TIMER' },
  });
  assert.equal(github.createdComments.length, 2);
  assert.ok(github.createdComments[0].body.includes('first contribution'));
  assert.ok(github.createdComments[1].body.includes('triage'));
  assert.deepEqual(github.addedLabels, [{ number: 3, labels: ['bug'] }]);
});

test('issue welcome is not duplicated when marker exists', async () => {
  const github = new MockGitHub({
    comments: [{ body: marker('welcome', 'issue') }, { body: marker('triage', 'issue') }],
  });
  const bot = makeBot(github);
  await bot.handleEvent('issues', {
    action: 'opened',
    issue: { number: 3, title: 'Question?', body: 'how?', user: { login: 'x' } },
  });
  assert.equal(github.createdComments.length, 0);
});

test('disabled bot does nothing', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github, { enabled: false });
  const actions = await bot.handleEvent('issues', { action: 'opened', issue: { number: 1, title: 't', user: { login: 'x' } } });
  assert.deepEqual(actions, [{ type: 'disabled' }]);
  assert.equal(github.createdComments.length, 0);
});

test('feature toggles stop welcome and triage', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github, { features: { welcome: false, issueTriage: false } });
  await bot.handleEvent('issues', {
    action: 'opened',
    issue: { number: 3, title: 'App crashes', body: 'x', user: { login: 'x' } },
  });
  assert.equal(github.createdComments.length, 0);
});

test('new PR gets welcome, size label, security summary and inline finding', async () => {
  const github = new MockGitHub({ labels: [{ name: 'size/XS' }], files: prFiles });
  const bot = makeBot(github);
  await bot.handleEvent('pull_request', prPayload('opened'));
  const kinds = github.createdComments.map((c) => c.body);
  assert.ok(kinds.some((b) => b.includes('Thanks for the pull request')));
  assert.ok(kinds.some((b) => b.includes('security summary')));
  assert.deepEqual(github.addedLabels, [{ number: 7, labels: ['size/XS'] }]);
  assert.equal(github.reviewComments.length, 1);
  assert.equal(github.reviewComments[0].path, 'src/run.js');
  assert.equal(github.reviewComments[0].line, 2);
});

test('size label is skipped when the repo has no such label', async () => {
  const github = new MockGitHub({ labels: [], files: prFiles });
  const bot = makeBot(github);
  const actions = await bot.handleEvent('pull_request', prPayload('opened'));
  assert.equal(github.addedLabels.length, 0);
  assert.ok(actions.some((a) => a.type === 'size-label-missing'));
});

test('security scan is not duplicated for the same head SHA', async () => {
  const github = new MockGitHub({
    comments: [{ body: marker('security-scan', 'abc123') }],
    files: prFiles,
  });
  const bot = makeBot(github);
  await bot.handleEvent('pull_request', prPayload('synchronize'));
  assert.ok(!github.createdComments.some((c) => c.body.includes('security summary')));
  assert.equal(github.reviewComments.length, 0);
});

test('merged PR gets thanks; unmerged close gets nothing', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github);
  await bot.handleEvent('pull_request', prPayload('closed', { merged: true }));
  assert.equal(github.createdComments.length, 1);
  assert.ok(github.createdComments[0].body.includes('Merged'));

  const github2 = new MockGitHub();
  const bot2 = makeBot(github2);
  await bot2.handleEvent('pull_request', prPayload('closed', { merged: false }));
  assert.equal(github2.createdComments.length, 0);
});

test('comment rate limit caps a run', async () => {
  const github = new MockGitHub({ files: prFiles });
  const bot = makeBot(github, { thresholds: { maxCommentsPerRun: 1 } });
  const actions = await bot.handleEvent('pull_request', prPayload('opened'));
  assert.equal(github.createdComments.length, 1);
  assert.ok(actions.some((a) => a.type === 'skipped-rate-limit'));
});

test('stale sweep reminds once and respects caps', async () => {
  const now = new Date('2026-12-19T00:00:00Z');
  const github = new MockGitHub({
    labels: [{ name: 'stale' }],
    issues: [
      { number: 1, title: 'Old issue', updated_at: '2026-10-01T00:00:00Z' },
      { number: 2, title: 'Fresh issue', updated_at: '2026-12-18T00:00:00Z' },
    ],
  });
  const bot = makeBot(github, {
    features: { welcome: false, issueTriage: false, sizeLabels: false, mergeThanks: false },
  }, { now: () => now });
  await bot.handleEvent('schedule', {});
  assert.equal(github.createdComments.length, 1);
  assert.equal(github.createdComments[0].number, 1);
  assert.deepEqual(github.addedLabels, [{ number: 1, labels: ['stale'] }]);
});

test('stale sweep does not re-remind when marker exists', async () => {
  const now = new Date('2026-12-19T00:00:00Z');
  const github = new MockGitHub({
    comments: [{ body: marker('stale', 'issue') }],
    issues: [{ number: 1, title: 'Old', updated_at: '2026-10-01T00:00:00Z' }],
  });
  const bot = makeBot(github, {
    features: { welcome: false, issueTriage: false, sizeLabels: false, mergeThanks: false },
  }, { now: () => now });
  await bot.handleEvent('schedule', {});
  assert.equal(github.createdComments.length, 0);
});

test('CI failure posts diagnosis to the linked PR', async () => {
  const github = new MockGitHub({
    jobs: [{ name: 'CI', conclusion: 'failure', steps: [{ name: 'Run tests', conclusion: 'failure' }] }],
  });
  const bot = makeBot(github);
  await bot.handleEvent('workflow_run', {
    workflow_run: {
      id: 55, conclusion: 'failure', html_url: 'https://github.com/o/r/actions/runs/55',
      pull_requests: [{ number: 7 }],
    },
  });
  assert.equal(github.createdComments.length, 1);
  assert.ok(github.createdComments[0].body.includes('CI diagnosis'));
  assert.ok(github.createdComments[0].body.includes('hypotheses'));
});

test('CI success and unlinked failures post nothing', async () => {
  const github = new MockGitHub({ jobs: [] });
  const bot = makeBot(github);
  await bot.handleEvent('workflow_run', { workflow_run: { id: 1, conclusion: 'success', pull_requests: [{ number: 7 }] } });
  await bot.handleEvent('workflow_run', { workflow_run: { id: 2, conclusion: 'failure', pull_requests: [] } });
  assert.equal(github.createdComments.length, 0);
});

test('unknown events are ignored safely', async () => {
  const bot = makeBot(new MockGitHub());
  const actions = await bot.handleEvent('push', {});
  assert.deepEqual(actions, [{ type: 'ignored-event', eventName: 'push' }]);
});

test('AI review failure falls back without breaking deterministic scan', async () => {
  const github = new MockGitHub({ files: prFiles });
  const ai = { enabled: true, reviewPullRequest: async () => null, summariseIssue: async () => null };
  const bot = makeBot(github, { features: { aiReview: true } }, { ai });
  const actions = await bot.handleEvent('pull_request', prPayload('opened'));
  assert.ok(github.createdComments.some((c) => c.body.includes('security summary')));
  assert.ok(actions.some((a) => a.type === 'ai-fallback'));
});

test('GitHub client dry-run records writes without calling fetch', async () => {
  let fetchCalls = 0;
  const client = new GitHubClient({
    token: 't', owner: 'o', repo: 'r', dryRun: true,
    fetchImpl: async () => { fetchCalls += 1; throw new Error('must not be called'); },
  });
  const result = await client.createComment(1, 'hello');
  assert.equal(result.dryRun, true);
  assert.equal(fetchCalls, 0);
  assert.equal(client.writes.length, 1);
});

test('GitHub client sends auth header and parses JSON', async () => {
  let seenHeaders = null;
  const client = new GitHubClient({
    token: 'secret-token', owner: 'o', repo: 'r',
    fetchImpl: async (url, opts) => {
      seenHeaders = opts.headers;
      return { ok: true, status: 200, text: async () => JSON.stringify([{ name: 'bug' }]) };
    },
  });
  const labels = await client.listLabels();
  assert.deepEqual(labels, [{ name: 'bug' }]);
  assert.equal(seenHeaders.Authorization, 'Bearer secret-token');
});

test('GitHub client throws with status on API error without leaking token', async () => {
  const client = new GitHubClient({
    token: 'secret-token', owner: 'o', repo: 'r',
    fetchImpl: async () => ({ ok: false, status: 403, text: async () => '{"message":"forbidden"}' }),
  });
  await assert.rejects(() => client.listLabels(), (error) => {
    assert.equal(error.status, 403);
    assert.ok(!error.message.includes('secret-token'));
    return true;
  });
});
