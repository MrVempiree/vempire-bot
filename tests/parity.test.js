'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { VempireBot } = require('../src/bot');
const { normalizeConfig } = require('../src/config');
const { marker } = require('../src/comments');
const {
  isDependencyPr, dependencyFiles, isConflicted, groupReleaseNotes, classifyReleasePr,
} = require('../src/parity');
const { mapIntent, COMMANDS } = require('../src/commands');

class MockGitHub {
  constructor(opts = {}) {
    this.dryRun = false;
    this._labels = opts.labels || [];
    this._comments = opts.comments || [];
    this._files = opts.files || [];
    this._openPrs = opts.openPrs || [];
    this._closedPrs = opts.closedPrs || [];
    this._prDetail = opts.prDetail || null;
    this.createdComments = [];
    this.addedLabels = [];
    this.discussionComments = [];
  }

  async listLabels() { return this._labels; }
  async listComments() { return this._comments; }
  async listOpenIssues() { return []; }
  async listPullFiles() { return this._files; }
  async listRecentPullRequests(state) { return state === 'closed' ? this._closedPrs : this._openPrs; }
  async getPullRequest() { return this._prDetail; }
  async createComment(number, body) { this.createdComments.push({ number, body }); return {}; }
  async addLabels(number, labels) { this.addedLabels.push({ number, labels }); return {}; }
  async createReviewComment() { return {}; }
  async listDiscussionComments() { return this._comments; }
  async createDiscussionComment(id, body) { this.discussionComments.push({ id, body }); return {}; }
}

function makeBot(github, configInput) {
  const { config } = normalizeConfig(configInput);
  return new VempireBot({ config, github });
}

test('dependency PR detection by author and branch', () => {
  assert.equal(isDependencyPr({ user: { login: 'dependabot[bot]' } }), true);
  assert.equal(isDependencyPr({ user: { login: 'renovate[bot]' } }), true);
  assert.equal(isDependencyPr({ user: { login: 'x' }, head: { ref: 'dependabot/npm/lodash' } }), true);
  assert.equal(isDependencyPr({ user: { login: 'x' }, head: { ref: 'feature/dependabot-fix' } }), false);
  assert.equal(isDependencyPr(null), false);
});

test('dependency files filtered to manifests and lockfiles', () => {
  const files = [
    { filename: 'package.json' }, { filename: 'src/app.js' },
    { filename: 'sub/requirements.txt' }, { filename: 'Cargo.lock' },
  ];
  assert.deepEqual(dependencyFiles(files), ['package.json', 'sub/requirements.txt', 'Cargo.lock']);
});

test('conflict detection only on explicit signal', () => {
  assert.equal(isConflicted({ mergeable: false }), true);
  assert.equal(isConflicted({ mergeable_state: 'dirty' }), true);
  assert.equal(isConflicted({ mergeable: null, mergeable_state: 'unknown' }), false);
  assert.equal(isConflicted({ mergeable: true, mergeable_state: 'clean' }), false);
});

test('release grouping by label then title, merged only', () => {
  const groups = groupReleaseNotes([
    { number: 1, title: 'Add dashboard', merged_at: '2026-12-19', labels: [] },
    { number: 2, title: 'Fix crash', merged_at: '2026-12-19', labels: [{ name: 'bug' }] },
    { number: 3, title: 'Security hardening', merged_at: '2026-12-19', labels: [] },
    { number: 4, title: 'Add thing', merged_at: null, labels: [] },
  ]);
  assert.equal(groups.features.length, 1);
  assert.equal(groups.fixes.length, 1);
  assert.equal(groups.security.length, 1);
  assert.equal(classifyReleasePr({ title: 'Update README docs', labels: [] }), 'docs');
});

test('discussion welcome posts once via GraphQL client', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github);
  await bot.handleEvent('discussion', {
    action: 'created',
    discussion: {
      number: 5, node_id: 'D_1', user: { login: 'newdev' }, author_association: 'FIRST_TIMER',
    },
  });
  assert.equal(github.discussionComments.length, 1);
  assert.ok(github.discussionComments[0].body.includes('welcome'));
  assert.ok(github.discussionComments[0].body.includes(marker('welcome', 'discussion')));
});

test('discussion welcome duplicate marker skips', async () => {
  const github = new MockGitHub({ comments: [{ body: marker('welcome', 'discussion') }] });
  const bot = makeBot(github);
  const actions = await bot.handleEvent('discussion', {
    action: 'created',
    discussion: { number: 5, node_id: 'D_1', user: { login: 'x' } },
  });
  assert.equal(github.discussionComments.length, 0);
  assert.ok(actions.some((a) => a.type === 'duplicate-skipped'));
});

test('dependabot PR gets dependencies label and summary, no welcome', async () => {
  const github = new MockGitHub({
    labels: [{ name: 'dependencies' }, { name: 'size/XS' }],
    files: [{ filename: 'package.json', patch: '@@ -1 +1 @@\n+ "x": "2"', additions: 1, deletions: 1 }],
  });
  const bot = makeBot(github);
  await bot.handleEvent('pull_request', {
    action: 'opened',
    pull_request: {
      number: 9, title: 'Bump lodash', user: { login: 'dependabot[bot]', type: 'Bot' },
      head: { sha: 'dep1', ref: 'dependabot/npm/lodash' }, merged: false,
    },
  });
  assert.ok(github.addedLabels.some((l) => l.labels.includes('dependencies')));
  assert.ok(github.createdComments.some((c) => c.body.includes('dependency update summary')));
  assert.ok(!github.createdComments.some((c) => c.body.includes('Thanks for the pull request')));
});

test('conflicted PR gets needs-rebase label and notice once per SHA', async () => {
  const github = new MockGitHub({ labels: [{ name: 'needs-rebase' }] });
  const bot = makeBot(github, { features: { welcome: false, securityScan: false, sizeLabels: false } });
  await bot.handleEvent('pull_request', {
    action: 'synchronize',
    pull_request: {
      number: 11, title: 'Feature', user: { login: 'dev' }, mergeable: false,
      head: { sha: 'conf1' }, merged: false,
    },
  });
  assert.ok(github.addedLabels.some((l) => l.labels.includes('needs-rebase')));
  assert.ok(github.createdComments.some((c) => c.body.includes('merge conflict')));
});

test('sweep notices conflict via PR detail', async () => {
  const pr = {
    number: 12, title: 'Feature', user: { login: 'dev' }, labels: [],
    head: { sha: 'conf2' }, updated_at: new Date().toISOString(),
  };
  const github = new MockGitHub({
    labels: [{ name: 'needs-rebase' }],
    openPrs: [pr],
    prDetail: { ...pr, mergeable: false },
  });
  const bot = makeBot(github, {
    features: { welcome: false, sizeLabels: false, mergeThanks: false, stale: false, issueTriage: false },
  });
  await bot.handleEvent('schedule', {});
  assert.ok(github.createdComments.some((c) => c.body.includes('merge conflict')));
});

test('/vempire release drafts grouped notes for maintainer', async () => {
  const github = new MockGitHub({
    closedPrs: [
      { number: 21, title: 'Add chat', merged_at: '2026-12-19', user: { login: 'MrVempiree' }, labels: [], updated_at: '2026-12-19' },
      { number: 22, title: 'Fix scan bug', merged_at: '2026-12-19', user: { login: 'dev' }, labels: [], updated_at: '2026-12-19' },
    ],
  });
  const bot = makeBot(github);
  await bot.handleEvent('issue_comment', {
    action: 'created',
    issue: { number: 1 },
    comment: { id: 99, body: '/vempire release', author_association: 'OWNER', user: { login: 'MrVempiree' } },
  });
  const body = github.createdComments.map((c) => c.body).join('\n');
  assert.ok(body.includes('release notes draft'));
  assert.ok(body.includes('Add chat'));
  assert.ok(body.includes('Fix scan bug'));
  assert.ok(COMMANDS.includes('release'));
});

test('release intent maps from plain words', () => {
  assert.equal(mapIntent('release notes banao').action, 'release');
  assert.equal(mapIntent('changelog draft kar do').action, 'release');
});

test('first-time PR welcome includes checklist', async () => {
  const github = new MockGitHub({ labels: [] });
  const bot = makeBot(github, { features: { securityScan: false, sizeLabels: false } });
  await bot.handleEvent('pull_request', {
    action: 'opened',
    pull_request: {
      number: 7, title: 'Add runner', user: { login: 'newdev' },
      author_association: 'FIRST_TIME_CONTRIBUTOR', head: { sha: 'abc' }, merged: false,
    },
  });
  assert.ok(github.createdComments[0].body.includes('First-time contributor checklist'));
});

test('Qwen4 NVIDIA preset present, secret reference only', () => {
  const root = path.join(__dirname, '..');
  const caller = fs.readFileSync(path.join(root, 'examples/caller-workflow.yml'), 'utf8');
  const dashboard = fs.readFileSync(path.join(root, 'docs/app.js'), 'utf8');
  const index = fs.readFileSync(path.join(root, 'docs/index.html'), 'utf8');
  for (const text of [caller, dashboard]) {
    assert.ok(text.includes('https://integrate.api.nvidia.com/v1'));
    assert.ok(text.includes('qwen/qwen4-35b-a3b'));
    assert.ok(text.includes('secrets.VEMPIRE_AI_API_KEY'));
  }
  assert.ok(index.includes('qwen/qwen4-35b-a3b'));
  assert.ok(!/nvapi-[A-Za-z0-9]/.test(caller + dashboard + index));
});
