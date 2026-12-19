'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { VempireBot } = require('../src/bot');
const { normalizeConfig } = require('../src/config');
const { marker } = require('../src/comments');
const {
  parseCommand, isAuthorizedCommandUser, isBotComment,
} = require('../src/commands');

class MockGitHub {
  constructor({
    labels = [], comments = [], files = [], issues = [],
    openPrs = [], closedPrs = [], pullRequest = null,
  } = {}) {
    this.dryRun = false;
    this._labels = labels;
    this._comments = comments;
    this._files = files;
    this._issues = issues;
    this._openPrs = openPrs;
    this._closedPrs = closedPrs;
    this._pullRequest = pullRequest;
    this.createdComments = [];
    this.addedLabels = [];
    this.reviewComments = [];
  }

  async listLabels() { return this._labels; }
  async listComments() { return this._comments; }
  async listOpenIssues() { return this._issues; }
  async listRecentPullRequests(state) {
    return state === 'closed' ? this._closedPrs : this._openPrs;
  }

  async getPullRequest() { return this._pullRequest; }
  async listPullFiles() { return this._files; }
  async listWorkflowJobs() { return { jobs: [] }; }
  async createComment(number, body) {
    this.createdComments.push({ number, body });
    return {};
  }

  async addLabels(number, labels) {
    this.addedLabels.push({ number, labels });
    return {};
  }

  async createReviewComment(number, opts) {
    this.reviewComments.push({ number, ...opts });
    return {};
  }
}

function makeBot(github, configInput, extra = {}) {
  const { config } = normalizeConfig(configInput);
  return new VempireBot({ config, github, ...extra });
}

function commandPayload(body, {
  id = 900,
  association = 'OWNER',
  pullRequest = false,
  user = { login: 'maintainer', type: 'User' },
} = {}) {
  return {
    action: 'created',
    issue: {
      number: pullRequest ? 7 : 3,
      title: pullRequest ? 'Pull request' : 'Issue',
      ...(pullRequest ? { pull_request: { url: 'https://api.github.com/example/pulls/7' } } : {}),
    },
    comment: {
      id,
      body,
      author_association: association,
      user,
    },
  };
}

const riskyFiles = [{
  filename: 'src/run.js',
  patch: '@@ -1,1 +1,2 @@\n const a = 1;\n+eval(x);',
  additions: 1,
  deletions: 0,
  status: 'modified',
}];

test('command parser accepts only a fixed first-line command', () => {
  assert.deepEqual(parseCommand('/vempire scan'), { name: 'scan', rawName: 'scan' });
  assert.deepEqual(parseCommand('\n  /vempire SUMMARY please  '), {
    name: 'summary', rawName: 'SUMMARY',
  });
  assert.deepEqual(parseCommand('/vempire'), { name: 'help', rawName: 'help' });
  assert.equal(parseCommand('please /vempire scan'), null);
  assert.equal(parseCommand('/vempire-scan'), null);
  assert.equal(parseCommand('/vempire $(touch hacked)').name, 'unknown');
});

test('only owner, member, and collaborator associations are authorized', () => {
  for (const association of ['OWNER', 'MEMBER', 'COLLABORATOR']) {
    assert.equal(isAuthorizedCommandUser({ author_association: association }), true);
  }
  for (const association of ['CONTRIBUTOR', 'FIRST_TIMER', 'NONE', undefined]) {
    assert.equal(isAuthorizedCommandUser({ author_association: association }), false);
  }
  assert.equal(isBotComment({ user: { login: 'vempire[bot]', type: 'Bot' } }), true);
});

test('/vempire help lists every fixed command', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github);
  await bot.handleEvent('issue_comment', commandPayload('/vempire help'));
  assert.equal(github.createdComments.length, 1);
  for (const command of ['help', 'scan', 'sweep', 'summary', 'stale', 'config']) {
    assert.ok(github.createdComments[0].body.includes(`/vempire ${command}`));
  }
  assert.ok(github.createdComments[0].body.includes(marker('command', '900')));
});

test('/vempire scan re-runs the deterministic PR security scan', async () => {
  const github = new MockGitHub({
    files: riskyFiles,
    comments: [{ body: marker('security-scan', 'abc123') }],
    pullRequest: { number: 7, head: { sha: 'abc123' } },
  });
  const bot = makeBot(github);
  const actions = await bot.handleEvent(
    'issue_comment',
    commandPayload('/vempire scan', { pullRequest: true }),
  );
  assert.equal(github.createdComments.length, 1);
  assert.ok(github.createdComments[0].body.includes('security summary'));
  assert.ok(github.createdComments[0].body.includes(marker('security-scan', 'command-900')));
  assert.ok(actions.some((action) => action.type === 'command-scan'));
});

test('/vempire scan on an issue explains that a PR is required', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github);
  await bot.handleEvent('issue_comment', commandPayload('/vempire scan'));
  assert.equal(github.createdComments.length, 1);
  assert.ok(github.createdComments[0].body.includes('Scan needs a pull request'));
});

test('/vempire sweep runs backfill and posts a completion notice', async () => {
  const github = new MockGitHub({
    issues: [{
      number: 11,
      title: 'Fresh issue',
      body: 'details',
      updated_at: '2026-12-19T00:00:00Z',
      user: { login: 'newdev' },
      author_association: 'FIRST_TIMER',
      labels: [],
    }],
  });
  const bot = makeBot(github, {
    features: { issueTriage: false, stale: false },
  }, { now: () => new Date('2026-12-19T01:00:00Z') });
  const actions = await bot.handleEvent('issue_comment', commandPayload('/vempire sweep'));
  assert.ok(github.createdComments.some((comment) => comment.body.includes('Thanks for opening')));
  assert.ok(github.createdComments.some((comment) => comment.body.includes('Sweep complete')));
  assert.ok(actions.some((action) => action.type === 'command-sweep'));
});

test('/vempire summary reports bounded counts and recent activity', async () => {
  const github = new MockGitHub({
    issues: [
      {
        number: 1, title: 'Open issue', updated_at: '2026-12-18T00:00:00Z',
      },
      {
        number: 2,
        title: 'Old issue',
        updated_at: '2026-10-01T00:00:00Z',
      },
      {
        number: 7,
        title: 'Open PR in issue list',
        updated_at: '2026-12-19T00:00:00Z',
        pull_request: {},
      },
    ],
    openPrs: [{
      number: 7, title: 'Open PR', updated_at: '2026-12-19T00:00:00Z',
    }],
    closedPrs: [{
      number: 6,
      title: 'Merged PR',
      updated_at: '2026-12-18T12:00:00Z',
      merged_at: '2026-12-18T12:00:00Z',
    }],
  });
  const bot = makeBot(github, {}, { now: () => new Date('2026-12-19T00:00:00Z') });
  await bot.handleEvent('issue_comment', commandPayload('/vempire summary'));
  const body = github.createdComments[0].body;
  assert.ok(body.includes('Open issues: **2**'));
  assert.ok(body.includes('Open pull requests: **1**'));
  assert.ok(body.includes('Recently merged pull requests in the checked window: **1**'));
  assert.ok(body.includes('Stale open items in the checked window: **1**'));
  assert.ok(body.includes('#7 pull request: Open PR'));
});

test('/vempire stale runs only the stale check and reports counts', async () => {
  const github = new MockGitHub({
    labels: [{ name: 'stale' }],
    issues: [
      {
        number: 1, title: 'Old issue', updated_at: '2026-10-01T00:00:00Z', labels: [],
      },
      {
        number: 2, title: 'Fresh issue', updated_at: '2026-12-18T00:00:00Z', labels: [],
      },
    ],
  });
  const bot = makeBot(github, {}, { now: () => new Date('2026-12-19T00:00:00Z') });
  await bot.handleEvent('issue_comment', commandPayload('/vempire stale'));
  assert.ok(github.createdComments.some((comment) => comment.number === 1
    && comment.body.includes('Friendly nudge')));
  assert.ok(github.createdComments.some((comment) => comment.body.includes('Stale check complete')));
  assert.deepEqual(github.addedLabels, [{ number: 1, labels: ['stale'] }]);
});

test('/vempire config shows effective settings without secrets or provider values', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github, {
    dryRun: true,
    thresholds: { staleDays: 14, maxCommentsPerRun: 4 },
    ai: {
      baseUrl: 'https://private-provider.example/v1',
      model: 'private-model-name',
      apiKeyEnv: 'PRIVATE_KEY_ENV',
    },
  });
  await bot.handleEvent('issue_comment', commandPayload('/vempire config'));
  const body = github.createdComments[0].body;
  assert.ok(body.includes('Dry run: **yes**'));
  assert.ok(body.includes('`commands`'));
  assert.ok(body.includes('Stale threshold: **14 days**'));
  assert.ok(!body.includes('private-provider'));
  assert.ok(!body.includes('private-model-name'));
  assert.ok(!body.includes('PRIVATE_KEY_ENV'));
});

test('unauthorized command gets a polite refusal and does not execute', async () => {
  const github = new MockGitHub({ files: riskyFiles });
  const bot = makeBot(github);
  const actions = await bot.handleEvent(
    'issue_comment',
    commandPayload('/vempire scan', { association: 'CONTRIBUTOR', pullRequest: true }),
  );
  assert.equal(github.createdComments.length, 1);
  assert.ok(github.createdComments[0].body.includes('can only be run by'));
  assert.ok(!github.createdComments[0].body.includes('security summary'));
  assert.ok(actions.some((action) => action.type === 'command-refused'));
});

test('unknown command is rejected without interpreting shell text', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github);
  await bot.handleEvent(
    'issue_comment',
    commandPayload('/vempire deploy; rm -rf /'),
  );
  assert.equal(github.createdComments.length, 1);
  assert.ok(github.createdComments[0].body.includes('Unknown Vempire Bot command'));
  assert.ok(!github.createdComments[0].body.includes('rm -rf'));
});

test('duplicate command marker prevents executing the same comment twice', async () => {
  const github = new MockGitHub({
    comments: [{ body: marker('command', '900') }],
  });
  const bot = makeBot(github);
  const actions = await bot.handleEvent('issue_comment', commandPayload('/vempire help'));
  assert.equal(github.createdComments.length, 0);
  assert.ok(actions.some((action) => action.type === 'duplicate-skipped' && action.kind === 'command'));
});

test('bot comments and edited comments do not trigger commands', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github);
  await bot.handleEvent('issue_comment', commandPayload('/vempire help', {
    user: { login: 'github-actions[bot]', type: 'Bot' },
  }));
  const edited = commandPayload('/vempire help', { id: 901 });
  edited.action = 'edited';
  await bot.handleEvent('issue_comment', edited);
  assert.equal(github.createdComments.length, 0);
});

test('commands feature toggle and comment cap are respected', async () => {
  const disabledGithub = new MockGitHub();
  const disabledBot = makeBot(disabledGithub, { features: { commands: false } });
  await disabledBot.handleEvent('issue_comment', commandPayload('/vempire help'));
  assert.equal(disabledGithub.createdComments.length, 0);

  const cappedGithub = new MockGitHub();
  const cappedBot = makeBot(cappedGithub, { thresholds: { maxCommentsPerRun: 0 } });
  const actions = await cappedBot.handleEvent('issue_comment', commandPayload('/vempire help'));
  assert.equal(cappedGithub.createdComments.length, 0);
  assert.ok(actions.some((action) => action.type === 'skipped-rate-limit'));
});

test('caller workflow subscribes to issue comments without head checkout', () => {
  const workflow = fs.readFileSync(
    path.join(__dirname, '..', 'examples', 'caller-workflow.yml'),
    'utf8',
  );
  assert.match(workflow, /issue_comment:\s*\n\s+types: \[created\]/);
  assert.ok(!workflow.includes('pull_request.head'));
  assert.ok(!workflow.includes('head.sha'));
  assert.ok(!workflow.includes('head.ref'));
});
