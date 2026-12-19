'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { VempireBot } = require('../src/bot');
const { normalizeConfig } = require('../src/config');
const { marker } = require('../src/comments');
const { parseCommand, parseTaskIssue, mapIntent } = require('../src/commands');

class MockGitHub {
  constructor({ comments = [], issues = [], files = [], pullRequest = null } = {}) {
    this.dryRun = false;
    this._comments = comments;
    this._issues = issues;
    this._files = files;
    this._pullRequest = pullRequest;
    this.createdComments = [];
    this.addedLabels = [];
  }

  async listLabels() { return []; }
  async listComments() { return this._comments; }
  async listOpenIssues() { return this._issues; }
  async listRecentPullRequests() { return []; }
  async getPullRequest() { return this._pullRequest; }
  async listPullFiles() { return this._files; }
  async listWorkflowJobs() { return { jobs: [] }; }
  async createComment(number, body) { this.createdComments.push({ number, body }); return {}; }
  async addLabels(number, labels) { this.addedLabels.push({ number, labels }); return {}; }
  async createReviewComment() { return {}; }
}

function makeBot(github, configInput) {
  const { config } = normalizeConfig(configInput);
  return new VempireBot({ config, github, now: () => new Date('2026-12-19T00:00:00Z') });
}

function commentPayload(body, { id = 700, association = 'OWNER', pullRequest = false } = {}) {
  return {
    action: 'created',
    issue: {
      number: pullRequest ? 7 : 3,
      title: 'Thread',
      ...(pullRequest ? { pull_request: { url: 'https://api.github.com/x/pulls/7' } } : {}),
    },
    comment: { id, body, author_association: association, user: { login: 'maintainer', type: 'User' } },
  };
}

function issuePayload(body, { association = 'OWNER', number = 21 } = {}) {
  return {
    action: 'opened',
    issue: {
      number,
      title: '[vempire-task] custom work',
      body,
      author_association: association,
      user: { login: 'maintainer', type: 'User' },
    },
  };
}

test('intent mapping covers English and Hinglish supported work', () => {
  assert.equal(mapIntent('scan my PR please').action, 'scan');
  assert.equal(mapIntent('mere GitHub par repo summary bhej do').action, 'summary');
  assert.equal(mapIntent('purane issues check karo').action, 'stale');
  assert.equal(mapIntent('sweep chala do welcome backfill').action, 'sweep');
  assert.equal(mapIntent('config dikhao').action, 'config');
  assert.equal(mapIntent('help, kya kar sakte ho').action, 'help');
  assert.equal(mapIntent('ek naya dashboard feature banao').supported, false);
  assert.equal(mapIntent('').supported, false);
});

test('parseCommand and parseTaskIssue extract custom task text', () => {
  assert.deepEqual(parseCommand('/vempire do repo summary bhej do'), {
    name: 'do', rawName: 'do', task: 'repo summary bhej do',
  });
  assert.equal(parseTaskIssue('/vempire do stale check karo'), 'stale check karo');
  assert.equal(parseTaskIssue('hello\n/vempire do sweep\nplease'), 'sweep\nplease');
  assert.equal(parseTaskIssue('normal issue body'), null);
});

test('/vempire do summary executes the supported action', async () => {
  const github = new MockGitHub({
    issues: [{ number: 1, title: 'Open issue', updated_at: '2026-12-18T00:00:00Z' }],
  });
  const bot = makeBot(github);
  const actions = await bot.handleEvent(
    'issue_comment',
    commentPayload('/vempire do mere GitHub par repo summary bhej do'),
  );
  assert.equal(github.createdComments.length, 1);
  assert.ok(github.createdComments[0].body.includes('repository summary'));
  assert.ok(actions.some((a) => a.type === 'command-do' && a.action === 'summary' && a.supported));
});

test('/vempire do scan on a PR runs the security scan', async () => {
  const github = new MockGitHub({
    files: [{
      filename: 'src/run.js',
      patch: '@@ -1,1 +1,2 @@\n const a = 1;\n+eval(x);',
      additions: 1, deletions: 0, status: 'modified',
    }],
    pullRequest: { number: 7, head: { sha: 'abc123' } },
  });
  const bot = makeBot(github);
  await bot.handleEvent(
    'issue_comment',
    commentPayload('/vempire do is PR ko scan karo', { pullRequest: true }),
  );
  assert.ok(github.createdComments[0].body.includes('security summary'));
});

test('unsupported custom work gets a checklist plan, never fake completion', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github);
  const actions = await bot.handleEvent(
    'issue_comment',
    commentPayload('/vempire do ek naya feature banao aur deploy kar do; rm -rf /'),
  );
  assert.equal(github.createdComments.length, 1);
  const body = github.createdComments[0].body;
  assert.ok(body.includes('task understood'));
  assert.ok(body.includes('- [ ]'));
  assert.ok(body.includes('cannot execute custom code'));
  assert.ok(!/\bdone\b.*✅|completed successfully/i.test(body));
  assert.ok(actions.some((a) => a.type === 'command-do' && a.supported === false));
});

test('task issue from owner executes; duplicate marker blocks re-run', async () => {
  const github = new MockGitHub({
    issues: [{ number: 1, title: 'Open', updated_at: '2026-12-18T00:00:00Z' }],
  });
  const bot = makeBot(github);
  await bot.handleEvent('issues', issuePayload('/vempire do repo summary bhej do'));
  assert.equal(github.createdComments.length, 1);
  assert.ok(github.createdComments[0].body.includes(marker('command', 'issue-21')));

  const dupGithub = new MockGitHub({ comments: [{ body: marker('command', 'issue-21') }] });
  const dupBot = makeBot(dupGithub);
  const actions = await dupBot.handleEvent('issues', issuePayload('/vempire do repo summary'));
  assert.equal(dupGithub.createdComments.length, 0);
  assert.ok(actions.some((a) => a.type === 'duplicate-skipped'));
});

test('unauthorized custom work is refused on comment and task issue', async () => {
  const github = new MockGitHub();
  const bot = makeBot(github);
  await bot.handleEvent(
    'issue_comment',
    commentPayload('/vempire do repo summary', { association: 'CONTRIBUTOR' }),
  );
  assert.equal(github.createdComments.length, 1);
  assert.ok(github.createdComments[0].body.includes('can only be run by'));
  assert.ok(!github.createdComments[0].body.includes('repository summary'));

  const issueGithub = new MockGitHub();
  const issueBot = makeBot(issueGithub);
  const actions = await issueBot.handleEvent(
    'issues',
    issuePayload('/vempire do sweep chala do', { association: 'NONE' }),
  );
  assert.equal(issueGithub.createdComments.length, 1);
  assert.ok(issueGithub.createdComments[0].body.includes('can only be run by'));
  assert.ok(actions.some((a) => a.type === 'command-refused'));
});

test('dashboard chat panel exists and JS parses', () => {
  const root = path.join(__dirname, '..');
  const html = fs.readFileSync(path.join(root, 'docs', 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(root, 'docs', 'app.js'), 'utf8');
  for (const id of ['chatLog', 'chatInput', 'chatSend', 'quickPrompts']) {
    assert.ok(html.includes(`id="${id}"`), `missing #${id}`);
  }
  assert.ok(js.includes('issues/new?title='));
  assert.ok(js.includes('/vempire do '));
  assert.ok(html.includes('no token and no backend'));
  execFileSync(process.execPath, ['--check', path.join(root, 'docs', 'app.js')]);
});
