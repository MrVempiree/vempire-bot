'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { VempireBot } = require('../src/bot');
const { normalizeConfig } = require('../src/config');
const { COMMANDS, mapIntent } = require('../src/commands');
const {
  buildContributionQuery, filterOpportunities, isValidLogin,
} = require('../src/contribute');
const { GitHubClient } = require('../src/github');

const NOW = new Date('2026-12-19T12:00:00Z');

function item(overrides = {}) {
  return {
    id: 1,
    title: 'Fix the parser edge case',
    html_url: 'https://github.com/someone/project/issues/1',
    repository_url: 'https://api.github.com/repos/someone/project',
    state: 'open',
    labels: [{ name: 'good first issue' }],
    assignees: [],
    comments: 2,
    updated_at: '2026-12-18T10:00:00Z',
    ...overrides,
  };
}

class MockGitHub {
  constructor({ items = [], fail = false } = {}) {
    this.dryRun = false;
    this.owner = 'MrVempiree';
    this.repo = 'vempire-bot';
    this._items = items;
    this._fail = fail;
    this._comments = [];
    this.createdComments = [];
    this.queries = [];
  }

  async listComments() { return this._comments; }

  async searchContributionIssues(query) {
    this.queries.push(query);
    if (this._fail) throw new Error('search down');
    return this._items;
  }

  async createComment(number, body) {
    this.createdComments.push({ number, body });
    return {};
  }
}

function makeBot(github, configInput) {
  const { config } = normalizeConfig(configInput);
  return new VempireBot({ config, github, now: () => NOW });
}

function commandPayload(body, association = 'OWNER') {
  return {
    action: 'created',
    issue: { number: 3, title: 'Issue' },
    comment: {
      id: 901, body, author_association: association,
      user: { login: 'maintainer', type: 'User' },
    },
  };
}

test('contribute is a fixed command and a /vempire do intent', () => {
  assert.ok(COMMANDS.includes('contribute'));
  assert.equal(mapIntent('open source contribution dhundo').action, 'contribute');
  assert.equal(mapIntent('good first issue batao').action, 'contribute');
});

test('search query targets newcomer labels and excludes own repos', () => {
  const query = buildContributionQuery('MrVempiree');
  assert.ok(query.includes('is:issue'));
  assert.ok(query.includes('archived:false'));
  assert.ok(query.includes('no:assignee'));
  assert.ok(query.includes('label:"good first issue","help wanted"'));
  assert.ok(query.includes('-user:MrVempiree'));
  // Invalid owner never reaches the query (no injection via login).
  assert.ok(!buildContributionQuery('x" OR user:y').includes('OR'));
  assert.equal(isValidLogin('MrVempiree'), true);
  assert.equal(isValidLogin('-bad-'), false);
});

test('filter keeps only genuine, recent, unassigned, other-repo issues', () => {
  const items = [
    item(),
    item({ id: 2, html_url: 'https://github.com/MrVempiree/vempire-bot/issues/2', repository_url: 'https://api.github.com/repos/MrVempiree/vempire-bot' }),
    item({ id: 3, html_url: 'https://github.com/a/b/issues/3', repository_url: 'https://api.github.com/repos/a/b', assignees: [{ login: 'x' }] }),
    item({ id: 4, html_url: 'https://github.com/a/c/issues/4', repository_url: 'https://api.github.com/repos/a/c', labels: [{ name: 'bug' }] }),
    item({ id: 5, html_url: 'https://github.com/a/d/issues/5', repository_url: 'https://api.github.com/repos/a/d', updated_at: '2026-01-01T00:00:00Z' }),
    item({ id: 6, html_url: 'https://github.com/a/e/pull/6', repository_url: 'https://api.github.com/repos/a/e', pull_request: { url: 'x' } }),
    item({ id: 7, html_url: 'https://github.com/a/f/issues/7', repository_url: 'https://api.github.com/repos/a/f', repository: { archived: true }, labels: [{ name: 'help wanted' }] }),
    item(), // duplicate of first
  ];
  const kept = filterOpportunities(items, { owner: 'MrVempiree', now: NOW });
  assert.equal(kept.length, 1);
  assert.equal(kept[0].repo, 'someone/project');
  assert.deepEqual(kept[0].labels, ['good first issue']);
});

test('filter caps results at 10, newest first', () => {
  const items = Array.from({ length: 15 }, (_, i) => item({
    id: 100 + i,
    html_url: `https://github.com/o${i}/r/issues/${i}`,
    repository_url: `https://api.github.com/repos/o${i}/r`,
    updated_at: `2026-12-${String(10 + (i % 9)).padStart(2, '0')}T10:00:00Z`,
  }));
  const kept = filterOpportunities(items, { owner: 'MrVempiree', cap: 50, now: NOW });
  assert.equal(kept.length, 10);
  assert.ok(Date.parse(kept[0].updatedAt) >= Date.parse(kept[9].updatedAt));
});

test('/vempire contribute lists opportunities with honest next step', async () => {
  const github = new MockGitHub({ items: [item()] });
  const bot = makeBot(github);
  await bot.handleEvent('issue_comment', commandPayload('/vempire contribute'));
  assert.equal(github.createdComments.length, 1);
  const body = github.createdComments[0].body;
  assert.ok(body.includes('contribution opportunities'));
  assert.ok(body.includes('https://github.com/someone/project/issues/1'));
  assert.ok(body.includes('never opens PRs'));
  assert.ok(body.includes('<!-- vempire-bot:command:901 -->'));
  assert.ok(github.queries[0].includes('-user:MrVempiree'));
});

test('/vempire contribute refuses non-maintainers', async () => {
  const github = new MockGitHub({ items: [item()] });
  const bot = makeBot(github);
  await bot.handleEvent('issue_comment', commandPayload('/vempire contribute', 'NONE'));
  assert.equal(github.queries.length, 0);
  assert.ok(github.createdComments[0].body.includes('can only be run by'));
});

test('/vempire contribute search failure is honest, no fake list', async () => {
  const github = new MockGitHub({ fail: true });
  const bot = makeBot(github);
  await bot.handleEvent('issue_comment', commandPayload('/vempire contribute'));
  assert.ok(github.createdComments[0].body.includes('could not be reached'));
});

test('/vempire contribute respects the feature toggle', async () => {
  const github = new MockGitHub({ items: [item()] });
  const bot = makeBot(github, { features: { contribute: false } });
  await bot.handleEvent('issue_comment', commandPayload('/vempire contribute'));
  assert.equal(github.queries.length, 0);
  assert.ok(github.createdComments[0].body.includes('disabled'));
});

test('github client search uses the Search API read-only and caps', async () => {
  const seen = [];
  const client = new GitHubClient({
    token: 't', owner: 'MrVempiree', repo: 'vempire-bot',
    fetchImpl: async (url, opts) => {
      seen.push({ url, method: opts.method });
      return {
        ok: true, status: 200, headers: {},
        text: async () => JSON.stringify({ items: [item(), item({ id: 2 })] }),
      };
    },
  });
  const items = await client.searchContributionIssues('is:issue label:"good first issue"', 1);
  assert.equal(items.length, 1);
  assert.equal(seen[0].method, 'GET');
  assert.ok(seen[0].url.includes('/search/issues?q='));
  assert.ok(seen[0].url.includes('sort=updated'));
});

test('web dashboard is removed: no docs/ directory', () => {
  const root = path.join(__dirname, '..');
  assert.equal(fs.existsSync(path.join(root, 'docs')), false);
  const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
  assert.ok(!readme.includes('mrvempiree.github.io/vempire-bot'));
  assert.ok(!readme.includes('## Web dashboard'));
});

test('Qwen4 preset tuned: example config AI on, secret name only', () => {
  const root = path.join(__dirname, '..');
  const example = JSON.parse(
    fs.readFileSync(path.join(root, 'examples/vempire.config.example.json'), 'utf8'),
  );
  assert.equal(example.ai.baseUrl, 'https://integrate.api.nvidia.com/v1');
  assert.equal(example.ai.model, 'qwen/qwen4-35b-a3b');
  assert.equal(example.ai.verifierModel, 'qwen/qwen4-35b-a3b');
  assert.equal(example.ai.apiKeyEnv, 'VEMPIRE_AI_API_KEY');
  assert.equal(example.features.aiReview, true);
  assert.equal(example.features.aiIssue, true);
  assert.equal(example.thresholds.aiConfidence, 0.75);
  const caller = fs.readFileSync(path.join(root, 'examples/caller-workflow.yml'), 'utf8');
  assert.ok(caller.includes('secrets.VEMPIRE_AI_API_KEY'));
  assert.ok(!/nvapi-[A-Za-z0-9]/.test(caller + JSON.stringify(example)));
  const { config } = normalizeConfig(undefined);
  assert.equal(config.thresholds.aiConfidence, 0.75);
  assert.equal(config.ai.timeoutMs, 30000);
  assert.equal(config.features.contribute, true);
});
