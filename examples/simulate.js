'use strict';

// Local dry-run simulation with fixture events and a mocked GitHub API.
// Run: npm run simulate
// Nothing is posted anywhere; writes are recorded and printed.

const { normalizeConfig } = require('../src/config');
const { VempireBot } = require('../src/bot');

class FixtureGitHub {
  constructor() {
    this.dryRun = true;
    this.writes = [];
  }

  async listLabels() {
    return [{ name: 'bug' }, { name: 'security' }, { name: 'size/XS' }, { name: 'stale' }];
  }

  async listComments() { return []; }

  async listOpenIssues() {
    return [
      { number: 11, title: 'CSV export produces empty file', body: 'export download blank', updated_at: '2026-10-01T00:00:00Z' },
      { number: 12, title: 'Dark mode request', body: 'theme', updated_at: '2026-12-18T00:00:00Z' },
    ];
  }

  async listPullFiles() {
    return [
      {
        filename: 'src/auth/login.js', additions: 3, deletions: 0, status: 'modified',
        patch: '@@ -1,1 +1,4 @@\n const app = express();\n+app.get("/go", (req, res) => fetch(req.query.url));\n+const token = "ghp_1234567890abcdefghij1234567890";\n+el.innerHTML = req.query.name;',
      },
      {
        filename: 'package.json', additions: 1, deletions: 0, status: 'modified',
        patch: '@@ -1,1 +1,2 @@\n {\n+  "new-lib": "1.0.0"',
      },
    ];
  }

  async getPullRequest() {
    return { number: 22, head: { sha: 'deadbeefcafe' } };
  }

  async listRecentPullRequests(state) {
    if (state === 'closed') {
      return [{
        number: 30, title: 'Fix typo', updated_at: '2026-12-18T00:00:00Z',
        merged_at: '2026-12-18T00:00:00Z', user: { login: 'helper' }, labels: [],
      }];
    }
    return [{
      number: 31, title: 'Add export', updated_at: '2026-12-18T12:00:00Z',
      user: { login: 'newdev' }, author_association: 'FIRST_TIMER', labels: [],
    }];
  }

  async listWorkflowJobs() {
    return { jobs: [{ name: 'CI', conclusion: 'failure', steps: [{ name: 'Run tests', conclusion: 'failure' }] }] };
  }

  async createComment(number, body) { this.writes.push({ kind: 'comment', number, body }); return { dryRun: true }; }
  async addLabels(number, labels) { this.writes.push({ kind: 'labels', number, labels }); return { dryRun: true }; }
  async createReviewComment(number, opts) { this.writes.push({ kind: 'inline', number, ...opts }); return { dryRun: true }; }
}

async function run() {
  const { config } = normalizeConfig({ dryRun: true });
  const github = new FixtureGitHub();
  const bot = new VempireBot({ config, github, now: () => new Date('2026-12-19T00:00:00Z') });

  console.log('=== Fixture 1: new security issue ===');
  await bot.handleEvent('issues', {
    action: 'opened',
    issue: {
      number: 21,
      title: 'Possible XSS in comment rendering',
      body: 'script runs in comments',
      user: { login: 'new-researcher' },
      author_association: 'FIRST_TIME_CONTRIBUTOR',
    },
  });

  console.log('=== Fixture 2: risky pull request ===');
  await bot.handleEvent('pull_request', {
    action: 'opened',
    pull_request: {
      number: 22,
      title: 'Add redirect helper',
      user: { login: 'contributor1' },
      author_association: 'FIRST_TIMER',
      head: { sha: 'deadbeefcafe' },
      merged: false,
    },
  });

  console.log('=== Fixture 3: CI failure on the PR ===');
  await bot.handleEvent('workflow_run', {
    workflow_run: {
      id: 99, conclusion: 'failure',
      html_url: 'https://github.com/example/repo/actions/runs/99',
      pull_requests: [{ number: 22 }],
    },
  });

  console.log('=== Fixture 4: 30-minute sweep (backfill + stale) ===');
  // Fresh bot so the sweep gets its own per-run comment budget.
  const sweepBot = new VempireBot({ config, github, now: () => new Date('2026-12-19T00:00:00Z') });
  await sweepBot.handleEvent('schedule', {});
  bot.actions.push(...sweepBot.actions);

  console.log('=== Fixture 5: maintainer command ===');
  const commandBot = new VempireBot({ config, github, now: () => new Date('2026-12-19T00:00:00Z') });
  await commandBot.handleEvent('issue_comment', {
    action: 'created',
    issue: {
      number: 22,
      title: 'Add redirect helper',
      pull_request: { url: 'https://api.github.com/example/repo/pulls/22' },
    },
    comment: {
      id: 500,
      body: '/vempire scan',
      author_association: 'OWNER',
      user: { login: 'maintainer', type: 'User' },
    },
  });
  bot.actions.push(...commandBot.actions);

  console.log('\n=== Actions taken (dry-run) ===');
  console.log(JSON.stringify(bot.actions, null, 2));
  console.log('\n=== Writes that WOULD be posted ===');
  for (const write of github.writes) {
    console.log(`\n--- ${write.kind} on #${write.number}${write.path ? ` ${write.path}:${write.line}` : ''} ---`);
    console.log(write.body || JSON.stringify(write.labels));
  }
  const leaked = JSON.stringify(github.writes).includes('ghp_1234567890');
  console.log(`\nSecret value leaked into any comment: ${leaked ? 'YES (BUG)' : 'no'}`);
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
