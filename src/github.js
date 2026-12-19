'use strict';

// Minimal GitHub REST client (zero dependencies). API-only: this bot never
// checks out or executes contributor code. In dry-run mode every write is
// recorded and skipped.

class GitHubClient {
  constructor({ token, owner, repo, apiUrl = 'https://api.github.com', fetchImpl = globalThis.fetch, dryRun = false }) {
    this.token = token || '';
    this.owner = owner;
    this.repo = repo;
    this.apiUrl = apiUrl.replace(/\/$/, '');
    this.fetchImpl = fetchImpl;
    this.dryRun = dryRun;
    this.writes = []; // recorded write attempts (useful for dry-run + tests)
  }

  repoPath(suffix) {
    return `/repos/${this.owner}/${this.repo}${suffix}`;
  }

  async request(method, path, body) {
    const isWrite = method !== 'GET';
    if (isWrite) {
      this.writes.push({ method, path, body });
      if (this.dryRun) return { dryRun: true, method, path };
    }
    const response = await this.fetchImpl(`${this.apiUrl}${path}`, {
      method,
      headers: {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'vempire-bot',
        ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (response.status === 204) return null;
    const text = await response.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    if (!response.ok) {
      const error = new Error(`GitHub API ${method} ${path} failed with ${response.status}`);
      error.status = response.status;
      throw error;
    }
    return data;
  }

  listLabels() {
    return this.request('GET', this.repoPath('/labels?per_page=100'));
  }

  listOpenIssues(limit = 50) {
    return this.request('GET', this.repoPath(`/issues?state=open&per_page=${Math.min(100, limit)}`));
  }

  listComments(issueNumber) {
    return this.request('GET', this.repoPath(`/issues/${issueNumber}/comments?per_page=100`));
  }

  createComment(issueNumber, body) {
    return this.request('POST', this.repoPath(`/issues/${issueNumber}/comments`), { body });
  }

  addLabels(issueNumber, labels) {
    return this.request('POST', this.repoPath(`/issues/${issueNumber}/labels`), { labels });
  }

  listPullFiles(prNumber) {
    return this.request('GET', this.repoPath(`/pulls/${prNumber}/files?per_page=100`));
  }

  createReviewComment(prNumber, { body, commitId, path, line }) {
    return this.request('POST', this.repoPath(`/pulls/${prNumber}/comments`), {
      body,
      commit_id: commitId,
      path,
      line,
      side: 'RIGHT',
    });
  }

  listWorkflowJobs(runId) {
    return this.request('GET', this.repoPath(`/actions/runs/${runId}/jobs?per_page=100`));
  }
}

module.exports = { GitHubClient };
