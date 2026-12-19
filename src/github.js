'use strict';

// Minimal GitHub REST client (zero dependencies). API-only: this bot never
// checks out or executes contributor code. In dry-run mode every write is
// recorded and skipped. List endpoints follow Link-header pagination up to
// hard caps, so large PRs/threads are not silently truncated at 100.

const PAGE_SIZE = 100;
const MAX_LIST_ITEMS = 300; // hard cap per list call (files/comments/labels)

// Parse an RFC 5988 Link header into { rel: url }. Malformed parts are
// ignored rather than throwing.
function parseLinkHeader(header) {
  const links = {};
  if (typeof header !== 'string' || !header) return links;
  for (const part of header.split(',')) {
    const match = part.match(/<([^>]+)>\s*;\s*rel="([^"]+)"/);
    if (match) links[match[2]] = match[1];
  }
  return links;
}

function headerValue(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === 'function') return headers.get(name);
  const lower = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) return headers[key];
  }
  return null;
}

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
    const { data } = await this.requestWithHeaders(method, path, body);
    return data;
  }

  async requestWithHeaders(method, path, body) {
    const isWrite = method !== 'GET';
    if (isWrite) {
      this.writes.push({ method, path, body });
      if (this.dryRun) return { data: { dryRun: true, method, path }, headers: null };
    }
    const url = /^https?:\/\//i.test(path) ? path : `${this.apiUrl}${path}`;
    const response = await this.fetchImpl(url, {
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
    if (response.status === 204) return { data: null, headers: response.headers || null };
    const text = await response.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    if (!response.ok) {
      const error = new Error(`GitHub API ${method} ${path} failed with ${response.status}`);
      error.status = response.status;
      throw error;
    }
    return { data, headers: response.headers || null };
  }

  // Follow rel="next" Link headers until maxItems, no next page, a repeated
  // URL (loop guard), or a next URL on a different origin (never send the
  // token off-origin). Returns at most maxItems entries.
  async listPaginated(path, maxItems = MAX_LIST_ITEMS) {
    const cap = Math.max(1, Math.min(MAX_LIST_ITEMS, Math.floor(maxItems) || MAX_LIST_ITEMS));
    const separator = path.includes('?') ? '&' : '?';
    let next = `${path}${separator}per_page=${PAGE_SIZE}`;
    const seen = new Set();
    const items = [];
    while (next && items.length < cap) {
      const resolved = /^https?:\/\//i.test(next) ? next : `${this.apiUrl}${next}`;
      if (seen.has(resolved)) break;
      seen.add(resolved);
      const { data, headers } = await this.requestWithHeaders('GET', next);
      if (!Array.isArray(data)) return items.length ? items : data;
      items.push(...data);
      if (data.length === 0) break;
      const candidate = parseLinkHeader(headerValue(headers, 'link')).next || null;
      next = candidate && this.isSameOrigin(candidate) ? candidate : null;
    }
    return items.slice(0, cap);
  }

  isSameOrigin(url) {
    try {
      return new URL(url).origin === new URL(this.apiUrl).origin;
    } catch {
      return false; // relative or malformed next links are not followed
    }
  }

  listLabels(maxItems = MAX_LIST_ITEMS) {
    return this.listPaginated(this.repoPath('/labels'), maxItems);
  }

  listOpenIssues(limit = 50) {
    return this.listPaginated(this.repoPath('/issues?state=open'), limit);
  }

  listComments(issueNumber, maxItems = MAX_LIST_ITEMS) {
    return this.listPaginated(this.repoPath(`/issues/${issueNumber}/comments`), maxItems);
  }

  createComment(issueNumber, body) {
    return this.request('POST', this.repoPath(`/issues/${issueNumber}/comments`), { body });
  }

  addLabels(issueNumber, labels) {
    return this.request('POST', this.repoPath(`/issues/${issueNumber}/labels`), { labels });
  }

  listPullFiles(prNumber, maxItems = MAX_LIST_ITEMS) {
    return this.listPaginated(this.repoPath(`/pulls/${prNumber}/files`), maxItems);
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

module.exports = { GitHubClient, parseLinkHeader, PAGE_SIZE, MAX_LIST_ITEMS };
