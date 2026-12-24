'use strict';

// Minimal GitHub REST client (zero dependencies). API-only: this bot never
// checks out or executes contributor code. In dry-run mode every write is
// recorded and skipped. List endpoints follow Link-header pagination up to
// hard caps, so large PRs/threads are not silently truncated at 100.

const PAGE_SIZE = 100;
const MAX_LIST_ITEMS = 300; // hard cap per list call (files/comments/labels)
const MAX_RETRY_AFTER_MS = 30000; // never wait longer than this on Retry-After
const DEFAULT_MAX_RESPONSE_BYTES = 10485760; // 10 MiB hard cap per response
const DEFAULT_TIMEOUT_MS = 30000;

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Milliseconds to wait before a retry: honour Retry-After (seconds or an
// HTTP date) up to a hard cap, otherwise exponential backoff from baseMs.
function retryDelayMs(headers, attempt, baseMs, nowMs = Date.now()) {
  const retryAfter = headerValue(headers, 'retry-after');
  if (retryAfter !== null && retryAfter !== undefined && String(retryAfter).trim() !== '') {
    const seconds = Number(retryAfter);
    if (Number.isFinite(seconds) && seconds >= 0) {
      return Math.min(MAX_RETRY_AFTER_MS, Math.round(seconds * 1000));
    }
    const when = Date.parse(retryAfter);
    if (Number.isFinite(when)) {
      return Math.min(MAX_RETRY_AFTER_MS, Math.max(0, when - nowMs));
    }
  }
  return Math.min(MAX_RETRY_AFTER_MS, baseMs * (2 ** attempt));
}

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

// Read a response body with a hard byte cap, streaming when possible.
async function readBodyCapped(response, maxBytes) {
  const declared = Number(headerValue(response.headers, 'content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    if (response.body && typeof response.body.cancel === 'function') {
      try { await response.body.cancel(); } catch { /* already closed */ }
    }
    throw new Error('GitHub API response too large');
  }
  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value || []);
      total += chunk.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* already closed */ }
        throw new Error('GitHub API response too large');
      }
      chunks.push(chunk);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.byteLength; }
    return new TextDecoder().decode(merged);
  }
  const text = typeof response.text === 'function' ? await response.text() : '';
  if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error('GitHub API response too large');
  }
  return text;
}

class GitHubClient {
  constructor({
    token, owner, repo, apiUrl = 'https://api.github.com',
    fetchImpl = globalThis.fetch, dryRun = false,
    maxRetries = 2, retryBaseMs = 500, sleepImpl = defaultSleep,
    timeoutMs = DEFAULT_TIMEOUT_MS, maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  }) {
    this.token = token || '';
    this.owner = owner;
    this.repo = repo;
    this.apiUrl = apiUrl.replace(/\/$/, '');
    this.fetchImpl = fetchImpl;
    this.dryRun = dryRun;
    this.maxRetries = Math.max(0, Math.min(5, Math.floor(maxRetries) || 0));
    this.retryBaseMs = Math.max(0, Math.min(10000, retryBaseMs || 0));
    this.timeoutMs = Math.max(1, Math.min(120000, Math.floor(timeoutMs) || DEFAULT_TIMEOUT_MS));
    this.maxResponseBytes = Math.max(
      1024, Math.min(52428800, Math.floor(maxResponseBytes) || DEFAULT_MAX_RESPONSE_BYTES),
    );
    this.sleepImpl = sleepImpl;
    this.writes = []; // recorded write attempts (useful for dry-run + tests)
    this.retries = []; // recorded retry decisions (method/path/status/delay)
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
    // Never send the token off-origin, even if a caller passes a full URL.
    if (!this.isSameOrigin(url)) {
      throw new Error(`GitHub API ${method} request blocked: off-origin URL`);
    }
    // Error messages carry method + path only (no query string, no token,
    // no response body) so nothing sensitive can leak into logs/comments.
    const safePath = String(path).split('?')[0];
    // Retry transient failures with backoff: reads retry on 429/5xx and
    // network errors, writes retry only on 429 (a 5xx/network-failed write
    // may already have been processed, and GitHub has no idempotency key,
    // so retrying could double-post a comment).
    for (let attempt = 0; ; attempt += 1) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      const aborted = new Promise((_, reject) => {
        controller.signal.addEventListener('abort', () => {
          const error = new Error('GitHub API request timed out');
          error.name = 'AbortError';
          reject(error);
        }, { once: true });
      });
      let response;
      let text;
      try {
        response = await Promise.race([
          this.fetchImpl(url, {
            method,
            headers: {
              Accept: 'application/vnd.github+json',
              'X-GitHub-Api-Version': '2022-11-28',
              'User-Agent': 'vempire-bot',
              ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}),
              ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
            },
            body: body !== undefined ? JSON.stringify(body) : undefined,
            redirect: 'error', // never follow a redirect with the token
            signal: controller.signal,
          }),
          aborted,
        ]);
        if (response.redirected === true
          || (response.status >= 300 && response.status < 400)) {
          if (response.body && typeof response.body.cancel === 'function') {
            try { await response.body.cancel(); } catch { /* already closed */ }
          }
          const error = new Error(`GitHub API ${method} ${safePath} failed: redirect blocked`);
          error.status = response.status;
          throw error;
        }
        if (response.status === 204) return { data: null, headers: response.headers || null };
        // Timeout covers the body download too, and the body is capped.
        text = await Promise.race([
          readBodyCapped(response, this.maxResponseBytes),
          aborted,
        ]);
      } catch (error) {
        const transient = error && (
          error.name === 'AbortError' || error.name === 'TimeoutError'
          || error.name === 'TypeError'
          || ['ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EAI_AGAIN', 'UND_ERR_SOCKET']
            .includes(error.code)
        );
        if (!isWrite && transient && attempt < this.maxRetries) {
          const delayMs = retryDelayMs(null, attempt, this.retryBaseMs);
          this.retries.push({ method, path: safePath, status: 0, attempt: attempt + 1, delayMs });
          await this.sleepImpl(delayMs);
          continue;
        }
        throw error;
      } finally {
        clearTimeout(timer);
      }
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch { data = null; }
      if (response.ok) return { data, headers: response.headers || null };
      const retryable = response.status === 429 || (!isWrite && response.status >= 500);
      if (!retryable || attempt >= this.maxRetries) {
        const error = new Error(`GitHub API ${method} ${safePath} failed with ${response.status}`);
        error.status = response.status;
        throw error;
      }
      const delayMs = retryDelayMs(response.headers || null, attempt, this.retryBaseMs);
      this.retries.push({ method, path: safePath, status: response.status, attempt: attempt + 1, delayMs });
      await this.sleepImpl(delayMs);
    }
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
    return this.listPaginated(
      this.repoPath('/issues?state=open&sort=updated&direction=desc'),
      limit,
    );
  }

  // Most recently updated pull requests in the given state ('open' or
  // 'closed'), newest first, bounded by the usual pagination caps. The
  // sweep uses this to backfill welcomes/size labels on open PRs and
  // merge thanks on recently merged PRs (closed + merged_at set).
  listRecentPullRequests(state = 'open', limit = 50) {
    const safeState = state === 'closed' ? 'closed' : 'open';
    return this.listPaginated(
      this.repoPath(`/pulls?state=${safeState}&sort=updated&direction=desc`),
      limit,
    );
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

  // Open a PR in this same repository (self-fix lane). No automerge here.
  createPullRequest({ title, head, base, body }) {
    return this.request('POST', this.repoPath('/pulls'), { title, head, base, body: body || '' });
  }

  getPullRequest(prNumber) {
    return this.request('GET', this.repoPath(`/pulls/${prNumber}`));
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

  // Discussions are GraphQL-only on GitHub. Both calls are bounded and
  // use variables (never string interpolation of user content).
  async graphql(query, variables) {
    const data = await this.request('POST', '/graphql', { query, variables });
    if (data && Array.isArray(data.errors) && data.errors.length > 0) {
      throw new Error('GitHub GraphQL request failed');
    }
    return data ? data.data : null;
  }

  async listDiscussionComments(discussionId) {
    const data = await this.graphql(
      'query($id: ID!) { node(id: $id) { ... on Discussion { comments(first: 100) { nodes { body } } } } }',
      { id: discussionId },
    );
    const nodes = data && data.node && data.node.comments ? data.node.comments.nodes : [];
    return Array.isArray(nodes) ? nodes : [];
  }

  async createDiscussionComment(discussionId, body) {
    if (this.dryRun) {
      this.writes.push({ method: 'GRAPHQL', path: '/graphql', body: { discussionId, body } });
      return { dryRun: true };
    }
    return this.graphql(
      'mutation($id: ID!, $body: String!) { addDiscussionComment(input: { discussionId: $id, body: $body }) { comment { id } } }',
      { id: discussionId, body },
    );
  }

  // GitHub Search API for `/vempire contribute`. Read-only; the query is
  // built from a fixed template (see src/contribute.js), never from
  // comment text. Returns the raw items array, capped.
  async searchContributionIssues(query, limit = 30) {
    const cap = Math.max(1, Math.min(50, Math.floor(limit) || 30));
    const path = `/search/issues?q=${encodeURIComponent(query)}&sort=updated&order=desc&per_page=${cap}`;
    const data = await this.request('GET', path);
    return data && Array.isArray(data.items) ? data.items.slice(0, cap) : [];
  }

  listRootContents() { return this.request('GET', this.repoPath('/contents')); }
  listWorkflowFiles() { return this.request('GET', this.repoPath('/contents/.github/workflows')); }
  async listRecentRuns(limit = 5) {
    const data = await this.request('GET', this.repoPath(`/actions/runs?per_page=${Math.max(1, Math.min(20, limit))}`));
    return data && Array.isArray(data.workflow_runs) ? data.workflow_runs : [];
  }
  listWorkflowJobs(runId) {
    return this.request('GET', this.repoPath(`/actions/runs/${runId}/jobs?per_page=100`));
  }
}

module.exports = {
  GitHubClient, parseLinkHeader, retryDelayMs, readBodyCapped,
  PAGE_SIZE, MAX_LIST_ITEMS, MAX_RETRY_AFTER_MS,
  DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TIMEOUT_MS,
};
