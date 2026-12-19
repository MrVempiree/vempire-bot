'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { GitHubClient, parseLinkHeader, MAX_LIST_ITEMS } = require('../src/github');

function page(items, nextUrl) {
  return {
    ok: true,
    status: 200,
    headers: nextUrl ? { link: `<${nextUrl}>; rel="next", <${nextUrl}>; rel="last"` } : {},
    text: async () => JSON.stringify(items),
  };
}

function range(start, count, prefix = 'item') {
  return Array.from({ length: count }, (_, i) => ({ id: start + i, name: `${prefix}-${start + i}` }));
}

// Mock fetch serving `pages` (array of item arrays) with Link headers that
// point at ?page=N on the same API origin, like the real GitHub API.
function pagedFetch(pages, calls = []) {
  return async (url) => {
    calls.push(url);
    const match = String(url).match(/[?&]page=(\d+)/);
    const index = match ? Number(match[1]) - 1 : 0;
    const items = pages[index] || [];
    const hasNext = index + 1 < pages.length;
    const base = String(url).split('?')[0];
    return page(items, hasNext ? `${base}?per_page=100&page=${index + 2}` : null);
  };
}

function client(fetchImpl) {
  return new GitHubClient({ token: 't', owner: 'o', repo: 'r', fetchImpl });
}

test('parseLinkHeader extracts rel urls and ignores junk', () => {
  const links = parseLinkHeader('<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last"');
  assert.equal(links.next, 'https://api.github.com/x?page=2');
  assert.equal(links.last, 'https://api.github.com/x?page=5');
  assert.deepEqual(parseLinkHeader('not a link header'), {});
  assert.deepEqual(parseLinkHeader(null), {});
  assert.deepEqual(parseLinkHeader(''), {});
});

test('listPullFiles follows pagination beyond the first 100 files', async () => {
  const calls = [];
  const files = await client(pagedFetch([range(0, 100, 'f'), range(100, 100, 'f'), range(200, 50, 'f')], calls)).listPullFiles(7);
  assert.equal(files.length, 250);
  assert.equal(files[249].name, 'f-249');
  assert.equal(calls.length, 3);
  assert.ok(calls[0].includes('/pulls/7/files'));
  assert.ok(calls[0].includes('per_page=100'));
});

test('listComments paginates and stops at the 300 hard cap', async () => {
  const calls = [];
  const comments = await client(
    pagedFetch([range(0, 100), range(100, 100), range(200, 100), range(300, 100)], calls),
  ).listComments(3);
  assert.equal(comments.length, MAX_LIST_ITEMS);
  assert.equal(comments.length, 300);
  assert.equal(calls.length, 3); // never fetches page 4 once the cap is hit
});

test('listLabels paginates with Headers-style header access', async () => {
  let call = 0;
  const fetchImpl = async () => {
    call += 1;
    if (call === 1) {
      return {
        ok: true, status: 200,
        headers: new Headers({ link: '<https://api.github.com/repos/o/r/labels?per_page=100&page=2>; rel="next"' }),
        text: async () => JSON.stringify(range(0, 100, 'label')),
      };
    }
    return page(range(100, 20, 'label'), null);
  };
  const labels = await client(fetchImpl).listLabels();
  assert.equal(labels.length, 120);
  assert.equal(call, 2);
});

test('listOpenIssues respects a limit above one page', async () => {
  const issues = await client(pagedFetch([range(0, 100), range(100, 100)])).listOpenIssues(150);
  assert.equal(issues.length, 150);
});

test('pagination does not follow a next link to another origin', async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    return page(range(0, 100), 'https://evil.example.com/repos/o/r/labels?page=2');
  };
  const labels = await client(fetchImpl).listLabels();
  assert.equal(labels.length, 100);
  assert.equal(calls, 1); // token never sent off-origin
});

test('pagination stops on a repeated next URL (loop guard)', async () => {
  let calls = 0;
  const fetchImpl = async (url) => {
    calls += 1;
    return page(range(0, 10), url); // next points at itself forever
  };
  const comments = await client(fetchImpl).listComments(1);
  assert.equal(comments.length, 10);
  assert.equal(calls, 1);
});

test('pagination handles a single page without a Link header', async () => {
  const labels = await client(async () => page([{ name: 'bug' }], null)).listLabels();
  assert.deepEqual(labels, [{ name: 'bug' }]);
});

test('pagination surfaces API errors from later pages', async () => {
  let call = 0;
  const fetchImpl = async () => {
    call += 1;
    if (call === 1) return page(range(0, 100), 'https://api.github.com/repos/o/r/labels?per_page=100&page=2');
    return { ok: false, status: 500, headers: {}, text: async () => '{"message":"boom"}' };
  };
  await assert.rejects(() => client(fetchImpl).listLabels(), (error) => error.status === 500);
});
