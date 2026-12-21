'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { AiClient, buildDiffText, extractJson, validateAiReview, validateAiIssue } = require('../src/ai');
const { normalizeConfig } = require('../src/config');

const files = [
  { filename: 'src/a.js', patch: '@@ -1,1 +1,2 @@\n const a = 1;\n+eval(x);', additions: 1, deletions: 0 },
  { filename: '.env', patch: '@@ -0,0 +1,1 @@\n+SECRET=supersecretvalue', additions: 1, deletions: 0 },
];

// Hermetic DNS: api.example.com does not resolve on GitHub runners, and
// the SSRF guard fails closed on DNS failure — inject a public answer so
// tests never depend on the host resolver (local pass / CI fail bug).
const publicDns = async () => [{ address: '93.184.216.34', family: 4 }];

function aiConfig() {
  return normalizeConfig({
    features: { aiReview: true, aiIssue: true },
    ai: { baseUrl: 'https://api.example.com/v1', model: 'test-model', verifierModel: '' },
  }).config;
}

test('extractJson parses plain and fenced JSON', () => {
  assert.deepEqual(extractJson('{"a":1}'), { a: 1 });
  assert.deepEqual(extractJson('```json\n{"a":2}\n```'), { a: 2 });
  assert.deepEqual(extractJson('prefix {"a":3} suffix'), { a: 3 });
  assert.equal(extractJson('no json here'), null);
  assert.equal(extractJson(null), null);
});

test('buildDiffText excludes secret files and redacts values', () => {
  const withSecret = [
    { filename: 'src/b.js', patch: '@@ -1,1 +1,1 @@\n+const t = "ghp_1234567890abcdefghij1234567890";' },
    ...files,
  ];
  const text = buildDiffText(withSecret, 10000);
  assert.ok(!text.includes('.env'));
  assert.ok(!text.includes('supersecretvalue'));
  assert.ok(!text.includes('ghp_'));
  assert.ok(text.includes('[REDACTED]'));
});

test('buildDiffText respects the character bound', () => {
  const big = [{ filename: 'src/big.js', patch: `@@ -1,1 +1,1 @@\n+${'x'.repeat(5000)}` }];
  assert.ok(buildDiffText(big, 1000).length <= 1000);
});

test('validateAiReview accepts a well-formed review on a changed line', () => {
  const content = JSON.stringify({
    summary: 'Risky eval added.',
    confidence: 0.9,
    findings: [{ path: 'src/a.js', line: 2, severity: 'high', message: 'eval of input' }],
  });
  const review = validateAiReview(content, files, 0.7);
  assert.equal(review.findings.length, 1);
  assert.equal(review.summary, 'Risky eval added.');
});

test('validateAiReview drops findings on unchanged lines or unknown paths', () => {
  const content = JSON.stringify({
    summary: 's',
    confidence: 0.9,
    findings: [
      { path: 'src/a.js', line: 1, severity: 'high', message: 'context line' },
      { path: 'src/nope.js', line: 2, severity: 'high', message: 'unknown file' },
      { path: 'src/a.js', line: 2, severity: 'banana', message: 'bad severity' },
      { path: 'src/a.js', line: 2, severity: 'low', message: 'valid one' },
    ],
  });
  const review = validateAiReview(content, files, 0.7);
  assert.equal(review.findings.length, 1);
  assert.equal(review.findings[0].message, 'valid one');
});

test('validateAiReview rejects low confidence and bad shapes', () => {
  assert.equal(validateAiReview(JSON.stringify({ summary: 's', confidence: 0.2, findings: [] }), files, 0.7), null);
  assert.equal(validateAiReview(JSON.stringify({ confidence: 0.9, findings: [] }), files, 0.7), null);
  assert.equal(validateAiReview('not json', files, 0.7), null);
  assert.equal(validateAiReview(JSON.stringify({ summary: 's', confidence: 0.9 }), files, 0.7), null);
});

test('validateAiIssue checks shape and confidence', () => {
  const ok = validateAiIssue(JSON.stringify({ summary: 'Login broken', category: 'bug', confidence: 0.8 }), 0.7);
  assert.equal(ok.category, 'bug');
  assert.equal(validateAiIssue(JSON.stringify({ summary: 'x', confidence: 0.1 }), 0.7), null);
});

function fakeFetch(responses) {
  let calls = 0;
  const impl = async () => {
    const next = responses[Math.min(calls, responses.length - 1)];
    calls += 1;
    if (next instanceof Error) throw next;
    return next;
  };
  impl.calls = () => calls;
  return impl;
}

function okResponse(content) {
  return {
    ok: true,
    status: 200,
    json: async () => ({ choices: [{ message: { content } }] }),
  };
}

test('AI client is disabled without full configuration', async () => {
  const { config } = normalizeConfig(undefined);
  const ai = new AiClient({ config, dnsLookupImpl: publicDns, env: {}, fetchImpl: fakeFetch([okResponse('{}')]) });
  assert.equal(ai.enabled, false);
  assert.equal(await ai.reviewPullRequest({ title: 't', files }), null);
});

test('AI review runs two passes and returns verified findings', async () => {
  const payload = JSON.stringify({
    summary: 'Eval added.',
    confidence: 0.95,
    findings: [{ path: 'src/a.js', line: 2, severity: 'high', message: 'eval' }],
  });
  const fetchImpl = fakeFetch([okResponse(payload), okResponse(payload)]);
  const ai = new AiClient({ config: aiConfig(), dnsLookupImpl: publicDns, env: { VEMPIRE_AI_API_KEY: 'test-key' }, fetchImpl });
  const review = await ai.reviewPullRequest({ title: 'Add eval', files });
  assert.equal(fetchImpl.calls(), 2);
  assert.equal(review.findings.length, 1);
});

test('AI review falls back to null when verification fails', async () => {
  const good = JSON.stringify({ summary: 's', confidence: 0.95, findings: [] });
  const fetchImpl = fakeFetch([okResponse(good), okResponse('garbage')]);
  const ai = new AiClient({ config: aiConfig(), dnsLookupImpl: publicDns, env: { VEMPIRE_AI_API_KEY: 'k' }, fetchImpl });
  assert.equal(await ai.reviewPullRequest({ title: 't', files }), null);
});

test('AI retries once on 429 then succeeds', async () => {
  const payload = JSON.stringify({ summary: 's', category: 'bug', confidence: 0.9 });
  const fetchImpl = fakeFetch([
    { ok: false, status: 429, json: async () => ({}) },
    okResponse(payload),
  ]);
  const ai = new AiClient({ config: aiConfig(), dnsLookupImpl: publicDns, env: { VEMPIRE_AI_API_KEY: 'k' }, fetchImpl });
  const result = await ai.summariseIssue({ title: 't', body: 'b' });
  assert.equal(fetchImpl.calls(), 2);
  assert.equal(result.summary, 's');
});

test('AI does not retry on 400 and falls back', async () => {
  const fetchImpl = fakeFetch([{ ok: false, status: 400, json: async () => ({}) }]);
  const ai = new AiClient({ config: aiConfig(), dnsLookupImpl: publicDns, env: { VEMPIRE_AI_API_KEY: 'k' }, fetchImpl });
  assert.equal(await ai.summariseIssue({ title: 't', body: 'b' }), null);
  assert.equal(fetchImpl.calls(), 1);
});

test('AI network failure falls back to null', async () => {
  const fetchImpl = fakeFetch([new Error('boom')]);
  const ai = new AiClient({ config: aiConfig(), dnsLookupImpl: publicDns, env: { VEMPIRE_AI_API_KEY: 'k' }, fetchImpl });
  assert.equal(await ai.summariseIssue({ title: 't', body: 'b' }), null);
});

// --- verifier model selection ---
function modelCapturingFetch(payload) {
  const models = [];
  const impl = async (url, opts) => {
    models.push(JSON.parse(opts.body).model);
    return okResponse(payload);
  };
  impl.models = () => models;
  return impl;
}

const reviewPayload = JSON.stringify({
  summary: 'Eval added.', confidence: 0.95,
  findings: [{ path: 'src/a.js', line: 2, severity: 'high', message: 'eval' }],
});

test('verification pass uses the separate verifier model when configured', async () => {
  const config = normalizeConfig({
    ai: { baseUrl: 'https://api.example.com/v1', model: 'primary-model', verifierModel: 'verifier-model' },
  }).config;
  const fetchImpl = modelCapturingFetch(reviewPayload);
  const ai = new AiClient({ config, dnsLookupImpl: publicDns, env: { VEMPIRE_AI_API_KEY: 'k' }, fetchImpl });
  const review = await ai.reviewPullRequest({ title: 't', files });
  assert.ok(review);
  assert.deepEqual(fetchImpl.models(), ['primary-model', 'verifier-model']);
});

test('verification pass falls back to primary model when verifier is unset', async () => {
  const fetchImpl = modelCapturingFetch(reviewPayload);
  const ai = new AiClient({ config: aiConfig(), dnsLookupImpl: publicDns, env: { VEMPIRE_AI_API_KEY: 'k' }, fetchImpl });
  await ai.reviewPullRequest({ title: 't', files });
  assert.deepEqual(fetchImpl.models(), ['test-model', 'test-model']);
});

test('verifier model can come from VEMPIRE_AI_VERIFIER_MODEL env', async () => {
  const fetchImpl = modelCapturingFetch(reviewPayload);
  const ai = new AiClient({
    config: aiConfig(), dnsLookupImpl: publicDns,
    env: { VEMPIRE_AI_API_KEY: 'k', VEMPIRE_AI_VERIFIER_MODEL: 'env-verifier' },
    fetchImpl,
  });
  await ai.reviewPullRequest({ title: 't', files });
  assert.deepEqual(fetchImpl.models(), ['test-model', 'env-verifier']);
});

test('invalid verifier model name falls back to the primary model', async () => {
  const config = normalizeConfig({
    ai: { baseUrl: 'https://api.example.com/v1', model: 'primary-model', verifierModel: 'bad model name' },
  }).config;
  const fetchImpl = modelCapturingFetch(reviewPayload);
  const ai = new AiClient({ config, dnsLookupImpl: publicDns, env: { VEMPIRE_AI_API_KEY: 'k' }, fetchImpl });
  await ai.reviewPullRequest({ title: 't', files });
  assert.deepEqual(fetchImpl.models(), ['primary-model', 'primary-model']);
});

test('config normalises verifierModel and warns on wrong type', () => {
  const ok = normalizeConfig({ ai: { verifierModel: '  example/verifier-model  ' } });
  assert.equal(ok.config.ai.verifierModel, 'example/verifier-model');
  const bad = normalizeConfig({ ai: { verifierModel: 42 } });
  assert.equal(bad.config.ai.verifierModel, 'qwen/qwen4-35b-a3b');
  assert.ok(bad.warnings.some((w) => w.includes('ai.verifierModel')));
  assert.equal(normalizeConfig(undefined).config.ai.verifierModel, 'qwen/qwen4-35b-a3b');
});
