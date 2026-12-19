'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { normalizeConfig, aiIsConfigured, DEFAULT_CONFIG } = require('../src/config');

test('defaults are safe: Qwen4 preset on but key required, dry-run off, features on', () => {
  const { config, warnings } = normalizeConfig(undefined);
  assert.equal(config.enabled, true);
  assert.equal(config.dryRun, false);
  assert.equal(config.features.aiReview, true);
  assert.equal(config.ai.model, 'qwen/qwen4-35b-a3b');
  assert.equal(config.features.securityScan, true);
  assert.deepEqual(warnings, []);
});

test('unknown keys are tolerated', () => {
  const { config } = normalizeConfig({ somethingNew: 1, features: { futureFeature: true } });
  assert.equal(config.enabled, true);
});

test('non-object config falls back to defaults with warning', () => {
  const { config, warnings } = normalizeConfig('nope');
  assert.equal(config.thresholds.staleDays, DEFAULT_CONFIG.thresholds.staleDays);
  assert.ok(warnings.length > 0);
});

test('staleDays is clamped to 1..365', () => {
  assert.equal(normalizeConfig({ thresholds: { staleDays: 9999 } }).config.thresholds.staleDays, 365);
  assert.equal(normalizeConfig({ thresholds: { staleDays: 0 } }).config.thresholds.staleDays, 1);
});

test('maxCommentsPerRun is clamped and rounded', () => {
  assert.equal(normalizeConfig({ thresholds: { maxCommentsPerRun: 500 } }).config.thresholds.maxCommentsPerRun, 100);
  assert.equal(normalizeConfig({ thresholds: { maxCommentsPerRun: 3.6 } }).config.thresholds.maxCommentsPerRun, 4);
});

test('aiConfidence is clamped to 0..1', () => {
  assert.equal(normalizeConfig({ thresholds: { aiConfidence: 2 } }).config.thresholds.aiConfidence, 1);
  assert.equal(normalizeConfig({ thresholds: { aiConfidence: -1 } }).config.thresholds.aiConfidence, 0);
});

test('invalid types fall back with warnings', () => {
  const { config, warnings } = normalizeConfig({ enabled: 'yes', thresholds: { staleDays: '30' } });
  assert.equal(config.enabled, true);
  assert.equal(config.thresholds.staleDays, 30);
  assert.ok(warnings.length >= 2);
});

test('feature toggles can disable every feature', () => {
  const off = Object.fromEntries(Object.keys(DEFAULT_CONFIG.features).map((k) => [k, false]));
  const { config } = normalizeConfig({ features: off });
  assert.ok(Object.values(config.features).every((v) => v === false));
});

test('non-https AI base URL disables AI with warning', () => {
  const { config, warnings } = normalizeConfig({ ai: { baseUrl: 'http://example.com/v1', model: 'm' } });
  assert.equal(config.ai.baseUrl, '');
  assert.ok(warnings.some((w) => w.includes('https')));
});

test('AI requires base URL, model and key together', () => {
  const { config } = normalizeConfig({ ai: { baseUrl: 'https://api.example.com/v1', model: 'm' } });
  assert.equal(aiIsConfigured(config, {}), false);
  assert.equal(aiIsConfigured(config, { VEMPIRE_AI_API_KEY: '' }), false);
  assert.equal(aiIsConfigured(config, { VEMPIRE_AI_API_KEY: 'k' }), true);
});

test('AI not configured when model explicitly cleared even with key', () => {
  const { config } = normalizeConfig({ ai: { baseUrl: 'https://api.example.com/v1', model: '' } });
  assert.equal(aiIsConfigured(config, { VEMPIRE_AI_API_KEY: 'k' }), false);
});

test('custom labels are kept, invalid labels fall back', () => {
  const { config } = normalizeConfig({ labels: { bug: 'defect', stale: 42 } });
  assert.equal(config.labels.bug, 'defect');
  assert.equal(config.labels.stale, 'stale');
});

test('timeout is clamped', () => {
  assert.equal(normalizeConfig({ ai: { timeoutMs: 10 } }).config.ai.timeoutMs, 1000);
  assert.equal(normalizeConfig({ ai: { timeoutMs: 999999 } }).config.ai.timeoutMs, 120000);
});
