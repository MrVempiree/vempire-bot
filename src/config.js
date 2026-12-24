'use strict';

// Original configuration schema for Vempire Bot (.vempire.json).
// Unknown keys are tolerated; invalid values fall back to safe defaults
// and are reported as warnings instead of crashing the run.

const DEFAULT_CONFIG = Object.freeze({
  enabled: true,
  dryRun: false,
  features: Object.freeze({
    welcome: true,
    mergeThanks: true,
    stale: true,
    sizeLabels: true,
    relatedIssues: true,
    securityScan: true,
    issueTriage: true,
    ciDiagnosis: true,
    commands: true,
    discussionWelcome: true,
    dependencyPrs: true,
    conflictNotice: true,
    contribute: true,
    quality: true,
    aiIssue: true,
    aiReview: true,
    selfFixPrs: true,
  }),
  thresholds: Object.freeze({
    staleDays: 30,
    maxCommentsPerRun: 10,
    maxInlineFindings: 10,
    maxSweepItems: 50,
    aiConfidence: 0.75,
    maxDiffChars: 60000,
    // Daily duty ceilings (never quotas): stale nudges, CI-red issues,
    // genuine reviews, and external contribution PRs per day.
    maxStaleNudgesPerDay: 2,
    staleNudgeCooldownDays: 30,
    maxCiIssuesPerDay: 1,
    maxGenuineReviewsPerDay: 2,
    maxContributionPrsPerDay: 12,
  }),
  labels: Object.freeze({
    sizePrefix: 'size/',
    stale: 'stale',
    security: 'security',
    bug: 'bug',
    docs: 'documentation',
    question: 'question',
    enhancement: 'enhancement',
    dependencies: 'dependencies',
    needsRebase: 'needs-rebase',
  }),
  ai: Object.freeze({
    baseUrl: 'https://integrate.api.nvidia.com/v1',
    model: 'qwen/qwen4-35b-a3b',
    verifierModel: 'qwen/qwen4-35b-a3b',
    apiKeyEnv: 'VEMPIRE_AI_API_KEY',
    timeoutMs: 30000,
    profile: 'balanced',
    costPer1kTokens: 0,
    // Hard caps for every AI call: completion size, total tokens per run
    // (0 = no budget), response body size, and transient-failure retries.
    maxTokens: 1024,
    tokenBudget: 100000,
    maxResponseBytes: 262144,
    maxRetries: 2,
    retryBaseMs: 250,
  }),
});

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function clampNumber(value, min, max, fallback, warnings, name) {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    if (value !== undefined) warnings.push(`${name} must be a number; using ${fallback}`);
    return fallback;
  }
  const clamped = Math.min(max, Math.max(min, value));
  if (clamped !== value) warnings.push(`${name} clamped from ${value} to ${clamped}`);
  return clamped;
}

function boolOr(value, fallback, warnings, name) {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') {
    warnings.push(`${name} must be true or false; using ${fallback}`);
    return fallback;
  }
  return value;
}

function stringOr(value, fallback, warnings, name) {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || value.length > 500) {
    warnings.push(`${name} must be a short string; using default`);
    return fallback;
  }
  return value;
}

function normalizeConfig(input) {
  const warnings = [];
  const raw = isPlainObject(input) ? input : {};
  if (input !== undefined && !isPlainObject(input)) {
    warnings.push('config root must be an object; using defaults');
  }

  const rawFeatures = isPlainObject(raw.features) ? raw.features : {};
  const features = {};
  for (const key of Object.keys(DEFAULT_CONFIG.features)) {
    features[key] = boolOr(rawFeatures[key], DEFAULT_CONFIG.features[key], warnings, `features.${key}`);
  }

  const rawThresholds = isPlainObject(raw.thresholds) ? raw.thresholds : {};
  const thresholds = {
    staleDays: Math.round(clampNumber(rawThresholds.staleDays, 1, 365, DEFAULT_CONFIG.thresholds.staleDays, warnings, 'thresholds.staleDays')),
    maxCommentsPerRun: Math.round(clampNumber(rawThresholds.maxCommentsPerRun, 0, 100, DEFAULT_CONFIG.thresholds.maxCommentsPerRun, warnings, 'thresholds.maxCommentsPerRun')),
    maxInlineFindings: Math.round(clampNumber(rawThresholds.maxInlineFindings, 0, 50, DEFAULT_CONFIG.thresholds.maxInlineFindings, warnings, 'thresholds.maxInlineFindings')),
    maxSweepItems: Math.round(clampNumber(rawThresholds.maxSweepItems, 1, 200, DEFAULT_CONFIG.thresholds.maxSweepItems, warnings, 'thresholds.maxSweepItems')),
    aiConfidence: clampNumber(rawThresholds.aiConfidence, 0, 1, DEFAULT_CONFIG.thresholds.aiConfidence, warnings, 'thresholds.aiConfidence'),
    maxDiffChars: Math.round(clampNumber(rawThresholds.maxDiffChars, 1000, 500000, DEFAULT_CONFIG.thresholds.maxDiffChars, warnings, 'thresholds.maxDiffChars')),
    maxStaleNudgesPerDay: Math.round(clampNumber(rawThresholds.maxStaleNudgesPerDay, 0, 20, DEFAULT_CONFIG.thresholds.maxStaleNudgesPerDay, warnings, 'thresholds.maxStaleNudgesPerDay')),
    staleNudgeCooldownDays: Math.round(clampNumber(rawThresholds.staleNudgeCooldownDays, 1, 365, DEFAULT_CONFIG.thresholds.staleNudgeCooldownDays, warnings, 'thresholds.staleNudgeCooldownDays')),
    maxCiIssuesPerDay: Math.round(clampNumber(rawThresholds.maxCiIssuesPerDay, 0, 10, DEFAULT_CONFIG.thresholds.maxCiIssuesPerDay, warnings, 'thresholds.maxCiIssuesPerDay')),
    maxGenuineReviewsPerDay: Math.round(clampNumber(rawThresholds.maxGenuineReviewsPerDay, 0, 20, DEFAULT_CONFIG.thresholds.maxGenuineReviewsPerDay, warnings, 'thresholds.maxGenuineReviewsPerDay')),
    maxContributionPrsPerDay: Math.round(clampNumber(rawThresholds.maxContributionPrsPerDay, 0, 12, DEFAULT_CONFIG.thresholds.maxContributionPrsPerDay, warnings, 'thresholds.maxContributionPrsPerDay')),
  };

  const rawLabels = isPlainObject(raw.labels) ? raw.labels : {};
  const labels = {};
  for (const key of Object.keys(DEFAULT_CONFIG.labels)) {
    labels[key] = stringOr(rawLabels[key], DEFAULT_CONFIG.labels[key], warnings, `labels.${key}`);
  }

  const rawAi = isPlainObject(raw.ai) ? raw.ai : {};
  const ai = {
    baseUrl: stringOr(rawAi.baseUrl, DEFAULT_CONFIG.ai.baseUrl, warnings, 'ai.baseUrl').trim(),
    model: stringOr(rawAi.model, DEFAULT_CONFIG.ai.model, warnings, 'ai.model').trim(),
    verifierModel: stringOr(rawAi.verifierModel, DEFAULT_CONFIG.ai.verifierModel, warnings, 'ai.verifierModel').trim(),
    apiKeyEnv: stringOr(rawAi.apiKeyEnv, DEFAULT_CONFIG.ai.apiKeyEnv, warnings, 'ai.apiKeyEnv').trim() || DEFAULT_CONFIG.ai.apiKeyEnv,
    timeoutMs: Math.round(clampNumber(rawAi.timeoutMs, 1000, 120000, DEFAULT_CONFIG.ai.timeoutMs, warnings, 'ai.timeoutMs')),
    profile: ['fast','balanced','deep','security'].includes(rawAi.profile) ? rawAi.profile : 'balanced',
    costPer1kTokens: clampNumber(rawAi.costPer1kTokens, 0, 1000, 0, warnings, 'ai.costPer1kTokens'),
    maxTokens: Math.round(clampNumber(rawAi.maxTokens, 1, 32768, DEFAULT_CONFIG.ai.maxTokens, warnings, 'ai.maxTokens')),
    tokenBudget: Math.round(clampNumber(rawAi.tokenBudget, 0, 10000000, DEFAULT_CONFIG.ai.tokenBudget, warnings, 'ai.tokenBudget')),
    maxResponseBytes: Math.round(clampNumber(rawAi.maxResponseBytes, 1024, 5242880, DEFAULT_CONFIG.ai.maxResponseBytes, warnings, 'ai.maxResponseBytes')),
    maxRetries: Math.round(clampNumber(rawAi.maxRetries, 0, 5, DEFAULT_CONFIG.ai.maxRetries, warnings, 'ai.maxRetries')),
    retryBaseMs: Math.round(clampNumber(rawAi.retryBaseMs, 0, 10000, DEFAULT_CONFIG.ai.retryBaseMs, warnings, 'ai.retryBaseMs')),
  };
  if (ai.baseUrl && !/^https:\/\//i.test(ai.baseUrl)) {
    warnings.push('ai.baseUrl must start with https://; AI disabled');
    ai.baseUrl = '';
  }

  const config = {
    enabled: boolOr(raw.enabled, true, warnings, 'enabled'),
    dryRun: boolOr(raw.dryRun, false, warnings, 'dryRun'),
    features,
    thresholds,
    labels,
    ai,
  };
  return { config, warnings };
}

// A model name is a short token with no whitespace (provider ids look like
// "vendor/model-name"). Used for both the primary and verifier model.
function isValidModelName(value) {
  return typeof value === 'string'
    && value.trim().length > 0
    && value.trim().length <= 500
    && !/\s/.test(value.trim());
}

function aiIsConfigured(config, env) {
  if (!config || !config.ai) return false;
  const key = env && env[config.ai.apiKeyEnv];
  return Boolean(config.ai.baseUrl && config.ai.model && typeof key === 'string' && key.length > 0);
}

module.exports = { DEFAULT_CONFIG, normalizeConfig, aiIsConfigured, isValidModelName };
