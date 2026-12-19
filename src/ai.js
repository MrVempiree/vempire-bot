'use strict';

// Optional AI layer for any OpenAI-compatible HTTPS endpoint.
// AI is silently OFF unless base URL + model + API key are ALL present.
// Every response is shape-validated; PR findings must point at real
// changed lines; any failure falls back to deterministic behaviour.
// The API key is only sent in the Authorization header — never logged.

const { redactSecrets, isSecretFilePath } = require('./redact');
const { parseAddedLines } = require('./diff');
const { aiIsConfigured, isValidModelName } = require('./config');
const { validateProviderUrl, wrapUntrusted, profileSettings, UsageAccountant, structuredLog } = require('./guard');

function buildDiffText(files, maxChars) {
  const parts = [];
  let used = 0;
  for (const file of files || []) {
    const path = String(file.filename || '');
    if (isSecretFilePath(path)) continue; // never send secret-bearing files
    if (typeof file.patch !== 'string' || file.patch.length === 0) continue;
    const chunk = `--- ${path}\n${redactSecrets(file.patch)}\n`;
    if (used + chunk.length > maxChars) {
      const remaining = maxChars - used;
      if (remaining > 200) parts.push(chunk.slice(0, remaining));
      break;
    }
    parts.push(chunk);
    used += chunk.length;
  }
  return parts.join('\n');
}

function extractJson(content) {
  if (typeof content !== 'string') return null;
  const trimmed = content.trim().replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '');
  try {
    return JSON.parse(trimmed);
  } catch {
    const start = trimmed.indexOf('{');
    const end = trimmed.lastIndexOf('}');
    if (start === -1 || end <= start) return null;
    try { return JSON.parse(trimmed.slice(start, end + 1)); } catch { return null; }
  }
}

const SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);

// Validate an AI PR review against the real diff. Returns null when the
// response shape is unusable; drops individual findings that do not point
// at an added line in a changed file.
function validateAiReview(content, files, minConfidence) {
  const parsed = extractJson(content);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  if (typeof parsed.summary !== 'string' || parsed.summary.trim().length === 0) return null;
  if (typeof parsed.confidence !== 'number' || parsed.confidence < minConfidence || parsed.confidence > 1) return null;
  if (!Array.isArray(parsed.findings)) return null;

  const changedByPath = new Map();
  for (const file of files || []) {
    changedByPath.set(String(file.filename || ''), parseAddedLines(file.patch));
  }

  const findings = [];
  for (const finding of parsed.findings.slice(0, 20)) {
    if (!finding || typeof finding !== 'object') continue;
    const { path, line, severity, message } = finding;
    if (typeof path !== 'string' || !changedByPath.has(path)) continue;
    if (!Number.isInteger(line) || !changedByPath.get(path).has(line)) continue;
    if (!SEVERITIES.has(severity)) continue;
    if (typeof message !== 'string' || message.trim().length === 0 || message.length > 1000) continue;
    findings.push({ path, line, severity, message: redactSecrets(message.trim()) });
  }
  return {
    summary: redactSecrets(parsed.summary.trim().slice(0, 2000)),
    confidence: parsed.confidence,
    findings,
  };
}

function validateAiIssue(content, minConfidence) {
  const parsed = extractJson(content);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  if (typeof parsed.summary !== 'string' || parsed.summary.trim().length === 0) return null;
  if (typeof parsed.confidence !== 'number' || parsed.confidence < minConfidence || parsed.confidence > 1) return null;
  const category = typeof parsed.category === 'string' && parsed.category.length <= 40 ? parsed.category : null;
  return { summary: redactSecrets(parsed.summary.trim().slice(0, 2000)), category, confidence: parsed.confidence };
}

class AiClient {
  constructor({ config, env = process.env, fetchImpl = globalThis.fetch }) {
    this.config = config;
    this.env = env;
    this.fetchImpl = fetchImpl;
    this.enabled = aiIsConfigured(config, env) && validateProviderUrl(config.ai.baseUrl).ok;
    this.profile = profileSettings(config.ai && config.ai.profile);
    this.usage = new UsageAccountant(config.ai && config.ai.costPer1kTokens);
  }

  // Second-pass model: the optional verifier model when set and valid
  // (config ai.verifierModel, or VEMPIRE_AI_VERIFIER_MODEL env), otherwise
  // the primary model. Validated exactly like the primary model name.
  verifierModel() {
    const candidate = (this.env && this.env.VEMPIRE_AI_VERIFIER_MODEL)
      || (this.config.ai && this.config.ai.verifierModel)
      || '';
    return isValidModelName(candidate) ? candidate.trim() : this.config.ai.model;
  }

  async chat(messages, modelOverride) {
    if (!this.enabled) return null;
    const { baseUrl, apiKeyEnv, timeoutMs } = this.config.ai;
    const model = isValidModelName(modelOverride) ? modelOverride.trim() : this.config.ai.model;
    const url = `${baseUrl.replace(/\/$/, '')}/chat/completions`;
    let lastError = null;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const response = await this.fetchImpl(url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${this.env[apiKeyEnv]}`,
          },
          body: JSON.stringify({ model, messages, temperature: 0 }),
          signal: controller.signal,
        });
        clearTimeout(timer);
        if (response.ok) {
          const data = await response.json();
          const content = data && data.choices && data.choices[0] && data.choices[0].message
            ? data.choices[0].message.content
            : null;
          this.usage.record(data && data.usage);
          return typeof content === 'string' ? content : null;
        }
        if ((response.status === 429 || response.status >= 500) && attempt === 0) continue;
        return null;
      } catch (error) {
        clearTimeout(timer);
        lastError = error;
        const retryable = error && (error.name === 'AbortError' || error.name === 'TimeoutError');
        if (retryable && attempt === 0) continue;
        return null;
      }
    }
    void lastError;
    return null;
  }

  async reviewPullRequest({ title, files }) {
    if (!this.enabled) return null;
    const diffText = buildDiffText(files, Math.min(this.config.thresholds.maxDiffChars, this.profile.maxDiffChars));
    if (!diffText) return null;
    const system = 'You are a careful code reviewer. Reply with JSON only: {"summary": string, "confidence": number 0..1, "findings": [{"path": string, "line": number, "severity": "low|medium|high|critical", "message": string}]}. Only report findings on added lines shown in the diff.';
    const first = await this.chat([
      { role: 'system', content: system },
      { role: 'user', content: wrapUntrusted('pull-request', `Title: ${title || ''}\n\nDiff:\n${diffText}`) },
    ]);
    const firstPass = validateAiReview(first, files, this.config.thresholds.aiConfidence);
    if (!firstPass) return null;
    if (!this.profile.verify) return firstPass;
    // Second verification pass: a separate verifier model when configured,
    // otherwise the primary model challenges its own findings.
    const second = await this.chat([
      { role: 'system', content: system },
      { role: 'user', content: `Verify this review against the diff. Keep only findings that are definitely correct and on added lines. Reply with the same JSON shape.\n\nReview: ${JSON.stringify(firstPass)}\n\nDiff:\n${diffText}` },
    ], this.verifierModel());
    if (!this.profile.verify) return firstPass;
    const verified = validateAiReview(second, files, this.config.thresholds.aiConfidence);
    return verified || null; // no silent downgrade: unverified AI output is dropped
  }

  async summariseIssue({ title, body }) {
    if (!this.enabled) return null;
    const content = await this.chat([
      { role: 'system', content: 'Summarise the GitHub issue. Reply with JSON only: {"summary": string, "category": string, "confidence": number 0..1}.' },
      { role: 'user', content: wrapUntrusted('issue', `Title: ${title || ''}\n\nBody:\n${String(body || '').slice(0, 8000)}`) },
    ]);
    return validateAiIssue(content, this.config.thresholds.aiConfidence);
  }
}

module.exports = { AiClient, buildDiffText, extractJson, validateAiReview, validateAiIssue, structuredLog };
