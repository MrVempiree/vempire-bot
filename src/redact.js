'use strict';

// Secret detection and redaction. Findings only ever carry a category name;
// matched values are never returned, logged, or posted.

const SECRET_PATTERNS = [
  { id: 'aws-access-key', label: 'AWS access key id', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', label: 'GitHub token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { id: 'github-fine-grained-token', label: 'GitHub fine-grained token', regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { id: 'openai-style-key', label: 'API key (sk- style)', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: 'slack-token', label: 'Slack token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { id: 'private-key-block', label: 'private key block', regex: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { id: 'bearer-token', label: 'bearer token', regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gi },
  { id: 'jwt', label: 'JWT', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { id: 'gcp-api-key', label: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'azure-key', label: 'Azure key', regex: /\b[A-Za-z0-9+/]{86}==\b/g },
  { id: 'npm-token', label: 'npm token', regex: /\bnpm_[A-Za-z0-9]{36,}\b/g },
  { id: 'stripe-key', label: 'payment secret key', regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { id: 'paypal-token', label: 'PayPal token', regex: /\baccess_token\$production\$[A-Za-z0-9_-]+\b/g },
  { id: 'basic-auth-url', label: 'basic-auth URL credentials', regex: /https?:\/\/[^\s:@/]+:[^\s@/]+@/gi },
  { id: 'nvidia-key', label: 'NVIDIA API key', regex: /\bnvapi-[A-Za-z0-9_-]{20,}\b/g },
  {
    id: 'assigned-secret',
    label: 'hard-coded secret assignment',
    // key = "value" style, value captured only to be replaced.
    regex: /\b(api[_-]?key|secret|password|passwd|token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*(['"])([^'"\s]{8,})\2/gi,
    valueGroup: 3,
  },
];

const PLACEHOLDER_HINTS = /^(?:example|sample|demo|test|fake|dummy|placeholder|your[-_ ]|xxx+|change[-_ ]?me|redacted|\*+|<[^>]+>|\$\{[^}]+\}|process\.env)/i;

function isPlaceholder(value) {
  return PLACEHOLDER_HINTS.test(String(value || '').trim());
}

function findSecretKinds(text) {
  const kinds = [];
  if (typeof text !== 'string' || text.length === 0) return kinds;
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    let match;
    let found = false;
    while ((match = pattern.regex.exec(text)) !== null) {
      const value = pattern.valueGroup ? match[pattern.valueGroup] : match[0];
      if (!isPlaceholder(value)) { found = true; break; }
      if (match.index === pattern.regex.lastIndex) pattern.regex.lastIndex += 1;
    }
    pattern.regex.lastIndex = 0;
    if (found) kinds.push({ id: pattern.id, label: pattern.label });
  }
  return kinds;
}

function redactSecrets(text) {
  if (typeof text !== 'string') return '';
  let output = text;
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    output = output.replace(pattern.regex, (whole, ...groups) => {
      if (pattern.valueGroup) {
        const value = groups[pattern.valueGroup - 1];
        if (isPlaceholder(value)) return whole;
        return whole.replace(value, '[REDACTED]');
      }
      return '[REDACTED]';
    });
    pattern.regex.lastIndex = 0;
  }
  return output;
}

const SECRET_FILE_RE = /(^|\/)(\.env(?:\..+)?|id_rsa|id_ed25519|credentials(?:\.json)?|[^/]*\.pem|[^/]*\.key|[^/]*\.p12|[^/]*\.pfx)$/i;

function isSecretFilePath(path) {
  return typeof path === 'string' && SECRET_FILE_RE.test(path);
}

module.exports = { findSecretKinds, redactSecrets, isSecretFilePath, isPlaceholder };
