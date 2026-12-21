'use strict';

// Secret detection and redaction. Findings only ever carry a category name;
// matched values are never returned, logged, or posted.

const SECRET_PATTERNS = [
  { id: 'aws-access-key', label: 'AWS access key id', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', label: 'GitHub token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { id: 'github-fine-grained-token', label: 'GitHub fine-grained token', regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { id: 'openai-style-key', label: 'API key (sk- style)', regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: 'slack-token', label: 'Slack token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  // Whole PEM block (private key or certificate), not just the header line.
  { id: 'private-key-block', label: 'private key block', regex: /-----BEGIN (?:[A-Z0-9 ]*?(?:PRIVATE KEY|CERTIFICATE))-----[\s\S]*?-----END (?:[A-Z0-9 ]*?(?:PRIVATE KEY|CERTIFICATE))-----/g },
  { id: 'private-key-block', label: 'private key block', regex: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { id: 'bearer-token', label: 'bearer token', regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gi },
  { id: 'basic-auth-header', label: 'basic auth header', regex: /\bBasic\s+[A-Za-z0-9+/=]{16,}/g },
  { id: 'jwt', label: 'JWT', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { id: 'gcp-api-key', label: 'Google API key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'google-oauth-token', label: 'Google OAuth token', regex: /\bya29\.[A-Za-z0-9_-]{20,}\b/g },
  { id: 'azure-key', label: 'Azure key', regex: /\b[A-Za-z0-9+/]{86}==\b/g },
  // Azure / generic connection strings: AccountKey=..., SharedAccessKey=...
  { id: 'connection-string-key', label: 'connection string key', regex: /\b(?:AccountKey|SharedAccessKey|SharedAccessSignature|Password|Pwd)\s*=\s*[^;\s"']{8,}/gi },
  { id: 'npm-token', label: 'npm token', regex: /\bnpm_[A-Za-z0-9]{36,}\b/g },
  { id: 'stripe-key', label: 'payment secret key', regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { id: 'paypal-token', label: 'PayPal token', regex: /\baccess_token\$production\$[A-Za-z0-9_-]+\b/g },
  // Credentials in any scheme://user:password@host URL (db, cache, queue...).
  { id: 'basic-auth-url', label: 'URL credentials', regex: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/]+:[^\s@/]+@/gi },
  { id: 'nvidia-key', label: 'NVIDIA API key', regex: /\bnvapi-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'digitalocean-token', label: 'DigitalOcean token', regex: /\bdop_v1_[a-f0-9]{32,}\b/g },
  { id: 'sendgrid-key', label: 'SendGrid API key', regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g },
  { id: 'telegram-bot-token', label: 'Telegram bot token', regex: /\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}\b/g },
  { id: 'shopify-token', label: 'Shopify access token', regex: /\bshp(?:at|ca|pa|ss)_[a-f0-9]{32,}\b/g },
  { id: 'docker-pat', label: 'Docker access token', regex: /\bdckr_pat_[A-Za-z0-9_-]{20,}\b/g },
  { id: 'vault-token', label: 'Vault token', regex: /\bhv[sb]\.[A-Za-z0-9_-]{20,}\b/g },
  { id: 'linear-key', label: 'Linear API key', regex: /\blin_api_[A-Za-z0-9]{20,}\b/g },
  { id: 'supabase-key', label: 'Supabase access token', regex: /\bsbp_[a-f0-9]{32,}\b/g },
  {
    id: 'assigned-secret',
    label: 'hard-coded secret assignment',
    // key = "value" style, value captured only to be replaced. Covers cloud
    // and database credential names, not just generic api_key/password.
    regex: /\b(api[_-]?key|secret(?:[_-]?key)?|password|passwd|pwd|token|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|aws[_-]?secret[_-]?access[_-]?key|private[_-]?key(?:[_-]?id)?|database[_-]?url|connection[_-]?string|dsn)\b\s*[:=]\s*(['"])([^'"\s]{8,})\2/gi,
    valueGroup: 3,
  },
  {
    id: 'assigned-secret',
    label: 'hard-coded secret assignment',
    // Unquoted env-style KEY=value at line start (diff lines keep their '+').
    // The key must END in a secret-bearing word, so MAX_TOKENS=10000000 and
    // similar counters are not flagged; PUBLIC_* keys are excluded below.
    regex: /(?:^|\n)(\+?\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:_KEY|_SECRET|_PASSWORD|_PASSWD|_TOKEN|_CREDENTIALS?|_DSN|DATABASE_URL|CONNECTION_STRING)\s*=\s*)([^\s'"]{8,})/g,
    valueGroup: 2,
    envStyle: true,
  },
  {
    id: 'assigned-secret',
    label: 'hard-coded secret assignment',
    // Header-style: x-api-key: value / Authorization: value (non-Bearer).
    regex: /\b(x-api-key|api-key|apikey)\s*:\s*([^\s'"]{8,})/gi,
    valueGroup: 2,
  },
];

const PLACEHOLDER_HINTS = /^(?:example|sample|demo|test|fake|dummy|placeholder|your[-_ ]|xxx+|change[-_ ]?me|redacted|\*+|<[^>]+>|\$\{[^}]+\}|process\.env)/i;

function isPlaceholder(value) {
  return PLACEHOLDER_HINTS.test(String(value || '').trim());
}

// Env-style assignments of public keys or plain numbers are not secrets.
function isEnvStyleNonSecret(pattern, whole, value) {
  if (!pattern.envStyle) return false;
  if (/PUBLIC/i.test(whole)) return true;
  return /^[0-9]+$/.test(String(value || ''));
}

function findSecretKinds(text) {
  const kinds = [];
  const seen = new Set();
  if (typeof text !== 'string' || text.length === 0) return kinds;
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    let match;
    let found = false;
    while ((match = pattern.regex.exec(text)) !== null) {
      const value = pattern.valueGroup ? match[pattern.valueGroup] : match[0];
      if (!isPlaceholder(value) && !isEnvStyleNonSecret(pattern, match[0], value)) { found = true; break; }
      if (match.index === pattern.regex.lastIndex) pattern.regex.lastIndex += 1;
    }
    pattern.regex.lastIndex = 0;
    if (found && !seen.has(pattern.id)) {
      seen.add(pattern.id);
      kinds.push({ id: pattern.id, label: pattern.label });
    }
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
        if (isPlaceholder(value) || isEnvStyleNonSecret(pattern, whole, value)) return whole;
        return whole.replace(value, '[REDACTED]');
      }
      return '[REDACTED]';
    });
    pattern.regex.lastIndex = 0;
  }
  return output;
}

// Sensitive file paths: never sent to the AI provider, and flagged by the
// deterministic scanner. Covers cloud/SSH/Kubernetes/Docker credential
// stores, Terraform state, service-account keys and generic secret files.
const SECRET_DIR_SEGMENTS = new Set([
  '.aws', '.ssh', '.kube', '.docker', '.gnupg', '.azure', '.gcloud',
]);
const SECRET_FILE_RE = new RegExp([
  '(?:^|/)(?:',
  [
    '\\.env(?:\\..+)?',
    'id_(?:rsa|ed25519|ecdsa|dsa)(?:\\.pub)?',
    'credentials(?:\\.[a-z0-9]+)?',
    '[^/]*credentials[^/]*\\.(?:json|ya?ml|toml|ini)',
    'service[-_]?account[^/]*\\.(?:json|ya?ml)',
    '[^/]*service[-_]?account[^/]*\\.json',
    '[^/]*\\.tfstate(?:\\.[^/]*)?',
    'terraform\\.tfvars(?:\\.json)?',
    'kubeconfig',
    '[^/]*\\.kubeconfig',
    '\\.npmrc', '\\.pypirc', '\\.netrc', '\\.git-credentials', '\\.dockercfg',
    '[^/]*\\.(?:pem|key|p12|pfx|keystore|jks|ovpn|ppk)',
    '[^/]*\\.secret(?:\\.[a-z0-9]+)?',
    'secrets?\\.(?:json|ya?ml|toml|ini|env)',
    '\\.vault-token',
  ].join('|'),
  ')$',
].join(''), 'i');

function isSecretFilePath(path) {
  if (typeof path !== 'string' || path.length === 0) return false;
  const normalized = path.replace(/\\/g, '/');
  const segments = normalized.split('/').filter(Boolean);
  if (segments.some((segment) => SECRET_DIR_SEGMENTS.has(segment.toLowerCase()))) return true;
  // .config/gcloud/... style credential stores.
  if (/(^|\/)\.config\/(?:gcloud|gh|hub)(\/|$)/i.test(normalized)) return true;
  return SECRET_FILE_RE.test(normalized);
}

module.exports = { findSecretKinds, redactSecrets, isSecretFilePath, isPlaceholder };
