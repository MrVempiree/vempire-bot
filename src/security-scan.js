'use strict';

// Deterministic, security-first PR analysis. No AI required, no contributor
// code is ever executed: this only reads the diff text returned by the API.
// Secret values are never included in findings — only the category.

const { parseAddedLines, isTestPath, isCodePath, isBinaryPath } = require('./diff');
const { findSecretKinds, isSecretFilePath } = require('./redact');

const CODE_PATTERNS = [
  {
    id: 'dynamic-eval', severity: 'high', points: 18,
    regex: /\beval\s*\(|\bnew\s+Function\s*\(/,
    message: 'Dynamic code evaluation (eval / Function constructor) — confirm the input can never be attacker-controlled.',
  },
  {
    id: 'shell-exec', severity: 'high', points: 16,
    regex: /\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[^)]*\+)|\bos\.system\s*\(|shell\s*=\s*True/,
    message: 'Shell command built from dynamic input — prefer argument arrays (execFile / subprocess without shell).',
  },
  {
    id: 'sql-concat', severity: 'high', points: 18,
    regex: /\b(?:query|execute|exec|raw)\s*\(\s*(?:`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{|['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'"]*['"]\s*\+|f['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE))/i,
    message: 'SQL built by string interpolation/concatenation — use parameterised queries.',
  },
  {
    id: 'xss-sink', severity: 'medium', points: 12,
    regex: /\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML|v-html\s*=/,
    message: 'HTML injection sink — confirm the value is sanitised or use textContent / framework escaping.',
  },
  {
    id: 'ssrf-fetch', severity: 'high', points: 16,
    regex: /\b(?:fetch|axios(?:\.\w+)?|requests\.(?:get|post|request)|urllib\.request\.urlopen)\s*\([^)]*\b(?:req|request|params|query|body|input|user\w*|url)\b/,
    message: 'Outbound request using user-supplied input — validate against an allowlist to prevent SSRF.',
  },
  {
    id: 'tls-verify-off', severity: 'high', points: 16,
    regex: /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/,
    message: 'TLS certificate verification disabled — this enables man-in-the-middle attacks.',
  },
  {
    id: 'weak-crypto', severity: 'medium', points: 10,
    regex: /createHash\s*\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\s*\(|\bDES\b|createCipheriv\s*\(\s*['"]des/i,
    message: 'Weak hash/cipher (MD5/SHA1/DES) — use SHA-256+ for integrity and a real password KDF (bcrypt/argon2) for passwords.',
  },
  {
    id: 'insecure-random', severity: 'medium', points: 8,
    regex: /Math\.random\s*\([^)]*\)[^;\n]*(?:token|secret|password|session|otp|code)/i,
    message: 'Math.random used near a token/secret — use a CSPRNG (crypto.randomBytes / randomUUID).',
  },
  {
    id: 'cors-wildcard-credentials', severity: 'medium', points: 10,
    regex: /Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]|origin\s*:\s*['"]\*['"][^}]*credentials\s*:\s*true/,
    message: 'Wildcard CORS origin — check it is not combined with credentials.',
  },
];

const PATH_RISKS = [
  { id: 'auth-path', points: 14, severity: 'high', regex: /(^|\/)(auth|login|session|oauth|jwt|password|permission|rbac|acl)(\/|\.|-|_)/i, reason: 'Authentication/authorisation code changed' },
  { id: 'payment-path', points: 14, severity: 'high', regex: /(^|\/)(payment|billing|checkout|invoice|stripe|paypal|wallet)(\/|\.|-|_)/i, reason: 'Payment/billing code changed' },
  { id: 'migration-path', points: 10, severity: 'medium', regex: /(^|\/)(migrations?|schema)(\/|\.)/i, reason: 'Database migration/schema changed' },
  { id: 'workflow-path', points: 12, severity: 'high', regex: /^\.github\/workflows\//, reason: 'CI workflow changed — check permissions and untrusted-input handling' },
  { id: 'dependency-path', points: 8, severity: 'medium', regex: /(^|\/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|Pipfile(\.lock)?|go\.(mod|sum)|Cargo\.(toml|lock)|Gemfile(\.lock)?|composer\.(json|lock))$/, reason: 'Dependencies changed — review new/updated packages' },
  { id: 'docker-path', points: 8, severity: 'medium', regex: /(^|\/)(Dockerfile|docker-compose[^/]*\.ya?ml)$/, reason: 'Container definition changed' },
];

function riskLevel(score) {
  if (score >= 70) return 'critical';
  if (score >= 45) return 'high';
  if (score >= 20) return 'medium';
  return 'low';
}

function analyzePullRequest(files) {
  const list = Array.isArray(files) ? files : [];
  const findings = []; // {path, line|null, id, severity, message}
  const reasons = []; // human-readable score reasons
  let score = 0;

  let codeChanged = false;
  let testsChanged = false;
  let testsRemoved = false;

  for (const file of list) {
    const path = String(file.filename || '');
    const additions = Number(file.additions) || 0;
    const deletions = Number(file.deletions) || 0;

    if (isTestPath(path)) {
      testsChanged = true;
      if (file.status === 'removed' || (deletions > 0 && additions === 0 && deletions >= 5)) testsRemoved = true;
    } else if (isCodePath(path)) {
      codeChanged = true;
    }

    for (const pathRisk of PATH_RISKS) {
      if (pathRisk.regex.test(path)) {
        score += pathRisk.points;
        reasons.push(`${pathRisk.reason}: \`${path}\` (+${pathRisk.points})`);
        findings.push({ path, line: null, id: pathRisk.id, severity: pathRisk.severity, message: pathRisk.reason });
      }
    }

    if (isSecretFilePath(path) && file.status !== 'removed') {
      score += 25;
      reasons.push(`Secret-bearing file added/changed: \`${path}\` (+25)`);
      findings.push({ path, line: null, id: 'secret-file', severity: 'critical', message: 'A secret-bearing file (env/key/credentials) is being added or changed. Confirm it contains no real secrets.' });
    }

    if (isBinaryPath(path) && file.status !== 'removed') {
      score += 6;
      reasons.push(`Binary file changed: \`${path}\` (+6)`);
      findings.push({ path, line: null, id: 'binary-file', severity: 'low', message: 'Binary file changed — reviewers cannot diff it; confirm its origin.' });
    }

    if (additions + deletions >= 1000) {
      score += 8;
      reasons.push(`Very large file change: \`${path}\` (${additions + deletions} lines, +8)`);
    }

    const addedLines = parseAddedLines(file.patch);
    for (const [line, content] of addedLines) {
      const secretKinds = findSecretKinds(content);
      if (secretKinds.length > 0) {
        // One scored finding per line, even if several patterns match.
        const labels = secretKinds.map((k) => k.label).join(' / ');
        score += 30;
        reasons.push(`Possible ${labels} in \`${path}:${line}\` (+30)`);
        findings.push({
          path, line, id: `secret-${secretKinds[0].id}`, severity: 'critical',
          message: `Possible ${labels} committed here (value redacted). Rotate it if real and move it to a secret store.`,
        });
      }
      for (const pattern of CODE_PATTERNS) {
        if (pattern.regex.test(content)) {
          score += pattern.points;
          reasons.push(`${pattern.id} in \`${path}:${line}\` (+${pattern.points})`);
          findings.push({ path, line, id: pattern.id, severity: pattern.severity, message: pattern.message });
        }
      }
    }
  }

  if (codeChanged && !testsChanged) {
    score += 10;
    reasons.push('Code changed without any test changes (+10)');
    findings.push({ path: null, line: null, id: 'no-tests', severity: 'medium', message: 'Code changed but no tests were added or updated.' });
  }
  if (testsRemoved) {
    score += 12;
    reasons.push('Tests were removed or heavily deleted (+12)');
    findings.push({ path: null, line: null, id: 'tests-removed', severity: 'high', message: 'Tests were removed — confirm coverage is not being lost.' });
  }

  score = Math.min(100, score);
  const level = riskLevel(score);

  const checklist = [];
  if (findings.some((f) => f.id.startsWith('secret-'))) checklist.push('Rotate any exposed credential and purge it from git history');
  if (findings.some((f) => f.id === 'auth-path')) checklist.push('Review auth/session logic and negative test cases');
  if (findings.some((f) => f.id === 'payment-path')) checklist.push('Verify amounts/prices are computed server-side');
  if (findings.some((f) => f.id === 'workflow-path')) checklist.push('Check workflow permissions and pull_request_target usage');
  if (findings.some((f) => f.id === 'dependency-path')) checklist.push('Check new dependencies for typosquatting and known CVEs');
  if (findings.some((f) => f.id === 'no-tests' || f.id === 'tests-removed')) checklist.push('Add or restore tests for the changed behaviour');
  if (checklist.length === 0) checklist.push('Standard review: logic, edge cases, and tests');

  return { score, level, findings, reasons, checklist, codeChanged, testsChanged };
}

module.exports = { analyzePullRequest, riskLevel, CODE_PATTERNS, PATH_RISKS };
