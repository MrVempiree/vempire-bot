'use strict';

// Deterministic, security-first PR analysis. No AI required, no contributor
// code is ever executed: this only reads the diff text returned by the API.
// Secret values are never included in findings — only the category.
//
// Beyond per-line patterns this scanner does three cheap, explainable things:
//  1. taint-lite: within one file, variables assigned from a request/input
//     source are tracked through plain assignments to dangerous sinks.
//     Sanitiser calls (escape/encode/parseInt/basename/allowlist validators)
//     and allowlist guards clear taint, which suppresses false positives.
//  2. severity calibration: confirmed source->sink flow upgrades a finding,
//     test/fixture paths and unconfirmed "hint" matches downgrade it.
//  3. suppression comments, which only work with a written justification:
//       eval(x); // vempire-ignore: dynamic-eval -- x is a build-time constant
//       // vempire-ignore-next-line: sql-concat -- id is a parsed integer
//     A suppression without justification is itself reported (low).
//
// Custom rules come from config passed as the optional second argument:
//   analyzePullRequest(files, { scanner: {
//     customRules: [{ id, pattern, flags?, severity?, message?, fix?, test?,
//                     points?, pathPattern? }],
//     disabledRules: ['redos'],
//     severityOverrides: { 'xss-sink': 'high' },
//   } })
// (Top-level { customRules, disabledRules, severityOverrides } also works.)
// Invalid custom rules are ignored and reported in result.warnings.

const { parseDiffLines, isTestPath, isCodePath, isBinaryPath } = require('./diff');
const { findSecretKinds, isSecretFilePath } = require('./redact');

const SEVERITIES = ['low', 'medium', 'high', 'critical'];
const SEVERITY_POINTS = { low: 4, medium: 10, high: 16, critical: 25 };

function shiftSeverity(severity, steps) {
  const idx = SEVERITIES.indexOf(severity);
  if (idx === -1) return severity;
  return SEVERITIES[Math.min(SEVERITIES.length - 1, Math.max(0, idx + steps))];
}

// Each rule: id, base severity, score points, regex, message, a suggested
// fix and a suggested regression test. `hintWhen` marks the weaker form of
// a match (downgraded unless taint confirms it); `confidence` is the base
// confidence before calibration.
const CODE_PATTERNS = [
  {
    id: 'dynamic-eval', severity: 'high', points: 18,
    regex: /\beval\s*\(|\bnew\s+Function\s*\(|\bexecScript\s*\(|\bset(?:Timeout|Interval)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)/,
    message: 'Dynamic code evaluation (eval / Function constructor) — confirm the input can never be attacker-controlled.',
    fix: 'Replace eval/Function with a parser or a lookup table of allowed operations; never build code from strings.',
    test: 'Send a payload like `1;process.exit()` through the input and assert it is treated as data, not executed.',
  },
  {
    id: 'vm-exec', severity: 'high', points: 18,
    regex: /\bvm\s*\.\s*(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(/,
    message: 'Node vm execution of a code string — vm is not a security sandbox; untrusted code can escape to the host.',
    fix: 'Do not run untrusted code with node:vm; use a real sandbox (separate process/container, isolated-vm) or remove dynamic execution.',
    test: 'Run `this.constructor.constructor("return process")()` through the vm path and assert host access is impossible.',
  },
  {
    id: 'shell-exec', severity: 'high', points: 18,
    regex: /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|popen)\s*\(\s*(?:`[^`]*\$\{|[^)]*\+|\s*[A-Za-z_$][\w$.]*\s*[,)])|\bshell\s*:\s*true\b|\bos\.system\s*\(|\bsubprocess\.\w+\([^)]*shell\s*=\s*True|\bPopen\s*\([^)]*shell\s*=\s*True|\bsystem\s*\(\s*[^'")]/,
    hintWhen: /\b(?:exec|execSync)\s*\(\s*[A-Za-z_$][\w$.]*\s*[,)]/,
    message: 'Shell command built from dynamic input (or shell:true) — prefer argument arrays (execFile / subprocess without shell).',
    fix: 'Use execFile/spawn with an argument array and shell:false; allowlist any user-influenced argument.',
    test: 'Pass `; id` / `$(id)` as the input and assert no second command runs and the value is one literal argument.',
  },
  {
    id: 'sql-concat', severity: 'high', points: 18,
    regex: /\b(?:query|execute|raw|whereRaw|havingRaw|literal|prepare)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|f['"][^'"]*\{|['"][^'"]*['"]\s*%|\w+\s*\+)|['"`][^'"`]*(?:SELECT|INSERT INTO|UPDATE|DELETE FROM|DROP TABLE)[^'"`]*['"`]\s*\+|`[^`]*(?:SELECT|INSERT INTO|UPDATE|DELETE FROM)[^`]*\$\{/i,
    message: 'SQL built by string interpolation/concatenation — use parameterised queries.',
    fix: 'Use placeholders/bind parameters for every value; allowlist identifiers (table/column/order) that cannot be bound.',
    test: "Submit `' OR '1'='1` and a UNION payload; assert zero extra rows and no SQL error leaks.",
  },
  {
    id: 'xss-sink', severity: 'medium', points: 12,
    regex: /\.(?:innerHTML|outerHTML)\s*=|document\.write\s*\(|dangerouslySetInnerHTML|v-html\s*=|insertAdjacentHTML\s*\(|\.html\s*\(\s*[A-Za-z_$]/,
    message: 'HTML injection sink — confirm the value is sanitised or use textContent / framework escaping.',
    fix: 'Assign via textContent, or sanitise with DOMPurify before any innerHTML-style sink.',
    test: 'Store `<img src=x onerror=alert(1)>` and assert it renders as inert text.',
  },
  {
    id: 'ssrf-fetch', severity: 'high', points: 16,
    regex: /\b(?:fetch|axios(?:\.\w+)?|got|https?\.(?:get|request)|requests\.(?:get|post|put|request)|urllib\.request\.urlopen|urlopen)\s*\([^)]*\b(?:req|request|params|query|body|input|userInput|url|uri|host|target|endpoint)\b|\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b/,
    hintWhen: /\b(?:fetch|axios(?:\.\w+)?|got)\s*\(\s*(?:url|uri|endpoint|target)\s*[,)]/,
    message: 'Outbound request using user-supplied input — validate against an allowlist to prevent SSRF.',
    fix: 'Allowlist scheme+host (and port), resolve and block private/link-local IPs, and disable redirects to unvalidated hosts.',
    test: 'Request `http://169.254.169.254/latest/meta-data/` and `http://localhost/admin`; assert both are rejected.',
  },
  {
    id: 'open-redirect', severity: 'medium', points: 12,
    regex: /\bredirect\s*\([^)]*\b(?:req|request|params|query|body|input|next|returnTo|redirect\w*|url)\b|\b(?:window\.)?location(?:\.href)?\s*=\s*[^;\n]*\b(?:req|params|query|searchParams|input|next|url)\b|header\s*\(\s*['"]Location:\s*['"]\s*\.\s*\$_(?:GET|POST|REQUEST)/i,
    hintWhen: /\bredirect\s*\(\s*(?:next|url|returnTo)\s*\)/,
    message: 'Redirect target comes from user input — open redirects enable phishing with a trusted domain.',
    fix: 'Only redirect to relative paths or an allowlist of hosts; reject absolute/protocol-relative URLs from input.',
    test: 'Pass `next=https://evil.example` and `next=//evil.example`; assert the redirect stays on-site.',
  },
  {
    id: 'path-traversal', severity: 'high', points: 16,
    regex: /\b(?:readFile|readFileSync|createReadStream|sendFile|download|createWriteStream|writeFile|writeFileSync)\s*\([^)]*(?:\breq\b|\brequest\b|\bparams\b|\bquery\b|\bbody\b|\binput\b|\.\.\/|\+\s*[A-Za-z_$]|\$\{)|\bpath\.(?:join|resolve)\s*\([^)]*\b(?:req|request|params|query|body|input)\b|\bopen\s*\([^)]*(?:request\.|input\s*\()|\bsend_file\s*\([^)]*request\b/,
    message: 'File path built from user input — `../` sequences can escape the intended directory.',
    fix: 'Resolve the path and assert it stays under the base directory (or use path.basename + an allowlisted id).',
    test: 'Request `../../etc/passwd` (and URL-encoded variants); assert 400/404 and no file content.',
  },
  {
    id: 'fs-abuse', severity: 'high', points: 14,
    regex: /\bfs\.(?:unlink|unlinkSync|rm|rmSync|rmdir|rename|renameSync|chmod|chmodSync|chown|truncate)\s*\([^)]*(?:\breq\b|\brequest\b|\bparams\b|\bquery\b|\bbody\b|\binput\b|\$\{|\+\s*[A-Za-z_$])|\bchmod\s*(?:Sync)?\s*\([^,]+,\s*(?:0o777|0o666|['"]777['"]|511)\s*\)|\bmode\s*:\s*0o777\b|\brm\s*\(\s*[^,]+,\s*\{[^}]*recursive\s*:\s*true[^}]*\}\s*[,)]/,
    hintWhen: /0o777|['"]777['"]|mode\s*:/,
    message: 'Destructive or world-writable filesystem operation on a dynamic path — confirm ownership and scope.',
    fix: 'Constrain deletes/renames to a validated path under a base dir; use least-privilege modes (0o600/0o644), never 0o777.',
    test: 'Attempt to delete/chmod a path outside the app directory via input; assert it is refused.',
  },
  {
    id: 'unsafe-deserialisation', severity: 'high', points: 18,
    regex: /\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bunserialize\s*\(|\bnode-serialize\b|\bdeserialize\s*\([^)]*\b(?:req|request|body|input|data|payload)\b|\bObjectInputStream\b|\breadObject\s*\(|\bBinaryFormatter\b|\bshelve\.open\s*\(/,
    message: 'Unsafe deserialisation of untrusted data can lead to remote code execution.',
    fix: 'Use a data-only format (JSON) or a safe loader (yaml.safe_load / SafeLoader); never unpickle/unserialize user input.',
    test: 'Feed a crafted pickle/PHP-serialized gadget payload; assert it is rejected without executing code.',
  },
  {
    id: 'jwt-validation', severity: 'high', points: 16,
    regex: /\balgorithms?\s*:\s*\[?\s*['"]none['"]|\bignoreExpiration\s*:\s*true|\bjwt\.decode\s*\(|\bdecode\s*\([^)]*verify\s*=\s*False|\bverify_signature['"]?\s*:\s*False|\bjwt\.verify\s*\([^)]*['"]{2}\s*[,)]/,
    hintWhen: /\bjwt\.decode\s*\(/,
    message: 'JWT used without proper verification (decode-only, alg none, or expiry ignored) — forged tokens will be accepted.',
    fix: 'Verify signature, algorithm allowlist (e.g. HS256/RS256), issuer/audience and expiry on every request; never trust decode() alone.',
    test: 'Send an unsigned alg=none token and an expired token; assert both are rejected with 401.',
  },
  {
    id: 'xxe', severity: 'high', points: 16,
    regex: /\bnoent\s*:\s*true|\bresolve_entities\s*=\s*True|\bXMLParser\s*\([^)]*(?:resolve_entities|load_dtd|dtd_validation)\s*=\s*True|LIBXML_NOENT|<!ENTITY\b|\bparseXml\s*\([^)]*\{[^}]*noent|\bDocumentBuilderFactory\b[^;\n]*setExpandEntityReferences\s*\(\s*true\s*\)/,
    message: 'XML parser resolves external entities (XXE) — attackers can read local files or trigger SSRF.',
    fix: 'Disable DTDs/external entities (disallow DOCTYPE, noent:false, resolve_entities=False) or use a hardened parser config.',
    test: 'Submit an XML doc with `<!ENTITY xxe SYSTEM "file:///etc/passwd">`; assert the file content never appears.',
  },
  {
    id: 'prototype-pollution', severity: 'high', points: 14,
    regex: /\bObject\.assign\s*\([^,]+,\s*(?:req|request)\.(?:body|query|params)\b|\b_?\.(?:merge|defaultsDeep|set)\s*\([^,]+,\s*(?:req|request)\.(?:body|query|params)\b|\bmerge\s*\([^)]*\bJSON\.parse\s*\(|\[\s*(?:req|request)\.(?:body|query|params)\.\w+\s*\]\s*=|\b__proto__\s*['"]?\s*\]?\s*[:=]/,
    message: 'User-controlled object merged/assigned into a target — `__proto__` keys can pollute Object.prototype.',
    fix: 'Pick allowlisted fields explicitly, reject __proto__/constructor/prototype keys, or merge into a null-prototype object.',
    test: 'Send `{"__proto__":{"polluted":true}}`; assert `({}).polluted` is undefined afterwards.',
  },
  {
    id: 'redos', severity: 'medium', points: 10,
    regex: /\([^)]*(?:\+|\*|\{\d+,\})[^)]*\)\s*(?:\+|\*|\{\d+,\})|\bnew\s+RegExp\s*\([^)]*\b(?:req|request|params|query|body|input|user\w*)\b|\bRegExp\s*\(\s*(?:req|request)\b/,
    message: 'Regex with nested quantifiers (or built from user input) — catastrophic backtracking can hang the process (ReDoS).',
    fix: 'Rewrite without nested quantifiers, anchor and bound the pattern, or escape user input before building a RegExp.',
    test: 'Feed a long near-miss string (e.g. 40 chars + `!`); assert matching completes in milliseconds.',
  },
  {
    id: 'timing-compare', severity: 'medium', points: 10,
    regex: /\b(?:password|passwd|secret|token|api_?key|signature|hmac|otp|pin)\w*\s*(?:===|!==|==|!=)|(?:===|!==|==|!=)\s*\w*(?:password|passwd|secret|token|api_?key|signature|hmac|otp)\w*\b/i,
    message: 'Secret compared with ==/=== — early-exit comparison leaks length/prefix via timing.',
    fix: 'Compare fixed-length digests with crypto.timingSafeEqual (or hmac.compare_digest).',
    test: 'Assert wrong secrets of different lengths are rejected and the code path uses timingSafeEqual.',
  },
  {
    id: 'insecure-cookie', severity: 'medium', points: 10,
    regex: /document\.cookie\s*=[^;\n]*(?:session|token|auth)|\bcookie\s*\([^)]*(?:httpOnly\s*:\s*false|secure\s*:\s*false)|\bset_cookie\s*\([^)]*(?:secure\s*=\s*False|httponly\s*=\s*False)|\bsameSite\s*:\s*['"]none['"](?![^}]*secure\s*:\s*true)|\bsession\s*\(\s*\{[^}]*cookie\s*:\s*\{[^}]*secure\s*:\s*false/,
    hintWhen: /document\.cookie/,
    message: 'Cookie set without httpOnly/secure (or SameSite=None without Secure) — session theft/XSS exposure.',
    fix: 'Set httpOnly:true, secure:true and sameSite:"lax" (or "strict") on session/auth cookies.',
    test: 'Inspect Set-Cookie on login; assert HttpOnly, Secure and SameSite attributes are present.',
  },
  {
    id: 'tls-verify-off', severity: 'high', points: 16,
    regex: /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|ssl\._create_unverified_context|check_hostname\s*=\s*False/,
    message: 'TLS certificate verification disabled — this enables man-in-the-middle attacks.',
    fix: 'Enable verification and trust the proper CA bundle instead of disabling checks.',
    test: 'Connect through a proxy with a self-signed cert; assert the request fails.',
  },
  {
    id: 'weak-cipher', severity: 'medium', points: 12,
    regex: /\bcreateCipher\s*\(|createCipheriv\s*\(\s*['"][^'"]*(?:ecb|rc4|des|bf-|idea)|\bMODE_ECB\b|Cipher\.getInstance\s*\(\s*['"](?:DES|RC4|AES\/ECB)|\bARC4\b|\bBlowfish\b/i,
    message: 'Weak cipher/mode (ECB, DES, RC4, or deprecated createCipher without IV) — ciphertext leaks plaintext patterns.',
    fix: 'Use AES-256-GCM (or ChaCha20-Poly1305) with a random IV/nonce per message.',
    test: 'Encrypt two identical plaintext blocks; assert ciphertexts differ and tampering is detected.',
  },
  {
    id: 'weak-crypto', severity: 'medium', points: 10,
    regex: /createHash\s*\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\s*\(|hashlib\.new\s*\(\s*['"](?:md5|sha1)['"]|MessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-?1)['"]|\bcreateHmac\s*\(\s*['"](?:md5|sha1)['"]/i,
    message: 'Weak hash (MD5/SHA1) — use SHA-256+ for integrity and a real password KDF (bcrypt/argon2) for passwords.',
    fix: 'Use SHA-256+ for integrity, HMAC-SHA256 for MACs, and bcrypt/argon2/scrypt for passwords.',
    test: 'Assert stored password hashes use the KDF format and known MD5 collision inputs do not verify.',
  },
  {
    id: 'insecure-random', severity: 'medium', points: 8,
    regex: /Math\.random\s*\([^)]*\)[^;\n]*(?:token|secret|password|session|otp|code|id\b)|(?:token|secret|password|session|otp)\w*\s*=\s*[^;\n]*Math\.random|random\.random\s*\([^)]*\)[^;\n]*(?:token|secret|otp)/i,
    message: 'Math.random used for a token/secret — use a CSPRNG (crypto.randomBytes / randomUUID).',
    fix: 'Generate tokens/ids with crypto.randomBytes/randomUUID (or secrets module in Python).',
    test: 'Assert generated tokens are >=128 bits from the CSPRNG and unique across calls.',
  },
  {
    id: 'cors-wildcard-credentials', severity: 'medium', points: 10,
    regex: /Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]|origin\s*:\s*['"]\*['"][^}]*credentials\s*:\s*true|credentials\s*:\s*true[^}]*origin\s*:\s*['"]\*['"]/,
    message: 'Wildcard CORS origin — check it is not combined with credentials.',
    fix: 'Reflect only allowlisted origins when credentials are enabled; never pair `*` with credentials.',
    test: 'Send a cross-origin credentialed request from a non-allowlisted origin; assert no ACAO header reflects it.',
  },
  {
    id: 'idor-hint', severity: 'medium', points: 8, confidence: 'low', noTaintUpgrade: true,
    regex: /\b(?:findById|findOne|findUnique|findFirst|delete|update|destroy|get_object_or_404)\s*\([^)]*(?:req|request)\.(?:params|query)\.\w+/,
    message: 'Object fetched/deleted by a user-supplied id with no visible owner check — possible IDOR / missing authorisation.',
    fix: 'Scope the query by the authenticated owner/tenant (e.g. where: { id, ownerId: req.user.id }) and return 404 otherwise.',
    test: "As user A, request user B's object id; assert 403/404 and no data returned.",
  },
  {
    id: 'authz-mass-assignment', severity: 'high', points: 12,
    regex: /\b(?:isAdmin|is_admin|role|admin|permissions|isStaff|is_superuser)\s*[:=]\s*(?:req|request)\.(?:body|query|params)\b|\.\s*(?:role|isAdmin|is_admin|permissions)\s*=\s*(?:req|request)\.(?:body|query|params)\b/,
    message: 'Privileged field (role/isAdmin/permissions) taken from user input — privilege escalation via mass assignment.',
    fix: 'Never bind privileged fields from request data; set them server-side after an authorisation check.',
    test: 'Register/update with `role:"admin"` in the body; assert the account stays a normal user.',
  },
];

const PATH_RISKS = [
  { id: 'auth-path', points: 14, severity: 'high', regex: /(^|\/)(auth|login|session|oauth|jwt|password|permission|rbac|acl)(\/|\.|-|_)/i, reason: 'Authentication/authorisation code changed', fix: 'Re-check negative cases: expired/forged credentials, lockout, and session invalidation.', test: 'Add tests for wrong password, expired token, and privilege-boundary access.' },
  { id: 'payment-path', points: 14, severity: 'high', regex: /(^|\/)(payment|billing|checkout|invoice|stripe|paypal|wallet)(\/|\.|-|_)/i, reason: 'Payment/billing code changed', fix: 'Compute amounts server-side from trusted prices; verify webhook signatures.', test: 'Tamper with the client-sent amount; assert the charged amount is unchanged.' },
  { id: 'migration-path', points: 10, severity: 'medium', regex: /(^|\/)(migrations?|schema)(\/|\.)/i, reason: 'Database migration/schema changed', fix: 'Make the migration reversible and backfill safely for existing rows.', test: 'Run migrate up/down on a seeded copy of production-like data.' },
  { id: 'workflow-path', points: 12, severity: 'high', regex: /^\.github\/workflows\//, reason: 'CI workflow changed — check permissions and untrusted-input handling', fix: 'Use least-privilege permissions and never interpolate untrusted event text into run: steps.', test: 'Open a PR with a shell-metacharacter title; assert no command injection in CI.' },
  { id: 'dependency-path', points: 8, severity: 'medium', regex: /(^|\/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|Pipfile(\.lock)?|go\.(mod|sum)|Cargo\.(toml|lock)|Gemfile(\.lock)?|composer\.(json|lock))$/, reason: 'Dependencies changed — review new/updated packages', fix: 'Verify new packages (publisher, typosquatting) and pin versions with a lockfile.', test: 'Run the dependency audit in CI and assert no known-vulnerable versions.' },
  { id: 'docker-path', points: 8, severity: 'medium', regex: /(^|\/)(Dockerfile|docker-compose[^/]*\.ya?ml)$/, reason: 'Container definition changed', fix: 'Run as a non-root user, pin base images by digest, and keep secrets out of layers.', test: 'Build the image and assert the process user is not root.' },
];

const META_FINDINGS = {
  'secret-file': { fix: 'Remove the file from git, rotate anything it contained, and load secrets from the environment/secret store.', test: 'Assert the repo tree and history contain no secret-bearing files (secret-scanning CI).' },
  'binary-file': { fix: 'Prefer source/text assets; if a binary is required, document its origin and checksum.', test: 'Verify the binary checksum against the documented origin in CI.' },
  'no-tests': { fix: 'Add tests covering the changed behaviour, including failure/edge cases.', test: 'The new tests fail on the old code and pass on the new code.' },
  'tests-removed': { fix: 'Restore the tests or replace them with equivalent coverage.', test: 'Coverage for the touched module does not drop.' },
  'suppression-without-justification': { fix: 'Add a justification: `// vempire-ignore: <rule-id> -- why this is safe here`.', test: 'Re-run the scan; the suppression is honoured and recorded with its justification.' },
};

// ---- taint-lite -----------------------------------------------------------

const SOURCE_RE = /\b(?:req|request)\.(?:query|params|body|headers|cookies|files|get|header)\b|\bprocess\.argv\b|\blocation\.(?:search|hash)\b|\bdocument\.(?:URL|referrer|cookie)\b|\binput\s*\(|\bsys\.argv\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\bsearchParams\.get\s*\(|\bheaders\.get\s*\(/;

// Calls whose result is treated as safe to use in a sink.
const SANITISER_CALL_RE = /\b(?:sanitize|sanitise|escapeHtml|escapeHTML|encodeURIComponent|encodeURI|escapeRegExp|escapeShell|shellEscape|basename|parseInt|parseFloat|Number|validate\w*|assertAllowed\w*|(?:allowlist|allowed\w*)\.includes|assertInside\w*|isAllowed\w*|allowlist\w*|safeJoin|safeRedirect|resolveInside|DOMPurify|purify|stripProto|sanitizeObject|pick|timingSafeEqual|compare_digest|safe_load)\s*\(|\bvalidator\.escape\s*\(/i;

// Per-rule sanitiser/validator names that, when present on the sink line,
// suppress that rule (the value passed through them on the same line).
const RULE_SANITISERS = {
  'xss-sink': /DOMPurify|sanitize|sanitise|escapeHtml|escapeHTML|encodeHTML|purify/i,
  'sql-concat': /escapeSql|sqlstring\.escape|mysql\.escape/i,
  'ssrf-fetch': /validate\w*|assertAllowed|isAllowedUrl|allowlist|safeUrl|encodeURIComponent/i,
  'open-redirect': /validate\w*|safeRedirect|assertAllowed|isAllowed|allowlist|encodeURIComponent/i,
  'path-traversal': /basename|validate\w*|assertInside|safeJoin|resolveInside/i,
  'fs-abuse': /basename|validatePath|assertInside|safeJoin|resolveInside/i,
  'prototype-pollution': /\bpick\s*\(|sanitizeObject|stripProto|allowlist/i,
  'shell-exec': /escapeShell|shellEscape|\bquote\s*\(/i,
  'redos': /escapeRegExp/i,
  'timing-compare': /timingSafeEqual|compare_digest/i,
  'idor-hint': /ownerId|owner_id|userId|user_id|tenantId|tenant_id|req\.user|request\.user|currentUser/i,
};

// Sink shapes for taint confirmation, mapped to rule ids. A sink that uses
// a tainted variable produces/upgrades that rule even when the per-line
// pattern alone would not have fired (e.g. `db.query(q)`).
const TAINT_SINKS = [
  { id: 'dynamic-eval', regex: /\beval\s*\(|\bnew\s+Function\s*\(/ },
  { id: 'vm-exec', regex: /\bvm\s*\.\s*(?:runIn\w+|compileFunction)\s*\(|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(/ },
  // Argument-array execution and placeholder queries are the safe forms:
  // taint in an argv element / bound parameter is not injection.
  { id: 'shell-exec', regex: /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(|\bos\.system\s*\(/,
    safeWhen: (c) => /\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(\s*['"`][^'"`]*['"`]\s*,\s*\[/.test(c) && !/shell\s*:\s*true/.test(c) },
  { id: 'sql-concat', regex: /\b(?:query|execute|raw|whereRaw|literal)\s*\(/,
    safeWhen: (c) => /(?:\?|\$\d+)['"`]?\s*,/.test(c) && !/\$\{|['"`]\s*\+/.test(c) },
  { id: 'xss-sink', regex: /\.(?:innerHTML|outerHTML)\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(/ },
  { id: 'ssrf-fetch', regex: /\b(?:fetch|axios(?:\.\w+)?|got|https?\.(?:get|request)|requests\.(?:get|post|request)|urlopen)\s*\(/ },
  { id: 'open-redirect', regex: /\bredirect\s*\(|\b(?:window\.)?location(?:\.href)?\s*=/ },
  { id: 'path-traversal', regex: /\b(?:readFile|readFileSync|createReadStream|sendFile|download|open|send_file|writeFile|writeFileSync|createWriteStream)\s*\(/ },
  { id: 'fs-abuse', regex: /\bfs\.(?:unlink|unlinkSync|rm|rmSync|rename|renameSync|chmod|chmodSync)\s*\(/ },
  { id: 'unsafe-deserialisation', regex: /\bpickle\.loads?\s*\(|\bunserialize\s*\(|\bdeserialize\s*\(|\byaml\.load\s*\(/ },
  { id: 'prototype-pollution', regex: /\bObject\.assign\s*\(|\b_?\.(?:merge|defaultsDeep|set)\s*\(/ },
  { id: 'redos', regex: /\bnew\s+RegExp\s*\(|\bRegExp\s*\(/ },
  { id: 'idor-hint', regex: /\b(?:findById|findOne|findUnique|findFirst|destroy|get_object_or_404)\s*\(/ },
];

const IDENT_RE = /[A-Za-z_$][\w$]*/g;
const ASSIGN_RE = /^\s*(?:export\s+)?(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(?::[^=;]+)?=(?!=|>)(\s*.+)$/;
const DESTRUCTURE_RE = /^\s*(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(.+)$/;
const GUARD_RE = /\bif\s*\(\s*!?\s*(?:[A-Za-z_$][\w$.]*\.(?:includes|has|indexOf|startsWith)\s*\(\s*([A-Za-z_$][\w$]*)|(?:isAllowed\w*|validate\w*|assertAllowed\w*)\s*\(\s*([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\.startsWith\s*\()/;

function identifiersIn(text) {
  return new Set(String(text).match(IDENT_RE) || []);
}

function isCommentLine(content) {
  const t = content.trim();
  return t.startsWith('//') || t.startsWith('#') || t.startsWith('*') || t.startsWith('/*') || t.startsWith('<!--');
}

// Track taint/sanitised/guarded variables across the visible lines of one
// file. Returns per-line taint hits: Map<line, Map<ruleId, {variable, sourceLine}>>.
function trackTaint(sortedLines) {
  const tainted = new Map(); // variable -> source line
  const sanitised = new Set();
  const guarded = new Set();
  const hitsByLine = new Map();
  const stateByLine = new Map(); // line -> { sanitised:Set, guarded:Set } snapshot

  for (const [line, content] of sortedLines) {
    if (isCommentLine(content)) continue;

    const guard = content.match(GUARD_RE);
    if (guard) {
      const v = guard[1] || guard[2] || guard[3];
      if (v) guarded.add(v);
    }

    stateByLine.set(line, { sanitised: new Set(sanitised), guarded: new Set(guarded) });
    // Sink check happens before assignment update so `x = eval(x)`-style
    // lines still see the incoming taint.
    const hits = new Map();
    for (const sink of TAINT_SINKS) {
      if (!sink.regex.test(content)) continue;
      if (sink.safeWhen && sink.safeWhen(content)) continue;
      for (const [variable, sourceLine] of tainted) {
        if (guarded.has(variable) || sanitised.has(variable)) continue;
        if (new RegExp(`\\b${variable.replace(/\$/g, '\\$')}\\b`).test(content)) {
          hits.set(sink.id, { variable, sourceLine });
          break;
        }
      }
      // Direct source -> sink on one line also confirms the flow.
      if (!hits.has(sink.id) && SOURCE_RE.test(content)) {
        hits.set(sink.id, { variable: null, sourceLine: line });
      }
    }
    if (hits.size > 0) hitsByLine.set(line, hits);

    const destructure = content.match(DESTRUCTURE_RE);
    if (destructure) {
      const rhs = destructure[2];
      const fromSource = SOURCE_RE.test(rhs);
      const rhsIdents = identifiersIn(rhs);
      const fromTainted = [...rhsIdents].some((v) => tainted.has(v));
      for (const part of destructure[1].split(',')) {
        const name = part.split(':').pop().split('=')[0].trim();
        if (!/^[A-Za-z_$][\w$]*$/.test(name)) continue;
        if ((fromSource || fromTainted) && !SANITISER_CALL_RE.test(rhs)) {
          const origin = [...rhsIdents].find((v) => tainted.has(v));
          tainted.set(name, origin ? tainted.get(origin) : line);
          sanitised.delete(name);
        } else {
          tainted.delete(name);
        }
      }
      continue;
    }

    const assign = content.match(ASSIGN_RE);
    if (assign && !/^\s*(?:if|while|for|return)\b/.test(content)) {
      const [, variable, rhs] = assign;
      const rhsIdents = identifiersIn(rhs);
      const fromSource = SOURCE_RE.test(rhs);
      const fromTainted = [...rhsIdents].some((v) => tainted.has(v));
      if (SANITISER_CALL_RE.test(rhs) && (fromSource || fromTainted)) {
        tainted.delete(variable);
        sanitised.add(variable);
        guarded.delete(variable);
      } else if (fromSource || fromTainted) {
        // Keep the original source line through plain propagation.
        const origin = [...rhsIdents].find((v) => v !== variable && tainted.has(v));
        tainted.set(variable, origin ? tainted.get(origin) : (tainted.get(variable) || line));
        sanitised.delete(variable);
      } else if (/^\s*(?:['"`\d]|true\b|false\b|null\b|\[|\{)/.test(rhs) || !fromTainted) {
        // Reassigned from a literal / untainted value: taint is cleared.
        // (Unknown function calls on untainted data stay untainted.)
        tainted.delete(variable);
        if (!SANITISER_CALL_RE.test(rhs)) sanitised.delete(variable);
      }
    }
  }
  return { hitsByLine, sanitised, stateByLine };
}

// ---- suppression comments --------------------------------------------------

const SUPPRESS_RE = /vempire-ignore(-next-line)?\s*:\s*([a-z0-9][a-z0-9\-_,\s*]*?)\s*(?:--|—|\bbecause\b)\s*(.+?)\s*(?:\*\/|-->)?$/i;
const SUPPRESS_BARE_RE = /vempire-ignore/;

// Returns { byLine: Map<line, Map<ruleId|'*', justification>>, unjustified: [line] }
function parseSuppressions(sortedLines) {
  const byLine = new Map();
  const unjustified = [];
  const add = (line, ids, justification) => {
    if (!byLine.has(line)) byLine.set(line, new Map());
    for (const id of ids) byLine.get(line).set(id, justification);
  };
  for (const [line, content] of sortedLines) {
    if (!SUPPRESS_BARE_RE.test(content)) continue;
    const match = content.match(SUPPRESS_RE);
    const justification = match ? match[3].trim() : '';
    if (!match || justification.length < 8) {
      unjustified.push(line);
      continue;
    }
    const ids = match[2].split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
    if (ids.length === 0) {
      unjustified.push(line);
      continue;
    }
    // Same-line suppression applies to its own line; a standalone comment
    // (or explicit -next-line) applies to the following line.
    const standalone = isCommentLine(content);
    const target = match[1] || standalone ? line + 1 : line;
    add(target, ids, justification);
    if (!match[1] && !standalone) add(line, ids, justification);
  }
  return { byLine, unjustified };
}

// ---- custom rules ----------------------------------------------------------

function compileCustomRules(rawRules, warnings) {
  const compiled = [];
  if (!Array.isArray(rawRules)) return compiled;
  for (const raw of rawRules.slice(0, 50)) {
    if (!raw || typeof raw !== 'object') { warnings.push('custom rule ignored: not an object'); continue; }
    const id = String(raw.id || '');
    const pattern = raw.pattern !== undefined ? raw.pattern : raw.regex;
    if (!/^[a-z][a-z0-9-]{1,63}$/.test(id)) { warnings.push(`custom rule ignored: invalid id "${id}"`); continue; }
    if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > 500) {
      warnings.push(`custom rule ${id} ignored: pattern must be a string of 1-500 chars`); continue;
    }
    // Cheap ReDoS guard: reject nested quantifiers in contributor-supplied
    // config patterns so a bad rule cannot hang the scan.
    if (/\([^)]*(?:\+|\*)[^)]*\)\s*(?:\+|\*|\{)/.test(pattern)) {
      warnings.push(`custom rule ${id} ignored: nested quantifiers are not allowed`); continue;
    }
    let regex;
    let pathRegex = null;
    try {
      const flags = typeof raw.flags === 'string' ? raw.flags.replace(/[^imsu]/g, '') : '';
      regex = new RegExp(pattern, flags);
      if (raw.pathPattern) pathRegex = new RegExp(String(raw.pathPattern).slice(0, 200));
    } catch (err) {
      warnings.push(`custom rule ${id} ignored: invalid regex (${err.message})`); continue;
    }
    const severity = SEVERITIES.includes(raw.severity) ? raw.severity : 'medium';
    compiled.push({
      id,
      severity,
      points: Number.isFinite(raw.points) ? Math.min(30, Math.max(1, Math.round(raw.points))) : SEVERITY_POINTS[severity],
      regex,
      pathRegex,
      message: typeof raw.message === 'string' && raw.message ? raw.message.slice(0, 300) : `Custom rule ${id} matched.`,
      fix: typeof raw.fix === 'string' && raw.fix ? raw.fix.slice(0, 300) : 'Review this match against the custom rule and fix or suppress it with a justification.',
      test: typeof raw.test === 'string' && raw.test ? raw.test.slice(0, 300) : 'Add a regression test proving the flagged pattern cannot be abused.',
      custom: true,
    });
  }
  return compiled;
}

function scannerOptions(options) {
  const root = options && typeof options === 'object' ? options : {};
  const nested = (root.scanner && typeof root.scanner === 'object' && root.scanner)
    || (root.config && root.config.scanner && typeof root.config.scanner === 'object' && root.config.scanner)
    || {};
  return {
    customRules: nested.customRules !== undefined ? nested.customRules : root.customRules,
    disabledRules: nested.disabledRules !== undefined ? nested.disabledRules : root.disabledRules,
    severityOverrides: nested.severityOverrides !== undefined ? nested.severityOverrides : root.severityOverrides,
  };
}

// ---- main analysis ---------------------------------------------------------

function riskLevel(score) {
  if (score >= 70) return 'critical';
  if (score >= 45) return 'high';
  if (score >= 20) return 'medium';
  return 'low';
}

function analyzePullRequest(files, options) {
  const list = Array.isArray(files) ? files : [];
  const findings = []; // {path, line|null, id, severity, message, fix, test, ...}
  const reasons = []; // human-readable score reasons
  const suppressed = []; // honoured suppression comments
  const warnings = [];
  let score = 0;

  const opts = scannerOptions(options);
  const customRules = compileCustomRules(opts.customRules, warnings);
  const disabled = new Set(Array.isArray(opts.disabledRules) ? opts.disabledRules.map(String) : []);
  const overrides = opts.severityOverrides && typeof opts.severityOverrides === 'object' ? opts.severityOverrides : {};
  const rules = [...CODE_PATTERNS, ...customRules].filter((r) => !disabled.has(r.id));
  const ruleById = new Map(rules.map((r) => [r.id, r]));

  let codeChanged = false;
  let testsChanged = false;
  let testsRemoved = false;

  const addFinding = (finding, points) => {
    score += points;
    reasons.push(`${finding.id} in \`${finding.path || 'PR'}${finding.line ? `:${finding.line}` : ''}\` (+${points})`);
    findings.push(finding);
  };

  for (const file of list) {
    const path = String(file.filename || '');
    const additions = Number(file.additions) || 0;
    const deletions = Number(file.deletions) || 0;
    const inTestPath = isTestPath(path);

    if (inTestPath) {
      testsChanged = true;
      if (file.status === 'removed' || (deletions > 0 && additions === 0 && deletions >= 5)) testsRemoved = true;
    } else if (isCodePath(path)) {
      codeChanged = true;
    }

    for (const pathRisk of PATH_RISKS) {
      if (pathRisk.regex.test(path) && !disabled.has(pathRisk.id)) {
        score += pathRisk.points;
        reasons.push(`${pathRisk.reason}: \`${path}\` (+${pathRisk.points})`);
        findings.push({
          path, line: null, id: pathRisk.id, severity: pathRisk.severity,
          message: pathRisk.reason, fix: pathRisk.fix, suggestedFix: pathRisk.fix,
          test: pathRisk.test, suggestedTest: pathRisk.test, confidence: 'medium',
        });
      }
    }

    if (isSecretFilePath(path) && file.status !== 'removed') {
      score += 25;
      reasons.push(`Secret-bearing file added/changed: \`${path}\` (+25)`);
      findings.push({
        path, line: null, id: 'secret-file', severity: 'critical',
        message: 'A secret-bearing file (env/key/credentials) is being added or changed. Confirm it contains no real secrets.',
        fix: META_FINDINGS['secret-file'].fix, suggestedFix: META_FINDINGS['secret-file'].fix,
        test: META_FINDINGS['secret-file'].test, suggestedTest: META_FINDINGS['secret-file'].test,
        confidence: 'high',
      });
    }

    if (isBinaryPath(path) && file.status !== 'removed') {
      score += 6;
      reasons.push(`Binary file changed: \`${path}\` (+6)`);
      findings.push({
        path, line: null, id: 'binary-file', severity: 'low',
        message: 'Binary file changed — reviewers cannot diff it; confirm its origin.',
        fix: META_FINDINGS['binary-file'].fix, suggestedFix: META_FINDINGS['binary-file'].fix,
        test: META_FINDINGS['binary-file'].test, suggestedTest: META_FINDINGS['binary-file'].test,
        confidence: 'medium',
      });
    }

    if (additions + deletions >= 1000) {
      score += 8;
      reasons.push(`Very large file change: \`${path}\` (${additions + deletions} lines, +8)`);
    }

    const diffLines = parseDiffLines(file.patch);
    const sortedLines = [...diffLines.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([line, entry]) => [line, entry.content]);
    const { hitsByLine, stateByLine } = trackTaint(sortedLines);
    const { byLine: suppressions, unjustified } = parseSuppressions(sortedLines);
    // An ownership-scoped query anywhere in the file quiets IDOR hints.
    const fileHasOwnershipCheck = sortedLines.some(([, c]) => /ownerId|owner_id|tenantId|tenant_id/.test(c) && /req\.user|request\.user|currentUser|session/.test(c));

    for (const [line, entry] of [...diffLines.entries()].sort((a, b) => a[0] - b[0])) {
      if (!entry.added) continue; // context lines inform taint, never findings
      const content = entry.content;
      const lineSuppressions = suppressions.get(line);
      const isSuppressed = (id) => lineSuppressions && (lineSuppressions.has(id) || lineSuppressions.has('*'));

      if (unjustified.includes(line) && !disabled.has('suppression-without-justification')) {
        addFinding({
          path, line, id: 'suppression-without-justification', severity: 'low',
          message: 'vempire-ignore comment without a justification — the suppression was not honoured.',
          fix: META_FINDINGS['suppression-without-justification'].fix,
          suggestedFix: META_FINDINGS['suppression-without-justification'].fix,
          test: META_FINDINGS['suppression-without-justification'].test,
          suggestedTest: META_FINDINGS['suppression-without-justification'].test,
          confidence: 'high',
        }, 4);
      }

      const secretKinds = findSecretKinds(content);
      if (secretKinds.length > 0 && !isSuppressed('secret')) {
        const labels = secretKinds.map((k) => k.label).join(' / ');
        addFinding({
          path, line, id: `secret-${secretKinds[0].id}`, severity: 'critical',
          message: `Possible ${labels} committed here (value redacted). Rotate it if real and move it to a secret store.`,
          fix: 'Rotate the credential, purge it from git history, and load it from a secret store at runtime.',
          suggestedFix: 'Rotate the credential, purge it from git history, and load it from a secret store at runtime.',
          test: 'Enable secret-scanning in CI and assert this pattern is blocked pre-merge.',
          suggestedTest: 'Enable secret-scanning in CI and assert this pattern is blocked pre-merge.',
          confidence: 'high',
        }, 30);
      }

      if (isCommentLine(content)) continue;

      const taintHits = hitsByLine.get(line) || new Map();
      const matched = new Map(); // ruleId -> {rule, taint|null}
      for (const rule of rules) {
        if (rule.pathRegex && !rule.pathRegex.test(path)) continue;
        if (rule.regex.test(content)) matched.set(rule.id, { rule, taint: taintHits.get(rule.id) || null });
      }
      // Taint-confirmed sinks fire even when the line pattern alone misses.
      for (const [ruleId, taint] of taintHits) {
        if (!matched.has(ruleId) && ruleById.has(ruleId)) {
          matched.set(ruleId, { rule: ruleById.get(ruleId), taint });
        }
      }

      for (const { rule, taint } of matched.values()) {
        if (isSuppressed(rule.id)) {
          suppressed.push({
            path, line, id: rule.id,
            justification: lineSuppressions.get(rule.id) || lineSuppressions.get('*'),
          });
          continue;
        }
        // Sanitiser false-positive suppression: value passed through a
        // recognised sanitiser/validator on this line, or every
        // interpolated variable was sanitised earlier in the file.
        const sanitiserRe = RULE_SANITISERS[rule.id];
        if (sanitiserRe && sanitiserRe.test(content)) continue;
        // Value sanitised or allowlist-guarded earlier in this file.
        const state = stateByLine.get(line) || { sanitised: new Set(), guarded: new Set() };
        const lineIdents = identifiersIn(content);
        if (!taint && !SOURCE_RE.test(content)
          && [...lineIdents].some((v) => state.guarded.has(v))) continue;
        const rhsSingle = content.includes('=') ? content.split('=').slice(1).join('=').trim().replace(/;$/, '') : '';
        if (!taint && /^[A-Za-z_$][\w$]*$/.test(rhsSingle) && state.sanitised.has(rhsSingle)) continue;
        if (rule.id === 'idor-hint' && fileHasOwnershipCheck) continue;
        const interpolations = [...content.matchAll(/\$\{\s*([A-Za-z_$][\w$]*)/g)].map((m) => m[1]);
        const sanitisedVars = (stateByLine.get(line) || { sanitised: new Set() }).sanitised;
        if (!taint && interpolations.length > 0
          && interpolations.every((v) => sanitisedVars.has(v)
            || /^(?:Number|parseInt|parseFloat|escapeHtml|encodeURIComponent|basename)$/.test(v))) continue;
        // Static literal sinks are not injection: innerHTML = '<b>hi</b>'.
        if ((rule.id === 'xss-sink' || rule.id === 'open-redirect')
          && /=\s*(['"`])[^'"`$+]*\1\s*;?\s*$/.test(content.trim())
          && !/\$\{/.test(content)) continue;

        // Severity calibration.
        let severity = SEVERITIES.includes(overrides[rule.id]) ? overrides[rule.id] : rule.severity;
        let points = rule.points;
        let confidence = rule.confidence || 'medium';
        // Hints about a *missing* check (IDOR) stay low-confidence even
        // when the id flow is confirmed — absence is not proven by flow.
        const effectiveTaint = rule.noTaintUpgrade ? null : taint;
        if (effectiveTaint) {
          severity = shiftSeverity(severity, +1);
          points += 6;
          confidence = 'high';
        } else if (rule.hintWhen && rule.hintWhen.test(content)) {
          severity = shiftSeverity(severity, -1);
          points = Math.max(2, Math.round(points / 2));
          confidence = 'low';
        }
        if (inTestPath) {
          severity = shiftSeverity(severity, -1);
          points = Math.max(1, Math.ceil(points / 2));
          if (confidence === 'high') confidence = 'medium';
        }

        const message = effectiveTaint
          ? `${rule.message} (taint-lite: ${effectiveTaint.variable ? `\`${effectiveTaint.variable}\` from user input at line ${effectiveTaint.sourceLine}` : 'user input on this line'} reaches this sink unsanitised)`
          : rule.message;
        addFinding({
          path, line, id: rule.id, severity, message,
          fix: rule.fix, suggestedFix: rule.fix,
          test: rule.test, suggestedTest: rule.test,
          confidence,
          ...(effectiveTaint ? { taint: { variable: effectiveTaint.variable, sourceLine: effectiveTaint.sourceLine } } : {}),
          ...(rule.custom ? { custom: true } : {}),
        }, points);
      }
    }
  }

  if (codeChanged && !testsChanged && !disabled.has('no-tests')) {
    score += 10;
    reasons.push('Code changed without any test changes (+10)');
    findings.push({
      path: null, line: null, id: 'no-tests', severity: 'medium',
      message: 'Code changed but no tests were added or updated.',
      fix: META_FINDINGS['no-tests'].fix, suggestedFix: META_FINDINGS['no-tests'].fix,
      test: META_FINDINGS['no-tests'].test, suggestedTest: META_FINDINGS['no-tests'].test,
      confidence: 'high',
    });
  }
  if (testsRemoved && !disabled.has('tests-removed')) {
    score += 12;
    reasons.push('Tests were removed or heavily deleted (+12)');
    findings.push({
      path: null, line: null, id: 'tests-removed', severity: 'high',
      message: 'Tests were removed — confirm coverage is not being lost.',
      fix: META_FINDINGS['tests-removed'].fix, suggestedFix: META_FINDINGS['tests-removed'].fix,
      test: META_FINDINGS['tests-removed'].test, suggestedTest: META_FINDINGS['tests-removed'].test,
      confidence: 'high',
    });
  }

  score = Math.min(100, score);
  const level = riskLevel(score);

  const checklist = [];
  if (findings.some((f) => f.id.startsWith('secret-'))) checklist.push('Rotate any exposed credential and purge it from git history');
  if (findings.some((f) => f.id === 'auth-path' || f.id === 'jwt-validation' || f.id === 'idor-hint' || f.id === 'authz-mass-assignment')) checklist.push('Review auth/session logic and negative test cases');
  if (findings.some((f) => f.taint)) checklist.push('Trace each taint-lite source→sink flow and confirm a sanitiser/allowlist guards it');
  if (findings.some((f) => f.id === 'payment-path')) checklist.push('Verify amounts/prices are computed server-side');
  if (findings.some((f) => f.id === 'workflow-path')) checklist.push('Check workflow permissions and pull_request_target usage');
  if (findings.some((f) => f.id === 'dependency-path')) checklist.push('Check new dependencies for typosquatting and known CVEs');
  if (findings.some((f) => f.id === 'no-tests' || f.id === 'tests-removed')) checklist.push('Add or restore tests for the changed behaviour');
  if (checklist.length === 0) checklist.push('Standard review: logic, edge cases, and tests');

  return { score, level, findings, reasons, checklist, codeChanged, testsChanged, suppressed, warnings };
}

module.exports = { analyzePullRequest, riskLevel, CODE_PATTERNS, PATH_RISKS };
