'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { analyzePullRequest, CODE_PATTERNS } = require('../src/security-scan');
const { parseDiffLines } = require('../src/diff');
const { runBenchmark } = require('../scripts/benchmark');

function file(filename, addedLines, extra = {}) {
  const patch = [`@@ -1,1 +1,${addedLines.length} @@`, ...addedLines.map((l) => `+${l}`)].join('\n');
  return { filename, patch, additions: addedLines.length, deletions: 0, status: 'modified', ...extra };
}

// Scan one snippet (plus a dummy test file so no-tests stays out of the way).
function scan(lines, options, filename = 'src/case.js') {
  return analyzePullRequest([
    file(filename, Array.isArray(lines) ? lines : [lines]),
    file('tests/case.test.js', ['test("case", () => {});']),
  ], options);
}
const ids = (result) => result.findings.filter((f) => f.line !== null).map((f) => f.id);
const find = (result, id) => result.findings.find((f) => f.id === id);

test('every code pattern carries a suggested fix and test', () => {
  assert.ok(CODE_PATTERNS.length >= 20);
  for (const rule of CODE_PATTERNS) {
    assert.ok(rule.fix && rule.fix.length > 10, `${rule.id} missing fix`);
    assert.ok(rule.test && rule.test.length > 10, `${rule.id} missing test`);
    assert.ok(['low', 'medium', 'high', 'critical'].includes(rule.severity), rule.id);
  }
});

test('findings expose fix/test (and aliases) plus confidence', () => {
  const result = scan('eval(req.query.code);');
  const finding = find(result, 'dynamic-eval');
  assert.ok(finding.fix.includes('eval'));
  assert.equal(finding.suggestedFix, finding.fix);
  assert.equal(finding.suggestedTest, finding.test);
  assert.equal(finding.confidence, 'high'); // direct source -> sink
});

test('new rule families fire on their canonical examples', () => {
  const cases = [
    ['fs.readFile(req.query.file, cb);', 'path-traversal'],
    ['const o = pickle.loads(request.data)', 'unsafe-deserialisation', 'src/case.py'],
    ["jwt.verify(token, secret, { algorithms: ['none'] });", 'jwt-validation'],
    ['const u = jwt.decode(token);', 'jwt-validation'],
    ['res.redirect(req.query.next);', 'open-redirect'],
    ['parser.parseXml(xml, { noent: true });', 'xxe'],
    ['Object.assign({}, req.body);', 'prototype-pollution'],
    ['const re = /(a+)+$/;', 'redos'],
    ['const re = new RegExp(req.query.pattern);', 'redos'],
    ["if (token === req.headers['x-token']) grant();", 'timing-compare'],
    ["res.cookie('session', id, { httpOnly: false });", 'insecure-cookie'],
    ['fs.unlink(req.query.path, cb);', 'fs-abuse'],
    ['fs.chmodSync(file, 0o777);', 'fs-abuse'],
    ['vm.runInNewContext(req.body.code, sandbox);', 'vm-exec'],
    ["crypto.createCipheriv('aes-128-ecb', key, iv);", 'weak-cipher'],
    ["crypto.createCipher('aes192', password);", 'weak-cipher'],
    ['spawn(cmd, { shell: true });', 'shell-exec'],
    ['db.whereRaw(`age > ${age}`);', 'sql-concat'],
    ['await fetch(req.query.url);', 'ssrf-fetch'],
    ['const doc = await Doc.findById(req.params.id);', 'idor-hint'],
    ['user.isAdmin = req.body.isAdmin;', 'authz-mass-assignment'],
  ];
  for (const [line, id, filename] of cases) {
    assert.ok(ids(scan(line, undefined, filename)).includes(id), `${id} not flagged for: ${line}`);
  }
});

test('taint-lite follows source -> variable -> sink in the same file', () => {
  const result = scan([
    'const dest = req.query.dest;',
    'const target = dest;',
    'await axios.get(target);',
  ]);
  const finding = find(result, 'ssrf-fetch');
  assert.ok(finding);
  assert.equal(finding.line, 3);
  assert.equal(finding.taint.variable, 'target');
  assert.equal(finding.taint.sourceLine, 1);
  assert.equal(finding.confidence, 'high');
  assert.ok(result.checklist.some((c) => c.includes('taint-lite')));
});

test('taint-lite uses context lines as sources but never reports on them', () => {
  const patch = [
    '@@ -1,2 +1,3 @@',
    ' const dest = req.query.dest;',
    '+await axios.get(dest);',
    ' done();',
  ].join('\n');
  const result = analyzePullRequest([
    { filename: 'src/proxy.js', patch, additions: 1, deletions: 0, status: 'modified' },
    file('tests/proxy.test.js', ['test("p", () => {});']),
  ]);
  const finding = find(result, 'ssrf-fetch');
  assert.ok(finding);
  assert.equal(finding.line, 2);
  assert.equal(finding.taint.sourceLine, 1);
});

test('parseDiffLines marks added vs context lines', () => {
  const lines = parseDiffLines('@@ -1,2 +1,3 @@\n ctx\n+added\n-gone');
  assert.deepEqual(lines.get(1), { content: 'ctx', added: false });
  assert.deepEqual(lines.get(2), { content: 'added', added: true });
  assert.equal(lines.size, 2);
});

test('sanitisers suppress false positives', () => {
  const safe = [
    'el.innerHTML = DOMPurify.sanitize(html);',
    ['const name = escapeHtml(req.query.name);', 'el.innerHTML = name;'],
    'await fetch(validateUrl(req.query.url));',
    'res.redirect(validateRedirect(req.query.next));',
    'fs.readFile(path.join(BASE, path.basename(req.query.file)), cb);',
    'Object.assign({}, pick(req.body, ["name"]));',
    'const re = new RegExp(escapeRegExp(req.query.q));',
    ['const id = parseInt(req.params.id, 10);', 'db.query(`SELECT * FROM t WHERE id = ${id}`);'],
    "db.query('SELECT * FROM t WHERE id = ?', [req.params.id]);",
    "execFile('git', ['log', req.query.branch], cb);",
  ];
  for (const lines of safe) {
    assert.deepEqual(ids(scan(lines)), [], `unexpected finding for: ${lines}`);
  }
});

test('allowlist guards clear taint for later sinks', () => {
  const result = scan([
    'const dest = req.query.dest;',
    "if (!ALLOWED_HOSTS.includes(dest)) throw new Error('bad host');",
    'await fetch(dest);',
  ]);
  assert.deepEqual(ids(result), []);
});

test('taint is cleared by reassignment to a literal', () => {
  const result = scan([
    'let dest = req.query.dest;',
    "dest = 'https://api.example.com/data';",
    'await fetch(dest);',
  ]);
  assert.deepEqual(ids(result), []);
});

test('suppression comments need a justification', () => {
  const justified = scan('eval(buildConstant); // vempire-ignore: dynamic-eval -- generated at build time, never user input');
  assert.deepEqual(ids(justified), []);
  assert.equal(justified.suppressed.length, 1);
  assert.equal(justified.suppressed[0].id, 'dynamic-eval');
  assert.ok(justified.suppressed[0].justification.includes('build time'));

  const nextLine = scan([
    '// vempire-ignore-next-line: dynamic-eval -- fixture expression from our own test data',
    'eval(fixtureExpr);',
  ]);
  assert.deepEqual(ids(nextLine), []);

  const unjustified = scan('eval(x); // vempire-ignore: dynamic-eval');
  assert.ok(ids(unjustified).includes('dynamic-eval'), 'bare suppression must not hide the finding');
  assert.ok(ids(unjustified).includes('suppression-without-justification'));
  assert.equal(unjustified.suppressed.length, 0);
});

test('custom rules from config fire, and invalid ones warn instead of crashing', () => {
  const result = scan('const x = TODO_SECRET_MARKER;', {
    scanner: {
      customRules: [
        { id: 'todo-secret', pattern: 'TODO_SECRET_MARKER', severity: 'low', message: 'marker left in code' },
        { id: 'Bad Id!', pattern: 'x' },
        { id: 'broken-regex', pattern: '([' },
        { id: 'redos-rule', pattern: '(a+)+$' },
      ],
    },
  });
  const finding = find(result, 'todo-secret');
  assert.ok(finding);
  assert.equal(finding.severity, 'low');
  assert.equal(finding.custom, true);
  assert.ok(finding.fix && finding.test);
  assert.equal(result.warnings.length, 3);
});

test('custom rules respect pathPattern; disabledRules and severityOverrides apply', () => {
  const options = {
    customRules: [{ id: 'no-console', pattern: 'console\\.log', pathPattern: '^src/' }],
    disabledRules: ['redos'],
    severityOverrides: { 'xss-sink': 'critical' },
  };
  assert.ok(ids(scan('console.log(x);', options)).includes('no-console'));
  assert.deepEqual(ids(scan('console.log(x);', options, 'lib/case.js')), []);
  assert.deepEqual(ids(scan('const re = /(a+)+$/;', options)), []);
  assert.equal(find(scan('el.innerHTML = comment;', options), 'xss-sink').severity, 'critical');
});

test('severity calibration: taint upgrades, hints and test paths downgrade', () => {
  // jwt.decode alone is a hint (high -> medium, low confidence); alg=none stays high.
  const decodeOnly = find(scan('const u = jwt.decode(token);'), 'jwt-validation');
  assert.equal(decodeOnly.severity, 'medium');
  assert.equal(decodeOnly.confidence, 'low');
  assert.equal(find(scan("jwt.verify(t, s, { algorithms: ['none'] });"), 'jwt-validation').severity, 'high');
  // Confirmed taint upgrades xss medium -> high.
  const tainted = scan(['const name = req.query.name;', 'el.innerHTML = name;']);
  assert.equal(find(tainted, 'xss-sink').severity, 'high');
  // The same sink in a test file is downgraded.
  const inTests = analyzePullRequest([file('tests/view.test.js', ['el.innerHTML = comment;'])]);
  assert.equal(find(inTests, 'xss-sink').severity, 'low');
  // IDOR is a low-confidence hint.
  assert.equal(find(scan('await Doc.findById(req.params.id);'), 'idor-hint').confidence, 'low');
});

test('owner-scoped queries do not raise IDOR hints', () => {
  const result = scan('await Doc.findOne({ where: { id: req.params.id, ownerId: req.user.id } });');
  assert.deepEqual(ids(result), []);
});

test('benchmark corpus meets precision/recall thresholds', () => {
  const corpus = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'benchmark', 'corpus.json'), 'utf8'));
  const report = runBenchmark(corpus);
  assert.ok(report.cases >= 100, `corpus too small: ${report.cases}`);
  assert.ok(report.positives > 0 && report.negatives > 0);
  assert.ok(report.overall.precision >= 0.9, `precision ${report.overall.precision}`);
  assert.ok(report.overall.recall >= 0.9, `recall ${report.overall.recall}`);
  assert.deepEqual(report.mismatches, []);
});
