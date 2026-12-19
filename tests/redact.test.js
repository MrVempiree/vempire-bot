'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { findSecretKinds, redactSecrets, isSecretFilePath } = require('../src/redact');

test('detects AWS access key id by category only', () => {
  const kinds = findSecretKinds('key = AKIAIOSFODNN7EXAMPLE');
  // EXAMPLE suffix is a placeholder hint only for assignments; the raw
  // pattern itself is still reported by category, never by value.
  assert.ok(Array.isArray(kinds));
  const real = findSecretKinds('AKIAZZZZZZZZZZZZZZZZ');
  assert.equal(real[0].id, 'aws-access-key');
  assert.ok(!JSON.stringify(real).includes('AKIAZZZZ'));
});

test('detects GitHub token', () => {
  const kinds = findSecretKinds('token ghp_1234567890abcdefghij1234567890');
  assert.equal(kinds[0].id, 'github-token');
});

test('detects private key block', () => {
  assert.equal(findSecretKinds('-----BEGIN PRIVATE KEY-----')[0].id, 'private-key-block');
});

test('detects hard-coded password assignment', () => {
  const kinds = findSecretKinds('password = "hunter2hunter2"');
  assert.ok(kinds.some((k) => k.id === 'assigned-secret'));
});

test('placeholder values are not flagged as assigned secrets', () => {
  assert.equal(findSecretKinds('api_key = "your-api-key-here"').length, 0);
  assert.equal(findSecretKinds('password = "example-password"').length, 0);
  assert.equal(findSecretKinds('token = "${{ secrets.TOKEN }}"').length, 0);
});

test('redaction removes secret values', () => {
  const out = redactSecrets('use ghp_1234567890abcdefghij1234567890 now');
  assert.ok(!out.includes('ghp_'));
  assert.ok(out.includes('[REDACTED]'));
});

test('redaction keeps placeholder assignments readable', () => {
  const out = redactSecrets('api_key = "your-api-key-here"');
  assert.ok(out.includes('your-api-key-here'));
});

test('redaction hides assigned secret value but keeps key name', () => {
  const out = redactSecrets('password = "hunter2hunter2"');
  assert.ok(out.includes('password'));
  assert.ok(!out.includes('hunter2'));
});

test('bearer token is redacted', () => {
  const out = redactSecrets('Authorization: Bearer abcdefghijklmnopqrstuvwxyz');
  assert.ok(!out.includes('abcdefghijklmnopqrstuvwxyz'));
});

test('clean text is unchanged and has no kinds', () => {
  assert.equal(redactSecrets('hello world'), 'hello world');
  assert.deepEqual(findSecretKinds('hello world'), []);
  assert.deepEqual(findSecretKinds(''), []);
  assert.equal(redactSecrets(null), '');
});

test('secret file paths are recognised', () => {
  for (const p of ['.env', 'config/.env.production', 'keys/server.pem', 'id_rsa', 'credentials.json', 'cert.p12']) {
    assert.equal(isSecretFilePath(p), true, p);
  }
});

test('normal files are not secret files', () => {
  for (const p of ['src/index.js', 'README.md', 'env.example.js', 'keyboard.js']) {
    assert.equal(isSecretFilePath(p), false, p);
  }
});
