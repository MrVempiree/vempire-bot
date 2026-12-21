'use strict';

// SARIF 2.1.0 export for scanner findings, so results can be uploaded to
// GitHub code scanning or read by any SARIF viewer. Findings are the same
// shape security-scan.js produces: {path, line, id, severity, message}.
// Messages pass through redactSecrets as a second line of defence; secret
// values must never reach a SARIF file (it is often uploaded/shared).

const crypto = require('node:crypto');
const { redactSecrets } = require('./redact');

const LEVELS = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
const MAX_RESULTS = 5000;

function levelFor(severity) {
  return LEVELS[String(severity || '').toLowerCase()] || 'warning';
}

function cleanUri(path) {
  if (typeof path !== 'string' || path.length === 0) return null;
  // SARIF artifact URIs are relative, forward-slash paths.
  const uri = path.replace(/\\/g, '/').replace(/^[a-zA-Z]:\//, '').replace(/^\/+/, '')
    .split('/').filter((seg) => seg !== '..').join('/');
  return uri || null;
}

function fingerprint(finding) {
  return crypto.createHash('sha256')
    .update(`${finding.id}|${cleanUri(finding.path) || ''}|${finding.line || ''}|${finding.message || ''}`)
    .digest('hex').slice(0, 32);
}

/** Convert findings to a SARIF log object (JSON-serialisable). */
function toSarif(findings, options = {}) {
  const list = (Array.isArray(findings) ? findings : []).slice(0, MAX_RESULTS)
    .filter((f) => f && typeof f === 'object');
  const rulesById = new Map();
  const results = list.map((finding) => {
    const id = /^[A-Za-z0-9._-]+$/.test(String(finding.id || ''))
      ? String(finding.id) : 'vempire-finding';
    const message = redactSecrets(String(finding.message || id)).slice(0, 1000);
    if (!rulesById.has(id)) {
      rulesById.set(id, {
        id,
        name: id.replace(/[^A-Za-z0-9]/g, ''),
        shortDescription: { text: message.slice(0, 200) },
        fullDescription: { text: message },
        defaultConfiguration: { level: levelFor(finding.severity) },
        properties: { severity: String(finding.severity || 'medium').toLowerCase(), tags: ['security'] },
      });
    }
    const uri = cleanUri(finding.path);
    const result = {
      ruleId: id,
      level: levelFor(finding.severity),
      message: { text: message },
      partialFingerprints: { 'vempire/v1': fingerprint({ ...finding, id, message }) },
    };
    if (uri) {
      const region = {};
      if (Number.isInteger(finding.line) && finding.line >= 1) region.startLine = finding.line;
      result.locations = [{
        physicalLocation: {
          artifactLocation: { uri },
          ...(Object.keys(region).length ? { region } : {}),
        },
      }];
    }
    return result;
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: String(options.toolName || 'Vempire Bot'),
          version: String(options.version || '0.7.0'),
          informationUri: String(options.informationUri || 'https://github.com/MrVempiree/vempire-bot'),
          rules: [...rulesById.values()],
        },
      },
      results,
    }],
  };
}

/** Structural sanity check (not full schema validation). Returns problems[]. */
function validateSarifShape(sarif) {
  const problems = [];
  if (!sarif || typeof sarif !== 'object') return ['not an object'];
  if (sarif.version !== '2.1.0') problems.push('version must be 2.1.0');
  if (!Array.isArray(sarif.runs) || sarif.runs.length === 0) {
    problems.push('runs must be a non-empty array');
    return problems;
  }
  sarif.runs.forEach((run, i) => {
    const driver = run && run.tool && run.tool.driver;
    if (!driver || !driver.name) problems.push(`runs[${i}].tool.driver.name missing`);
    if (!Array.isArray(run.results)) problems.push(`runs[${i}].results must be an array`);
    const ruleIds = new Set(((driver && driver.rules) || []).map((r) => r.id));
    for (const result of (Array.isArray(run.results) ? run.results : [])) {
      if (!result.message || !result.message.text) problems.push(`runs[${i}] result missing message.text`);
      if (result.ruleId && ruleIds.size && !ruleIds.has(result.ruleId)) {
        problems.push(`runs[${i}] result ruleId ${result.ruleId} not declared in driver.rules`);
      }
    }
  });
  return problems;
}

module.exports = { toSarif, validateSarifShape, levelFor };
