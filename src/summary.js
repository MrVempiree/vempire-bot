'use strict';

// Structured run summary for the GitHub Actions job summary page
// (GITHUB_STEP_SUMMARY). Built only from the bot's action records, which
// never contain tokens or API keys; values are still sanitised before
// being written into Markdown.

const fs = require('node:fs');

const MAX_SUMMARY_ROWS = 50;

function sanitize(value) {
  return String(value ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'")
    .slice(0, 200);
}

function classify(action) {
  const type = String((action && action.type) || '');
  if (type.endsWith('-failed') || type === 'sweep-error') return 'errors';
  if (type.startsWith('skipped') || type === 'duplicate-skipped'
    || type === 'stale-already-reminded' || type === 'size-label-missing'
    || type === 'ignored-event' || type === 'disabled') return 'skipped';
  return 'taken';
}

function buildRunSummary({ eventName = 'unknown', dryRun = false, aiEnabled = false, actions = [], usage = null } = {}) {
  const list = Array.isArray(actions) ? actions : [];
  const counts = { taken: 0, skipped: 0, errors: 0 };
  for (const action of list) counts[classify(action)] += 1;

  const lines = [
    '## 🛡️ Vempire Bot run summary',
    '',
    `- Event: \`${sanitize(eventName)}\``,
    `- Dry run: ${dryRun ? 'yes (nothing was posted)' : 'no'}`,
    `- AI: ${aiEnabled ? 'enabled' : 'off'}`,
    `- Actions taken: ${counts.taken} · Skipped: ${counts.skipped} · Errors: ${counts.errors}`,
    ...(usage ? [`- AI usage: ${usage.calls} call(s), ${usage.totalTokens} tokens, est. cost ${usage.estimatedCost}`] : []),
    '',
  ];
  if (list.length === 0) {
    lines.push('No actions were recorded for this run.', '');
    return lines.join('\n');
  }
  lines.push('| Action | Target | Detail |', '|---|---|---|');
  for (const action of list.slice(0, MAX_SUMMARY_ROWS)) {
    const target = action.issue !== undefined ? `#${action.issue}` : '—';
    const detail = action.kind || action.category || action.label
      || (action.score !== undefined ? `score ${action.score} (${action.level || ''})` : '')
      || (action.checked !== undefined ? `checked ${action.checked}` : '')
      || action.feature || action.eventName || '';
    lines.push(`| ${sanitize(action.type)} | ${sanitize(target)} | ${sanitize(detail)} |`);
  }
  if (list.length > MAX_SUMMARY_ROWS) {
    lines.push('', `…and ${list.length - MAX_SUMMARY_ROWS} more action(s) in the workflow log.`);
  }
  lines.push('');
  return lines.join('\n');
}

// Append the summary to GITHUB_STEP_SUMMARY when the runner provides it.
// Returns true when written. Never throws: a summary failure must not
// fail the bot run.
function writeRunSummary(summaryPath, summary, appendFile = fs.appendFileSync) {
  if (!summaryPath) return false;
  try {
    appendFile(summaryPath, `${summary}\n`, 'utf8');
    return true;
  } catch {
    return false;
  }
}

module.exports = { buildRunSummary, writeRunSummary, classify, MAX_SUMMARY_ROWS };
