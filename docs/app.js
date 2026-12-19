'use strict';

const FEATURES = [
  ['welcome', 'Welcome', 'Greet first-time contributors'],
  ['mergeThanks', 'Merge thanks', 'Thank contributors when a PR merges'],
  ['issueTriage', 'Issue triage', 'Classify and label new issues'],
  ['securityScan', 'Security scan', 'PR risk score with reasons'],
  ['ciDiagnosis', 'CI diagnosis', 'Explain failed workflow runs'],
  ['sizeLabels', 'Size labels', 'XS–XXL labels by PR size'],
  ['stale', 'Stale reminders', 'One polite reminder, never auto-close'],
  ['relatedIssues', 'Related issues', 'Hint at similar open issues'],
  ['aiIssue', 'Optional AI issue summary', 'Needs your own provider + secret'],
  ['aiReview', 'Optional AI PR review', 'Two-pass verified, needs secret'],
];

const $ = (id) => document.getElementById(id);
const togglesEl = $('toggles');
for (const [key, label, hint] of FEATURES) {
  const row = document.createElement('label');
  row.className = 'toggle';
  row.innerHTML = `<span><strong>${label}</strong><small>${hint}</small></span>
    <span class="switch"><input type="checkbox" id="f-${key}" ${key.startsWith('ai') ? '' : 'checked'}><i></i></span>`;
  togglesEl.appendChild(row);
}

function buildConfig() {
  const features = {};
  for (const [key] of FEATURES) features[key] = $('f-' + key).checked;
  return {
    $schema: 'https://raw.githubusercontent.com/MrVempiree/vempire-bot/main/schema/vempire.schema.json',
    enabled: true,
    dryRun: $('dryRun').checked,
    features,
    thresholds: {
      staleDays: Number($('staleDays').value),
      maxCommentsPerRun: Number($('maxComments').value),
      maxInlineFindings: Number($('maxInline').value),
      maxSweepItems: Number($('maxSweep').value),
    },
  };
}

function refreshOutputs() {
  $('staleDaysOut').textContent = $('staleDays').value;
  $('maxCommentsOut').textContent = $('maxComments').value;
  $('maxSweepOut').textContent = $('maxSweep').value;
  $('maxInlineOut').textContent = $('maxInline').value;
  $('riskThresholdOut').textContent = $('riskThreshold').value;
  $('configOut').textContent = JSON.stringify(buildConfig(), null, 2);
  $('workflowOut').textContent = buildWorkflow();
}

function buildWorkflow() {
  const ai = $('aiEnabled').checked;
  const base = ($('aiBaseUrl').value || 'https://your-provider.example/v1').trim();
  const model = ($('aiModel').value || 'your-model-name').trim();
  const aiLines = ai ? `
          ai-base-url: ${base}
          ai-model: ${model}
          ai-api-key: \${{ secrets.VEMPIRE_AI_API_KEY }}` : '';
  return `name: Vempire Bot

on:
  issues:
    types: [opened]
  issue_comment:
    types: [created]
  pull_request_target:
    types: [opened, reopened, synchronize, closed]
  workflow_run:
    workflows: ["CI"]
    types: [completed]
  schedule:
    - cron: "*/30 * * * *"

permissions:
  contents: read
  issues: write
  pull-requests: write
  actions: read

jobs:
  vempire:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.base.ref || github.ref }}
          persist-credentials: false
          sparse-checkout: |
            .vempire.json
          sparse-checkout-cone-mode: false
      - uses: MrVempiree/vempire-bot@v0.4.0
        with:
          config-path: .vempire.json${aiLines}
`;
}

async function copyText(text, btn) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta);
    ta.select(); document.execCommand('copy'); ta.remove();
  }
  const old = btn.textContent;
  btn.textContent = 'Copied ✓';
  setTimeout(() => { btn.textContent = old; }, 1500);
}

function download(name, text) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
}

$('copyConfig').addEventListener('click', (e) => copyText($('configOut').textContent, e.target));
$('downloadConfig').addEventListener('click', () => download('.vempire.json', $('configOut').textContent));
$('copyWorkflow').addEventListener('click', (e) => copyText($('workflowOut').textContent, e.target));
$('downloadWorkflow').addEventListener('click', () => download('vempire-bot.yml', $('workflowOut').textContent));
$('aiEnabled').addEventListener('change', () => { $('aiFields').hidden = !$('aiEnabled').checked; refreshOutputs(); });
document.addEventListener('input', refreshOutputs);
document.addEventListener('change', refreshOutputs);

/* ---- Risk score demo (browser heuristic, labelled demo in the UI) ---- */
const RULES = [
  [/\.github\/workflows\//, 25, 'Workflow file changed — check permissions and triggers'],
  [/(^|\/)\.env|secret|credential|private[-_]?key/i, 30, 'Secret-related file touched'],
  [/auth|login|session|token|password/i, 20, 'Authentication code changed'],
  [/payment|billing|checkout|invoice/i, 20, 'Payment code changed'],
  [/migration|schema\.sql|\.sql$/i, 15, 'Database migration or SQL changed'],
  [/dockerfile|docker-compose/i, 12, 'Container configuration changed'],
  [/package\.json|package-lock|yarn\.lock|requirements\.txt|go\.mod|cargo\.toml/i, 10, 'Dependencies changed'],
  [/\.(pem|key|p12|pfx)$/i, 35, 'Key/certificate file added'],
  [/\.(exe|dll|so|bin|zip|tar|gz)$/i, 15, 'Binary/archive file added'],
];
function scoreDemo() {
  const files = $('demoFiles').value.split('\n').map((s) => s.trim()).filter(Boolean);
  const title = $('demoTitle').value.toLowerCase();
  let score = 0;
  const reasons = [];
  for (const file of files) {
    for (const [re, pts, why] of RULES) {
      if (re.test(file)) { score += pts; reasons.push(`+${pts} ${file} — ${why}`); break; }
    }
  }
  if (files.length > 20) { score += 15; reasons.push(`+15 Large PR (${files.length} files)`); }
  const hasTests = files.some((f) => /test|spec/i.test(f));
  const hasCode = files.some((f) => /\.(js|ts|py|go|rs|java|rb|php)$/i.test(f));
  if (hasCode && !hasTests) { score += 10; reasons.push('+10 Code changed without test files'); }
  if (/security|fix.*(xss|sqli|ssrf|auth)|vulnerab/i.test(title)) {
    score += 10; reasons.push('+10 Title suggests a security-sensitive fix');
  }
  score = Math.min(100, score);
  const level = score >= 75 ? 'Critical' : score >= 50 ? 'High' : score >= 25 ? 'Medium' : 'Low';
  const threshold = Number($('riskThreshold').value);
  $('demoResult').innerHTML = `
    <div class="score"><div class="num">${score}</div>
      <div class="bar"><i style="width:${score}%"></i></div>
      <strong>${level}${score >= threshold ? ' · above your warning threshold' : ''}</strong></div>
    <ul class="reasons">${reasons.length ? reasons.map((r) => `<li>${r}</li>`).join('') : '<li>No risk signals in this demo input.</li>'}</ul>
    <p class="hint">Demo heuristic only. The real Vempire Bot scan reads the full diff in GitHub Actions.</p>`;
}
$('runDemo').addEventListener('click', scoreDemo);

/* ---- Command Center ---- */
const COMMANDS = {
  help: ['/vempire help', 'List every Vempire Bot command in a reply comment.'],
  scan: ['/vempire scan', 'Re-run the security risk scan on this pull request now.'],
  sweep: ['/vempire sweep', 'Run the backfill sweep: welcomes, labels, merge thanks, stale reminders.'],
  summary: ['/vempire summary', 'Post a summary of what Vempire Bot has done on this issue/PR.'],
  stale: ['/vempire stale', 'Check stale issues/PRs and post one-time reminders.'],
  config: ['/vempire config', 'Show the active .vempire.json configuration (no secrets, ever).'],
};
function refreshCommand() {
  const key = $('commandSelect').value;
  const [cmd, desc] = COMMANDS[key];
  $('commandOut').textContent = cmd;
  $('commandDesc').textContent = desc;
}
$('commandSelect').addEventListener('change', refreshCommand);
$('copyCommand').addEventListener('click', (e) => copyText($('commandOut').textContent, e.target));

refreshOutputs();
refreshCommand();
scoreDemo();
