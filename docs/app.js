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
  ['discussionWelcome', 'Discussion welcome', 'Greet new discussions'],
  ['dependencyPrs', 'Dependency PR summary', 'Dependabot/Renovate label + summary'],
  ['conflictNotice', 'Conflict notice', 'Needs-rebase notice on conflicted PRs'],
  ['aiIssue', 'Optional AI issue summary', 'Qwen4 preset, needs secret'],
  ['aiReview', 'Optional AI PR review', 'Qwen4 two-pass verified, needs secret'],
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
  const base = ($('aiBaseUrl').value || 'https://integrate.api.nvidia.com/v1').trim();
  const model = ($('aiModel').value || 'qwen/qwen4-35b-a3b').trim();
  const verifier = ($('aiVerifierModel').value || model).trim();
  const aiLines = ai ? `
          ai-base-url: ${base}
          ai-model: ${model}
          ai-verifier-model: ${verifier}
          ai-api-key: \${{ secrets.VEMPIRE_AI_API_KEY }}` : '';
  return `name: Vempire Bot

on:
  issues:
    types: [opened]
  issue_comment:
    types: [created]
  discussion:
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
  discussions: write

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
  release: ['/vempire release', 'Draft release notes from recently merged PRs, grouped by type.'],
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

/* ---- Chat: custom work in plain words (client-side intent only) ---- */
const CHAT_INTENTS = [
  ['scan', 'PR security scan', /\b(scan|security check|risk score|vulnerab\w* check|pr check|check (this|the|my) pr|security scan)\b/i,
    'Main is PR ka deterministic security scan chala dunga — risk score, reasons aur reviewer checklist ke saath. Scan ke liye command usi PR par comment karna hoga.'],
  ['stale', 'stale check', /\b(stale|purane|purana|old issues?|old prs?|inactive|no activity)\b/i,
    'Main purane (stale) issues/PRs check karke ek polite reminder bhej dunga. Kuch auto-close nahi hoga.'],
  ['sweep', 'sweep', /\b(sweep|welcome|backfill|labels? (lagao|add|check)|missing labels?|merge thanks)\b/i,
    'Main sweep chala dunga — missing welcomes, triage/size labels, merge thanks aur stale reminders backfill ho jayenge.'],
  ['summary', 'repository summary', /\b(summary|report|status|activity|kya chal raha|overview|counts?)\b/i,
    'Main repo summary bhej dunga — open issues/PRs, recently merged aur stale counts ke saath.'],
  ['release', 'release notes draft', /\b(release notes?|changelog draft|release draft|release banao|release bana)\b/i,
    'Main recently merged PRs se grouped release notes draft bana dunga. Publish tumhe khud karna hoga, main release create nahi karta.'],
  ['config', 'show configuration', /\b(config|settings?|configuration)\b/i,
    'Main active configuration dikha dunga. Secrets kabhi show nahi hote.'],
  ['help', 'command help', /\b(help|commands?|kya kar sakte|what can you do)\b/i,
    'Main saare commands ki list bhej dunga.'],
];

function chatIntent(text) {
  for (const [action, label, pattern, plan] of CHAT_INTENTS) {
    if (pattern.test(text)) return { action, label, plan, supported: true };
  }
  return { action: null, label: 'custom work', supported: false,
    plan: 'Ye custom work hai — main khud code/shell nahi chala sakta, isliye jhootha "done" nahi bolunga. Issue submit karte hi main task samajh kar checklist plan comment kar dunga, taaki maintainer/agent usi plan par kaam kare.' };
}

function addBubble(who, text) {
  const div = document.createElement('div');
  div.className = 'bubble ' + who;
  div.textContent = text;
  $('chatLog').appendChild(div);
  $('chatLog').scrollTop = $('chatLog').scrollHeight;
  return div;
}

function sendChat(raw) {
  const text = String(raw || '').trim();
  if (!text) return;
  addBubble('user', text);
  const intent = chatIntent(text);
  const command = '/vempire do ' + text;
  const title = '[vempire-task] ' + text.slice(0, 80);
  const issueUrl = 'https://github.com/MrVempiree/vempire-bot/issues/new?title='
    + encodeURIComponent(title) + '&body=' + encodeURIComponent(command);
  const reply = addBubble('bot',
    (intent.supported
      ? 'Samajh gaya bro ✅ Ye ' + intent.label + ' hai. ' + intent.plan
      : 'Samajh gaya bro 🛡️ ' + intent.plan)
    + '\n\nCommand: ' + command
    + '\n\nEk click me issue submit kar do — GitHub Actions me main kaam shuru kar dunga. Ya command copy karke kisi issue/PR par comment kar do.');
  const actions = document.createElement('div');
  actions.className = 'actions';
  const submit = document.createElement('a');
  submit.className = 'primary';
  submit.href = issueUrl;
  submit.target = '_blank';
  submit.rel = 'noopener';
  submit.textContent = 'GitHub issue submit karo →';
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.textContent = 'Copy command';
  copy.addEventListener('click', (e) => copyText(command, e.target));
  actions.appendChild(submit);
  actions.appendChild(copy);
  reply.appendChild(actions);
  $('chatLog').scrollTop = $('chatLog').scrollHeight;
}

$('chatSend').addEventListener('click', () => {
  sendChat($('chatInput').value);
  $('chatInput').value = '';
});
$('chatInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { sendChat(e.target.value); e.target.value = ''; }
});
$('quickPrompts').addEventListener('click', (e) => {
  const prompt = e.target && e.target.dataset ? e.target.dataset.prompt : null;
  if (prompt) sendChat(prompt);
});
addBubble('bot', 'Hello bro 👋 Main Vempire Bot hu. Bolo, tumhare GitHub par kya kaam karna hai? Jaise: "repo summary bhej do", "purane issues check karo", ya apna custom work likho.');
