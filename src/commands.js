'use strict';

// Maintainer command interface for issue/PR comments and task issues.
//
// Fixed commands look like "/vempire <command>". Custom work looks like
// "/vempire do <free text>": the text is only keyword-matched against a
// hard-coded intent table. It is never passed to a shell, evaluator, or
// code runner, and unsupported work is turned into an honest checklist
// plan instead of a fake "done".

const COMMANDS = Object.freeze([
  'help',
  'scan',
  'sweep',
  'summary',
  'stale',
  'config',
  'release',
  'contribute',
  'quality',
  'do',
]);

const AUTHORIZED_ASSOCIATIONS = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);

function parseCommand(body) {
  if (typeof body !== 'string') return null;
  const lines = body.split(/\r?\n/);
  const firstIndex = lines.findIndex((line) => line.trim());
  if (firstIndex === -1) return null;
  const firstLine = lines[firstIndex].trim();

  const match = firstLine.match(/^\/vempire(?:\s+(\S+))?(?:\s+(.*))?$/);
  if (!match) return null;
  const rawToken = match[1] || 'help';
  const safeName = /^[A-Za-z][A-Za-z0-9-]*$/.test(rawToken)
    ? rawToken.toLowerCase()
    : 'unknown';
  const parsed = {
    name: safeName || 'unknown',
    // Retained only for a sanitized unknown-command reply. It is never
    // executed or used as a path, query, label, or shell argument.
    rawName: rawToken,
  };
  if (parsed.name === 'do') {
    // Custom-work text: rest of the first line plus following lines.
    // Keyword-matched only; capped so a huge body cannot bloat replies.
    const rest = [match[2] || '', ...lines.slice(firstIndex + 1)]
      .join('\n')
      .trim();
    parsed.task = rest.slice(0, 2000);
  }
  return parsed;
}

// Find a "/vempire do ..." line anywhere in an issue body (prefilled task
// issues put it first, but be forgiving). Returns the task text or null.
function parseTaskIssue(body) {
  if (typeof body !== 'string') return null;
  const lines = body.split(/\r?\n/);
  const index = lines.findIndex((line) => /^\/vempire\s+do(?:\s+|$)/.test(line.trim()));
  if (index === -1) return null;
  const first = lines[index].trim().replace(/^\/vempire\s+do\s*/, '');
  const rest = [first, ...lines.slice(index + 1)].join('\n').trim();
  return rest.slice(0, 2000);
}

// Keyword intent table. Order matters: more specific intents first.
// English + Hinglish keywords, because the maintainer chats in Hinglish.
const INTENT_RULES = [
  {
    action: 'scan',
    label: 'PR security scan',
    pattern: /\b(scan|security check|risk score|vulnerab\w* check|pr check|check (this|the|my) pr|security scan)\b/i,
  },
  {
    action: 'stale',
    label: 'stale check',
    pattern: /\b(stale|purane|purana|old issues?|old prs?|inactive|no activity)\b/i,
  },
  {
    action: 'sweep',
    label: 'sweep (welcome/label backfill)',
    pattern: /\b(sweep|welcome|backfill|labels? (lagao|add|check)|missing labels?|merge thanks)\b/i,
  },
  {
    action: 'summary',
    label: 'repository summary',
    pattern: /\b(summary|report|status|activity|kya chal raha|overview|counts?)\b/i,
  },
  {
    action: 'release',
    label: 'release notes draft',
    pattern: /\b(release notes?|changelog draft|release draft|release banao|release bana)\b/i,
  },
  {
    action: 'contribute',
    label: 'open-source contribution opportunities',
    pattern: /\b(contribute|contribution|open[ -]?source|good first issue|help wanted)\b/i,
  },
  {
    action: 'quality',
    label: 'repository quality audit',
    pattern: /\b(quality|health|audit|code quality|repo check|improve|sudhar)\b/i,
  },
  {
    action: 'config',
    label: 'show configuration',
    pattern: /\b(config|settings?|configuration)\b/i,
  },
  {
    action: 'help',
    label: 'command help',
    pattern: /\b(help|commands?|kya kar sakte|what can you do)\b/i,
  },
];

function mapIntent(taskText) {
  const text = String(taskText || '').trim();
  if (!text) {
    return {
      action: null,
      supported: false,
      label: 'empty task',
      plan: [
        'Describe the work after `/vempire do`, for example `/vempire do repo summary bhej do`.',
      ],
    };
  }
  for (const rule of INTENT_RULES) {
    if (rule.pattern.test(text)) {
      return { action: rule.action, supported: true, label: rule.label, plan: [] };
    }
  }
  return {
    action: null,
    supported: false,
    label: 'custom work (needs a human/agent)',
    plan: buildCustomPlan(text),
  };
}

// Honest checklist for work the bot cannot execute itself. It never claims
// completion; it tells the maintainer exactly what remains to be done.
function buildCustomPlan(text) {
  const lower = text.toLowerCase();
  const plan = ['Confirm the exact scope and which repository/files this touches'];
  if (/\b(fix|bug|error|crash|broken|theek)\b/.test(lower)) {
    plan.push('Reproduce the problem and note the failing case');
    plan.push('Implement the smallest fix and add a regression test');
  } else if (/\b(add|banao|bana|create|feature|implement|new)\b/.test(lower)) {
    plan.push('Design the change and check it fits the existing structure');
    plan.push('Implement it with tests covering the new behaviour');
  } else if (/\b(doc|readme|likho|write|update)\b/.test(lower)) {
    plan.push('Draft the content and verify every claim against the code');
  } else {
    plan.push('Break the task into small, verifiable steps');
  }
  plan.push('Run the full test suite and fix any failures');
  plan.push('Open a pull request (or push) and verify the result on GitHub');
  plan.push('Reply on this thread with the verified outcome — Vempire Bot cannot do this part itself');
  return plan;
}

function isAuthorizedCommandUser(comment) {
  return Boolean(
    comment
    && AUTHORIZED_ASSOCIATIONS.has(String(comment.author_association || '').toUpperCase()),
  );
}

function isBotComment(comment) {
  const user = comment && comment.user;
  const login = user && typeof user.login === 'string' ? user.login : '';
  return Boolean(
    (user && user.type === 'Bot')
    || /\[bot\]$/i.test(login)
    || (comment && typeof comment.body === 'string' && comment.body.includes('<!-- vempire-bot:')),
  );
}

module.exports = {
  COMMANDS,
  AUTHORIZED_ASSOCIATIONS,
  parseCommand,
  parseTaskIssue,
  mapIntent,
  buildCustomPlan,
  isAuthorizedCommandUser,
  isBotComment,
};
