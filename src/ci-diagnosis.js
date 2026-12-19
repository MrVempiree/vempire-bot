'use strict';

// CI failure diagnosis from job/step METADATA only. This module never sees
// logs, so every cause is labelled a hypothesis with a next check.

const STEP_RULES = [
  {
    kind: 'tests',
    regex: /\b(tests?|specs?|jest|vitest|mocha|pytest|unittest|coverage)\b/i,
    hypothesis: 'A test step failed — likely a failing assertion, a flaky test, or a behaviour change without a matching test update.',
    checks: ['Open the failed test names in the job log', 'Re-run the same test locally', 'Check whether the test is flaky by re-running the job once'],
  },
  {
    kind: 'lint',
    regex: /\b(lint|eslint|prettier|flake8|ruff|format|style)\b/i,
    hypothesis: 'A lint/format step failed — usually a style rule or a real code-quality warning promoted to an error.',
    checks: ['Run the linter locally with the repo config', 'Apply auto-fix if the tool supports it, then review the diff'],
  },
  {
    kind: 'build',
    regex: /\b(build|compile|tsc|webpack|vite|bundle|typecheck|type-check)\b/i,
    hypothesis: 'The build/typecheck step failed — often a type error, a missing import, or a syntax error.',
    checks: ['Run the build locally on a clean checkout', 'Read the first compiler error, later ones are usually cascades'],
  },
  {
    kind: 'dependencies',
    regex: /\b(install|dependencies|npm ci|yarn|pnpm|pip install|setup)\b/i,
    hypothesis: 'Dependency installation failed — possible lockfile drift, a removed package version, or a registry/network problem.',
    checks: ['Confirm the lockfile is committed and in sync', 'Check whether the failing package version still exists', 'Retry once to rule out a transient registry error'],
  },
  {
    kind: 'timeout',
    regex: /\b(timeout|timed out|cancelled|canceled)\b/i,
    hypothesis: 'The job timed out or was cancelled — a hanging process, an infinite loop, or a very slow step are common causes.',
    checks: ['Look for the last step that started but never finished', 'Add per-step timeouts so the culprit is obvious next time'],
  },
  {
    kind: 'permissions',
    regex: /\b(permission|deploy|publish|release|upload|artifact)\b/i,
    hypothesis: 'A deploy/publish/artifact step failed — token permissions or a missing secret are frequent causes.',
    checks: ['Verify workflow permissions for this event type', 'Confirm required secrets exist (names only — never print values)'],
  },
];

function diagnoseCiFailure(jobs) {
  const list = Array.isArray(jobs) ? jobs : [];
  const diagnoses = [];
  for (const job of list) {
    if (!job || job.conclusion !== 'failure') continue;
    const failedSteps = (job.steps || []).filter((s) => s && s.conclusion === 'failure');
    if (failedSteps.length === 0) {
      diagnoses.push({
        job: job.name || 'unknown job',
        step: null,
        kind: 'unknown',
        hypothesis: 'The job failed but no failed step metadata was provided.',
        checks: ['Open the job page and find the first red step'],
      });
      continue;
    }
    for (const step of failedSteps) {
      const rule = STEP_RULES.find((r) => r.regex.test(step.name || ''));
      diagnoses.push({
        job: job.name || 'unknown job',
        step: step.name || 'unknown step',
        kind: rule ? rule.kind : 'unknown',
        hypothesis: rule ? rule.hypothesis : 'No pattern matched this step name, so the cause cannot be guessed from metadata alone.',
        checks: rule ? rule.checks : ['Read the first error block in this step\'s log'],
      });
    }
  }
  return diagnoses;
}

module.exports = { diagnoseCiFailure };
