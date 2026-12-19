'use strict';

// Event orchestration. Assistive only: this bot comments and labels.
// It never approves, requests changes, merges, closes, assigns, or edits
// source files, and it never checks out contributor code.

const { analyzePullRequest } = require('./security-scan');
const { totalChangedLines } = require('./diff');
const {
  sizeLabel, classifyIssue, suggestLabels, missingReproDetails,
  findDuplicateHint, relatedIssues, isStale,
} = require('./triage');
const { diagnoseCiFailure } = require('./ci-diagnosis');
const comments = require('./comments');

class RateLimiter {
  constructor(maxComments) {
    this.remaining = Math.max(0, maxComments);
  }

  take() {
    if (this.remaining <= 0) return false;
    this.remaining -= 1;
    return true;
  }
}

function isFirstTime(authorAssociation) {
  return authorAssociation === 'FIRST_TIME_CONTRIBUTOR' || authorAssociation === 'FIRST_TIMER';
}

class VempireBot {
  constructor({ config, github, ai = null, now = () => new Date() }) {
    this.config = config;
    this.github = github;
    this.ai = ai;
    this.now = now;
    this.limiter = new RateLimiter(config.thresholds.maxCommentsPerRun);
    this.actions = [];
  }

  record(action) {
    this.actions.push(action);
  }

  async postComment(issueNumber, body, kind) {
    if (!this.limiter.take()) {
      this.record({ type: 'skipped-rate-limit', kind, issue: issueNumber });
      return false;
    }
    await this.github.createComment(issueNumber, body);
    this.record({ type: 'comment', kind, issue: issueNumber, dryRun: this.github.dryRun });
    return true;
  }

  async handleEvent(eventName, payload) {
    if (!this.config.enabled) {
      this.record({ type: 'disabled' });
      return this.actions;
    }
    const safePayload = payload && typeof payload === 'object' ? payload : {};
    if (eventName === 'issues') await this.onIssue(safePayload);
    else if (eventName === 'pull_request') await this.onPullRequest(safePayload);
    else if (eventName === 'workflow_run') await this.onWorkflowRun(safePayload);
    else if (eventName === 'schedule') await this.onSchedule();
    else this.record({ type: 'ignored-event', eventName });
    return this.actions;
  }

  async onIssue(payload) {
    if (payload.action !== 'opened' || !payload.issue) return;
    const issue = payload.issue;
    const author = issue.user && issue.user.login ? issue.user.login : 'contributor';
    const existingComments = await this.github.listComments(issue.number).catch(() => []);
    const features = this.config.features;

    if (features.welcome && !comments.hasMarker(existingComments, 'welcome', 'issue')) {
      await this.postComment(issue.number, comments.welcomeIssueComment({
        author,
        firstTime: isFirstTime(payload.issue.author_association),
      }), 'welcome-issue');
    }

    if (features.issueTriage) {
      const category = classifyIssue(issue.title, issue.body);
      const labels = await this.github.listLabels().catch(() => []);
      const suggested = suggestLabels(category, this.config, labels);
      if (suggested.length > 0) {
        await this.github.addLabels(issue.number, suggested);
        this.record({ type: 'labels', issue: issue.number, labels: suggested });
      }
      const openIssues = features.relatedIssues
        ? await this.github.listOpenIssues(this.config.thresholds.maxSweepItems).catch(() => [])
        : [];
      const others = (openIssues || []).filter((i) => !i.pull_request);
      const duplicate = findDuplicateHint(issue.title, others, issue.number);
      const related = features.relatedIssues
        ? relatedIssues(issue.title, issue.body, others, issue.number)
        : [];
      const missing = missingReproDetails(category, issue.body);
      if (!comments.hasMarker(existingComments, 'triage', 'issue')) {
        await this.postComment(issue.number, comments.triageComment({
          category, missing, duplicate, related,
        }), 'triage');
      }
      this.record({ type: 'triage', issue: issue.number, category });
    }

    if (features.aiIssue && this.ai && this.ai.enabled
      && !comments.hasMarker(existingComments, 'ai-issue', 'issue')) {
      const summary = await this.ai.summariseIssue({ title: issue.title, body: issue.body }).catch(() => null);
      if (summary) {
        await this.postComment(issue.number, comments.aiIssueComment(summary), 'ai-issue');
      } else {
        this.record({ type: 'ai-fallback', issue: issue.number, feature: 'aiIssue' });
      }
    }
  }

  async onPullRequest(payload) {
    const pr = payload.pull_request;
    if (!pr) return;
    const author = pr.user && pr.user.login ? pr.user.login : 'contributor';
    const features = this.config.features;

    if (payload.action === 'closed') {
      if (pr.merged && features.mergeThanks) {
        const existing = await this.github.listComments(pr.number).catch(() => []);
        if (!comments.hasMarker(existing, 'merge-thanks', 'pr')) {
          await this.postComment(pr.number, comments.mergeThanksComment({ author }), 'merge-thanks');
        }
      }
      return;
    }
    if (!['opened', 'reopened', 'synchronize'].includes(payload.action)) return;

    const existingComments = await this.github.listComments(pr.number).catch(() => []);

    if (payload.action === 'opened' && features.welcome
      && !comments.hasMarker(existingComments, 'welcome', 'pr')) {
      await this.postComment(pr.number, comments.welcomePrComment({
        author,
        firstTime: isFirstTime(pr.author_association),
      }), 'welcome-pr');
    }

    const files = await this.github.listPullFiles(pr.number).catch(() => []);

    if (features.sizeLabels) {
      const label = sizeLabel(totalChangedLines(files), this.config.labels.sizePrefix);
      const repoLabels = await this.github.listLabels().catch(() => []);
      const exists = (repoLabels || []).some((l) => String(l.name || l).toLowerCase() === label.toLowerCase());
      if (exists) {
        await this.github.addLabels(pr.number, [label]);
        this.record({ type: 'labels', issue: pr.number, labels: [label] });
      } else {
        this.record({ type: 'size-label-missing', issue: pr.number, label });
      }
    }

    const headSha = pr.head && pr.head.sha ? pr.head.sha : 'unknown';
    let analysis = null;
    if (features.securityScan) {
      analysis = analyzePullRequest(files);
      if (!comments.hasMarker(existingComments, 'security-scan', headSha)) {
        await this.postComment(pr.number, comments.securitySummaryComment({ analysis, headSha }), 'security-scan');
        // Inline findings: only on added lines that exist in the diff.
        const inline = analysis.findings.filter((f) => f.line !== null && f.path);
        let posted = 0;
        for (const finding of inline) {
          if (posted >= this.config.thresholds.maxInlineFindings) break;
          if (!this.limiter.take()) {
            this.record({ type: 'skipped-rate-limit', kind: 'inline-finding', issue: pr.number });
            break;
          }
          try {
            await this.github.createReviewComment(pr.number, {
              body: `🛡️ **Vempire Bot (${finding.severity}):** ${finding.message}`,
              commitId: headSha,
              path: finding.path,
              line: finding.line,
            });
            posted += 1;
            this.record({ type: 'inline-comment', issue: pr.number, path: finding.path, line: finding.line });
          } catch {
            this.record({ type: 'inline-comment-failed', issue: pr.number, path: finding.path, line: finding.line });
          }
        }
      } else {
        this.record({ type: 'duplicate-skipped', kind: 'security-scan', issue: pr.number });
      }
      this.record({ type: 'security-scan', issue: pr.number, score: analysis.score, level: analysis.level });
    }

    if (features.aiReview && this.ai && this.ai.enabled
      && !comments.hasMarker(existingComments, 'ai-review', headSha)) {
      const review = await this.ai.reviewPullRequest({ title: pr.title, files }).catch(() => null);
      if (review) {
        await this.postComment(pr.number, comments.aiReviewComment({ review, headSha }), 'ai-review');
      } else {
        this.record({ type: 'ai-fallback', issue: pr.number, feature: 'aiReview' });
      }
    }
  }

  async onWorkflowRun(payload) {
    const run = payload.workflow_run;
    if (!this.config.features.ciDiagnosis || !run || run.conclusion !== 'failure') return;
    const jobsResponse = await this.github.listWorkflowJobs(run.id).catch(() => null);
    const jobs = jobsResponse && Array.isArray(jobsResponse.jobs) ? jobsResponse.jobs : [];
    const diagnoses = diagnoseCiFailure(jobs);
    this.record({ type: 'ci-diagnosis', runId: run.id, diagnoses: diagnoses.length });
    const prs = Array.isArray(run.pull_requests) ? run.pull_requests : [];
    if (prs.length === 0 || diagnoses.length === 0) return;
    const prNumber = prs[0].number;
    const existing = await this.github.listComments(prNumber).catch(() => []);
    if (comments.hasMarker(existing, 'ci-diagnosis', run.html_url || 'run')) return;
    await this.postComment(prNumber, comments.ciDiagnosisComment({
      diagnoses,
      runUrl: run.html_url || '',
    }), 'ci-diagnosis');
  }

  async onSchedule() {
    if (!this.config.features.stale) return;
    const items = await this.github.listOpenIssues(this.config.thresholds.maxSweepItems).catch(() => []);
    const now = this.now();
    let checked = 0;
    for (const item of (items || []).slice(0, this.config.thresholds.maxSweepItems)) {
      checked += 1;
      if (!isStale(item.updated_at, now, this.config.thresholds.staleDays)) continue;
      const kind = item.pull_request ? 'pull request' : 'issue';
      const existing = await this.github.listComments(item.number).catch(() => []);
      if (comments.hasAnyMarker(existing, 'stale')) {
        this.record({ type: 'stale-already-reminded', issue: item.number });
        continue;
      }
      const days = Math.floor((now.getTime() - Date.parse(item.updated_at)) / 86400000);
      const posted = await this.postComment(item.number, comments.staleComment({ days, kind }), 'stale');
      if (posted && this.config.labels.stale) {
        const repoLabels = await this.github.listLabels().catch(() => []);
        const exists = (repoLabels || []).some(
          (l) => String(l.name || l).toLowerCase() === this.config.labels.stale.toLowerCase(),
        );
        if (exists) await this.github.addLabels(item.number, [this.config.labels.stale]);
      }
    }
    this.record({ type: 'sweep', checked });
  }
}

module.exports = { VempireBot, RateLimiter, isFirstTime };
