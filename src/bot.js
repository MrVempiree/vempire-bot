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
const {
  COMMANDS, parseCommand, parseTaskIssue, mapIntent,
  isAuthorizedCommandUser, isBotComment,
} = require('./commands');
const { isDependencyPr, dependencyFiles, isConflicted, groupReleaseNotes } = require('./parity');
const { auditQuality } = require('./quality');
const { buildContributionQuery, filterOpportunities, MAX_OPPORTUNITIES } = require('./contribute');
const { prioritizeFiles, buildReviewPlan } = require('./review-plan');
const { labelsForPaths } = require('./owners');
const { dateKey, dailyCapAllows, staleNudgeDue, pickNextIssue, validateSelfFixPlan } = require('./duties');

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
    // pull_request_target runs in the base repository context, so fork PRs
    // get a writable token for comments/labels. It is handled exactly like
    // pull_request: the diff is read through the API only and contributor
    // head code is never checked out or executed (see caller workflow).
    else if (eventName === 'pull_request' || eventName === 'pull_request_target') {
      await this.onPullRequest(safePayload);
    }
    else if (eventName === 'workflow_run') await this.onWorkflowRun(safePayload);
    else if (eventName === 'issue_comment') await this.onIssueComment(safePayload);
    else if (eventName === 'discussion') await this.onDiscussion(safePayload);
    else if (eventName === 'schedule') await this.onSchedule();
    else this.record({ type: 'ignored-event', eventName });
    return this.actions;
  }

  async onIssue(payload) {
    if (payload.action !== 'opened' || !payload.issue) return;
    const issue = payload.issue;

    // Custom-work task issue (written by hand):
    // body contains "/vempire do <work>". Maintainer-only, duplicate-safe.
    if (this.config.features.commands) {
      const task = parseTaskIssue(issue.body);
      if (task !== null) {
        await this.onTaskIssue(issue, task);
        return;
      }
    }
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

  async nextIssueSuggestion() {
    const items = await this.github.listOpenIssues(this.config.thresholds.maxSweepItems).catch(() => []);
    return pickNextIssue(items);
  }

  // Self-fix lane: open a PR in this repo only from a validated,
  // tests-green plan. Duplicate-guarded by head branch; never automerge.
  async openSelfFixPr(plan) {
    if (!this.config.features.selfFixPrs) return { ok: false, errors: ['selfFixPrs disabled'] };
    const check = validateSelfFixPlan(plan);
    if (!check.ok) { this.record({ type: 'self-fix-rejected', errors: check.errors }); return check; }
    const open = await this.github.listRecentPullRequests('open', this.config.thresholds.maxSweepItems).catch(() => []);
    if ((open || []).some((pr) => pr && pr.head && pr.head.ref === plan.head)) {
      this.record({ type: 'duplicate-skipped', kind: 'self-fix-pr', head: plan.head });
      return { ok: false, errors: ['open PR already exists for this branch'] };
    }
    const created = await this.github.createPullRequest({
      title: plan.title, head: plan.head, base: plan.base,
      body: `${plan.body || ''}\n\nOpened by Vempire Bot self-fix lane. Tests passed before opening; a human merges. No automerge.`,
    });
    this.record({ type: 'self-fix-pr', head: plan.head, number: created && created.number });
    return { ok: true, pr: created };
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
          await this.postComment(pr.number, comments.mergeThanksComment({ author, nextIssue: await this.nextIssueSuggestion() }), 'merge-thanks');
        }
      }
      return;
    }
    if (!['opened', 'reopened', 'synchronize'].includes(payload.action)) return;

    const existingComments = await this.github.listComments(pr.number).catch(() => []);

    if (payload.action === 'opened' && features.welcome && !isDependencyPr(pr)
      && !comments.hasMarker(existingComments, 'welcome', 'pr')) {
      await this.postComment(pr.number, comments.welcomePrComment({
        author,
        firstTime: isFirstTime(pr.author_association),
      }), 'welcome-pr');
    }

    const files = await this.github.listPullFiles(pr.number).catch(() => []);

    if (features.dependencyPrs && isDependencyPr(pr)) {
      const repoLabels = await this.github.listLabels().catch(() => []);
      await this.applyLabels(pr.number, [this.config.labels.dependencies], repoLabels, pr.labels);
      const headShaDep = pr.head && pr.head.sha ? pr.head.sha : 'unknown';
      if (!comments.hasMarker(existingComments, 'dependency-pr', headShaDep)) {
        await this.postComment(pr.number, comments.dependencyPrComment({
          author,
          files: dependencyFiles(files),
          headSha: headShaDep,
        }), 'dependency-pr');
      }
      this.record({ type: 'dependency-pr', issue: pr.number });
    }

    if (features.conflictNotice && isConflicted(pr)) {
      await this.noticeConflict(pr, existingComments);
    }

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

    try {
      const pathLabels = labelsForPaths(files.map((f) => f.filename || f.path || ''));
      if (pathLabels.length) await this.applyLabels(pr.number, pathLabels, await this.github.listLabels().catch(() => []), pr.labels);
    } catch { this.record({ type: 'path-labels-failed', issue: pr.number }); }
    const headSha = pr.head && pr.head.sha ? pr.head.sha : 'unknown';
    let analysis = null;
    if (features.securityScan) {
      analysis = analyzePullRequest(files, this.config);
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
      const plan = buildReviewPlan(files);
      this.record({ type: 'review-plan', issue: pr.number, chunks: plan.chunks.length, coverage: plan.coverage });
      const byPath = new Map(files.map((f) => [f.filename || f.path, f]));
      const ordered = prioritizeFiles(files).map((entry) => byPath.get(entry.path)).filter(Boolean);
      const review = await this.ai.reviewPullRequest({ title: pr.title, files: ordered }).catch(() => null);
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

  async onIssueComment(payload) {
    if (payload.action !== 'created' || !payload.issue || !payload.comment) return;
    if (!this.config.features.commands) {
      this.record({ type: 'command-disabled', issue: payload.issue.number });
      return;
    }

    const issue = payload.issue;
    const comment = payload.comment;
    if (isBotComment(comment)) {
      this.record({ type: 'command-ignored-bot', issue: issue.number });
      return;
    }

    const parsed = parseCommand(comment.body);
    if (!parsed) return;

    const commentId = comment.id === undefined || comment.id === null
      ? 'unknown'
      : String(comment.id);
    let existing;
    try {
      existing = await this.github.listComments(issue.number);
    } catch {
      // Do not execute a command when duplicate protection cannot be
      // checked; a later sweep/manual retry is safer than double-posting.
      this.record({
        type: 'command-duplicate-check-failed', issue: issue.number, command: parsed.name,
      });
      return;
    }
    if (comments.hasMarker(existing, 'command', commentId)
      || comments.hasMarker(existing, 'security-scan', `command-${commentId}`)) {
      this.record({
        type: 'duplicate-skipped', kind: 'command', issue: issue.number, command: parsed.name,
      });
      return;
    }

    if (!isAuthorizedCommandUser(comment)) {
      await this.postComment(
        issue.number,
        comments.commandRefusalComment({ commentId }),
        'command-refusal',
      );
      this.record({
        type: 'command-refused', issue: issue.number, command: parsed.name,
        association: comment.author_association || 'NONE',
      });
      return;
    }

    if (!COMMANDS.includes(parsed.name)) {
      await this.postComment(
        issue.number,
        comments.commandUnknownComment({ commentId, command: parsed.rawName }),
        'command-unknown',
      );
      this.record({ type: 'command-unknown', issue: issue.number, command: parsed.name });
      return;
    }

    this.record({ type: 'command', issue: issue.number, command: parsed.name });
    if (parsed.name === 'do') {
      await this.runDoCommand(issue, commentId, parsed.task || '');
    } else {
      await this.executeCommand(parsed.name, issue, commentId);
    }
  }

  async executeCommand(name, issue, commentId) {
    if (name === 'help') {
      await this.postComment(
        issue.number,
        comments.commandHelpComment({ commentId }),
        'command-help',
      );
    } else if (name === 'config') {
      await this.postComment(
        issue.number,
        comments.commandConfigComment({ commentId, config: this.config }),
        'command-config',
      );
    } else if (name === 'scan') {
      await this.runScanCommand(issue, commentId);
    } else if (name === 'summary') {
      await this.runSummaryCommand(issue, commentId);
    } else if (name === 'stale') {
      await this.runStaleCommand(issue, commentId);
    } else if (name === 'sweep') {
      await this.runSweepCommand(issue, commentId);
    } else if (name === 'release') {
      await this.runReleaseCommand(issue, commentId);
    } else if (name === 'quality') {
      await this.runQualityCommand(issue, commentId);
    } else if (name === 'contribute') {
      await this.runContributeCommand(issue, commentId);
    }
  }

  // "/vempire do <custom work>": keyword intent mapping only. Supported
  // work executes the matching fixed command; anything else gets an
  // honest checklist plan — never a fake completion, never shell/code.
  async runDoCommand(issue, commentId, task) {
    const intent = mapIntent(task);
    this.record({
      type: 'command-do', issue: issue.number,
      action: intent.action, supported: intent.supported,
    });
    if (intent.supported) {
      await this.executeCommand(intent.action, issue, commentId);
      return;
    }
    await this.postComment(issue.number, comments.customTaskPlanComment({
      commentId,
      task,
      plan: intent.plan,
    }), 'command-do-plan');
  }

  async onTaskIssue(issue, task) {
    const markerId = `issue-${issue.number}`;
    let existing;
    try {
      existing = await this.github.listComments(issue.number);
    } catch {
      this.record({ type: 'command-duplicate-check-failed', issue: issue.number, command: 'do' });
      return;
    }
    if (comments.hasMarker(existing, 'command', markerId)
      || comments.hasMarker(existing, 'security-scan', `command-${markerId}`)) {
      this.record({
        type: 'duplicate-skipped', kind: 'command', issue: issue.number, command: 'do',
      });
      return;
    }
    if (!isAuthorizedCommandUser(issue)) {
      await this.postComment(
        issue.number,
        comments.commandRefusalComment({ commentId: markerId }),
        'command-refusal',
      );
      this.record({
        type: 'command-refused', issue: issue.number, command: 'do',
        association: issue.author_association || 'NONE',
      });
      return;
    }
    this.record({ type: 'command', issue: issue.number, command: 'do' });
    await this.runDoCommand(issue, markerId, task);
  }

  async runScanCommand(issue, commentId) {
    if (!issue.pull_request) {
      await this.postComment(issue.number, comments.commandNoticeComment({
        commentId,
        title: 'Scan needs a pull request',
        lines: ['Run `/vempire scan` in a pull request comment to re-run the deterministic security scan.'],
      }), 'command-scan-not-pr');
      return;
    }
    if (!this.config.features.securityScan) {
      await this.postComment(issue.number, comments.commandNoticeComment({
        commentId,
        title: 'Security scan is disabled',
        lines: ['Enable `features.securityScan` in `.vempire.json` to use `/vempire scan`.'],
      }), 'command-scan-disabled');
      return;
    }

    let pr = null;
    if (typeof this.github.getPullRequest === 'function') {
      pr = await this.github.getPullRequest(issue.number).catch(() => null);
    }
    const headSha = pr && pr.head && pr.head.sha ? pr.head.sha : 'unknown';
    const files = await this.github.listPullFiles(issue.number).catch(() => []);
    const analysis = analyzePullRequest(files, this.config);
    await this.postComment(issue.number, comments.securitySummaryComment({
      analysis,
      headSha,
      markerKey: `command-${commentId}`,
    }), 'command-scan');
    this.record({
      type: 'command-scan', issue: issue.number, score: analysis.score, level: analysis.level,
    });
  }

  async runSummaryCommand(issue, commentId) {
    const cap = this.config.thresholds.maxSweepItems;
    const [openItems, openPrs, closedPrs] = await Promise.all([
      this.github.listOpenIssues(cap).catch(() => []),
      typeof this.github.listRecentPullRequests === 'function'
        ? this.github.listRecentPullRequests('open', cap).catch(() => [])
        : Promise.resolve([]),
      typeof this.github.listRecentPullRequests === 'function'
        ? this.github.listRecentPullRequests('closed', cap).catch(() => [])
        : Promise.resolve([]),
    ]);
    const safeOpenItems = Array.isArray(openItems) ? openItems : [];
    const safeOpenPrs = Array.isArray(openPrs) ? openPrs : [];
    const safeClosedPrs = Array.isArray(closedPrs) ? closedPrs : [];
    const openIssues = safeOpenItems.filter((item) => item && !item.pull_request);
    const merged = safeClosedPrs.filter((pr) => pr && pr.merged_at);
    const now = this.now();
    const staleItems = safeOpenItems.filter(
      (item) => item && isStale(item.updated_at, now, this.config.thresholds.staleDays),
    ).length;
    const recent = VempireBot.byUpdatedDesc([
      ...openIssues.map((item) => ({ ...item, kind: 'issue' })),
      ...safeOpenPrs.map((item) => ({ ...item, kind: 'pull request' })),
      ...merged.map((item) => ({ ...item, kind: 'merged pull request' })),
    ]).slice(0, 5).map((item) => ({
      number: item.number,
      title: item.title,
      kind: item.kind,
    }));

    await this.postComment(issue.number, comments.commandSummaryComment({
      commentId,
      summary: {
        openIssues: openIssues.length,
        openPullRequests: safeOpenPrs.length
          || safeOpenItems.filter((item) => item && item.pull_request).length,
        recentlyMerged: merged.length,
        staleItems,
        checkedLimit: cap,
        recent,
      },
    }), 'command-summary');
  }

  async runStaleCommand(issue, commentId) {
    if (!this.config.features.stale) {
      await this.postComment(issue.number, comments.commandNoticeComment({
        commentId,
        title: 'Stale check is disabled',
        lines: ['Enable `features.stale` in `.vempire.json` to use `/vempire stale`.'],
      }), 'command-stale-disabled');
      return;
    }
    const cap = this.config.thresholds.maxSweepItems;
    const [openItems, repoLabels] = await Promise.all([
      this.github.listOpenIssues(cap).catch(() => []),
      this.github.listLabels().catch(() => []),
    ]);
    const result = await this.runStaleCheck(
      VempireBot.byUpdatedDesc(openItems).slice(0, cap),
      repoLabels,
    );
    await this.postComment(issue.number, comments.commandNoticeComment({
      commentId,
      title: 'Stale check complete',
      lines: [
        `Checked **${result.checked}** open items; found **${result.stale}** stale, posted **${result.reminded}** new reminder(s), and skipped **${result.alreadyReminded}** already reminded item(s).`,
      ],
    }), 'command-stale');
    this.record({ type: 'command-stale', issue: issue.number, ...result });
  }

  async runSweepCommand(issue, commentId) {
    const before = this.actions.length;
    await this.onSchedule();
    const sweep = [...this.actions.slice(before)].reverse()
      .find((action) => action.type === 'sweep');
    await this.postComment(issue.number, comments.commandNoticeComment({
      commentId,
      title: 'Sweep complete',
      lines: [
        `Checked **${sweep ? sweep.checked : 0}** recent items. Duplicate markers, feature toggles, dry-run mode, and the per-run comment cap were respected.`,
      ],
    }), 'command-sweep');
    this.record({
      type: 'command-sweep', issue: issue.number, checked: sweep ? sweep.checked : 0,
    });
  }

  async onDiscussion(payload) {
    if (payload.action !== 'created' || !payload.discussion) return;
    if (!this.config.features.discussionWelcome || !this.config.features.welcome) return;
    const discussion = payload.discussion;
    const author = discussion.user && discussion.user.login ? discussion.user.login : 'contributor';
    if (VempireBot.isBotAuthor(discussion)) return;
    let existing = [];
    if (discussion.node_id && typeof this.github.listDiscussionComments === 'function') {
      existing = await this.github.listDiscussionComments(discussion.node_id).catch(() => []);
    }
    if (comments.hasMarker(existing, 'welcome', 'discussion')) {
      this.record({ type: 'duplicate-skipped', kind: 'welcome-discussion', issue: discussion.number });
      return;
    }
    if (!discussion.node_id || typeof this.github.createDiscussionComment !== 'function') {
      this.record({ type: 'discussion-welcome-unsupported', issue: discussion.number });
      return;
    }
    if (!this.limiter.take()) {
      this.record({ type: 'skipped-rate-limit', kind: 'welcome-discussion', issue: discussion.number });
      return;
    }
    await this.github.createDiscussionComment(discussion.node_id, comments.welcomeDiscussionComment({
      author,
      firstTime: isFirstTime(discussion.author_association),
    }));
    this.record({ type: 'comment', kind: 'welcome-discussion', issue: discussion.number, dryRun: this.github.dryRun });
  }

  async noticeConflict(pr, existingComments) {
    const headSha = pr.head && pr.head.sha ? pr.head.sha : 'unknown';
    const repoLabels = await this.github.listLabels().catch(() => []);
    await this.applyLabels(pr.number, [this.config.labels.needsRebase], repoLabels, pr.labels);
    const existing = existingComments
      || await this.github.listComments(pr.number).catch(() => []);
    if (comments.hasMarker(existing, 'conflict', headSha)) {
      this.record({ type: 'duplicate-skipped', kind: 'conflict', issue: pr.number });
      return false;
    }
    const posted = await this.postComment(
      pr.number,
      comments.conflictComment({ headSha }),
      'conflict',
    );
    this.record({ type: 'conflict-notice', issue: pr.number, posted });
    return posted;
  }

  async runReleaseCommand(issue, commentId) {
    const cap = this.config.thresholds.maxSweepItems;
    const closedPrs = typeof this.github.listRecentPullRequests === 'function'
      ? await this.github.listRecentPullRequests('closed', cap).catch(() => [])
      : [];
    const merged = VempireBot.byUpdatedDesc(
      (closedPrs || []).filter((pr) => pr && pr.merged_at),
    ).slice(0, cap);
    const groups = groupReleaseNotes(merged);
    await this.postComment(issue.number, comments.releaseNotesComment({
      commentId,
      groups,
    }), 'command-release');
    this.record({ type: 'command-release', issue: issue.number, merged: merged.length });
  }


  // `/vempire contribute`: suggest genuine open-source opportunities via
  // the GitHub Search API. Read-only and assistive — the bot never opens
  // a PR, comments elsewhere, or claims an issue.
  async runContributeCommand(issue, commentId) {
    if (!this.config.features.contribute) {
      await this.postComment(issue.number, comments.commandNoticeComment({
        commentId,
        title: 'Contribution helper is disabled',
        lines: ['Enable `features.contribute` in `.vempire.json` to use `/vempire contribute`.'],
      }), 'command-contribute-disabled');
      return;
    }
    const owner = this.github && this.github.owner ? this.github.owner : '';
    let items = [];
    let searchFailed = false;
    if (typeof this.github.searchContributionIssues === 'function') {
      try {
        items = await this.github.searchContributionIssues(buildContributionQuery(owner), 30);
      } catch {
        searchFailed = true;
      }
    } else {
      searchFailed = true;
    }
    if (searchFailed) {
      await this.postComment(issue.number, comments.commandNoticeComment({
        commentId,
        title: 'Contribution search unavailable',
        lines: ['The GitHub Search API could not be reached in this run, so no opportunities are listed. Nothing was changed; try `/vempire contribute` again later.'],
      }), 'command-contribute-failed');
      this.record({ type: 'command-contribute', issue: issue.number, found: 0, failed: true });
      return;
    }
    const opportunities = filterOpportunities(items, {
      owner,
      cap: MAX_OPPORTUNITIES,
      now: this.now(),
    });
    await this.postComment(issue.number, comments.contributeComment({
      commentId,
      opportunities,
      checked: Array.isArray(items) ? items.length : 0,
    }), 'command-contribute');
    this.record({
      type: 'command-contribute', issue: issue.number, found: opportunities.length,
    });
  }

  async runQualityCommand(issue, commentId) {
    if (!this.config.features.quality) {
      await this.postComment(issue.number, comments.commandNoticeComment({
        commentId, title: 'Quality audit is disabled',
        lines: ['Enable `features.quality` in `.vempire.json` to use `/vempire quality`.'],
      }), 'command-quality-disabled');
      return;
    }
    const cap = this.config.thresholds.maxSweepItems;
    const [root, workflows, runs, openItems] = await Promise.all([
      typeof this.github.listRootContents==='function'?this.github.listRootContents().catch(()=>[]):[],
      typeof this.github.listWorkflowFiles==='function'?this.github.listWorkflowFiles().catch(()=>[]):[],
      typeof this.github.listRecentRuns==='function'?this.github.listRecentRuns(5).catch(()=>[]):[],
      this.github.listOpenIssues(cap).catch(()=>[]),
    ]);
    const staleCount=(Array.isArray(openItems)?openItems:[]).filter(i=>i&&isStale(i.updated_at,this.now(),this.config.thresholds.staleDays)).length;
    const audit=auditQuality({root,workflows,runs,staleCount});
    await this.postComment(issue.number, comments.qualityComment({commentId,audit}), 'command-quality');
    this.record({type:'command-quality',issue:issue.number,score:audit.score,grade:audit.grade});
  }

  async runStaleCheck(openItems, repoLabels) {
    const now = this.now();
    const result = {
      checked: 0, stale: 0, reminded: 0, alreadyReminded: 0,
    };
    for (const item of openItems || []) {
      if (!item) continue;
      result.checked += 1;
      if (!isStale(item.updated_at, now, this.config.thresholds.staleDays)) continue;
      result.stale += 1;
      const kind = item.pull_request ? 'pull request' : 'issue';
      if (!dailyCapAllows(result.reminded, this.config.thresholds.maxStaleNudgesPerDay)) {
        result.capped = (result.capped || 0) + 1;
        this.record({ type: 'stale-daily-cap', issue: item.number });
        continue;
      }
      const existing = await this.github.listComments(item.number).catch(() => []);
      if (!staleNudgeDue(existing, now, this.config.thresholds.staleNudgeCooldownDays)) {
        result.alreadyReminded += 1;
        this.record({ type: 'stale-already-reminded', issue: item.number });
        continue;
      }
      const days = Math.floor((now.getTime() - Date.parse(item.updated_at)) / 86400000);
      const posted = await this.postComment(
        item.number,
        comments.staleComment({ days, kind, date: dateKey(now) }),
        'stale',
      );
      if (posted) {
        result.reminded += 1;
        if (this.config.labels.stale) {
          await this.applyLabels(item.number, [this.config.labels.stale], repoLabels, item.labels);
        }
      }
    }
    return result;
  }

  labelExists(repoLabels, label) {
    return (repoLabels || []).some(
      (l) => String(l.name || l).toLowerCase() === String(label).toLowerCase(),
    );
  }

  // Apply only labels that exist in the repo and are not already present.
  async applyLabels(number, wanted, repoLabels, currentLabels = []) {
    const current = new Set((currentLabels || []).map((l) => String(l.name || l).toLowerCase()));
    const toAdd = (wanted || []).filter(
      (label) => this.labelExists(repoLabels, label) && !current.has(String(label).toLowerCase()),
    );
    if (toAdd.length === 0) return [];
    await this.github.addLabels(number, toAdd);
    this.record({ type: 'labels', issue: number, labels: toAdd, dryRun: this.github.dryRun });
    return toAdd;
  }

  static byUpdatedDesc(items) {
    return [...(items || [])].sort(
      (a, b) => (Date.parse(b.updated_at || 0) || 0) - (Date.parse(a.updated_at || 0) || 0),
    );
  }

  static isBotAuthor(item) {
    return Boolean(item && item.user && item.user.type === 'Bot');
  }

  // Scheduled sweep (caller runs it every 30 minutes): backfill anything
  // an event missed — welcomes and triage labels on recent open issues,
  // welcomes and size labels on recent open PRs, merge thanks on recently
  // merged PRs — plus stale reminders. Every comment is marker-guarded,
  // every list is bounded by maxSweepItems (most recently updated first),
  // and the per-run comment cap and dry-run mode apply throughout.
  async onSchedule() {
    const features = this.config.features;
    const cap = this.config.thresholds.maxSweepItems;
    let checked = 0;
    const repoLabels = await this.github.listLabels().catch(() => []);

    const openItems = VempireBot.byUpdatedDesc(
      await this.github.listOpenIssues(cap).catch(() => []),
    ).slice(0, cap);
    const openIssues = openItems.filter((i) => i && !i.pull_request);

    // Recent open issues: missing welcome + triage labels.
    for (const issue of openIssues) {
      checked += 1;
      if (VempireBot.isBotAuthor(issue)) continue;
      try {
        if (features.welcome || features.issueTriage) {
          const existing = await this.github.listComments(issue.number).catch(() => []);
          if (features.welcome && !comments.hasMarker(existing, 'welcome', 'issue')) {
            await this.postComment(issue.number, comments.welcomeIssueComment({
              author: issue.user && issue.user.login ? issue.user.login : 'contributor',
              firstTime: isFirstTime(issue.author_association),
            }), 'welcome-issue');
          }
        }
        if (features.issueTriage) {
          const category = classifyIssue(issue.title, issue.body);
          const suggested = suggestLabels(category, this.config, repoLabels);
          await this.applyLabels(issue.number, suggested, repoLabels, issue.labels);
        }
      } catch {
        this.record({ type: 'sweep-error', issue: issue.number, kind: 'issue' });
      }
    }

    // Recent open PRs: missing welcome + size label.
    const openPrs = typeof this.github.listRecentPullRequests === 'function'
      ? VempireBot.byUpdatedDesc(
        await this.github.listRecentPullRequests('open', cap).catch(() => []),
      ).slice(0, cap)
      : [];
    for (const pr of openPrs) {
      checked += 1;
      // Dependency bots are handled (label/conflict); other bots skipped.
      if (VempireBot.isBotAuthor(pr) && !isDependencyPr(pr)) continue;
      try {
        if (features.welcome && !isDependencyPr(pr)) {
          const existing = await this.github.listComments(pr.number).catch(() => []);
          if (!comments.hasMarker(existing, 'welcome', 'pr')) {
            await this.postComment(pr.number, comments.welcomePrComment({
              author: pr.user && pr.user.login ? pr.user.login : 'contributor',
              firstTime: isFirstTime(pr.author_association),
            }), 'welcome-pr');
          }
        }
        if (features.sizeLabels) {
          const current = (pr.labels || []).map((l) => String(l.name || l).toLowerCase());
          const hasSize = current.some(
            (name) => name.startsWith(this.config.labels.sizePrefix.toLowerCase()),
          );
          if (!hasSize) {
            const files = await this.github.listPullFiles(pr.number).catch(() => []);
            const label = sizeLabel(totalChangedLines(files), this.config.labels.sizePrefix);
            if (this.labelExists(repoLabels, label)) {
              await this.applyLabels(pr.number, [label], repoLabels, pr.labels);
            } else {
              this.record({ type: 'size-label-missing', issue: pr.number, label });
            }
          }
        }
        if (features.dependencyPrs && isDependencyPr(pr)) {
          await this.applyLabels(pr.number, [this.config.labels.dependencies], repoLabels, pr.labels);
          this.record({ type: 'dependency-pr', issue: pr.number, via: 'sweep' });
        }
        if (features.conflictNotice && typeof this.github.getPullRequest === 'function') {
          const detail = await this.github.getPullRequest(pr.number).catch(() => null);
          if (detail && isConflicted(detail)) {
            await this.noticeConflict({ ...pr, ...detail }, null);
          }
        }
      } catch {
        this.record({ type: 'sweep-error', issue: pr.number, kind: 'pull-request' });
      }
    }

    // Recently merged PRs: missing merge thanks.
    if (features.mergeThanks && typeof this.github.listRecentPullRequests === 'function') {
      const closedPrs = await this.github.listRecentPullRequests('closed', cap).catch(() => []);
      const merged = VempireBot.byUpdatedDesc(
        (closedPrs || []).filter((pr) => pr && pr.merged_at),
      ).slice(0, cap);
      for (const pr of merged) {
        checked += 1;
        if (VempireBot.isBotAuthor(pr)) continue;
        try {
          const existing = await this.github.listComments(pr.number).catch(() => []);
          if (!comments.hasMarker(existing, 'merge-thanks', 'pr')) {
            await this.postComment(pr.number, comments.mergeThanksComment({
              author: pr.user && pr.user.login ? pr.user.login : 'contributor',
              nextIssue: pickNextIssue(openItems),
            }), 'merge-thanks');
          }
        } catch {
          this.record({ type: 'sweep-error', issue: pr.number, kind: 'merged-pull-request' });
        }
      }
    }

    // Stale reminders over the same bounded open list (issues + PRs).
    if (features.stale) await this.runStaleCheck(openItems, repoLabels);

    this.record({ type: 'sweep', checked });
  }
}

module.exports = { VempireBot, RateLimiter, isFirstTime };
