#!/usr/bin/env node
'use strict';

// Local developer CLI: run the same deterministic scanner the GitHub bot
// uses on PR diffs, against files on disk. Read-only: it never executes,
// imports, or modifies the code it scans, follows no symlinks, and skips
// dependency/VCS directories and oversized/binary files.
//
// Usage:
//   node src/cli.js scan <path> [--json | --sarif] [--fail-on <level>]
//   node src/cli.js index <path> [--json]
//   node src/cli.js plan <path> [--json] [--max-files N] [--max-lines N]
//
// Exit codes: 0 = ok / no finding at or above --fail-on (default: high),
//             1 = findings at or above --fail-on,
//             2 = usage or I/O error.

const fs = require('node:fs');
const path = require('node:path');
const { analyzePullRequest } = require('./security-scan');
const { isBinaryPath } = require('./diff');
const { toSarif } = require('./sarif');
const { buildIndex, blastRadius } = require('./repo-index');
const { buildReviewPlan } = require('./review-plan');
const { parseCodeowners, suggestReviewers, labelsForPaths } = require('./owners');

const SKIP_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', 'dist', 'build', 'coverage', '__pycache__', '.venv', 'vendor']);
const MAX_FILE_BYTES = 512 * 1024;
const MAX_FILES = 2000;
const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
const VERSION = '0.7.0';

const USAGE = `Vempire Bot developer CLI v${VERSION}

Usage:
  node src/cli.js scan <path> [--json | --sarif] [--fail-on low|medium|high|critical|none]
  node src/cli.js index <path> [--json]
  node src/cli.js plan <path> [--json] [--max-files N] [--max-lines N]
  node src/cli.js --help

scan   Deterministic security scan of a file or directory (read-only).
index  Symbols, imports and call-graph-lite summary for a directory.
plan   Prioritised, chunked review plan with owners/labels when present.

Exit codes: 0 ok, 1 findings at/above --fail-on (default high), 2 usage/IO error.`;

function parseArgs(argv) {
  const args = { command: null, target: null, format: 'text', failOn: 'high', maxFiles: null, maxLines: null };
  const list = Array.isArray(argv) ? argv.map(String) : [];
  for (let i = 0; i < list.length; i += 1) {
    const arg = list[i];
    if (arg === '--help' || arg === '-h' || arg === 'help') args.command = 'help';
    else if (arg === '--json') args.format = 'json';
    else if (arg === '--sarif') args.format = 'sarif';
    else if (arg === '--fail-on') { args.failOn = String(list[i + 1] || '').toLowerCase(); i += 1; }
    else if (arg.startsWith('--fail-on=')) args.failOn = arg.slice('--fail-on='.length).toLowerCase();
    else if (arg === '--max-files') { args.maxFiles = Number(list[i + 1]); i += 1; }
    else if (arg === '--max-lines') { args.maxLines = Number(list[i + 1]); i += 1; }
    else if (arg.startsWith('-')) return { error: `unknown option: ${arg}` };
    else if (!args.command) args.command = arg;
    else if (!args.target) args.target = arg;
    else return { error: `unexpected argument: ${arg}` };
  }
  if (args.command && !['scan', 'index', 'plan', 'help'].includes(args.command)) {
    return { error: `unknown command: ${args.command}` };
  }
  if (args.failOn !== 'none' && !SEVERITY_RANK[args.failOn]) {
    return { error: `--fail-on must be low|medium|high|critical|none, got: ${args.failOn || '(empty)'}` };
  }
  if (args.format === 'sarif' && args.command !== 'scan') {
    return { error: '--sarif is only supported for scan' };
  }
  return args;
}

/** Collect scannable files under target. Returns [{path, content, lines}]. */
function collectFiles(target, options = {}) {
  const maxFiles = Math.max(1, Math.min(MAX_FILES, Number(options.maxFiles) || MAX_FILES));
  const root = fs.statSync(target); // throws on missing path -> caller maps to exit 2
  const base = root.isDirectory() ? target : path.dirname(target);
  const out = [];
  const walk = (entry) => {
    if (out.length >= maxFiles) return;
    const stat = fs.lstatSync(entry);
    if (stat.isSymbolicLink()) return; // never follow symlinks out of the tree
    if (stat.isDirectory()) {
      if (SKIP_DIRS.has(path.basename(entry))) return;
      for (const name of fs.readdirSync(entry).sort()) walk(path.join(entry, name));
      return;
    }
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) return;
    const rel = path.relative(base, entry).split(path.sep).join('/');
    if (isBinaryPath(rel)) return;
    const content = fs.readFileSync(entry, 'utf8');
    if (content.includes('\0')) return; // binary that slipped past the extension check
    out.push({ path: rel, content, lines: content.split('\n').length });
  };
  walk(target);
  return out;
}

function scanFiles(files) {
  // Present every line as "added" so the PR scanner checks the whole file.
  const prFiles = files.map((file) => {
    const lines = file.content.split('\n');
    return {
      filename: file.path,
      status: 'modified',
      additions: lines.length,
      deletions: 0,
      patch: [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((l) => `+${l}`)].join('\n'),
    };
  });
  const result = analyzePullRequest(prFiles);
  return { ...result, filesScanned: files.length };
}

function exitCodeFor(findings, failOn) {
  if (failOn === 'none') return 0;
  const threshold = SEVERITY_RANK[failOn] || SEVERITY_RANK.high;
  return findings.some((f) => (SEVERITY_RANK[String(f.severity).toLowerCase()] || 0) >= threshold) ? 1 : 0;
}

function formatScanText(result, target) {
  const lines = [
    `Vempire scan: ${target} — ${result.filesScanned} file(s), risk ${result.level} (${result.score}/100), ${result.findings.length} finding(s)`,
  ];
  for (const f of result.findings) {
    lines.push(`  [${String(f.severity).toUpperCase()}] ${f.id} ${f.path || '(repository)'}${f.line ? `:${f.line}` : ''} — ${f.message}`);
  }
  if (result.findings.length === 0) lines.push('  No findings.');
  return lines.join('\n');
}

function readCodeowners(target) {
  for (const candidate of ['CODEOWNERS', '.github/CODEOWNERS', 'docs/CODEOWNERS']) {
    try {
      const full = path.join(target, candidate);
      if (fs.statSync(full).isFile()) return parseCodeowners(fs.readFileSync(full, 'utf8'));
    } catch { /* absent is fine */ }
  }
  return { rules: [], invalid: [] };
}

function main(argv, io = {}) {
  const out = io.stdout || ((s) => process.stdout.write(`${s}\n`));
  const err = io.stderr || ((s) => process.stderr.write(`${s}\n`));
  const args = parseArgs(argv);
  if (args.error) { err(`error: ${args.error}\n\n${USAGE}`); return 2; }
  if (!args.command || args.command === 'help') { out(USAGE); return args.command ? 0 : 2; }
  if (!args.target) { err(`error: ${args.command} needs a <path>\n\n${USAGE}`); return 2; }

  let files;
  try {
    files = collectFiles(args.target);
  } catch (e) {
    err(`error: cannot read ${args.target}: ${e.message}`);
    return 2;
  }

  if (args.command === 'scan') {
    const result = scanFiles(files);
    if (args.format === 'json') {
      out(JSON.stringify({ target: args.target, version: VERSION, ...result }, null, 2));
    } else if (args.format === 'sarif') {
      out(JSON.stringify(toSarif(result.findings, { version: VERSION }), null, 2));
    } else {
      out(formatScanText(result, args.target));
    }
    return exitCodeFor(result.findings, args.failOn);
  }

  if (args.command === 'index') {
    const index = buildIndex(files);
    const summary = {
      target: args.target,
      files: index.files.length,
      symbols: index.symbols.length,
      exportedSymbols: index.symbols.filter((s) => s.exported).length,
      internalImportEdges: Object.values(index.imports).reduce((n, d) => n + d.length, 0),
      externalImports: [...new Set(Object.values(index.externalImports).flat())].sort(),
      callEdges: index.callEdges.length,
      mostDependedOn: Object.entries(index.importedBy)
        .map(([p, deps]) => ({ path: p, dependents: deps.length }))
        .filter((e) => e.dependents > 0)
        .sort((a, b) => b.dependents - a.dependents).slice(0, 10),
    };
    if (args.format === 'json') out(JSON.stringify({ ...summary, index }, null, 2));
    else {
      out(`Vempire index: ${args.target} — ${summary.files} file(s), ${summary.symbols} symbol(s) `
        + `(${summary.exportedSymbols} exported), ${summary.internalImportEdges} internal import edge(s), `
        + `${summary.callEdges} call edge(s)`);
      for (const entry of summary.mostDependedOn) {
        const blast = blastRadius(index, [entry.path]);
        out(`  ${entry.path}: ${entry.dependents} direct dependent(s), blast radius ${blast.totalAffected}`);
      }
    }
    return 0;
  }

  // plan
  const index = buildIndex(files);
  const owners = readCodeowners(args.target);
  const plan = buildReviewPlan(
    files.map((f) => ({ filename: f.path, additions: f.lines, deletions: 0, status: 'modified' })),
    {
      ownersRules: owners.rules,
      dependents: index.importedBy,
      maxFiles: args.maxFiles || undefined,
      maxLines: args.maxLines || undefined,
    },
  );
  const reviewers = suggestReviewers(owners.rules, plan.files.map((f) => f.path));
  const labels = labelsForPaths(plan.files.map((f) => f.path));
  if (args.format === 'json') {
    out(JSON.stringify({ target: args.target, ...plan, reviewers, labels }, null, 2));
  } else {
    out(`Vempire review plan: ${args.target} — ${plan.summary.totalFiles} file(s), `
      + `${plan.summary.chunkCount} chunk(s), priorities ${JSON.stringify(plan.summary.byPriority)}`);
    for (const chunk of plan.chunks) {
      out(`  chunk ${chunk.index} (${chunk.topPriority}, ${chunk.changedLines} lines${chunk.oversized ? ', oversized' : ''}): ${chunk.paths.join(', ')}`);
    }
    if (reviewers.reviewers.length) {
      out(`  suggested reviewers: ${reviewers.reviewers.map((r) => `${r.owner} (${r.files})`).join(', ')}`);
    }
    if (labels.length) out(`  labels: ${labels.map((l) => `${l.label} (${l.files})`).join(', ')}`);
  }
  return 0;
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { parseArgs, collectFiles, scanFiles, exitCodeFor, formatScanText, main, USAGE, VERSION };
