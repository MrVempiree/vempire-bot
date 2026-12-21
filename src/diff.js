'use strict';

// Unified-diff helpers. Only lines that were actually added in the patch
// count as "changed lines" for inline findings.

function parseAddedLines(patch) {
  const added = new Map(); // new-file line number -> content (without leading +)
  if (typeof patch !== 'string' || patch.length === 0) return added;
  let newLine = null;
  for (const rawLine of patch.split('\n')) {
    const hunk = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) {
      newLine = Number(hunk[1]);
      continue;
    }
    if (newLine === null) continue;
    if (rawLine.startsWith('\\')) continue; // "\ No newline at end of file"
    if (rawLine.startsWith('+')) {
      added.set(newLine, rawLine.slice(1));
      newLine += 1;
    } else if (rawLine.startsWith('-')) {
      // removed line: new-file counter does not move
    } else {
      newLine += 1; // context line
    }
  }
  return added;
}

// Every line visible in the patch (added + context), keyed by new-file
// line number. Context lines let callers track state (e.g. a taint source
// assigned just above an added sink) without reporting findings on them.
function parseDiffLines(patch) {
  const lines = new Map(); // new-file line number -> { content, added }
  if (typeof patch !== 'string' || patch.length === 0) return lines;
  let newLine = null;
  for (const rawLine of patch.split('\n')) {
    const hunk = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) {
      newLine = Number(hunk[1]);
      continue;
    }
    if (newLine === null) continue;
    if (rawLine.startsWith('\\')) continue;
    if (rawLine.startsWith('+')) {
      lines.set(newLine, { content: rawLine.slice(1), added: true });
      newLine += 1;
    } else if (rawLine.startsWith('-')) {
      // removed line: not present in the new file
    } else {
      lines.set(newLine, { content: rawLine.startsWith(' ') ? rawLine.slice(1) : rawLine, added: false });
      newLine += 1;
    }
  }
  return lines;
}

function isChangedLine(file, line) {
  if (!file || !Number.isInteger(line) || line < 1) return false;
  return parseAddedLines(file.patch).has(line);
}

function totalChangedLines(files) {
  if (!Array.isArray(files)) return 0;
  return files.reduce((sum, f) => sum + (Number(f.additions) || 0) + (Number(f.deletions) || 0), 0);
}

const TEST_PATH_RE = /(^|\/)(tests?|__tests__|spec|fixtures?)(\/|$)|(\.|_|-)(test|spec)\.[a-z0-9]+$/i;
const CODE_PATH_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|py|rb|go|rs|java|kt|php|c|h|cpp|cc|cs|swift|sh|bash|pl|lua|scala|ex|exs|erl|hs|vue|svelte)$/i;
const BINARY_PATH_RE = /\.(?:png|jpe?g|gif|webp|ico|pdf|zip|tar|gz|bz2|xz|7z|exe|dll|so|dylib|bin|dat|woff2?|ttf|otf|mp3|mp4|mov|avi|class|jar|wasm)$/i;
const DOCS_PATH_RE = /\.(?:md|mdx|rst|txt|adoc)$/i;

function isTestPath(path) { return typeof path === 'string' && TEST_PATH_RE.test(path); }
function isCodePath(path) { return typeof path === 'string' && CODE_PATH_RE.test(path); }
function isBinaryPath(path) { return typeof path === 'string' && BINARY_PATH_RE.test(path); }
function isDocsPath(path) { return typeof path === 'string' && DOCS_PATH_RE.test(path); }

module.exports = {
  parseAddedLines,
  parseDiffLines,
  isChangedLine,
  totalChangedLines,
  isTestPath,
  isCodePath,
  isBinaryPath,
  isDocsPath,
};
