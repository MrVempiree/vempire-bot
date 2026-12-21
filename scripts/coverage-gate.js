#!/usr/bin/env node
'use strict';

// Coverage gate: run the test suite under Node's built-in coverage, parse
// the totals with src/coverage-report.js, and fail (exit 1) below the
// thresholds. Thresholds can be raised via env, e.g.
//   VEMPIRE_COVERAGE_LINES=90 npm run coverage:check
// A failing test suite also fails the gate (its exit code wins).

const { spawnSync } = require('node:child_process');
const { parseNodeCoverage, evaluateCoverage, formatCoverageSummary } = require('../src/coverage-report');

function thresholdsFromEnv(env = process.env) {
  return {
    lines: Number(env.VEMPIRE_COVERAGE_LINES),
    branches: Number(env.VEMPIRE_COVERAGE_BRANCHES),
    functions: Number(env.VEMPIRE_COVERAGE_FUNCTIONS),
  };
}

function main() {
  const run = spawnSync(process.execPath, ['--experimental-test-coverage', '--test'], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  const output = `${run.stdout || ''}${run.stderr || ''}`;
  process.stdout.write(output);
  if (run.error) {
    console.error(`coverage gate: could not run tests: ${run.error.message}`);
    return 2;
  }
  const evaluation = evaluateCoverage(parseNodeCoverage(output), thresholdsFromEnv());
  console.log(formatCoverageSummary(evaluation));
  if (run.status !== 0) {
    console.error('coverage gate: test suite failed');
    return run.status || 1;
  }
  return evaluation.pass ? 0 : 1;
}

if (require.main === module) process.exitCode = main();

module.exports = { thresholdsFromEnv };
