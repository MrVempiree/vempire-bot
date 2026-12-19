'use strict';

// Entry point for the composite GitHub Action and for local dry-run use.
// Environment: GITHUB_EVENT_NAME, GITHUB_EVENT_PATH, GITHUB_REPOSITORY,
// GITHUB_TOKEN (or INPUT_GITHUB_TOKEN), VEMPIRE_CONFIG_PATH,
// VEMPIRE_DRY_RUN, plus optional AI settings via .vempire.json + env key.

const fs = require('node:fs');
const { normalizeConfig, isValidModelName } = require('./config');
const { GitHubClient } = require('./github');
const { AiClient } = require('./ai');
const { VempireBot } = require('./bot');
const { buildRunSummary, writeRunSummary } = require('./summary');

function loadConfigFile(configPath, readFile = fs.readFileSync) {
  if (!configPath) return { config: normalizeConfig(undefined).config, warnings: [] };
  try {
    const raw = readFile(configPath, 'utf8');
    return normalizeConfig(JSON.parse(raw));
  } catch (error) {
    if (error && error.code === 'ENOENT') {
      return { config: normalizeConfig(undefined).config, warnings: [`config not found at ${configPath}; using defaults`] };
    }
    return { config: normalizeConfig(undefined).config, warnings: [`config unreadable (${error.message}); using defaults`] };
  }
}

async function main(env = process.env) {
  const eventName = env.GITHUB_EVENT_NAME || 'schedule';
  let payload = {};
  if (env.GITHUB_EVENT_PATH) {
    payload = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
  }
  const repository = env.GITHUB_REPOSITORY
    || (payload.repository && payload.repository.full_name)
    || '';
  const [owner, repo] = repository.split('/');
  if (!owner || !repo) throw new Error('GITHUB_REPOSITORY (owner/repo) is required');

  const configPath = env.VEMPIRE_CONFIG_PATH || '.vempire.json';
  const { config, warnings } = loadConfigFile(configPath);
  for (const warning of warnings) console.log(`[vempire-bot] config: ${warning}`);
  if (env.VEMPIRE_DRY_RUN === 'true') config.dryRun = true;
  // AI settings may also come from the environment (action inputs).
  if (env.VEMPIRE_AI_BASE_URL) config.ai.baseUrl = env.VEMPIRE_AI_BASE_URL;
  if (env.VEMPIRE_AI_MODEL) config.ai.model = env.VEMPIRE_AI_MODEL;
  if (env.VEMPIRE_AI_VERIFIER_MODEL) {
    if (isValidModelName(env.VEMPIRE_AI_VERIFIER_MODEL)) {
      config.ai.verifierModel = env.VEMPIRE_AI_VERIFIER_MODEL.trim();
    } else {
      console.log('[vempire-bot] verifier model name invalid; falling back to primary model');
    }
  }
  if (env.VEMPIRE_AI_BASE_URL && !/^https:\/\//i.test(config.ai.baseUrl)) {
    console.log('[vempire-bot] AI base URL must be https; AI disabled');
    config.ai.baseUrl = '';
  }

  const github = new GitHubClient({
    token: env.INPUT_GITHUB_TOKEN || env.GITHUB_TOKEN || '',
    owner,
    repo,
    apiUrl: env.GITHUB_API_URL || 'https://api.github.com',
    dryRun: config.dryRun,
  });
  const ai = new AiClient({ config, env });
  const bot = new VempireBot({ config, github, ai });
  const actions = await bot.handleEvent(eventName, payload);
  console.log(JSON.stringify({ event: eventName, dryRun: config.dryRun, aiEnabled: ai.enabled, actions }, null, 2));
  // Structured summary on the Actions job page; never contains secrets.
  writeRunSummary(env.GITHUB_STEP_SUMMARY, buildRunSummary({
    eventName, dryRun: config.dryRun, aiEnabled: ai.enabled, actions, usage: ai.usage ? ai.usage.summary() : null,
  }));
  return actions;
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`[vempire-bot] failed: ${error.message}`);
    process.exitCode = 1;
  });
}

module.exports = { main, loadConfigFile };
