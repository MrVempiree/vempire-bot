'use strict';

// Fixed maintainer command interface for issue/PR comments.
//
// A command is only the first non-empty line of a comment and must look
// like "/vempire <command>". Arguments are never interpreted, and no
// command text is ever passed to a shell, evaluator, or code runner.

const COMMANDS = Object.freeze([
  'help',
  'scan',
  'sweep',
  'summary',
  'stale',
  'config',
]);

const AUTHORIZED_ASSOCIATIONS = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);

function parseCommand(body) {
  if (typeof body !== 'string') return null;
  const firstLine = body
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find(Boolean);
  if (!firstLine) return null;

  const match = firstLine.match(/^\/vempire(?:\s+(\S+))?(?:\s+.*)?$/);
  if (!match) return null;
  const rawToken = match[1] || 'help';
  const safeName = /^[A-Za-z][A-Za-z0-9-]*$/.test(rawToken)
    ? rawToken.toLowerCase()
    : 'unknown';
  return {
    name: safeName || 'unknown',
    // Retained only for a sanitized unknown-command reply. It is never
    // executed or used as a path, query, label, or shell argument.
    rawName: rawToken,
  };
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
  isAuthorizedCommandUser,
  isBotComment,
};
