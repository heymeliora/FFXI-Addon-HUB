const path = require('path');

const WINDOWS_RESERVED_NAMES = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

function validateHttpUrl(value, { hosts } = {}) {
  if (typeof value !== 'string' || value.length > 2048) {
    throw new Error('Invalid URL.');
  }

  let parsed;
  try { parsed = new URL(value); } catch { throw new Error('Invalid URL.'); }
  if (parsed.protocol !== 'https:') throw new Error('Only HTTPS URLs are allowed.');
  if (parsed.username || parsed.password) throw new Error('URLs containing credentials are not allowed.');
  if (hosts && !hosts.includes(parsed.hostname.toLowerCase())) {
    throw new Error('URL host is not allowed.');
  }
  return parsed;
}

function assertSafePathSegment(value, label = 'folder name') {
  if (typeof value !== 'string' || !value || value.length > 128) {
    throw new Error(`Invalid ${label}.`);
  }
  if (value === '.' || value === '..' || /[\\/\0-\x1f]/.test(value)) {
    throw new Error(`Invalid ${label}.`);
  }
  if (value.endsWith('.') || value.endsWith(' ') || WINDOWS_RESERVED_NAMES.test(value)) {
    throw new Error(`Invalid ${label}.`);
  }
  return value;
}

function resolveWithin(root, ...segments) {
  const resolvedRoot = path.resolve(root);
  const destination = path.resolve(resolvedRoot, ...segments);
  const relative = path.relative(resolvedRoot, destination);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error('Path escapes the allowed directory.');
  }
  return destination;
}

function validateIpcSender(event, mainWindow) {
  if (!mainWindow || event.sender !== mainWindow.webContents || event.senderFrame !== mainWindow.webContents.mainFrame) {
    throw new Error('Untrusted IPC sender.');
  }
  const senderUrl = new URL(event.senderFrame.url);
  if (senderUrl.protocol !== 'file:') throw new Error('Untrusted IPC origin.');
}

module.exports = { assertSafePathSegment, resolveWithin, validateHttpUrl, validateIpcSender };
