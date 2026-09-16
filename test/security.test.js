const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const AdmZip = require('adm-zip');
const { assertSafePathSegment, resolveWithin, validateHttpUrl } = require('../security');
const { detectAddonVersion, prepareEntries, validateArchivePath } = require('../archive-service');
const { renderSafeMarkdown } = require('../markdown-service');

test('accepts normal addon folder names', () => {
  assert.equal(assertSafePathSegment('GearSwap 2.0'), 'GearSwap 2.0');
});

test('rejects unsafe addon folder names', () => {
  for (const name of ['..', '../outside', 'a/b', 'a\\b', 'CON', 'trailing.']) {
    assert.throws(() => assertSafePathSegment(name));
  }
});

test('resolved addon paths cannot escape their root', () => {
  const root = path.resolve('test-root');
  assert.equal(resolveWithin(root, 'addon'), path.join(root, 'addon'));
  assert.throws(() => resolveWithin(root, '..', 'outside'));
  assert.throws(() => resolveWithin(root, '.'));
});

test('external URLs must use HTTPS and cannot include credentials', () => {
  assert.equal(validateHttpUrl('https://github.com/example/repo').protocol, 'https:');
  assert.throws(() => validateHttpUrl('http://example.com'));
  assert.throws(() => validateHttpUrl('file:///tmp/example'));
  assert.throws(() => validateHttpUrl('https://user:pass@example.com'));
});

test('normal GitHub-style ZIP roots are stripped', () => {
  const zip = new AdmZip();
  zip.addFile('project-main/addon.lua', Buffer.from('return {}'));
  zip.addFile('project-main/data/config.lua', Buffer.from('return {}'));
  const files = prepareEntries(zip.toBuffer());
  assert.deepEqual(files.map(file => file.parts), [['addon.lua'], ['data', 'config.lua']]);
});

test('detects conventional Windower addon versions', () => {
  assert.equal(detectAddonVersion('Example.lua', Buffer.from("_addon.version = '2.4.1'")), '2.4.1');
  assert.equal(detectAddonVersion('README.md', Buffer.from("_addon.version = '2.4.1'")), null);
});

test('unsafe ZIP paths are rejected', () => {
  for (const name of ['../outside.lua', '/absolute.lua', 'C:/absolute.lua', 'folder/../../outside.lua']) {
    assert.throws(() => validateArchivePath(name), /unsafe path/i);
  }
});

test('remote Markdown is stripped of executable HTML and unsafe URLs', () => {
  const result = renderSafeMarkdown('<img src="https://example.com/a.png" onerror="alert(1)">\n\n<a href="javascript:alert(1)">bad</a>');
  assert.doesNotMatch(result, /onerror|javascript:/i);
  assert.match(result, /https:\/\/example\.com\/a\.png/);
});
